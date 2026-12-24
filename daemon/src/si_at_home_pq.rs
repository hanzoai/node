// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native Post-Quantum (PQ) Cryptography for SI @ Home (`hanzod`).
//!
//! Uses real, pure-Rust NIST-standardized post-quantum primitives:
//! - **NIST FIPS 204 (`ML-DSA-65`)** via `ml-dsa` (`0.1`): 1952-byte verifying keys,
//!   3309-byte deterministic signatures with explicit domain-separation contexts.
//! - **NIST FIPS 203 (`ML-KEM-1024`)** via `ml-kem` (`0.3`): 1568-byte encapsulation keys,
//!   1568-byte ciphertexts, 32-byte shared secrets for PQ node-to-node key exchange.
//! - **Native `BLAKE3`** via `blake3` (`1.5`): domain-separated Merkle trees for storage
//!   challenge proofs, canonical payload digests, and PQ public key fingerprints.
//!
//! Components:
//! - [`PqIdentity`] & [`PqPublicIdentity`]: keypair generation & mode-`0600` atomic persistence.
//! - [`SignedPouiReceipt`]: ML-DSA-65 signed PoUI + 7-resource usage receipts with fail-closed
//!   anti-spoofing (`poui_verified_ratio <= 0.0` rejected).
//! - [`Blake3MerkleTree`], [`Blake3MerkleProof`], & [`SignedStorageProof`]: real BLAKE3 Merkle
//!   storage challenge proofs signed with ML-DSA-65.
//! - [`SignedDeltaCommit`]: PQ-signed uniform-subspace weight/adaptation delta commits.
//! - [`EpochPromotionQuorum`] & [`EmergencyRollbackCert`]: `k-of-n` multi-validator ML-DSA-65
//!   quorum verification with sybil/duplicate-signer rejection and strict context separation.

#![deny(warnings)]

use crate::si_at_home::{
    FairPayoutBreakdown, OpenAiProtocolMeter, PouiWorkReceipt, ResourceUsageReceipt,
    SubspaceSharePolicy,
};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed as MlDsaSeed, Signature, SigningKey,
    VerifyingKey,
};
use ml_kem::kem::{Ciphertext, Decapsulate, Encapsulate, Key as KemKey, KeyExport};
use ml_kem::{DecapsulationKey1024, EncapsulationKey1024, MlKem1024, Seed as MlKemSeed};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use subtle::ConstantTimeEq;

/// Canonical NIST FIPS 204 signature algorithm identifier.
pub const PQ_SIG_ALGORITHM: &str = "ML-DSA-65";

/// Canonical NIST FIPS 203 key encapsulation algorithm identifier.
pub const PQ_KEM_ALGORITHM: &str = "ML-KEM-1024";

/// Exact FIPS 204 ML-DSA-65 raw verifying key size in bytes.
pub const MLDSA65_PUBLIC_KEY_BYTES: usize = 1952;

/// Exact FIPS 204 ML-DSA-65 raw signature size in bytes.
pub const MLDSA65_SIGNATURE_BYTES: usize = 3309;

/// Exact FIPS 203 ML-KEM-1024 raw encapsulation key size in bytes.
pub const MLKEM1024_PUBLIC_KEY_BYTES: usize = 1568;

/// Exact FIPS 203 ML-KEM-1024 raw ciphertext size in bytes.
pub const MLKEM1024_CIPHERTEXT_BYTES: usize = 1568;

/// Persisted private PQ identity filename stored with mode `0600` in `<data>`.
pub const PQ_IDENTITY_FILENAME: &str = "si-at-home-pq-identity.json";

/// FIPS 204 context string for PQ-signed PoUI resource usage receipts.
pub const CTX_POUI_RECEIPT: &[u8] = b"hanzo:si-at-home:mldsa65:poui-receipt:v1";

/// FIPS 204 context string for PQ-signed BLAKE3 Merkle storage challenge proofs.
pub const CTX_STORAGE_PROOF: &[u8] = b"hanzo:si-at-home:mldsa65:storage-proof:v1";

/// FIPS 204 context string for PQ-signed uniform-subspace delta commits.
pub const CTX_DELTA_COMMIT: &[u8] = b"hanzo:si-at-home:mldsa65:delta-commit:v1";

/// FIPS 204 context string for multi-validator epoch promotion quorums.
pub const CTX_EPOCH_PROMOTION: &[u8] = b"hanzo:si-at-home:mldsa65:epoch-promotion:v1";

/// FIPS 204 context string for multi-validator emergency rollback certificates.
pub const CTX_EMERGENCY_ROLLBACK: &[u8] = b"hanzo:si-at-home:mldsa65:emergency-rollback:v1";

const MERKLE_LEAF_PREFIX: u8 = 0x00;
const MERKLE_NODE_PREFIX: u8 = 0x01;

const PAYLOAD_DOMAIN_POUI: &[u8] = b"hanzo:si-at-home:blake3:poui-receipt:v1\0";
const PAYLOAD_DOMAIN_STORAGE: &[u8] = b"hanzo:si-at-home:blake3:storage-proof:v1\0";
const PAYLOAD_DOMAIN_DELTA: &[u8] = b"hanzo:si-at-home:blake3:delta-commit:v1\0";
const PAYLOAD_DOMAIN_PROMOTION: &[u8] = b"hanzo:si-at-home:blake3:epoch-promotion:v1\0";
const PAYLOAD_DOMAIN_ROLLBACK: &[u8] = b"hanzo:si-at-home:blake3:emergency-rollback:v1\0";
const PAYLOAD_DOMAIN_FINGERPRINT: &[u8] = b"hanzo:si-at-home:blake3:pq-fingerprint:v1\0";

static TMP_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Structured error type for SI @ Home post-quantum cryptography and quorum verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqError {
    EntropyFailed(String),
    Io(String),
    Serialization(String),
    InvalidKey(String),
    InvalidSignature(String),
    InvalidInput(String),
    DigestMismatch(String),
    SpoofedPouiRatio(String),
    WorkReceiptInvalid(String),
    StorageProofInvalid(String),
    QuorumInsufficient { valid: usize, required: usize },
    DuplicateValidator(String),
    UnknownValidator(String),
    ValidatorKeyMismatch(String),
}

impl fmt::Display for PqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntropyFailed(m) => write!(f, "CSPRNG entropy failure: {m}"),
            Self::Io(m) => write!(f, "PQ identity I/O error: {m}"),
            Self::Serialization(m) => write!(f, "PQ serialization error: {m}"),
            Self::InvalidKey(m) => write!(f, "invalid PQ key: {m}"),
            Self::InvalidSignature(m) => write!(f, "invalid ML-DSA-65 signature: {m}"),
            Self::InvalidInput(m) => write!(f, "invalid PQ input: {m}"),
            Self::DigestMismatch(m) => write!(f, "BLAKE3 digest mismatch: {m}"),
            Self::SpoofedPouiRatio(m) => write!(f, "rejected PoUI verified ratio: {m}"),
            Self::WorkReceiptInvalid(m) => write!(f, "invalid PoUI work receipt: {m}"),
            Self::StorageProofInvalid(m) => write!(f, "invalid BLAKE3 storage proof: {m}"),
            Self::QuorumInsufficient { valid, required } => write!(
                f,
                "PQ validator quorum insufficient: {valid} valid unique signatures < required {required}"
            ),
            Self::DuplicateValidator(v) => write!(f, "duplicate validator signature for '{v}'"),
            Self::UnknownValidator(v) => write!(f, "unknown validator '{v}' not in validator set"),
            Self::ValidatorKeyMismatch(v) => {
                write!(f, "validator '{v}' ML-DSA-65 public key does not match registry")
            }
        }
    }
}

impl std::error::Error for PqError {}

// ---------------------------------------------------------------------------
// Helpers: canonical BLAKE3 encoding, constant-time compare, private 0600 IO
// ---------------------------------------------------------------------------

fn hash_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn hash_f64_checked(hasher: &mut blake3::Hasher, name: &str, value: f64) -> Result<(), PqError> {
    if !value.is_finite() {
        return Err(PqError::InvalidInput(format!("{name} must be finite")));
    }
    // Canonicalize -0.0 to +0.0 so JSON round-tripping never shifts digest bits.
    let canonical = if value == 0.0 { 0.0_f64 } else { value };
    hasher.update(&canonical.to_bits().to_be_bytes());
    Ok(())
}

fn hash_hex32_checked(field: &str, raw_hex: &str, allow_zero: bool) -> Result<[u8; 32], PqError> {
    let bytes = hex::decode(raw_hex)
        .map_err(|_| PqError::InvalidInput(format!("{field} must be valid hex")))?;
    if bytes.len() != 32 {
        return Err(PqError::InvalidInput(format!(
            "{field} must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        )));
    }
    if !allow_zero && bytes.iter().all(|&b| b == 0) {
        return Err(PqError::InvalidInput(format!(
            "{field} must not be all zeros"
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn ct_eq_hex32(expected: &[u8; 32], candidate_hex: &str) -> bool {
    let Ok(bytes) = hex::decode(candidate_hex) else {
        return false;
    };
    if bytes.len() != 32 {
        return false;
    }
    bool::from(expected.ct_eq(bytes.as_slice()))
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn atomic_write_mode_0600(path: &Path, bytes: &[u8]) -> Result<(), PqError> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| PqError::Io(e.to_string()))?;
    }
    let seq = TMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp).map_err(|e| PqError::Io(e.to_string()))?;
    file.write_all(bytes)
        .map_err(|e| PqError::Io(e.to_string()))?;
    file.sync_all().map_err(|e| PqError::Io(e.to_string()))?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| PqError::Io(e.to_string()))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| PqError::Io(e.to_string()))?;
    Ok(())
}

/// Compute a canonical BLAKE3 fingerprint over a node's ML-DSA-65 public key (and optional ML-KEM-1024 key).
pub fn pq_public_key_fingerprint_blake3(mldsa65_pk: &[u8], mlkem1024_pk: Option<&[u8]>) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PAYLOAD_DOMAIN_FINGERPRINT);
    hash_len_prefixed(&mut hasher, mldsa65_pk);
    if let Some(kem) = mlkem1024_pk {
        hasher.update(&[1u8]);
        hash_len_prefixed(&mut hasher, kem);
    } else {
        hasher.update(&[0u8]);
    }
    hasher.finalize().to_hex().to_string()
}

/// Verify a raw NIST FIPS 204 ML-DSA-65 signature (3309 bytes) against a raw verifying key (1952 bytes)
/// and explicit domain-separation context.
pub fn verify_mldsa65(
    pubkey_raw: &[u8],
    context: &[u8],
    message: &[u8],
    signature_raw: &[u8],
) -> bool {
    if pubkey_raw.len() != MLDSA65_PUBLIC_KEY_BYTES
        || signature_raw.len() != MLDSA65_SIGNATURE_BYTES
    {
        return false;
    }
    let Ok(vk_enc) = EncodedVerifyingKey::<MlDsa65>::try_from(pubkey_raw) else {
        return false;
    };
    let Ok(sig_enc) = EncodedSignature::<MlDsa65>::try_from(signature_raw) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa65>::decode(&sig_enc) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa65>::decode(&vk_enc);
    vk.verify_with_context(message, context, &sig)
}

/// Verify hex-encoded NIST FIPS 204 ML-DSA-65 public key and signature.
pub fn verify_mldsa65_hex(
    pubkey_hex: &str,
    context: &[u8],
    message: &[u8],
    signature_hex: &str,
) -> bool {
    let Ok(pk) = hex::decode(pubkey_hex) else {
        return false;
    };
    let Ok(sig) = hex::decode(signature_hex) else {
        return false;
    };
    verify_mldsa65(&pk, context, message, &sig)
}

// ---------------------------------------------------------------------------
// Node Post-Quantum Identity (ML-DSA-65 + ML-KEM-1024) & 0600 Persistence
// ---------------------------------------------------------------------------

/// Public-only view of a `hanzod` node's post-quantum identity (safe for HTTP/ZAP APIs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqPublicIdentity {
    pub node_id: String,
    pub fingerprint_blake3: String,
    pub sig_algorithm: String,
    pub kem_algorithm: String,
    pub mldsa65_public_key_bytes: usize,
    pub mlkem1024_public_key_bytes: usize,
    pub mldsa65_public_key_hex: String,
    pub mlkem1024_public_key_hex: String,
    pub created_at_unix: u64,
}

#[derive(Serialize, Deserialize)]
struct PersistedPqIdentity {
    version: u32,
    node_id: String,
    sig_algorithm: String,
    kem_algorithm: String,
    mldsa65_seed_hex: String,
    mlkem1024_seed_hex: String,
    created_at_unix: u64,
}

/// Private + public post-quantum identity for a `hanzod` node (ML-DSA-65 + ML-KEM-1024).
///
/// Secret seeds are redacted from `Debug` output, zeroized on `Drop`, and persisted
/// exclusively with atomic `0600` file permissions.
pub struct PqIdentity {
    node_id: String,
    mldsa65_seed: [u8; 32],
    mlkem1024_seed: [u8; 64],
    mldsa65_public_key: Vec<u8>,
    mlkem1024_public_key: Vec<u8>,
    created_at_unix: u64,
}

impl fmt::Debug for PqIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqIdentity")
            .field("node_id", &self.node_id)
            .field("sig_algorithm", &PQ_SIG_ALGORITHM)
            .field("kem_algorithm", &PQ_KEM_ALGORITHM)
            .field(
                "fingerprint_blake3",
                &pq_public_key_fingerprint_blake3(
                    &self.mldsa65_public_key,
                    Some(&self.mlkem1024_public_key),
                ),
            )
            .field("created_at_unix", &self.created_at_unix)
            .finish()
    }
}

impl Drop for PqIdentity {
    fn drop(&mut self) {
        // Volatile zeroization prevents compiler dead-store elimination of private seeds.
        for b in &mut self.mldsa65_seed {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        for b in &mut self.mlkem1024_seed {
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

impl PqIdentity {
    /// Generate a fresh ML-DSA-65 + ML-KEM-1024 identity using the OS CSPRNG (`ring::rand::SystemRandom`).
    pub fn generate(node_id: impl Into<String>) -> Result<Self, PqError> {
        let rng = SystemRandom::new();
        let mut mldsa65_seed = [0u8; 32];
        let mut mlkem1024_seed = [0u8; 64];
        rng.fill(&mut mldsa65_seed)
            .map_err(|e| PqError::EntropyFailed(format!("ML-DSA-65 seed: {e}")))?;
        rng.fill(&mut mlkem1024_seed)
            .map_err(|e| PqError::EntropyFailed(format!("ML-KEM-1024 seed: {e}")))?;
        Self::from_seeds(node_id, mldsa65_seed, mlkem1024_seed, now_unix_secs())
    }

    /// Construct a real ML-DSA-65 + ML-KEM-1024 keypair deterministically from FIPS 204 / FIPS 203 seeds.
    pub fn from_seeds(
        node_id: impl Into<String>,
        mldsa65_seed: [u8; 32],
        mlkem1024_seed: [u8; 64],
        created_at_unix: u64,
    ) -> Result<Self, PqError> {
        let node_id = node_id.into();
        if node_id.trim().is_empty() || node_id.len() > 128 {
            return Err(PqError::InvalidInput(
                "node_id must be 1..=128 non-empty characters".to_string(),
            ));
        }
        let dsa_sk = SigningKey::<MlDsa65>::from_seed(&MlDsaSeed::from(mldsa65_seed));
        let mldsa65_public_key = dsa_sk
            .expanded_key()
            .verifying_key()
            .encode()
            .as_slice()
            .to_vec();
        if mldsa65_public_key.len() != MLDSA65_PUBLIC_KEY_BYTES {
            return Err(PqError::InvalidKey(format!(
                "unexpected ML-DSA-65 public key length: {}",
                mldsa65_public_key.len()
            )));
        }

        let kem_dk = DecapsulationKey1024::from_seed(MlKemSeed::from(mlkem1024_seed));
        let mlkem1024_public_key = kem_dk.encapsulation_key().to_bytes().as_slice().to_vec();
        if mlkem1024_public_key.len() != MLKEM1024_PUBLIC_KEY_BYTES {
            return Err(PqError::InvalidKey(format!(
                "unexpected ML-KEM-1024 public key length: {}",
                mlkem1024_public_key.len()
            )));
        }

        Ok(Self {
            node_id,
            mldsa65_seed,
            mlkem1024_seed,
            mldsa65_public_key,
            mlkem1024_public_key,
            created_at_unix,
        })
    }

    /// Load an existing persisted PQ identity from `path`, or generate & persist a new one (`0600`).
    pub fn load_or_create(path: &Path, default_node_id: impl Into<String>) -> Result<Self, PqError> {
        if path.exists() {
            return Self::load(path);
        }
        let id = Self::generate(default_node_id)?;
        id.save(path)?;
        Ok(id)
    }

    /// Load a persisted PQ identity JSON file from `path`.
    pub fn load(path: &Path) -> Result<Self, PqError> {
        let raw = std::fs::read_to_string(path).map_err(|e| PqError::Io(e.to_string()))?;
        let persisted: PersistedPqIdentity =
            serde_json::from_str(&raw).map_err(|e| PqError::Serialization(e.to_string()))?;
        if persisted.sig_algorithm != PQ_SIG_ALGORITHM
            || persisted.kem_algorithm != PQ_KEM_ALGORITHM
        {
            return Err(PqError::InvalidKey(format!(
                "unsupported PQ algorithm suite: {}/{}",
                persisted.sig_algorithm, persisted.kem_algorithm
            )));
        }
        let dsa_bytes = hex::decode(&persisted.mldsa65_seed_hex)
            .map_err(|_| PqError::InvalidKey("invalid ML-DSA-65 seed hex".to_string()))?;
        let kem_bytes = hex::decode(&persisted.mlkem1024_seed_hex)
            .map_err(|_| PqError::InvalidKey("invalid ML-KEM-1024 seed hex".to_string()))?;
        if dsa_bytes.len() != 32 || kem_bytes.len() != 64 {
            return Err(PqError::InvalidKey(
                "invalid PQ seed length in persisted identity".to_string(),
            ));
        }
        let mut mldsa65_seed = [0u8; 32];
        let mut mlkem1024_seed = [0u8; 64];
        mldsa65_seed.copy_from_slice(&dsa_bytes);
        mlkem1024_seed.copy_from_slice(&kem_bytes);
        Self::from_seeds(
            persisted.node_id,
            mldsa65_seed,
            mlkem1024_seed,
            persisted.created_at_unix,
        )
    }

    /// Atomically persist this PQ identity to `path` with strict `0600` file permissions.
    pub fn save(&self, path: &Path) -> Result<(), PqError> {
        let persisted = PersistedPqIdentity {
            version: 1,
            node_id: self.node_id.clone(),
            sig_algorithm: PQ_SIG_ALGORITHM.to_string(),
            kem_algorithm: PQ_KEM_ALGORITHM.to_string(),
            mldsa65_seed_hex: hex::encode(self.mldsa65_seed),
            mlkem1024_seed_hex: hex::encode(self.mlkem1024_seed),
            created_at_unix: self.created_at_unix,
        };
        let bytes = serde_json::to_vec_pretty(&persisted)
            .map_err(|e| PqError::Serialization(e.to_string()))?;
        atomic_write_mode_0600(path, &bytes)
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn mldsa65_public_key(&self) -> &[u8] {
        &self.mldsa65_public_key
    }

    pub fn mldsa65_public_key_hex(&self) -> String {
        hex::encode(&self.mldsa65_public_key)
    }

    pub fn mlkem1024_public_key(&self) -> &[u8] {
        &self.mlkem1024_public_key
    }

    pub fn mlkem1024_public_key_hex(&self) -> String {
        hex::encode(&self.mlkem1024_public_key)
    }

    pub fn fingerprint_blake3(&self) -> String {
        pq_public_key_fingerprint_blake3(&self.mldsa65_public_key, Some(&self.mlkem1024_public_key))
    }

    /// Return the public-only identity record safe for external API responses.
    pub fn public_identity(&self) -> PqPublicIdentity {
        PqPublicIdentity {
            node_id: self.node_id.clone(),
            fingerprint_blake3: self.fingerprint_blake3(),
            sig_algorithm: PQ_SIG_ALGORITHM.to_string(),
            kem_algorithm: PQ_KEM_ALGORITHM.to_string(),
            mldsa65_public_key_bytes: self.mldsa65_public_key.len(),
            mlkem1024_public_key_bytes: self.mlkem1024_public_key.len(),
            mldsa65_public_key_hex: self.mldsa65_public_key_hex(),
            mlkem1024_public_key_hex: self.mlkem1024_public_key_hex(),
            created_at_unix: self.created_at_unix,
        }
    }

    /// Sign `message` under explicit FIPS 204 `context` using deterministic ML-DSA-65.
    pub fn sign(&self, context: &[u8], message: &[u8]) -> Result<Vec<u8>, PqError> {
        let sk = SigningKey::<MlDsa65>::from_seed(&MlDsaSeed::from(self.mldsa65_seed));
        let sig = sk
            .expanded_key()
            .sign_deterministic(message, context)
            .map_err(|_| PqError::InvalidSignature("ML-DSA-65 signing failed".to_string()))?;
        Ok(sig.encode().as_slice().to_vec())
    }

    /// Encapsulate a 32-byte post-quantum shared secret to a peer's ML-KEM-1024 public key (FIPS 203).
    pub fn encapsulate_to_peer(peer_mlkem1024_pk_hex: &str) -> Result<(Vec<u8>, [u8; 32]), PqError> {
        let raw = hex::decode(peer_mlkem1024_pk_hex)
            .map_err(|_| PqError::InvalidKey("invalid ML-KEM-1024 public key hex".to_string()))?;
        let ek_bytes = KemKey::<EncapsulationKey1024>::try_from(raw.as_slice()).map_err(|_| {
            PqError::InvalidKey(format!(
                "ML-KEM-1024 public key must be {MLKEM1024_PUBLIC_KEY_BYTES} bytes, got {}",
                raw.len()
            ))
        })?;
        let ek = EncapsulationKey1024::new(&ek_bytes)
            .map_err(|_| PqError::InvalidKey("ML-KEM-1024 key validation failed".to_string()))?;
        let (ct, shared) = ek.encapsulate();
        let mut ss = [0u8; 32];
        ss.copy_from_slice(shared.as_slice());
        Ok((ct.as_slice().to_vec(), ss))
    }

    /// Decapsulate an ML-KEM-1024 ciphertext (1568 bytes) into the shared 32-byte secret (FIPS 203).
    pub fn decapsulate(&self, ciphertext_raw: &[u8]) -> Result<[u8; 32], PqError> {
        let ct = Ciphertext::<MlKem1024>::try_from(ciphertext_raw).map_err(|_| {
            PqError::InvalidInput(format!(
                "ML-KEM-1024 ciphertext must be {MLKEM1024_CIPHERTEXT_BYTES} bytes, got {}",
                ciphertext_raw.len()
            ))
        })?;
        let dk = DecapsulationKey1024::from_seed(MlKemSeed::from(self.mlkem1024_seed));
        let shared = dk.decapsulate(&ct);
        let mut ss = [0u8; 32];
        ss.copy_from_slice(shared.as_slice());
        Ok(ss)
    }
}

// ---------------------------------------------------------------------------
// BLAKE3 Merkle Storage Challenge Proofs (PQ-Signed)
// ---------------------------------------------------------------------------

/// Compute a domain-separated BLAKE3 leaf hash binding `(chunk_index, chunk_bytes)`.
pub fn blake3_merkle_leaf(chunk_index: u64, chunk_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[MERKLE_LEAF_PREFIX]);
    hasher.update(&chunk_index.to_be_bytes());
    hasher.update(chunk_bytes);
    *hasher.finalize().as_bytes()
}

/// Compute a domain-separated BLAKE3 internal Merkle node hash.
pub fn blake3_merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[MERKLE_NODE_PREFIX]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// One sibling hash step in a [`Blake3MerkleProof`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleSibling {
    pub hash_hex: String,
    /// `true` when this sibling sits to the right of the running hash (`H(cur || sibling)`).
    pub is_right: bool,
}

/// Verifiable inclusion proof for one storage chunk inside a [`Blake3MerkleTree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blake3MerkleProof {
    pub chunk_index: u64,
    pub total_chunks: u64,
    pub leaf_hash_hex: String,
    pub siblings: Vec<MerkleSibling>,
}

impl Blake3MerkleProof {
    /// Verify this BLAKE3 Merkle proof against `expected_root_hex`.
    ///
    /// When `chunk_data` is supplied, also verifies that `leaf_hash_hex` matches
    /// `blake3_merkle_leaf(self.chunk_index, chunk_data)`.
    pub fn verify_against_root(&self, expected_root_hex: &str, chunk_data: Option<&[u8]>) -> bool {
        if self.total_chunks == 0 || self.chunk_index >= self.total_chunks {
            return false;
        }
        let Ok(mut cur) = hash_hex32_checked("leaf_hash_hex", &self.leaf_hash_hex, false) else {
            return false;
        };
        if let Some(data) = chunk_data {
            let expected_leaf = blake3_merkle_leaf(self.chunk_index, data);
            if !bool::from(cur.ct_eq(&expected_leaf)) {
                return false;
            }
        }
        for sib in &self.siblings {
            let Ok(sib_bytes) = hash_hex32_checked("sibling.hash_hex", &sib.hash_hex, false) else {
                return false;
            };
            cur = if sib.is_right {
                blake3_merkle_node(&cur, &sib_bytes)
            } else {
                blake3_merkle_node(&sib_bytes, &cur)
            };
        }
        ct_eq_hex32(&cur, expected_root_hex)
    }
}

/// In-memory BLAKE3 binary Merkle tree over content-addressed storage chunks.
#[derive(Debug, Clone)]
pub struct Blake3MerkleTree {
    levels: Vec<Vec<[u8; 32]>>,
}

impl Blake3MerkleTree {
    /// Build a BLAKE3 Merkle tree from one or more chunk byte slices.
    pub fn from_chunks<T: AsRef<[u8]>>(chunks: &[T]) -> Result<Self, PqError> {
        if chunks.is_empty() {
            return Err(PqError::InvalidInput(
                "cannot build BLAKE3 Merkle tree from empty chunk list".to_string(),
            ));
        }
        let leaves: Vec<[u8; 32]> = chunks
            .iter()
            .enumerate()
            .map(|(i, c)| blake3_merkle_leaf(i as u64, c.as_ref()))
            .collect();
        let mut levels = vec![leaves];
        while levels.last().map_or(0, Vec::len) > 1 {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len().div_ceil(2));
            let mut idx = 0;
            while idx < prev.len() {
                let left = &prev[idx];
                let right = if idx + 1 < prev.len() {
                    &prev[idx + 1]
                } else {
                    left
                };
                next.push(blake3_merkle_node(left, right));
                idx += 2;
            }
            levels.push(next);
        }
        Ok(Self { levels })
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels
            .last()
            .and_then(|lvl| lvl.first())
            .copied()
            .unwrap_or([0u8; 32])
    }

    pub fn root_hex(&self) -> String {
        hex::encode(self.root())
    }

    pub fn chunk_count(&self) -> usize {
        self.levels.first().map_or(0, Vec::len)
    }

    /// Generate a verifiable [`Blake3MerkleProof`] for `chunk_index`.
    pub fn prove(&self, chunk_index: usize) -> Result<Blake3MerkleProof, PqError> {
        let total = self.chunk_count();
        if chunk_index >= total {
            return Err(PqError::InvalidInput(format!(
                "chunk_index {chunk_index} out of bounds for {total} chunks"
            )));
        }
        let leaf_hash_hex = hex::encode(self.levels[0][chunk_index]);
        let mut siblings = Vec::with_capacity(self.levels.len().saturating_sub(1));
        let mut idx = chunk_index;
        for level in &self.levels[..self.levels.len().saturating_sub(1)] {
            let (sib_idx, is_right) = if idx % 2 == 0 {
                let right = if idx + 1 < level.len() { idx + 1 } else { idx };
                (right, true)
            } else {
                (idx - 1, false)
            };
            siblings.push(MerkleSibling {
                hash_hex: hex::encode(level[sib_idx]),
                is_right,
            });
            idx /= 2;
        }
        Ok(Blake3MerkleProof {
            chunk_index: chunk_index as u64,
            total_chunks: total as u64,
            leaf_hash_hex,
            siblings,
        })
    }
}

/// ML-DSA-65 signed BLAKE3 Merkle storage challenge proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedStorageProof {
    pub node_id: String,
    pub epoch: u64,
    pub dataset_cid: String,
    pub challenge_nonce_hex: String,
    pub merkle_root_blake3_hex: String,
    pub merkle_proof: Blake3MerkleProof,
    pub verified_bytes: u64,
    pub timestamp_unix: u64,
    pub proof_digest_blake3: String,
    pub signer_mldsa65_public_key_hex: String,
    pub signature_mldsa65_hex: String,
}

impl SignedStorageProof {
    /// Sign a fresh BLAKE3 Merkle storage challenge proof using `identity`'s ML-DSA-65 key.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        identity: &PqIdentity,
        epoch: u64,
        dataset_cid: impl Into<String>,
        challenge_nonce_hex: impl Into<String>,
        merkle_root_blake3_hex: impl Into<String>,
        merkle_proof: Blake3MerkleProof,
        verified_bytes: u64,
        timestamp_unix: u64,
    ) -> Result<Self, PqError> {
        let mut proof = Self {
            node_id: identity.node_id().to_string(),
            epoch,
            dataset_cid: dataset_cid.into(),
            challenge_nonce_hex: challenge_nonce_hex.into(),
            merkle_root_blake3_hex: merkle_root_blake3_hex.into(),
            merkle_proof,
            verified_bytes,
            timestamp_unix,
            proof_digest_blake3: String::new(),
            signer_mldsa65_public_key_hex: identity.mldsa65_public_key_hex(),
            signature_mldsa65_hex: String::new(),
        };
        let digest = proof.compute_digest()?;
        proof.proof_digest_blake3 = hex::encode(digest);
        let sig = identity.sign(CTX_STORAGE_PROOF, &digest)?;
        proof.signature_mldsa65_hex = hex::encode(sig);
        Ok(proof)
    }

    pub fn compute_digest(&self) -> Result<[u8; 32], PqError> {
        if self.node_id.trim().is_empty() || self.dataset_cid.trim().is_empty() {
            return Err(PqError::StorageProofInvalid(
                "node_id and dataset_cid must be non-empty".to_string(),
            ));
        }
        if self.verified_bytes == 0 {
            return Err(PqError::StorageProofInvalid(
                "verified_bytes must be > 0".to_string(),
            ));
        }
        let nonce = hash_hex32_checked("challenge_nonce_hex", &self.challenge_nonce_hex, false)?;
        let root =
            hash_hex32_checked("merkle_root_blake3_hex", &self.merkle_root_blake3_hex, false)?;
        let leaf = hash_hex32_checked(
            "merkle_proof.leaf_hash_hex",
            &self.merkle_proof.leaf_hash_hex,
            false,
        )?;

        let mut hasher = blake3::Hasher::new();
        hasher.update(PAYLOAD_DOMAIN_STORAGE);
        hash_len_prefixed(&mut hasher, self.node_id.as_bytes());
        hasher.update(&self.epoch.to_be_bytes());
        hash_len_prefixed(&mut hasher, self.dataset_cid.as_bytes());
        hasher.update(&nonce);
        hasher.update(&root);
        hasher.update(&self.merkle_proof.chunk_index.to_be_bytes());
        hasher.update(&self.merkle_proof.total_chunks.to_be_bytes());
        hasher.update(&leaf);
        hasher.update(&(self.merkle_proof.siblings.len() as u64).to_be_bytes());
        for sib in &self.merkle_proof.siblings {
            let sbytes = hash_hex32_checked("sibling.hash_hex", &sib.hash_hex, false)?;
            hasher.update(&sbytes);
            hasher.update(&[u8::from(sib.is_right)]);
        }
        hasher.update(&self.verified_bytes.to_be_bytes());
        hasher.update(&self.timestamp_unix.to_be_bytes());
        Ok(*hasher.finalize().as_bytes())
    }

    /// Verify challenge nonce binding, BLAKE3 Merkle inclusion, canonical digest, and ML-DSA-65 signature.
    pub fn verify(
        &self,
        expected_root_hex: &str,
        expected_challenge_nonce_hex: &str,
        challenged_chunk_data: Option<&[u8]>,
    ) -> Result<(), PqError> {
        let expected_nonce =
            hash_hex32_checked("expected_challenge_nonce_hex", expected_challenge_nonce_hex, false)?;
        if !ct_eq_hex32(&expected_nonce, &self.challenge_nonce_hex) {
            return Err(PqError::StorageProofInvalid(
                "challenge_nonce_hex mismatch".to_string(),
            ));
        }
        let expected_root =
            hash_hex32_checked("expected_root_hex", expected_root_hex, false)?;
        if !ct_eq_hex32(&expected_root, &self.merkle_root_blake3_hex) {
            return Err(PqError::StorageProofInvalid(
                "merkle_root_blake3_hex mismatch".to_string(),
            ));
        }
        if !self
            .merkle_proof
            .verify_against_root(expected_root_hex, challenged_chunk_data)
        {
            return Err(PqError::StorageProofInvalid(
                "BLAKE3 Merkle inclusion proof failed".to_string(),
            ));
        }
        let digest = self.compute_digest()?;
        if !ct_eq_hex32(&digest, &self.proof_digest_blake3) {
            return Err(PqError::DigestMismatch(
                "storage proof_digest_blake3 mismatch".to_string(),
            ));
        }
        if !verify_mldsa65_hex(
            &self.signer_mldsa65_public_key_hex,
            CTX_STORAGE_PROOF,
            &digest,
            &self.signature_mldsa65_hex,
        ) {
            return Err(PqError::InvalidSignature(
                "storage proof ML-DSA-65 verification failed".to_string(),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// PQ-Signed PoUI Resource Usage Receipts
// ---------------------------------------------------------------------------

/// ML-DSA-65 signed PoUI + 7-resource Open AI Protocol usage receipt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedPouiReceipt {
    pub receipt_id: String,
    pub node_id: String,
    pub epoch: u64,
    pub timestamp_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_receipt: Option<PouiWorkReceipt>,
    pub resource_usage: ResourceUsageReceipt,
    pub poui_verified_ratio: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_proof_digest: Option<String>,
    pub payload_digest_blake3: String,
    pub signer_mldsa65_public_key_hex: String,
    pub signature_mldsa65_hex: String,
}

/// Structured verification & optional market-rate settlement result returned by APIs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyPqReceiptResponse {
    pub valid: bool,
    pub sig_algorithm: String,
    pub receipt_id: String,
    pub node_id: String,
    pub epoch: u64,
    pub signer_fingerprint_blake3: String,
    pub payload_digest_blake3: String,
    pub poui_verified_ratio: f64,
    pub storage_merkle_proof_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payout: Option<FairPayoutBreakdown>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Request payload accepted by `POST /v1/si-at-home/pq/verify-receipt` and `si_at_home.verify_pq_receipt`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyPqReceiptRequest {
    pub receipt: SignedPouiReceipt,
    #[serde(default)]
    pub settle: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_proof: Option<SignedStorageProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_merkle_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_challenge_nonce: Option<String>,
}

impl SignedPouiReceipt {
    /// Construct and sign a canonical ML-DSA-65 PoUI resource usage receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        identity: &PqIdentity,
        receipt_id: impl Into<String>,
        epoch: u64,
        timestamp_unix: u64,
        work_receipt: Option<PouiWorkReceipt>,
        resource_usage: ResourceUsageReceipt,
        poui_verified_ratio: f64,
        storage_proof_digest: Option<String>,
    ) -> Result<Self, PqError> {
        let mut receipt = Self {
            receipt_id: receipt_id.into(),
            node_id: identity.node_id().to_string(),
            epoch,
            timestamp_unix,
            work_receipt,
            resource_usage,
            poui_verified_ratio,
            storage_proof_digest,
            payload_digest_blake3: String::new(),
            signer_mldsa65_public_key_hex: identity.mldsa65_public_key_hex(),
            signature_mldsa65_hex: String::new(),
        };
        let digest = receipt.compute_payload_digest()?;
        receipt.payload_digest_blake3 = hex::encode(digest);
        let sig = identity.sign(CTX_POUI_RECEIPT, &digest)?;
        receipt.signature_mldsa65_hex = hex::encode(sig);
        Ok(receipt)
    }

    /// Deterministically compute the canonical BLAKE3 digest over all receipt fields.
    pub fn compute_payload_digest(&self) -> Result<[u8; 32], PqError> {
        if self.receipt_id.trim().is_empty() || self.node_id.trim().is_empty() {
            return Err(PqError::InvalidInput(
                "receipt_id and node_id must be non-empty".to_string(),
            ));
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(PAYLOAD_DOMAIN_POUI);
        hash_len_prefixed(&mut hasher, self.receipt_id.as_bytes());
        hash_len_prefixed(&mut hasher, self.node_id.as_bytes());
        hasher.update(&self.epoch.to_be_bytes());
        hasher.update(&self.timestamp_unix.to_be_bytes());

        match &self.work_receipt {
            Some(wr) => {
                hasher.update(&[1u8]);
                hash_len_prefixed(&mut hasher, wr.receipt_digest.as_bytes());
                hash_len_prefixed(&mut hasher, wr.node_id.as_bytes());
                hash_len_prefixed(&mut hasher, wr.wallet_address.as_bytes());
                hasher.update(&wr.verified_tokens.to_be_bytes());
                hasher.update(&wr.verified_rollouts_passed.to_be_bytes());
                hasher.update(&[u8::from(wr.spot_check_passed)]);
            }
            None => {
                hasher.update(&[0u8]);
            }
        }

        hash_f64_checked(
            &mut hasher,
            "gpu_effective_tflops_hr",
            self.resource_usage.gpu_effective_tflops_hr,
        )?;
        hash_f64_checked(
            &mut hasher,
            "gpu_vram_gb_hr",
            self.resource_usage.gpu_vram_gb_hr,
        )?;
        hash_f64_checked(
            &mut hasher,
            "cpu_vcore_hr",
            self.resource_usage.cpu_vcore_hr,
        )?;
        hash_f64_checked(
            &mut hasher,
            "npu_tops_hr",
            self.resource_usage.npu_tops_hr,
        )?;
        hash_f64_checked(&mut hasher, "ram_gb_hr", self.resource_usage.ram_gb_hr)?;
        hash_f64_checked(
            &mut hasher,
            "storage_gb_month",
            self.resource_usage.storage_gb_month,
        )?;
        hasher.update(&[u8::from(self.resource_usage.storage_merkle_proof_verified)]);
        hash_f64_checked(&mut hasher, "disk_io_gb", self.resource_usage.disk_io_gb)?;
        hash_f64_checked(
            &mut hasher,
            "bandwidth_egress_gb",
            self.resource_usage.bandwidth_egress_gb,
        )?;
        hash_f64_checked(&mut hasher, "poui_verified_ratio", self.poui_verified_ratio)?;

        match &self.storage_proof_digest {
            Some(sp) => {
                let bytes = hash_hex32_checked("storage_proof_digest", sp, false)?;
                hasher.update(&[1u8]);
                hasher.update(&bytes);
            }
            None => {
                hasher.update(&[0u8]);
            }
        }

        Ok(*hasher.finalize().as_bytes())
    }

    /// Compute the signer's BLAKE3 key fingerprint (empty string if public key hex is malformed).
    pub fn signer_fingerprint_blake3(&self) -> String {
        hex::decode(&self.signer_mldsa65_public_key_hex)
            .map(|pk| pq_public_key_fingerprint_blake3(&pk, None))
            .unwrap_or_default()
    }

    /// Fail-closed verification of PoUI ratio, embedded work receipt, BLAKE3 digest, and ML-DSA-65 signature.
    pub fn verify(&self) -> Result<(), PqError> {
        if !self.poui_verified_ratio.is_finite()
            || self.poui_verified_ratio <= 0.0
            || self.poui_verified_ratio > 1.0
        {
            return Err(PqError::SpoofedPouiRatio(format!(
                "poui_verified_ratio must be in (0.0, 1.0], got {}",
                self.poui_verified_ratio
            )));
        }

        if let Some(ref wr) = self.work_receipt {
            if wr.node_id != self.node_id {
                return Err(PqError::WorkReceiptInvalid(format!(
                    "work_receipt.node_id '{}' does not match receipt node_id '{}'",
                    wr.node_id, self.node_id
                )));
            }
            if !wr.verify_digest() {
                return Err(PqError::WorkReceiptInvalid(
                    "embedded PouiWorkReceipt digest verification failed".to_string(),
                ));
            }
            if !wr.spot_check_passed {
                return Err(PqError::WorkReceiptInvalid(
                    "embedded PouiWorkReceipt failed PoUI spot check".to_string(),
                ));
            }
        }

        let digest = self.compute_payload_digest()?;
        if !ct_eq_hex32(&digest, &self.payload_digest_blake3) {
            return Err(PqError::DigestMismatch(
                "receipt payload_digest_blake3 mismatch".to_string(),
            ));
        }

        if !verify_mldsa65_hex(
            &self.signer_mldsa65_public_key_hex,
            CTX_POUI_RECEIPT,
            &digest,
            &self.signature_mldsa65_hex,
        ) {
            return Err(PqError::InvalidSignature(
                "receipt ML-DSA-65 signature verification failed".to_string(),
            ));
        }

        Ok(())
    }

    /// Verify the receipt (and optional linked BLAKE3 storage proof) and compute fair market-rate payout.
    pub fn verify_and_meter(
        &self,
        meter: &OpenAiProtocolMeter,
        storage_proof: Option<(&SignedStorageProof, &str, &str, Option<&[u8]>)>,
    ) -> Result<FairPayoutBreakdown, PqError> {
        self.verify()?;

        if let Some((proof, expected_root, expected_nonce, chunk_data)) = storage_proof {
            if proof.node_id != self.node_id {
                return Err(PqError::StorageProofInvalid(
                    "storage proof node_id does not match receipt node_id".to_string(),
                ));
            }
            if proof.signer_mldsa65_public_key_hex != self.signer_mldsa65_public_key_hex {
                return Err(PqError::StorageProofInvalid(
                    "storage proof signer key does not match receipt signer key".to_string(),
                ));
            }
            proof.verify(expected_root, expected_nonce, chunk_data)?;
            let Some(ref claimed_digest) = self.storage_proof_digest else {
                return Err(PqError::StorageProofInvalid(
                    "receipt missing storage_proof_digest binding".to_string(),
                ));
            };
            let proof_digest =
                hash_hex32_checked("proof_digest_blake3", &proof.proof_digest_blake3, false)?;
            if !ct_eq_hex32(&proof_digest, claimed_digest) {
                return Err(PqError::StorageProofInvalid(
                    "receipt storage_proof_digest does not match verified SignedStorageProof"
                        .to_string(),
                ));
            }
        } else if self.resource_usage.storage_merkle_proof_verified
            && self.storage_proof_digest.is_none()
        {
            return Err(PqError::StorageProofInvalid(
                "storage_merkle_proof_verified=true requires a non-empty storage_proof_digest"
                    .to_string(),
            ));
        }

        Ok(meter.meter_receipt(&self.resource_usage, self.poui_verified_ratio))
    }
}

// ---------------------------------------------------------------------------
// PQ-Signed Uniform-Subspace Delta Commits
// ---------------------------------------------------------------------------

/// ML-DSA-65 signed uniform-subspace model delta commitment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedDeltaCommit {
    pub node_id: String,
    pub epoch: u64,
    pub model_id: String,
    pub base_checkpoint_blake3: String,
    pub subspace_id: String,
    pub share_policy: SubspaceSharePolicy,
    pub delta_tensor_blake3: String,
    pub delta_l2_norm: f64,
    pub eval_score_before: f64,
    pub eval_score_after: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dp_epsilon: Option<f32>,
    pub timestamp_unix: u64,
    pub commit_digest_blake3: String,
    pub signer_mldsa65_public_key_hex: String,
    pub signature_mldsa65_hex: String,
}

impl SignedDeltaCommit {
    #[allow(clippy::too_many_arguments)]
    pub fn sign_new(
        identity: &PqIdentity,
        epoch: u64,
        model_id: impl Into<String>,
        base_checkpoint_blake3: impl Into<String>,
        subspace_id: impl Into<String>,
        share_policy: SubspaceSharePolicy,
        delta_tensor_blake3: impl Into<String>,
        delta_l2_norm: f64,
        eval_score_before: f64,
        eval_score_after: f64,
        dp_epsilon: Option<f32>,
        timestamp_unix: u64,
    ) -> Result<Self, PqError> {
        let mut commit = Self {
            node_id: identity.node_id().to_string(),
            epoch,
            model_id: model_id.into(),
            base_checkpoint_blake3: base_checkpoint_blake3.into(),
            subspace_id: subspace_id.into(),
            share_policy,
            delta_tensor_blake3: delta_tensor_blake3.into(),
            delta_l2_norm,
            eval_score_before,
            eval_score_after,
            dp_epsilon,
            timestamp_unix,
            commit_digest_blake3: String::new(),
            signer_mldsa65_public_key_hex: identity.mldsa65_public_key_hex(),
            signature_mldsa65_hex: String::new(),
        };
        let digest = commit.compute_digest()?;
        commit.commit_digest_blake3 = hex::encode(digest);
        let sig = identity.sign(CTX_DELTA_COMMIT, &digest)?;
        commit.signature_mldsa65_hex = hex::encode(sig);
        Ok(commit)
    }

    pub fn compute_digest(&self) -> Result<[u8; 32], PqError> {
        if self.node_id.trim().is_empty()
            || self.model_id.trim().is_empty()
            || self.subspace_id.trim().is_empty()
        {
            return Err(PqError::InvalidInput(
                "node_id, model_id, and subspace_id must be non-empty".to_string(),
            ));
        }
        if !self.delta_l2_norm.is_finite() || self.delta_l2_norm <= 0.0 {
            return Err(PqError::InvalidInput(
                "delta_l2_norm must be finite and > 0".to_string(),
            ));
        }
        let base_ckpt =
            hash_hex32_checked("base_checkpoint_blake3", &self.base_checkpoint_blake3, false)?;
        let delta_hash =
            hash_hex32_checked("delta_tensor_blake3", &self.delta_tensor_blake3, false)?;

        let mut hasher = blake3::Hasher::new();
        hasher.update(PAYLOAD_DOMAIN_DELTA);
        hash_len_prefixed(&mut hasher, self.node_id.as_bytes());
        hasher.update(&self.epoch.to_be_bytes());
        hash_len_prefixed(&mut hasher, self.model_id.as_bytes());
        hasher.update(&base_ckpt);
        hash_len_prefixed(&mut hasher, self.subspace_id.as_bytes());
        let policy_byte = match self.share_policy {
            SubspaceSharePolicy::LocalOnly => 0u8,
            SubspaceSharePolicy::OrgProject => 1u8,
            SubspaceSharePolicy::PublicUniformSubspace => 2u8,
        };
        hasher.update(&[policy_byte]);
        hasher.update(&delta_hash);
        hash_f64_checked(&mut hasher, "delta_l2_norm", self.delta_l2_norm)?;
        hash_f64_checked(&mut hasher, "eval_score_before", self.eval_score_before)?;
        hash_f64_checked(&mut hasher, "eval_score_after", self.eval_score_after)?;
        match self.dp_epsilon {
            Some(eps) => {
                hasher.update(&[1u8]);
                hash_f64_checked(&mut hasher, "dp_epsilon", f64::from(eps))?;
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
        hasher.update(&self.timestamp_unix.to_be_bytes());
        Ok(*hasher.finalize().as_bytes())
    }

    pub fn eval_gain(&self) -> f64 {
        self.eval_score_after - self.eval_score_before
    }

    /// Returns `true` when this delta is opted into federation (`OrgProject` or `PublicUniformSubspace`).
    pub fn is_federation_shareable(&self) -> bool {
        self.share_policy != SubspaceSharePolicy::LocalOnly
    }

    /// Verify canonical BLAKE3 digest and ML-DSA-65 signature with `CTX_DELTA_COMMIT`.
    pub fn verify(&self) -> Result<(), PqError> {
        let digest = self.compute_digest()?;
        if !ct_eq_hex32(&digest, &self.commit_digest_blake3) {
            return Err(PqError::DigestMismatch(
                "delta commit_digest_blake3 mismatch".to_string(),
            ));
        }
        if !verify_mldsa65_hex(
            &self.signer_mldsa65_public_key_hex,
            CTX_DELTA_COMMIT,
            &digest,
            &self.signature_mldsa65_hex,
        ) {
            return Err(PqError::InvalidSignature(
                "delta commit ML-DSA-65 signature verification failed".to_string(),
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Multi-Validator k-of-n PQ Epoch Promotion Quorum & Emergency Rollback Cert
// ---------------------------------------------------------------------------

/// Registered validator set with `k-of-n` ML-DSA-65 quorum threshold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorSet {
    /// Deterministic map of `validator_id -> ML-DSA-65 public key hex`.
    pub validators: BTreeMap<String, String>,
    /// Minimum unique valid validator signatures (`k`) required for quorum (`1 <= k <= n`).
    pub quorum_threshold: usize,
}

impl ValidatorSet {
    pub fn new(validators: BTreeMap<String, String>, quorum_threshold: usize) -> Result<Self, PqError> {
        if validators.is_empty() {
            return Err(PqError::InvalidInput(
                "validator set must not be empty".to_string(),
            ));
        }
        if quorum_threshold == 0 || quorum_threshold > validators.len() {
            return Err(PqError::InvalidInput(format!(
                "quorum_threshold {quorum_threshold} must be within 1..={}",
                validators.len()
            )));
        }
        for (id, pk_hex) in &validators {
            let pk = hex::decode(pk_hex).map_err(|_| {
                PqError::InvalidKey(format!("validator '{id}' public key is not valid hex"))
            })?;
            if pk.len() != MLDSA65_PUBLIC_KEY_BYTES {
                return Err(PqError::InvalidKey(format!(
                    "validator '{id}' ML-DSA-65 key must be {MLDSA65_PUBLIC_KEY_BYTES} bytes"
                )));
            }
        }
        Ok(Self {
            validators,
            quorum_threshold,
        })
    }
}

/// One validator's ML-DSA-65 attestation signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorPqSignature {
    pub validator_id: String,
    pub mldsa65_public_key_hex: String,
    pub signature_mldsa65_hex: String,
}

/// Result of a verified `k-of-n` ML-DSA-65 quorum check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumVerificationReport {
    pub digest_blake3: String,
    pub valid_signers: Vec<String>,
    pub quorum_threshold: usize,
    pub validator_count: usize,
}

/// Proposal to promote a newly merged uniform-subspace model checkpoint for `epoch`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EpochPromotionProposal {
    pub epoch: u64,
    pub model_id: String,
    pub previous_model_blake3: String,
    pub promoted_model_blake3: String,
    pub accepted_delta_digests: Vec<String>,
    pub aggregate_eval_gain: f64,
    pub timestamp_unix: u64,
}

impl EpochPromotionProposal {
    pub fn compute_digest(&self) -> Result<[u8; 32], PqError> {
        if self.model_id.trim().is_empty() {
            return Err(PqError::InvalidInput("model_id must be non-empty".to_string()));
        }
        if self.accepted_delta_digests.is_empty() {
            return Err(PqError::InvalidInput(
                "accepted_delta_digests must not be empty".to_string(),
            ));
        }
        if !self.aggregate_eval_gain.is_finite() || self.aggregate_eval_gain <= 0.0 {
            return Err(PqError::InvalidInput(
                "aggregate_eval_gain must be finite and > 0.0 for promotion".to_string(),
            ));
        }
        let prev =
            hash_hex32_checked("previous_model_blake3", &self.previous_model_blake3, false)?;
        let next =
            hash_hex32_checked("promoted_model_blake3", &self.promoted_model_blake3, false)?;

        let mut hasher = blake3::Hasher::new();
        hasher.update(PAYLOAD_DOMAIN_PROMOTION);
        hasher.update(&self.epoch.to_be_bytes());
        hash_len_prefixed(&mut hasher, self.model_id.as_bytes());
        hasher.update(&prev);
        hasher.update(&next);
        hasher.update(&(self.accepted_delta_digests.len() as u64).to_be_bytes());
        for d in &self.accepted_delta_digests {
            let db = hash_hex32_checked("accepted_delta_digest", d, false)?;
            hasher.update(&db);
        }
        hash_f64_checked(&mut hasher, "aggregate_eval_gain", self.aggregate_eval_gain)?;
        hasher.update(&self.timestamp_unix.to_be_bytes());
        Ok(*hasher.finalize().as_bytes())
    }
}

/// Multi-validator `k-of-n` ML-DSA-65 epoch promotion quorum certificate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EpochPromotionQuorum {
    pub proposal: EpochPromotionProposal,
    pub signatures: Vec<ValidatorPqSignature>,
}

impl EpochPromotionQuorum {
    /// Sign `proposal` as one validator using `CTX_EPOCH_PROMOTION`.
    pub fn sign_proposal(
        identity: &PqIdentity,
        proposal: &EpochPromotionProposal,
    ) -> Result<ValidatorPqSignature, PqError> {
        let digest = proposal.compute_digest()?;
        let sig = identity.sign(CTX_EPOCH_PROMOTION, &digest)?;
        Ok(ValidatorPqSignature {
            validator_id: identity.node_id().to_string(),
            mldsa65_public_key_hex: identity.mldsa65_public_key_hex(),
            signature_mldsa65_hex: hex::encode(sig),
        })
    }

    /// Verify `k-of-n` unique registered ML-DSA-65 signatures over `proposal`.
    ///
    /// Rejects duplicate signers, unknown validators, public-key spoofing, invalid signatures,
    /// and Byzantine quorums with fewer than `validator_set.quorum_threshold` valid signatures.
    pub fn verify_quorum(
        &self,
        validator_set: &ValidatorSet,
    ) -> Result<QuorumVerificationReport, PqError> {
        let digest = self.proposal.compute_digest()?;
        verify_validator_quorum(
            &digest,
            CTX_EPOCH_PROMOTION,
            &self.signatures,
            validator_set,
        )
    }
}

/// Proposal for a multi-validator emergency checkpoint rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyRollbackProposal {
    pub rollback_epoch: u64,
    pub model_id: String,
    pub faulty_checkpoint_blake3: String,
    pub target_checkpoint_blake3: String,
    pub reason: String,
    pub timestamp_unix: u64,
}

impl EmergencyRollbackProposal {
    pub fn compute_digest(&self) -> Result<[u8; 32], PqError> {
        if self.model_id.trim().is_empty() || self.reason.trim().is_empty() {
            return Err(PqError::InvalidInput(
                "rollback model_id and reason must be non-empty".to_string(),
            ));
        }
        let faulty = hash_hex32_checked(
            "faulty_checkpoint_blake3",
            &self.faulty_checkpoint_blake3,
            false,
        )?;
        let target = hash_hex32_checked(
            "target_checkpoint_blake3",
            &self.target_checkpoint_blake3,
            false,
        )?;
        if bool::from(faulty.ct_eq(&target)) {
            return Err(PqError::InvalidInput(
                "faulty_checkpoint_blake3 and target_checkpoint_blake3 must differ".to_string(),
            ));
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(PAYLOAD_DOMAIN_ROLLBACK);
        hasher.update(&self.rollback_epoch.to_be_bytes());
        hash_len_prefixed(&mut hasher, self.model_id.as_bytes());
        hasher.update(&faulty);
        hasher.update(&target);
        hash_len_prefixed(&mut hasher, self.reason.as_bytes());
        hasher.update(&self.timestamp_unix.to_be_bytes());
        Ok(*hasher.finalize().as_bytes())
    }
}

/// Multi-validator `k-of-n` ML-DSA-65 emergency rollback certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyRollbackCert {
    pub proposal: EmergencyRollbackProposal,
    pub signatures: Vec<ValidatorPqSignature>,
}

impl EmergencyRollbackCert {
    /// Sign an emergency rollback proposal using `CTX_EMERGENCY_ROLLBACK`.
    pub fn sign_rollback(
        identity: &PqIdentity,
        proposal: &EmergencyRollbackProposal,
    ) -> Result<ValidatorPqSignature, PqError> {
        let digest = proposal.compute_digest()?;
        let sig = identity.sign(CTX_EMERGENCY_ROLLBACK, &digest)?;
        Ok(ValidatorPqSignature {
            validator_id: identity.node_id().to_string(),
            mldsa65_public_key_hex: identity.mldsa65_public_key_hex(),
            signature_mldsa65_hex: hex::encode(sig),
        })
    }

    /// Verify `k-of-n` unique registered ML-DSA-65 signatures over the emergency rollback proposal.
    pub fn verify_rollback(
        &self,
        validator_set: &ValidatorSet,
    ) -> Result<QuorumVerificationReport, PqError> {
        let digest = self.proposal.compute_digest()?;
        verify_validator_quorum(
            &digest,
            CTX_EMERGENCY_ROLLBACK,
            &self.signatures,
            validator_set,
        )
    }
}

fn verify_validator_quorum(
    digest: &[u8; 32],
    context: &[u8],
    signatures: &[ValidatorPqSignature],
    validator_set: &ValidatorSet,
) -> Result<QuorumVerificationReport, PqError> {
    let mut seen = BTreeSet::new();
    let mut valid_signers = Vec::new();

    for entry in signatures {
        if !seen.insert(entry.validator_id.clone()) {
            return Err(PqError::DuplicateValidator(entry.validator_id.clone()));
        }
        let Some(registered_pk_hex) = validator_set.validators.get(&entry.validator_id) else {
            return Err(PqError::UnknownValidator(entry.validator_id.clone()));
        };
        let Ok(reg_bytes) = hex::decode(registered_pk_hex) else {
            return Err(PqError::InvalidKey(format!(
                "corrupted registry key for '{}'",
                entry.validator_id
            )));
        };
        let Ok(entry_bytes) = hex::decode(&entry.mldsa65_public_key_hex) else {
            return Err(PqError::ValidatorKeyMismatch(entry.validator_id.clone()));
        };
        if reg_bytes.len() != entry_bytes.len() || !bool::from(reg_bytes.ct_eq(&entry_bytes)) {
            return Err(PqError::ValidatorKeyMismatch(entry.validator_id.clone()));
        }
        if !verify_mldsa65_hex(
            registered_pk_hex,
            context,
            digest,
            &entry.signature_mldsa65_hex,
        ) {
            return Err(PqError::InvalidSignature(format!(
                "validator '{}' ML-DSA-65 signature failed verification",
                entry.validator_id
            )));
        }
        valid_signers.push(entry.validator_id.clone());
    }

    if valid_signers.len() < validator_set.quorum_threshold {
        return Err(PqError::QuorumInsufficient {
            valid: valid_signers.len(),
            required: validator_set.quorum_threshold,
        });
    }

    Ok(QuorumVerificationReport {
        digest_blake3: hex::encode(digest),
        valid_signers,
        quorum_threshold: validator_set.quorum_threshold,
        validator_count: validator_set.validators.len(),
    })
}

/// Evaluate a [`VerifyPqReceiptRequest`] against a node's [`crate::si_at_home::SiAtHomeScheduleStore`].
pub fn verify_pq_receipt_against_store(
    store: &crate::si_at_home::SiAtHomeScheduleStore,
    req: &VerifyPqReceiptRequest,
) -> VerifyPqReceiptResponse {
    let rates = store.load_market_rates();
    let cfg = store.load_config();
    let meter = OpenAiProtocolMeter::new(rates, cfg);

    let storage_ctx = match (
        req.storage_proof.as_ref(),
        req.expected_merkle_root.as_deref(),
        req.expected_challenge_nonce.as_deref(),
    ) {
        (Some(proof), Some(root), Some(nonce)) => Some((proof, root, nonce, None)),
        (Some(proof), None, None) => Some((
            proof,
            proof.merkle_root_blake3_hex.as_str(),
            proof.challenge_nonce_hex.as_str(),
            None,
        )),
        (Some(_), _, _) => {
            return VerifyPqReceiptResponse {
                valid: false,
                sig_algorithm: PQ_SIG_ALGORITHM.to_string(),
                receipt_id: req.receipt.receipt_id.clone(),
                node_id: req.receipt.node_id.clone(),
                epoch: req.receipt.epoch,
                signer_fingerprint_blake3: req.receipt.signer_fingerprint_blake3(),
                payload_digest_blake3: req.receipt.payload_digest_blake3.clone(),
                poui_verified_ratio: req.receipt.poui_verified_ratio,
                storage_merkle_proof_verified: req.receipt.resource_usage.storage_merkle_proof_verified,
                payout: None,
                error: Some(
                    "expected_merkle_root and expected_challenge_nonce must both be provided or both omitted"
                        .to_string(),
                ),
            };
        }
        (None, _, _) => None,
    };

    match req.receipt.verify_and_meter(&meter, storage_ctx) {
        Ok(payout) => {
            if req.settle {
                let verified_delta = req
                    .receipt
                    .work_receipt
                    .as_ref()
                    .is_some_and(|w| w.work_class == crate::si_at_home::WorkClass::NullspaceDeltaStep);
                let _ = store.record_verified_market_settlement(&payout, verified_delta);
            }
            VerifyPqReceiptResponse {
                valid: true,
                sig_algorithm: PQ_SIG_ALGORITHM.to_string(),
                receipt_id: req.receipt.receipt_id.clone(),
                node_id: req.receipt.node_id.clone(),
                epoch: req.receipt.epoch,
                signer_fingerprint_blake3: req.receipt.signer_fingerprint_blake3(),
                payload_digest_blake3: req.receipt.payload_digest_blake3.clone(),
                poui_verified_ratio: payout.poui_verified_ratio,
                storage_merkle_proof_verified: req.receipt.resource_usage.storage_merkle_proof_verified,
                payout: Some(payout),
                error: None,
            }
        }
        Err(err) => VerifyPqReceiptResponse {
            valid: false,
            sig_algorithm: PQ_SIG_ALGORITHM.to_string(),
            receipt_id: req.receipt.receipt_id.clone(),
            node_id: req.receipt.node_id.clone(),
            epoch: req.receipt.epoch,
            signer_fingerprint_blake3: req.receipt.signer_fingerprint_blake3(),
            payload_digest_blake3: req.receipt.payload_digest_blake3.clone(),
            poui_verified_ratio: req.receipt.poui_verified_ratio,
            storage_merkle_proof_verified: req.receipt.resource_usage.storage_merkle_proof_verified,
            payout: None,
            error: Some(err.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::si_at_home::{
        AutopilotMode, AutopilotScheduleConfig, MarketRateSchedule, ResourceCommitConfig,
        RewardMode, ScheduleTrigger, SiAtHomeScheduleResponse, SiAtHomeScheduleStore, TimeWindow,
        WorkClass,
    };
    use crate::si_at_home_api::SiAtHomeApi;
    use crate::si_at_home_zap::{
        dispatch_zap_method, ZapMethodRequest, METHOD_GET_PQ_IDENTITY, METHOD_VERIFY_PQ_RECEIPT,
    };
    use crate::zap::Request;
    use sha2::{Digest, Sha256};

    fn sha256_tag(tag: &[u8]) -> String {
        hex::encode(Sha256::digest(tag))
    }

    fn blake3_tag(tag: &[u8]) -> String {
        blake3::hash(tag).to_hex().to_string()
    }

    fn http_req(method: &str, target: &str, body: Vec<u8>) -> Request {
        Request {
            method: method.to_string(),
            target: target.to_string(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body,
        }
    }

    #[test]
    fn pq_identity_generates_real_fips204_mldsa65_and_fips203_mlkem1024_with_0600_persistence() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(PQ_IDENTITY_FILENAME);

        let id = PqIdentity::load_or_create(&path, "dgx").unwrap();
        assert_eq!(id.mldsa65_public_key().len(), MLDSA65_PUBLIC_KEY_BYTES);
        assert_eq!(id.mlkem1024_public_key().len(), MLKEM1024_PUBLIC_KEY_BYTES);

        // Verify strict 0600 mode on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "PQ identity file must be persisted with mode 0600");
        }

        // Reloading from disk must reconstruct the exact same public keys & fingerprint.
        let reloaded = PqIdentity::load_or_create(&path, "ignored-default").unwrap();
        assert_eq!(reloaded.public_identity(), id.public_identity());

        // Real FIPS 204 ML-DSA-65 sign/verify roundtrip & context isolation.
        let msg = b"si-at-home-fips204-check";
        let sig = reloaded.sign(CTX_POUI_RECEIPT, msg).unwrap();
        assert_eq!(sig.len(), MLDSA65_SIGNATURE_BYTES);
        assert!(verify_mldsa65(
            reloaded.mldsa65_public_key(),
            CTX_POUI_RECEIPT,
            msg,
            &sig
        ));
        assert!(
            !verify_mldsa65(reloaded.mldsa65_public_key(), CTX_DELTA_COMMIT, msg, &sig),
            "FIPS 204 context separation must reject cross-domain replay"
        );

        // Real FIPS 203 ML-KEM-1024 encapsulate/decapsulate shared-secret roundtrip.
        let (ct, sender_ss) =
            PqIdentity::encapsulate_to_peer(&reloaded.mlkem1024_public_key_hex()).unwrap();
        assert_eq!(ct.len(), MLKEM1024_CIPHERTEXT_BYTES);
        let receiver_ss = reloaded.decapsulate(&ct).unwrap();
        assert_eq!(sender_ss, receiver_ss);
    }

    #[test]
    fn blake3_merkle_storage_challenge_proof_verifies_and_rejects_tampering() {
        let id = PqIdentity::generate("isis").unwrap();
        let chunks: Vec<Vec<u8>> = (0..7)
            .map(|i| format!("zen8-shard-chunk-{i:02}-payload-deterministic").into_bytes())
            .collect();
        let tree = Blake3MerkleTree::from_chunks(&chunks).unwrap();
        let root_hex = tree.root_hex();
        let nonce_hex = blake3_tag(b"verifier-challenge-epoch-42");

        let merkle_proof = tree.prove(5).unwrap();
        assert!(merkle_proof.verify_against_root(&root_hex, Some(&chunks[5])));
        assert!(!merkle_proof.verify_against_root(&root_hex, Some(b"tampered-chunk-bytes")));

        let signed = SignedStorageProof::sign_new(
            &id,
            42,
            "bafybeizen8weights001",
            &nonce_hex,
            &root_hex,
            merkle_proof,
            512 * 1024 * 1024,
            1_765_000_100,
        )
        .unwrap();
        assert!(signed
            .verify(&root_hex, &nonce_hex, Some(&chunks[5]))
            .is_ok());

        // Reject wrong challenge nonce (anti-precomputation / replay).
        let wrong_nonce = blake3_tag(b"different-challenge-nonce");
        assert!(matches!(
            signed.verify(&root_hex, &wrong_nonce, Some(&chunks[5])),
            Err(PqError::StorageProofInvalid(_))
        ));

        // Reject bit-flipped ML-DSA-65 signature.
        let mut tampered = signed.clone();
        let mut sig_bytes = hex::decode(&tampered.signature_mldsa65_hex).unwrap();
        sig_bytes[17] ^= 0x01;
        tampered.signature_mldsa65_hex = hex::encode(sig_bytes);
        assert!(matches!(
            tampered.verify(&root_hex, &nonce_hex, Some(&chunks[5])),
            Err(PqError::InvalidSignature(_))
        ));
    }

    #[test]
    fn multi_node_e2e_four_nodes_dgx_isis_evo_ra_pq_poui_merkle_quorum_and_settlement() {
        // -------------------------------------------------------------------
        // 1. Provision 4 isolated opt-in hanzod nodes: dgx, isis, evo, ra
        // -------------------------------------------------------------------
        let dgx_dir = tempfile::tempdir().unwrap();
        let isis_dir = tempfile::tempdir().unwrap();
        let evo_dir = tempfile::tempdir().unwrap();
        let ra_dir = tempfile::tempdir().unwrap();

        let dgx_store = SiAtHomeScheduleStore::in_dir(dgx_dir.path());
        let isis_store = SiAtHomeScheduleStore::in_dir(isis_dir.path());
        let evo_store = SiAtHomeScheduleStore::in_dir(evo_dir.path());
        let ra_store = SiAtHomeScheduleStore::in_dir(ra_dir.path());

        // Pre-seed deterministic node identities (`0600` persisted) in each node's data dir.
        let dgx_id = PqIdentity::load_or_create(&dgx_store.pq_identity_path(), "dgx").unwrap();
        let isis_id = PqIdentity::load_or_create(&isis_store.pq_identity_path(), "isis").unwrap();
        let evo_id = PqIdentity::load_or_create(&evo_store.pq_identity_path(), "evo").unwrap();
        let ra_id = PqIdentity::load_or_create(&ra_store.pq_identity_path(), "ra").unwrap();

        let dgx_api = SiAtHomeApi::with_store(dgx_store.clone(), None);
        let isis_api = SiAtHomeApi::with_store(isis_store.clone(), None);
        let evo_api = SiAtHomeApi::with_store(evo_store.clone(), None);
        let ra_api = SiAtHomeApi::with_store(ra_store.clone(), None);

        // Verify GET /v1/si-at-home/pq/identity exposes public keys only and matches persisted keys.
        for (api, expected_id) in [
            (&dgx_api, &dgx_id),
            (&isis_api, &isis_id),
            (&evo_api, &evo_id),
            (&ra_api, &ra_id),
        ] {
            let resp = api.handle_request("fleet", &http_req("GET", "/v1/si-at-home/pq/identity", vec![]));
            assert_eq!(resp.status, 200);
            let pub_id: PqPublicIdentity = serde_json::from_slice(&resp.body).unwrap();
            assert_eq!(pub_id, expected_id.public_identity());
            assert_eq!(pub_id.sig_algorithm, "ML-DSA-65");
            assert_eq!(pub_id.kem_algorithm, "ML-KEM-1024");
            assert_eq!(pub_id.mldsa65_public_key_bytes, MLDSA65_PUBLIC_KEY_BYTES);
            assert_eq!(pub_id.mlkem1024_public_key_bytes, MLKEM1024_PUBLIC_KEY_BYTES);
        }

        // Verify ZAP RPC si_at_home.get_pq_identity matches HTTP endpoint.
        let (st_id, zap_id_resp) = dispatch_zap_method(
            &dgx_store,
            &ZapMethodRequest {
                method: METHOD_GET_PQ_IDENTITY.into(),
                params: serde_json::Value::Null,
            },
        );
        assert_eq!(st_id, 200);
        assert!(zap_id_resp.ok);
        let zap_pub_id: PqPublicIdentity =
            serde_json::from_value(zap_id_resp.result.unwrap()).unwrap();
        assert_eq!(zap_pub_id, dgx_id.public_identity());

        // Verify ML-KEM-1024 PQ session key exchange between dgx and ra.
        let (kem_ct, dgx_shared) =
            PqIdentity::encapsulate_to_peer(&ra_id.mlkem1024_public_key_hex()).unwrap();
        let ra_shared = ra_id.decapsulate(&kem_ct).unwrap();
        assert_eq!(dgx_shared, ra_shared);

        // -------------------------------------------------------------------
        // 2. Declare multi-timezone schedules + ResourceCommitConfig + RewardModes
        // -------------------------------------------------------------------
        let dgx_cfg = AutopilotScheduleConfig {
            enabled: true,
            mode: AutopilotMode::HybridResearchAndMine,
            trigger: ScheduleTrigger::TimeWindows,
            windows: vec![TimeWindow::default_overnight()], // 03:00-09:00
            timezone: "America/Los_Angeles".into(),
            idle_trigger_mins: 10,
            pause_on_user_activity: true,
            pause_on_game_detected: true,
            max_gpu_vram_pct: 90,
            subspace_share_policy: SubspaceSharePolicy::PublicUniformSubspace,
            research_profile: "zen8".into(),
            payout_address: Some("hanzo1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh".into()),
            auto_stake_mined_ai: true,
            auto_stake_pct: 100,
            compound_si_rewards: true,
            staking_pool: "si-at-home-mainnet".into(),
            provide_compute: true,
            provide_storage: true,
            max_storage_gb: 2048,
            reward_mode: RewardMode::MineAiAndAutoStakeSi,
            oss_projects: vec!["zenlm".into(), "zoo-labs".into(), "hanzo-oss".into()],
            resources: ResourceCommitConfig {
                max_gpu_vram_pct: 90,
                max_gpu_compute_pct: 85,
                max_cpu_cores: 32,
                max_ram_gb: 128,
                max_storage_gb: 2048,
                max_upload_mbps: 1000,
                max_download_mbps: 1000,
                max_hours_per_day: 6.0,
                pause_on_battery: false,
            },
            share_anonymous_learnings: true,
            anonymous_dp_epsilon: 4.0,
        };

        let isis_cfg = AutopilotScheduleConfig {
            enabled: true,
            mode: AutopilotMode::AutonomousResearch,
            trigger: ScheduleTrigger::TimeWindows,
            windows: vec![TimeWindow {
                start: "23:00".into(),
                end: "07:00".into(),
                days: vec!["mon".into(), "tue".into(), "wed".into(), "thu".into(), "fri".into()],
                winddown_mins: 15,
            }],
            timezone: "America/New_York".into(),
            max_gpu_vram_pct: 80,
            subspace_share_policy: SubspaceSharePolicy::PublicUniformSubspace,
            research_profile: "zen8".into(),
            payout_address: None,
            auto_stake_mined_ai: false,
            auto_stake_pct: 0,
            compound_si_rewards: false,
            provide_compute: true,
            provide_storage: true,
            max_storage_gb: 512,
            reward_mode: RewardMode::FreePlanCredits,
            oss_projects: vec!["zenlm".into(), "hanzo-oss".into()],
            resources: ResourceCommitConfig {
                max_gpu_vram_pct: 80,
                max_gpu_compute_pct: 75,
                max_cpu_cores: 12,
                max_ram_gb: 48,
                max_storage_gb: 512,
                max_upload_mbps: 200,
                max_download_mbps: 500,
                max_hours_per_day: 8.0,
                pause_on_battery: true,
            },
            share_anonymous_learnings: true,
            anonymous_dp_epsilon: 4.0,
            ..AutopilotScheduleConfig::default()
        };

        let evo_cfg = AutopilotScheduleConfig {
            enabled: true,
            mode: AutopilotMode::AutonomousResearch,
            trigger: ScheduleTrigger::WhenIdle,
            windows: vec![TimeWindow {
                start: "02:00".into(),
                end: "08:00".into(),
                days: vec!["sat".into(), "sun".into()],
                winddown_mins: 15,
            }],
            timezone: "Europe/London".into(),
            max_gpu_vram_pct: 70,
            subspace_share_policy: SubspaceSharePolicy::PublicUniformSubspace,
            research_profile: "zen7-mini".into(),
            payout_address: None,
            auto_stake_mined_ai: false,
            auto_stake_pct: 0,
            compound_si_rewards: false,
            provide_compute: false,
            provide_storage: false,
            max_storage_gb: 0,
            reward_mode: RewardMode::FreePlanHigherLimits,
            oss_projects: vec!["zoo-labs".into()],
            resources: ResourceCommitConfig {
                max_gpu_vram_pct: 70,
                max_gpu_compute_pct: 50,
                max_cpu_cores: 6,
                max_ram_gb: 16,
                max_storage_gb: 0,
                max_upload_mbps: 50,
                max_download_mbps: 100,
                max_hours_per_day: 6.0,
                pause_on_battery: true,
            },
            share_anonymous_learnings: true,
            anonymous_dp_epsilon: 4.0,
            ..AutopilotScheduleConfig::default()
        };

        let ra_cfg = AutopilotScheduleConfig {
            enabled: true,
            mode: AutopilotMode::HybridResearchAndMine,
            trigger: ScheduleTrigger::TimeWindows,
            windows: vec![TimeWindow {
                start: "01:00".into(),
                end: "07:00".into(),
                days: vec![
                    "mon".into(),
                    "tue".into(),
                    "wed".into(),
                    "thu".into(),
                    "fri".into(),
                    "sat".into(),
                    "sun".into(),
                ],
                winddown_mins: 20,
            }],
            timezone: "Asia/Tokyo".into(),
            max_gpu_vram_pct: 85,
            subspace_share_policy: SubspaceSharePolicy::PublicUniformSubspace,
            research_profile: "zen8".into(),
            payout_address: Some("0x71C7656EC7ab88b098defB751B7401B5f6d8976F".into()),
            auto_stake_mined_ai: true,
            auto_stake_pct: 75,
            compound_si_rewards: true,
            staking_pool: "si-at-home-mainnet".into(),
            provide_compute: true,
            provide_storage: true,
            max_storage_gb: 1024,
            reward_mode: RewardMode::SplitCreditsAndAi,
            oss_projects: vec!["zenlm".into(), "hanzo-oss".into()],
            resources: ResourceCommitConfig {
                max_gpu_vram_pct: 85,
                max_gpu_compute_pct: 80,
                max_cpu_cores: 16,
                max_ram_gb: 64,
                max_storage_gb: 1024,
                max_upload_mbps: 500,
                max_download_mbps: 500,
                max_hours_per_day: 6.0,
                pause_on_battery: false,
            },
            share_anonymous_learnings: true,
            anonymous_dp_epsilon: 4.0,
            ..AutopilotScheduleConfig::default()
        };

        for (api, cfg) in [
            (&dgx_api, &dgx_cfg),
            (&isis_api, &isis_cfg),
            (&evo_api, &evo_cfg),
            (&ra_api, &ra_cfg),
        ] {
            let r = api.handle_request(
                "fleet",
                &http_req("PUT", "/v1/si-at-home/schedule", serde_json::to_vec(cfg).unwrap()),
            );
            assert_eq!(r.status, 200);
            let snap: SiAtHomeScheduleResponse = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(&snap.config, cfg);
        }

        // Verify evo's FreePlanHigherLimits yields a boosted free-tier multiplier (> 1.0).
        let evo_snap = evo_store.snapshot_now();
        assert!(evo_snap.free_tier_multiplier > 1.0);

        // -------------------------------------------------------------------
        // 3. Generate real BLAKE3 Merkle Storage Challenge Proofs + PQ PoUI Receipts
        // -------------------------------------------------------------------
        let shard_chunks: Vec<Vec<u8>> = (0..8)
            .map(|i| format!("hanzo-oss-zen8-epoch-7-shard-{i:02}").into_bytes())
            .collect();
        let merkle_tree = Blake3MerkleTree::from_chunks(&shard_chunks).unwrap();
        let merkle_root = merkle_tree.root_hex();
        let challenge_nonce = blake3_tag(b"epoch-7-storage-challenge-nonce");

        let dgx_storage_proof = SignedStorageProof::sign_new(
            &dgx_id,
            7,
            "bafybeizen8epoch7shard",
            &challenge_nonce,
            &merkle_root,
            merkle_tree.prove(3).unwrap(),
            2048 * 1024 * 1024,
            1_765_010_000,
        )
        .unwrap();
        assert!(dgx_storage_proof
            .verify(&merkle_root, &challenge_nonce, Some(&shard_chunks[3]))
            .is_ok());

        let ra_storage_proof = SignedStorageProof::sign_new(
            &ra_id,
            7,
            "bafybeizen8epoch7shard",
            &challenge_nonce,
            &merkle_root,
            merkle_tree.prove(6).unwrap(),
            1024 * 1024 * 1024,
            1_765_010_010,
        )
        .unwrap();
        assert!(ra_storage_proof
            .verify(&merkle_root, &challenge_nonce, Some(&shard_chunks[6]))
            .is_ok());

        // Construct sealed PoUI work receipt + 7-resource usage receipt for dgx (MineAiAndAutoStakeSi, 100% auto-stake).
        let dgx_work = PouiWorkReceipt::new_sealed(
            "dgx",
            "hanzo1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
            WorkClass::NullspaceDeltaStep,
            sha256_tag(b"zen8-base-model"),
            sha256_tag(b"dgx-epoch-7-input"),
            sha256_tag(b"dgx-epoch-7-output"),
            250_000,
            64,
            sha256_tag(b"dgx-spot-check-7"),
            true,
        )
        .unwrap();

        let dgx_usage = ResourceUsageReceipt {
            gpu_effective_tflops_hr: 400.0,
            gpu_vram_gb_hr: 80.0 * 6.0,
            cpu_vcore_hr: 32.0 * 6.0,
            npu_tops_hr: 100.0,
            ram_gb_hr: 128.0 * 6.0,
            storage_gb_month: 2048.0,
            storage_merkle_proof_verified: true,
            disk_io_gb: 500.0,
            bandwidth_egress_gb: 250.0,
        };

        let dgx_receipt = SignedPouiReceipt::sign_new(
            &dgx_id,
            "rcpt-dgx-e7-001",
            7,
            1_765_010_020,
            Some(dgx_work),
            dgx_usage.clone(),
            1.0,
            Some(dgx_storage_proof.proof_digest_blake3.clone()),
        )
        .unwrap();

        // -------------------------------------------------------------------
        // 4. Negative security tests: tampered signature, spoofed poui_verified_ratio == 0
        // -------------------------------------------------------------------
        // 4a. Reject tampered ML-DSA-65 signature over HTTP POST /v1/si-at-home/pq/verify-receipt.
        let mut tampered_sig_rcpt = dgx_receipt.clone();
        let mut bad_sig = hex::decode(&tampered_sig_rcpt.signature_mldsa65_hex).unwrap();
        bad_sig[0] ^= 0x80;
        tampered_sig_rcpt.signature_mldsa65_hex = hex::encode(bad_sig);
        let bad_sig_req = VerifyPqReceiptRequest {
            receipt: tampered_sig_rcpt,
            settle: true,
            storage_proof: Some(dgx_storage_proof.clone()),
            expected_merkle_root: Some(merkle_root.clone()),
            expected_challenge_nonce: Some(challenge_nonce.clone()),
        };
        let r_bad_sig = dgx_api.handle_request(
            "fleet",
            &http_req(
                "POST",
                "/v1/si-at-home/pq/verify-receipt",
                serde_json::to_vec(&bad_sig_req).unwrap(),
            ),
        );
        assert_eq!(r_bad_sig.status, 422);
        let bad_sig_body: VerifyPqReceiptResponse = serde_json::from_slice(&r_bad_sig.body).unwrap();
        assert!(!bad_sig_body.valid);
        assert!(bad_sig_body.payout.is_none());
        assert_eq!(dgx_store.load_state().accounting.ai_mined_epoch, 0);

        // 4b. Reject spoofed poui_verified_ratio == 0.0 (even with a valid ML-DSA-65 signature!).
        let spoofed_zero_rcpt = SignedPouiReceipt::sign_new(
            &dgx_id,
            "rcpt-dgx-spoof-zero",
            7,
            1_765_010_025,
            None,
            dgx_usage.clone(),
            0.0,
            Some(dgx_storage_proof.proof_digest_blake3.clone()),
        )
        .unwrap();
        let spoof_req = VerifyPqReceiptRequest {
            receipt: spoofed_zero_rcpt,
            settle: true,
            storage_proof: Some(dgx_storage_proof.clone()),
            expected_merkle_root: Some(merkle_root.clone()),
            expected_challenge_nonce: Some(challenge_nonce.clone()),
        };
        let (zap_spoof_status, zap_spoof_resp) = dispatch_zap_method(
            &dgx_store,
            &ZapMethodRequest {
                method: METHOD_VERIFY_PQ_RECEIPT.into(),
                params: serde_json::to_value(&spoof_req).unwrap(),
            },
        );
        assert_eq!(zap_spoof_status, 422);
        assert!(!zap_spoof_resp.ok);
        assert!(zap_spoof_resp
            .error
            .unwrap()
            .message
            .contains("poui_verified_ratio"));
        assert_eq!(dgx_store.load_state().accounting.ai_mined_epoch, 0);

        // -------------------------------------------------------------------
        // 5. Uniform-Subspace Delta Commits + Multi-Validator k-of-n PQ Quorum
        // -------------------------------------------------------------------
        let base_ckpt = blake3_tag(b"zen8-checkpoint-epoch-6");
        let promoted_ckpt = blake3_tag(b"zen8-checkpoint-epoch-7");

        let dgx_delta = SignedDeltaCommit::sign_new(
            &dgx_id,
            7,
            "zen8",
            &base_ckpt,
            "uniform-subspace-r16",
            SubspaceSharePolicy::PublicUniformSubspace,
            blake3_tag(b"dgx-delta-tensor-e7"),
            0.042,
            0.781,
            0.806,
            Some(4.0),
            1_765_010_030,
        )
        .unwrap();
        assert!(dgx_delta.verify().is_ok());
        assert!(dgx_delta.is_federation_shareable());

        let isis_delta = SignedDeltaCommit::sign_new(
            &isis_id,
            7,
            "zen8",
            &base_ckpt,
            "uniform-subspace-r16",
            SubspaceSharePolicy::PublicUniformSubspace,
            blake3_tag(b"isis-delta-tensor-e7"),
            0.031,
            0.781,
            0.799,
            Some(4.0),
            1_765_010_031,
        )
        .unwrap();
        assert!(isis_delta.verify().is_ok());

        let ra_delta = SignedDeltaCommit::sign_new(
            &ra_id,
            7,
            "zen8",
            &base_ckpt,
            "uniform-subspace-r16",
            SubspaceSharePolicy::PublicUniformSubspace,
            blake3_tag(b"ra-delta-tensor-e7"),
            0.028,
            0.781,
            0.795,
            Some(4.0),
            1_765_010_032,
        )
        .unwrap();
        assert!(ra_delta.verify().is_ok());

        // Build 3-of-4 validator set {dgx, isis, evo, ra}.
        let mut validators = BTreeMap::new();
        validators.insert("dgx".into(), dgx_id.mldsa65_public_key_hex());
        validators.insert("isis".into(), isis_id.mldsa65_public_key_hex());
        validators.insert("evo".into(), evo_id.mldsa65_public_key_hex());
        validators.insert("ra".into(), ra_id.mldsa65_public_key_hex());
        let val_set = ValidatorSet::new(validators, 3).unwrap();

        let proposal = EpochPromotionProposal {
            epoch: 7,
            model_id: "zen8".into(),
            previous_model_blake3: base_ckpt.clone(),
            promoted_model_blake3: promoted_ckpt.clone(),
            accepted_delta_digests: vec![
                dgx_delta.commit_digest_blake3.clone(),
                isis_delta.commit_digest_blake3.clone(),
                ra_delta.commit_digest_blake3.clone(),
            ],
            aggregate_eval_gain: 0.029,
            timestamp_unix: 1_765_010_050,
        };

        let sig_dgx = EpochPromotionQuorum::sign_proposal(&dgx_id, &proposal).unwrap();
        let sig_isis = EpochPromotionQuorum::sign_proposal(&isis_id, &proposal).unwrap();
        let sig_ra = EpochPromotionQuorum::sign_proposal(&ra_id, &proposal).unwrap();

        // 5a. Reject Byzantine quorum < k-of-n (only 2-of-4 signatures).
        let under_quorum = EpochPromotionQuorum {
            proposal: proposal.clone(),
            signatures: vec![sig_dgx.clone(), sig_isis.clone()],
        };
        assert_eq!(
            under_quorum.verify_quorum(&val_set),
            Err(PqError::QuorumInsufficient {
                valid: 2,
                required: 3,
            })
        );

        // 5b. Reject Sybil duplicate validator stuffing (dgx signed 3 times).
        let dup_quorum = EpochPromotionQuorum {
            proposal: proposal.clone(),
            signatures: vec![sig_dgx.clone(), sig_dgx.clone(), sig_isis.clone()],
        };
        assert_eq!(
            dup_quorum.verify_quorum(&val_set),
            Err(PqError::DuplicateValidator("dgx".into()))
        );

        // 5c. Accept valid 3-of-4 PQ epoch promotion quorum (dgx + isis + ra).
        let valid_quorum = EpochPromotionQuorum {
            proposal: proposal.clone(),
            signatures: vec![sig_dgx.clone(), sig_isis.clone(), sig_ra.clone()],
        };
        let report = valid_quorum.verify_quorum(&val_set).unwrap();
        assert_eq!(report.valid_signers.len(), 3);
        assert_eq!(report.quorum_threshold, 3);
        assert_eq!(report.validator_count, 4);

        // 5d. Verify Emergency Rollback 3-of-4 PQ quorum & cross-context replay rejection.
        let rollback_prop = EmergencyRollbackProposal {
            rollback_epoch: 7,
            model_id: "zen8".into(),
            faulty_checkpoint_blake3: promoted_ckpt,
            target_checkpoint_blake3: base_ckpt,
            reason: "post-promotion regression canary".into(),
            timestamp_unix: 1_765_010_090,
        };
        let rb_dgx = EmergencyRollbackCert::sign_rollback(&dgx_id, &rollback_prop).unwrap();
        let rb_isis = EmergencyRollbackCert::sign_rollback(&isis_id, &rollback_prop).unwrap();
        let rb_evo = EmergencyRollbackCert::sign_rollback(&evo_id, &rollback_prop).unwrap();

        let replayed_cert = EmergencyRollbackCert {
            proposal: rollback_prop.clone(),
            signatures: vec![sig_dgx, sig_isis, sig_ra],
        };
        assert!(matches!(
            replayed_cert.verify_rollback(&val_set),
            Err(PqError::InvalidSignature(_))
        ));

        let valid_rollback = EmergencyRollbackCert {
            proposal: rollback_prop,
            signatures: vec![rb_dgx, rb_isis, rb_evo],
        };
        let rb_report = valid_rollback.verify_rollback(&val_set).unwrap();
        assert_eq!(rb_report.valid_signers.len(), 3);

        // -------------------------------------------------------------------
        // 6. Settle verified 7-resource market-rate payouts & verify AI -> SI accounting
        // -------------------------------------------------------------------
        // 6a. Settle dgx (MineAiAndAutoStakeSi, 100% auto-stake, compound SI) via HTTP endpoint.
        let dgx_settle_req = VerifyPqReceiptRequest {
            receipt: dgx_receipt,
            settle: true,
            storage_proof: Some(dgx_storage_proof),
            expected_merkle_root: Some(merkle_root.clone()),
            expected_challenge_nonce: Some(challenge_nonce.clone()),
        };
        let r_dgx = dgx_api.handle_request(
            "fleet",
            &http_req(
                "POST",
                "/v1/si-at-home/pq/verify-receipt",
                serde_json::to_vec(&dgx_settle_req).unwrap(),
            ),
        );
        assert_eq!(r_dgx.status, 200);
        let dgx_verified: VerifyPqReceiptResponse = serde_json::from_slice(&r_dgx.body).unwrap();
        assert!(dgx_verified.valid);
        let dgx_payout = dgx_verified.payout.unwrap();

        // Check exact 7-resource USD sum with default MarketRateSchedule ($1.00 / AI).
        let rates = MarketRateSchedule::default();
        let expected_gpu = 400.0 * rates.gpu_effective_tflops_hr_usd + 480.0 * rates.gpu_vram_gb_hr_usd;
        let expected_cpu = 192.0 * rates.cpu_vcore_hr_usd;
        let expected_npu = 100.0 * rates.npu_tops_hr_usd;
        let expected_ram = 768.0 * rates.ram_gb_hr_usd;
        let expected_storage = 2048.0 * rates.storage_gb_month_usd;
        let expected_io = 500.0 * rates.disk_io_gb_usd;
        let expected_bw = 250.0 * rates.bandwidth_egress_gb_usd;
        let expected_total = expected_gpu
            + expected_cpu
            + expected_npu
            + expected_ram
            + expected_storage
            + expected_io
            + expected_bw;

        assert!((dgx_payout.gpu_usd - expected_gpu).abs() < 1e-6);
        assert!((dgx_payout.cpu_usd - expected_cpu).abs() < 1e-6);
        assert!((dgx_payout.npu_usd - expected_npu).abs() < 1e-6);
        assert!((dgx_payout.ram_usd - expected_ram).abs() < 1e-6);
        assert!((dgx_payout.storage_usd - expected_storage).abs() < 1e-6);
        assert!((dgx_payout.io_usd - expected_io).abs() < 1e-6);
        assert!((dgx_payout.bandwidth_usd - expected_bw).abs() < 1e-6);
        assert!((dgx_payout.total_usd - expected_total).abs() < 1e-5);
        assert_eq!(dgx_payout.credit_offset_usd, 0.0);
        assert_eq!(dgx_payout.auto_staked_ai_coin, dgx_payout.total_ai_coin);
        assert_eq!(dgx_payout.liquid_ai_coin, 0.0);

        let dgx_acct = dgx_store.load_state().accounting;
        assert_eq!(dgx_acct.ai_mined_epoch, dgx_payout.total_ai_micro_units);
        assert_eq!(dgx_acct.ai_auto_staked_total, dgx_payout.total_ai_micro_units);
        assert_eq!(dgx_acct.si_mined_total, dgx_payout.total_ai_micro_units);
        assert_eq!(dgx_acct.verified_deltas_accepted, 1);

        // 6b. Settle ra (SplitCreditsAndAi, 75% auto-stake) via ZAP RPC si_at_home.verify_pq_receipt.
        let ra_usage = ResourceUsageReceipt {
            gpu_effective_tflops_hr: 120.0,
            gpu_vram_gb_hr: 144.0,
            cpu_vcore_hr: 96.0,
            npu_tops_hr: 50.0,
            ram_gb_hr: 384.0,
            storage_gb_month: 1024.0,
            storage_merkle_proof_verified: true,
            disk_io_gb: 200.0,
            bandwidth_egress_gb: 100.0,
        };
        let ra_receipt = SignedPouiReceipt::sign_new(
            &ra_id,
            "rcpt-ra-e7-001",
            7,
            1_765_010_040,
            None,
            ra_usage,
            0.95,
            Some(ra_storage_proof.proof_digest_blake3.clone()),
        )
        .unwrap();
        let ra_req = VerifyPqReceiptRequest {
            receipt: ra_receipt,
            settle: true,
            storage_proof: Some(ra_storage_proof),
            expected_merkle_root: Some(merkle_root),
            expected_challenge_nonce: Some(challenge_nonce),
        };
        let (st_ra, zap_ra) = dispatch_zap_method(
            &ra_store,
            &ZapMethodRequest {
                method: METHOD_VERIFY_PQ_RECEIPT.into(),
                params: serde_json::to_value(&ra_req).unwrap(),
            },
        );
        assert_eq!(st_ra, 200);
        assert!(zap_ra.ok);
        let ra_verified: VerifyPqReceiptResponse =
            serde_json::from_value(zap_ra.result.unwrap()).unwrap();
        assert!(ra_verified.valid);
        let ra_payout = ra_verified.payout.unwrap();
        assert!(ra_payout.credit_offset_usd > 0.0);
        assert!(ra_payout.auto_staked_ai_coin > 0.0);
        assert!(ra_payout.liquid_ai_coin > 0.0);
        assert!(
            ((ra_payout.auto_staked_ai_coin / ra_payout.total_ai_coin) - 0.75).abs() < 1e-4
        );
        let ra_acct = ra_store.load_state().accounting;
        assert_eq!(ra_acct.ai_mined_epoch, ra_payout.total_ai_micro_units);
        assert!(ra_acct.ai_auto_staked_total > 0);
        assert_eq!(ra_acct.si_mined_total, ra_acct.ai_auto_staked_total);

        // 6c. Settle isis (FreePlanCredits) and evo (FreePlanHigherLimits): 100% cloud credits, 0 AI minted.
        let isis_rcpt = SignedPouiReceipt::sign_new(
            &isis_id,
            "rcpt-isis-e7-001",
            7,
            1_765_010_045,
            None,
            ResourceUsageReceipt {
                gpu_effective_tflops_hr: 80.0,
                gpu_vram_gb_hr: 96.0,
                cpu_vcore_hr: 64.0,
                npu_tops_hr: 40.0,
                ram_gb_hr: 256.0,
                storage_gb_month: 0.0,
                storage_merkle_proof_verified: false,
                disk_io_gb: 50.0,
                bandwidth_egress_gb: 25.0,
            },
            1.0,
            None,
        )
        .unwrap();
        let isis_res = verify_pq_receipt_against_store(
            &isis_store,
            &VerifyPqReceiptRequest {
                receipt: isis_rcpt,
                settle: true,
                storage_proof: None,
                expected_merkle_root: None,
                expected_challenge_nonce: None,
            },
        );
        assert!(isis_res.valid);
        let isis_payout = isis_res.payout.unwrap();
        assert_eq!(isis_payout.credit_offset_usd, isis_payout.total_usd);
        assert_eq!(isis_payout.total_ai_coin, 0.0);
        assert_eq!(isis_store.load_state().accounting.ai_mined_epoch, 0);

        let evo_rcpt = SignedPouiReceipt::sign_new(
            &evo_id,
            "rcpt-evo-e7-001",
            7,
            1_765_010_048,
            None,
            ResourceUsageReceipt {
                cpu_vcore_hr: 24.0,
                ram_gb_hr: 64.0,
                ..ResourceUsageReceipt::default()
            },
            1.0,
            None,
        )
        .unwrap();
        let evo_res = verify_pq_receipt_against_store(
            &evo_store,
            &VerifyPqReceiptRequest {
                receipt: evo_rcpt,
                settle: true,
                storage_proof: None,
                expected_merkle_root: None,
                expected_challenge_nonce: None,
            },
        );
        assert!(evo_res.valid);
        let evo_payout = evo_res.payout.unwrap();
        assert_eq!(evo_payout.credit_offset_usd, evo_payout.total_usd);
        assert_eq!(evo_payout.total_ai_coin, 0.0);
        assert_eq!(evo_store.load_state().accounting.ai_mined_epoch, 0);
    }

    #[test]
    fn delta_commit_tampering_validator_key_spoofing_and_unverified_storage_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store = SiAtHomeScheduleStore::in_dir(dir.path());
        let api = SiAtHomeApi::with_store(store.clone(), None);
        let dgx_id = PqIdentity::generate("dgx").unwrap();
        let rogue_id = PqIdentity::generate("rogue").unwrap();

        // 1. Delta commit tampering (mutate delta_l2_norm after signing) -> DigestMismatch.
        let mut delta = SignedDeltaCommit::sign_new(
            &dgx_id,
            11,
            "zen8",
            blake3_tag(b"ckpt-10"),
            "uniform-subspace-r16",
            SubspaceSharePolicy::LocalOnly,
            blake3_tag(b"tensor-11"),
            0.05,
            0.80,
            0.82,
            None,
            1_765_020_000,
        )
        .unwrap();
        assert!(!delta.is_federation_shareable());
        assert!(delta.verify().is_ok());
        assert!((delta.eval_gain() - 0.02).abs() < 1e-9);

        delta.delta_l2_norm = 0.06;
        assert!(matches!(delta.verify(), Err(PqError::DigestMismatch(_))));

        // 2. ValidatorSet rejects unknown validator and key-spoofed validator.
        let mut reg = BTreeMap::new();
        reg.insert("dgx".into(), dgx_id.mldsa65_public_key_hex());
        let vset = ValidatorSet::new(reg, 1).unwrap();
        let prop = EpochPromotionProposal {
            epoch: 11,
            model_id: "zen8".into(),
            previous_model_blake3: blake3_tag(b"ckpt-10"),
            promoted_model_blake3: blake3_tag(b"ckpt-11"),
            accepted_delta_digests: vec![delta.commit_digest_blake3.clone()],
            aggregate_eval_gain: 0.02,
            timestamp_unix: 1_765_020_010,
        };
        let rogue_sig = EpochPromotionQuorum::sign_proposal(&rogue_id, &prop).unwrap();
        let unknown_q = EpochPromotionQuorum {
            proposal: prop.clone(),
            signatures: vec![rogue_sig.clone()],
        };
        assert_eq!(
            unknown_q.verify_quorum(&vset),
            Err(PqError::UnknownValidator("rogue".into()))
        );

        let mut spoofed_sig = rogue_sig;
        spoofed_sig.validator_id = "dgx".into();
        let spoofed_q = EpochPromotionQuorum {
            proposal: prop,
            signatures: vec![spoofed_sig],
        };
        assert_eq!(
            spoofed_q.verify_quorum(&vset),
            Err(PqError::ValidatorKeyMismatch("dgx".into()))
        );

        // 3. Reject storage_merkle_proof_verified=true without a storage_proof_digest.
        let missing_sp_rcpt = SignedPouiReceipt::sign_new(
            &dgx_id,
            "rcpt-missing-sp",
            11,
            1_765_020_020,
            None,
            ResourceUsageReceipt {
                storage_gb_month: 500.0,
                storage_merkle_proof_verified: true,
                ..ResourceUsageReceipt::default()
            },
            1.0,
            None,
        )
        .unwrap();
        let r_unverified = api.handle_request(
            "fleet",
            &http_req(
                "POST",
                "/v1/si-at-home/pq/verify-receipt",
                serde_json::to_vec(&missing_sp_rcpt).unwrap(),
            ),
        );
        assert_eq!(r_unverified.status, 422);
        let body_unverified: VerifyPqReceiptResponse =
            serde_json::from_slice(&r_unverified.body).unwrap();
        assert!(!body_unverified.valid);
        assert!(body_unverified
            .error
            .unwrap()
            .contains("storage_proof_digest"));

        // 4. Accept raw unwrapped SignedPouiReceipt over both HTTP & ZAP when storage_merkle_proof_verified=false.
        let valid_raw = SignedPouiReceipt::sign_new(
            &dgx_id,
            "rcpt-raw-ok",
            11,
            1_765_020_030,
            None,
            ResourceUsageReceipt {
                gpu_effective_tflops_hr: 10.0,
                ..ResourceUsageReceipt::default()
            },
            1.0,
            None,
        )
        .unwrap();
        let r_ok = api.handle_request(
            "fleet",
            &http_req(
                "POST",
                "/v1/si-at-home/pq/verify-receipt",
                serde_json::to_vec(&valid_raw).unwrap(),
            ),
        );
        assert_eq!(r_ok.status, 200);
        let (st_z, z_ok) = dispatch_zap_method(
            &store,
            &ZapMethodRequest {
                method: METHOD_VERIFY_PQ_RECEIPT.into(),
                params: serde_json::to_value(&valid_raw).unwrap(),
            },
        );
        assert_eq!(st_z, 200);
        assert!(z_ok.ok);
    }
}

// Copyright (C) 2025-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Embedded Q-Chain (`LP-4015`) — Pulsar-65 finality block log & Z-Chain epoch anchors.
//!
//! Strict PQ is the unconditional default everywhere (devnet, testnet, mainnet):
//! every accepted Q-Block MUST commit to `HashSuiteSHA3NIST (0x01)`,
//! `ProofPolicySTARKFRISHA3PQ (0x10)`, and a single Pulsar-65 (`0x52`) or
//! Pulsar-87 (`0x53`) threshold signature verified under unmodified FIPS 204
//! ML-DSA-65 against the pinned Z-Chain `EpochCommitment`.
//!
//! Individual validator signatures, raw validator public keys, raw DKG messages,
//! per-validator attestation blobs, and non-epoch Z-Chain proofs are explicitly
//! prohibited inside Q-Blocks (both on the wire and in JSON-RPC payloads).
//!
//! Durable storage is an append-only flat file ledger (zero PebbleDB), mirroring
//! [`crate::ledger`].

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use serde_json::{json, Value};
use sha3::digest::{core_api::CoreWrapper, Digest, ExtendableOutput, Update, XofReader};
use sha3::{CShake256Core, Sha3_256, Sha3_384};

use crate::rpc::Rpc;
use crate::vm::{Block, Error, Id, Vm};

/// Canonical SP 800-185 cSHAKE256 customization tag for LP-4015 / HIP-0079
/// Q-Block TupleHash256 transcripts (matches `luxfi/consensus/protocol/quasar/qblock.go`).
pub const TRANSCRIPT_CUSTOMIZATION: &[u8] = b"QUASAR-Q-BLOCK-V1";

/// Canonical in-band leading TupleHash256 protocol tag.
pub const PROTOCOL_TAG: &[u8] = b"Q-Chain";

/// Canonical domain separator for the 48-byte SHA3-384 Z-Chain EpochCommitment root.
pub const EPOCH_COMMITMENT_DOMAIN: &[u8] = b"QUASAR-ZCHAIN-EPOCH-COMMITMENT-V1";

/// Canonical strict-PQ profile identifier (`config.ProfileStrictPQ`).
pub const PROFILE_STRICT_PQ: u32 = 0x01;

/// Canonical NIST SHA-3 hash suite (`config.HashSuiteSHA3NIST`).
pub const HASH_SUITE_SHA3_NIST: u8 = 0x01;

/// Canonical FIPS 204 ML-DSA-65 validator identity scheme.
pub const IDENTITY_SCHEME_MLDSA65: u8 = 0x42;

/// High-value FIPS 204 ML-DSA-87 validator identity scheme.
pub const IDENTITY_SCHEME_MLDSA87: u8 = 0x43;

/// Production default Pulsar-65 threshold finality scheme (`config.SigSchemePulsar65`).
pub const FINALITY_SCHEME_PULSAR65: u8 = 0x52;

/// High-value Pulsar-87 threshold finality scheme (`config.SigSchemePulsar87`).
pub const FINALITY_SCHEME_PULSAR87: u8 = 0x53;

/// Canonical strict-PQ proof policy (`config.ProofPolicySTARKFRISHA3PQ`).
pub const PROOF_POLICY_STARK_FRI_SHA3_PQ: u8 = 0x10;

/// Exact FIPS 204 ML-DSA-65 public key byte length.
pub const PULSAR65_PK_LEN: usize = 1952;

/// Exact FIPS 204 ML-DSA-65 signature byte length.
pub const PULSAR65_SIG_LEN: usize = 3309;

/// Upper bound on one flat-file Q-Block record (header is 498 bytes + 3309-byte sig).
const MAX_QBLOCK_WIRE_LEN: usize = 16 * 1024;

/// Upper bound on one flat-file EpochCommitment record.
const MAX_EPOCH_RECORD_LEN: usize = 16 * 1024;

/// Trailing SHA3-256 record integrity check width.
const CHECK_LEN: usize = 8;

/// JSON keys prohibited inside any LP-4015 Q-Block payload.
const FORBIDDEN_QBLOCK_JSON_KEYS: [&str; 12] = [
    "validator_signatures",
    "validatorSignatures",
    "individual_signatures",
    "individualSignatures",
    "signatures",
    "validator_public_keys",
    "validatorPublicKeys",
    "dkg_messages",
    "dkgMessages",
    "attestations",
    "zchain_proof",
    "zchainProof",
];

/// Typed LP-4015 Q-Block validation and codec errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QChainError {
    Truncated,
    TrailingBytes,
    IndividualSignaturesForbidden(String),
    ParentMismatch,
    HeightDiscontinuity { expected: u64, got: u64 },
    MissingEpochCommitment,
    EpochDiscontinuity { expected: u64, got: u64 },
    EpochCommitmentMismatch(&'static str),
    ForbiddenProofSystem(u8),
    HashSuiteRefused(u8),
    IdentitySchemeRefused(u8),
    FinalitySchemeRefused(u8),
    ProfileRefused(u32),
    SignerBitmapBelowThreshold,
    InvalidGroupPublicKey(&'static str),
    PulsarSignatureInvalid,
    Io(String),
}

impl std::fmt::Display for QChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated => write!(f, "qblock: wire input truncated"),
            Self::TrailingBytes => {
                write!(f, "qblock: trailing bytes after Pulsar-65 signature (individual signatures prohibited)")
            }
            Self::IndividualSignaturesForbidden(k) => write!(
                f,
                "qblock: LP-4015 prohibits individual validator signatures and identity blobs (forbidden field {k:?})"
            ),
            Self::ParentMismatch => write!(f, "qblock: parent_qblock_hash does not match chain tip"),
            Self::HeightDiscontinuity { expected, got } => {
                write!(f, "qblock: height discontinuity (expected {expected}, got {got})")
            }
            Self::MissingEpochCommitment => write!(f, "qblock: no Z-Chain epoch commitment registered"),
            Self::EpochDiscontinuity { expected, got } => {
                write!(f, "qblock: epoch discontinuity (expected {expected}, got {got})")
            }
            Self::EpochCommitmentMismatch(field) => {
                write!(f, "qblock: {field} does not match latest accepted Z-Chain epoch commitment")
            }
            Self::ForbiddenProofSystem(id) => {
                write!(f, "qblock: proof_policy_id 0x{id:02x} refused under strict PQ")
            }
            Self::HashSuiteRefused(id) => {
                write!(f, "qblock: hash_suite_id 0x{id:02x} refused; strict PQ requires SHA3_NIST (0x01)")
            }
            Self::IdentitySchemeRefused(id) => {
                write!(f, "qblock: identity_scheme_id 0x{id:02x} refused; strict PQ requires ML-DSA-65/87")
            }
            Self::FinalitySchemeRefused(id) => {
                write!(f, "qblock: finality_scheme_id 0x{id:02x} refused; strict PQ requires Pulsar-65/87")
            }
            Self::ProfileRefused(id) => {
                write!(f, "qblock: profile_id 0x{id:02x} refused; strict PQ requires ProfileStrictPQ (0x01)")
            }
            Self::SignerBitmapBelowThreshold => {
                write!(f, "qblock: signer_bitmap_commitment is zero / below threshold")
            }
            Self::InvalidGroupPublicKey(why) => write!(f, "qblock: invalid group public key: {why}"),
            Self::PulsarSignatureInvalid => {
                write!(f, "qblock: Pulsar-65 threshold signature failed unmodified FIPS 204 ML-DSA-65 verification")
            }
            Self::Io(why) => write!(f, "qblock: io error: {why}"),
        }
    }
}

impl std::error::Error for QChainError {}

impl From<QChainError> for Error {
    fn from(e: QChainError) -> Self {
        match e {
            QChainError::Truncated | QChainError::TrailingBytes => Error::Malformed(e.to_string()),
            other => Error::Invalid(other.to_string()),
        }
    }
}

/// Pinned Z-Chain epoch commitment roots (LP-8030 / LP-4015).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochCommitment {
    pub epoch: u64,
    pub zchain_state_root: [u8; 48],
    pub validator_set_root: [u8; 48],
    pub committee_root: [u8; 48],
    pub dkg_transcript_root: [u8; 48],
    pub group_public_key_hash: [u8; 48],
    pub group_public_key: Vec<u8>,
}

impl EpochCommitment {
    /// Canonical 48-byte SHA3-384 commitment root over all 5 Z-Chain epoch anchors.
    pub fn commitment_root(&self) -> [u8; 48] {
        let mut h = Sha3_384::new();
        Digest::update(&mut h, EPOCH_COMMITMENT_DOMAIN);
        Digest::update(&mut h, self.zchain_state_root);
        Digest::update(&mut h, self.validator_set_root);
        Digest::update(&mut h, self.committee_root);
        Digest::update(&mut h, self.dkg_transcript_root);
        Digest::update(&mut h, self.group_public_key_hash);
        h.finalize().into()
    }

    /// Validate that `group_public_key` is a valid FIPS 204 ML-DSA-65 key whose
    /// SHA3-384 digest equals `group_public_key_hash`.
    pub fn validate(&self) -> Result<(), QChainError> {
        if self.group_public_key.len() != PULSAR65_PK_LEN {
            return Err(QChainError::InvalidGroupPublicKey("length must be 1952 bytes for ML-DSA-65"));
        }
        let encoded: &EncodedVerifyingKey<MlDsa65> = self
            .group_public_key
            .as_slice()
            .try_into()
            .map_err(|_| QChainError::InvalidGroupPublicKey("invalid ML-DSA-65 key width"))?;
        let _ = VerifyingKey::<MlDsa65>::decode(encoded);
        let computed = group_public_key_hash(&self.group_public_key);
        if computed != self.group_public_key_hash {
            return Err(QChainError::InvalidGroupPublicKey(
                "SHA3-384(group_public_key) does not match group_public_key_hash",
            ));
        }
        Ok(())
    }

    fn encode_record(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 5 * 48 + 4 + self.group_public_key.len());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.zchain_state_root);
        out.extend_from_slice(&self.validator_set_root);
        out.extend_from_slice(&self.committee_root);
        out.extend_from_slice(&self.dkg_transcript_root);
        out.extend_from_slice(&self.group_public_key_hash);
        out.extend_from_slice(&(self.group_public_key.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.group_public_key);
        out
    }

    fn decode_record(raw: &[u8]) -> Result<Self, QChainError> {
        let mut c = Cursor::new(raw);
        let epoch = u64::from_be_bytes(c.take_array::<8>()?);
        let zchain_state_root = c.take_array::<48>()?;
        let validator_set_root = c.take_array::<48>()?;
        let committee_root = c.take_array::<48>()?;
        let dkg_transcript_root = c.take_array::<48>()?;
        let group_public_key_hash = c.take_array::<48>()?;
        let pk_len = u32::from_be_bytes(c.take_array::<4>()?) as usize;
        if pk_len > MAX_EPOCH_RECORD_LEN {
            return Err(QChainError::Truncated);
        }
        let group_public_key = c.take(pk_len)?.to_vec();
        if c.remaining() != 0 {
            return Err(QChainError::TrailingBytes);
        }
        let ec = Self {
            epoch,
            zchain_state_root,
            validator_set_root,
            committee_root,
            dkg_transcript_root,
            group_public_key_hash,
            group_public_key,
        };
        ec.validate()?;
        Ok(ec)
    }

    fn to_json(&self) -> Value {
        json!({
            "epoch": self.epoch,
            "zchainStateRoot": format!("0x{}", hex_encode(&self.zchain_state_root)),
            "validatorSetRoot": format!("0x{}", hex_encode(&self.validator_set_root)),
            "committeeRoot": format!("0x{}", hex_encode(&self.committee_root)),
            "dkgTranscriptRoot": format!("0x{}", hex_encode(&self.dkg_transcript_root)),
            "groupPublicKeyHash": format!("0x{}", hex_encode(&self.group_public_key_hash)),
            "commitmentRoot": format!("0x{}", hex_encode(&self.commitment_root())),
            "groupPublicKey": format!("0x{}", hex_encode(&self.group_public_key)),
        })
    }
}

/// Canonical 48-byte SHA3-384 digest of a 1952-byte FIPS 204 ML-DSA-65 group public key.
pub fn group_public_key_hash(group_pk: &[u8]) -> [u8; 48] {
    let mut h = Sha3_384::new();
    Digest::update(&mut h, group_pk);
    h.finalize().into()
}

/// Reject any JSON Q-Block carrying LP-4015 prohibited individual validator
/// signatures or identity blobs before any cryptographic verification runs.
pub fn reject_forbidden_qblock_json(v: &Value) -> Result<(), QChainError> {
    if let Some(obj) = v.as_object() {
        for key in FORBIDDEN_QBLOCK_JSON_KEYS {
            if obj.contains_key(key) {
                return Err(QChainError::IndividualSignaturesForbidden(key.to_string()));
            }
        }
    }
    Ok(())
}

/// Compact LP-4015 Q-Chain finality block.
///
/// Wire layout is byte-identical to `luxfi/consensus/protocol/quasar/qblock.go`
/// and intentionally contains NO field for per-validator signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QBlock {
    pub version: u16,
    pub profile_id: u32,
    pub network_id: u32,
    pub chain_id: u32,
    pub height: u64,
    pub round_or_view: u32,
    pub parent_qblock_hash: [u8; 32],
    pub state_root: [u8; 48],
    pub zchain_state_root: [u8; 48],
    pub validator_set_root: [u8; 48],
    pub committee_root: [u8; 48],
    pub dkg_transcript_root: [u8; 48],
    pub group_public_key_hash: [u8; 48],
    pub payload_root: [u8; 48],
    pub da_root: [u8; 48],
    pub signer_bitmap_commitment: [u8; 48],
    pub hash_suite_id: u8,
    pub identity_scheme_id: u8,
    pub finality_scheme_id: u8,
    pub proof_policy_id: u8,
    pub proof_backend_id: u8,
    pub proof_format_id: u8,
    pub verifier_id: u16,
    pub pulsar_threshold_signature: Vec<u8>,
}

impl QBlock {
    /// Deterministic big-endian wire encoding matching `QBlock.Marshal()` in Go.
    pub fn marshal(&self) -> Vec<u8> {
        let cap = 2 + 4 + 4 + 4 + 8 + 4 + 32 + 9 * 48 + 6 + 2 + 4 + self.pulsar_threshold_signature.len();
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.profile_id.to_be_bytes());
        out.extend_from_slice(&self.network_id.to_be_bytes());
        out.extend_from_slice(&self.chain_id.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.round_or_view.to_be_bytes());
        out.extend_from_slice(&self.parent_qblock_hash);
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&self.zchain_state_root);
        out.extend_from_slice(&self.validator_set_root);
        out.extend_from_slice(&self.committee_root);
        out.extend_from_slice(&self.dkg_transcript_root);
        out.extend_from_slice(&self.group_public_key_hash);
        out.extend_from_slice(&self.payload_root);
        out.extend_from_slice(&self.da_root);
        out.extend_from_slice(&self.signer_bitmap_commitment);
        out.push(self.hash_suite_id);
        out.push(self.identity_scheme_id);
        out.push(self.finality_scheme_id);
        out.push(self.proof_policy_id);
        out.push(self.proof_backend_id);
        out.push(self.proof_format_id);
        out.extend_from_slice(&self.verifier_id.to_be_bytes());
        out.extend_from_slice(&(self.pulsar_threshold_signature.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.pulsar_threshold_signature);
        out
    }

    /// Strict inverse of [`Self::marshal`]. Refuses truncation and any trailing
    /// bytes (closing appended individual-validator-signature smuggling).
    pub fn unmarshal(raw: &[u8]) -> Result<Self, QChainError> {
        if raw.len() > MAX_QBLOCK_WIRE_LEN {
            return Err(QChainError::TrailingBytes);
        }
        let mut c = Cursor::new(raw);
        let version = u16::from_be_bytes(c.take_array::<2>()?);
        let profile_id = u32::from_be_bytes(c.take_array::<4>()?);
        let network_id = u32::from_be_bytes(c.take_array::<4>()?);
        let chain_id = u32::from_be_bytes(c.take_array::<4>()?);
        let height = u64::from_be_bytes(c.take_array::<8>()?);
        let round_or_view = u32::from_be_bytes(c.take_array::<4>()?);
        let parent_qblock_hash = c.take_array::<32>()?;
        let state_root = c.take_array::<48>()?;
        let zchain_state_root = c.take_array::<48>()?;
        let validator_set_root = c.take_array::<48>()?;
        let committee_root = c.take_array::<48>()?;
        let dkg_transcript_root = c.take_array::<48>()?;
        let group_public_key_hash = c.take_array::<48>()?;
        let payload_root = c.take_array::<48>()?;
        let da_root = c.take_array::<48>()?;
        let signer_bitmap_commitment = c.take_array::<48>()?;
        let hash_suite_id = c.u8()?;
        let identity_scheme_id = c.u8()?;
        let finality_scheme_id = c.u8()?;
        let proof_policy_id = c.u8()?;
        let proof_backend_id = c.u8()?;
        let proof_format_id = c.u8()?;
        let verifier_id = u16::from_be_bytes(c.take_array::<2>()?);
        let sig_len = u32::from_be_bytes(c.take_array::<4>()?) as usize;
        if sig_len > c.remaining() {
            return Err(QChainError::Truncated);
        }
        let pulsar_threshold_signature = c.take(sig_len)?.to_vec();
        if c.remaining() != 0 {
            return Err(QChainError::TrailingBytes);
        }
        Ok(Self {
            version,
            profile_id,
            network_id,
            chain_id,
            height,
            round_or_view,
            parent_qblock_hash,
            state_root,
            zchain_state_root,
            validator_set_root,
            committee_root,
            dkg_transcript_root,
            group_public_key_hash,
            payload_root,
            da_root,
            signer_bitmap_commitment,
            hash_suite_id,
            identity_scheme_id,
            finality_scheme_id,
            proof_policy_id,
            proof_backend_id,
            proof_format_id,
            verifier_id,
            pulsar_threshold_signature,
        })
    }

    /// Canonical 32-byte TupleHash256 transcript digest under customization
    /// `"QUASAR-Q-BLOCK-V1"` over `"Q-Chain"` plus all 23 bound axes.
    pub fn transcript_hash(&self) -> [u8; 32] {
        let v = self.version.to_be_bytes();
        let prof = self.profile_id.to_be_bytes();
        let net = self.network_id.to_be_bytes();
        let ch = self.chain_id.to_be_bytes();
        let h = self.height.to_be_bytes();
        let r = self.round_or_view.to_be_bytes();
        let ver = self.verifier_id.to_be_bytes();
        let hs = [self.hash_suite_id];
        let id = [self.identity_scheme_id];
        let fin = [self.finality_scheme_id];
        let pp = [self.proof_policy_id];
        let pb = [self.proof_backend_id];
        let pf = [self.proof_format_id];

        let parts: [&[u8]; 24] = [
            PROTOCOL_TAG,
            &v,
            &prof,
            &net,
            &ch,
            &h,
            &r,
            &self.parent_qblock_hash,
            &self.payload_root,
            &self.da_root,
            &self.state_root,
            &self.zchain_state_root,
            &self.validator_set_root,
            &self.committee_root,
            &self.dkg_transcript_root,
            &self.group_public_key_hash,
            &hs,
            &id,
            &fin,
            &pp,
            &pb,
            &pf,
            &ver,
            &self.signer_bitmap_commitment,
        ];
        tuplehash256_32(&parts, TRANSCRIPT_CUSTOMIZATION)
    }

    /// Canonical 32-byte Q-Block identifier: `SHA3-256(marshal())`.
    pub fn hash(&self) -> [u8; 32] {
        let wire = self.marshal();
        let mut h = Sha3_256::new();
        Digest::update(&mut h, &wire);
        h.finalize().into()
    }

    /// Validate this Q-Block under unconditional LP-4015 Strict-PQ rules.
    ///
    /// Cheap structural, parent-continuity, epoch-commitment, and policy gates
    /// run BEFORE unmodified FIPS 204 ML-DSA-65 signature verification.
    pub fn validate_strict_pq(
        &self,
        expected_parent: Option<[u8; 32]>,
        expected_height: Option<u64>,
        epoch: &EpochCommitment,
    ) -> Result<(), QChainError> {
        if let Some(tip) = expected_parent {
            if self.parent_qblock_hash != tip {
                return Err(QChainError::ParentMismatch);
            }
        }
        if let Some(want_h) = expected_height {
            if self.height != want_h {
                return Err(QChainError::HeightDiscontinuity {
                    expected: want_h,
                    got: self.height,
                });
            }
        }

        // Strict PQ is the unconditional default — no permissive branches.
        if self.profile_id != PROFILE_STRICT_PQ {
            return Err(QChainError::ProfileRefused(self.profile_id));
        }

        // Z-Chain epoch commitment root equality gates (LP-4015 §Compliance).
        if self.zchain_state_root != epoch.zchain_state_root {
            return Err(QChainError::EpochCommitmentMismatch("zchain_state_root"));
        }
        if self.validator_set_root != epoch.validator_set_root {
            return Err(QChainError::EpochCommitmentMismatch("validator_set_root"));
        }
        if self.committee_root != epoch.committee_root {
            return Err(QChainError::EpochCommitmentMismatch("committee_root"));
        }
        if self.dkg_transcript_root != epoch.dkg_transcript_root {
            return Err(QChainError::EpochCommitmentMismatch("dkg_transcript_root"));
        }
        if self.group_public_key_hash != epoch.group_public_key_hash {
            return Err(QChainError::EpochCommitmentMismatch("group_public_key_hash"));
        }

        // Strict-PQ algorithm pins — checked BEFORE signature verification.
        if self.proof_policy_id != PROOF_POLICY_STARK_FRI_SHA3_PQ {
            return Err(QChainError::ForbiddenProofSystem(self.proof_policy_id));
        }
        if self.hash_suite_id != HASH_SUITE_SHA3_NIST {
            return Err(QChainError::HashSuiteRefused(self.hash_suite_id));
        }
        if self.identity_scheme_id != IDENTITY_SCHEME_MLDSA65
            && self.identity_scheme_id != IDENTITY_SCHEME_MLDSA87
        {
            return Err(QChainError::IdentitySchemeRefused(self.identity_scheme_id));
        }
        if self.finality_scheme_id != FINALITY_SCHEME_PULSAR65
            && self.finality_scheme_id != FINALITY_SCHEME_PULSAR87
        {
            return Err(QChainError::FinalitySchemeRefused(self.finality_scheme_id));
        }
        if self.signer_bitmap_commitment == [0u8; 48] {
            return Err(QChainError::SignerBitmapBelowThreshold);
        }

        // Unmodified FIPS 204 ML-DSA-65 verification of Pulsar-65 threshold sig.
        verify_pulsar65_fips204(
            &epoch.group_public_key,
            &self.transcript_hash(),
            &self.pulsar_threshold_signature,
        )
    }

    /// JSON representation returned by Q-Chain RPC methods.
    pub fn to_json(&self) -> Value {
        let wire = self.marshal();
        let qhash = self.hash();
        let th = self.transcript_hash();
        json!({
            "version": self.version,
            "profileId": self.profile_id,
            "networkId": self.network_id,
            "chainId": self.chain_id,
            "height": self.height,
            "roundOrView": self.round_or_view,
            "hash": format!("0x{}", hex_encode(&qhash)),
            "parentHash": format!("0x{}", hex_encode(&self.parent_qblock_hash)),
            "parentQBlockHash": format!("0x{}", hex_encode(&self.parent_qblock_hash)),
            "qblockHash": format!("0x{}", hex_encode(&qhash)),
            "transcriptHash": format!("0x{}", hex_encode(&th)),
            "stateRoot": format!("0x{}", hex_encode(&self.state_root)),
            "zchainStateRoot": format!("0x{}", hex_encode(&self.zchain_state_root)),
            "validatorSetRoot": format!("0x{}", hex_encode(&self.validator_set_root)),
            "committeeRoot": format!("0x{}", hex_encode(&self.committee_root)),
            "dkgTranscriptRoot": format!("0x{}", hex_encode(&self.dkg_transcript_root)),
            "groupPublicKeyHash": format!("0x{}", hex_encode(&self.group_public_key_hash)),
            "payloadRoot": format!("0x{}", hex_encode(&self.payload_root)),
            "daRoot": format!("0x{}", hex_encode(&self.da_root)),
            "signerBitmapCommitment": format!("0x{}", hex_encode(&self.signer_bitmap_commitment)),
            "hashSuiteId": self.hash_suite_id,
            "identitySchemeId": self.identity_scheme_id,
            "finalitySchemeId": self.finality_scheme_id,
            "proofPolicyId": self.proof_policy_id,
            "proofBackendId": self.proof_backend_id,
            "proofFormatId": self.proof_format_id,
            "verifierId": self.verifier_id,
            "pulsarThresholdSignature": format!("0x{}", hex_encode(&self.pulsar_threshold_signature)),
            "wireHex": format!("0x{}", hex_encode(&wire)),
        })
    }
}

/// Verify a Pulsar-65 threshold signature under unmodified FIPS 204 ML-DSA-65
/// with empty context (`ctx = &[]`), matching `luxfi/pulsar.Verify`.
pub fn verify_pulsar65_fips204(
    group_pk: &[u8],
    transcript_hash: &[u8; 32],
    signature: &[u8],
) -> Result<(), QChainError> {
    let encoded_pk: &EncodedVerifyingKey<MlDsa65> = group_pk
        .try_into()
        .map_err(|_| QChainError::InvalidGroupPublicKey("ML-DSA-65 public key must be 1952 bytes"))?;
    let encoded_sig: &EncodedSignature<MlDsa65> =
        signature.try_into().map_err(|_| QChainError::PulsarSignatureInvalid)?;
    let Some(sig) = Signature::<MlDsa65>::decode(encoded_sig) else {
        return Err(QChainError::PulsarSignatureInvalid);
    };
    let vk = VerifyingKey::<MlDsa65>::decode(encoded_pk);
    if vk.verify_with_context(transcript_hash, &[], &sig) {
        Ok(())
    } else {
        Err(QChainError::PulsarSignatureInvalid)
    }
}

/// Wrapper implementing [`crate::vm::Block`] for an LP-4015 [`QBlock`].
#[derive(Clone, Debug)]
pub struct QBlockHandle {
    pub block: QBlock,
    id: Id,
    wire: Vec<u8>,
}

impl QBlockHandle {
    pub fn new(block: QBlock) -> Self {
        let wire = block.marshal();
        let mut h = Sha3_256::new();
        Digest::update(&mut h, &wire);
        let id: [u8; 32] = h.finalize().into();
        Self { block, id, wire }
    }
}

impl Block for QBlockHandle {
    fn id(&self) -> Id {
        self.id
    }

    fn parent(&self) -> Id {
        self.block.parent_qblock_hash
    }

    fn height(&self) -> u64 {
        self.block.height
    }

    fn timestamp(&self) -> u64 {
        0
    }

    fn bytes(&self) -> Vec<u8> {
        self.wire.clone()
    }

    fn state_root(&self) -> Id {
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.block.state_root[..32]);
        out
    }

    fn payload_root(&self) -> Id {
        let mut out = [0u8; 32];
        out.copy_from_slice(&self.block.payload_root[..32]);
        out
    }
}

/// Flat-file append-only log (zero PebbleDB).
struct FlatLog {
    file: File,
}

impl FlatLog {
    fn open(path: &Path) -> Result<(Self, Vec<Vec<u8>>), QChainError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| QChainError::Io(e.to_string()))?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| QChainError::Io(e.to_string()))?;

        let mut buf = Vec::new();
        file.read_to_end(&mut buf).map_err(|e| QChainError::Io(e.to_string()))?;

        let mut records = Vec::new();
        let mut offset = 0usize;
        while offset < buf.len() {
            if buf.len() - offset < 4 {
                // Torn tail on crash — truncate cleanly to last complete record.
                file.set_len(offset as u64).map_err(|e| QChainError::Io(e.to_string()))?;
                break;
            }
            let payload_len =
                u32::from_be_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
            let frame_len = 4usize.saturating_add(payload_len).saturating_add(CHECK_LEN);
            if payload_len == 0 || payload_len > MAX_QBLOCK_WIRE_LEN + 256 || offset + frame_len > buf.len() {
                file.set_len(offset as u64).map_err(|e| QChainError::Io(e.to_string()))?;
                break;
            }
            let payload = &buf[offset + 4..offset + 4 + payload_len];
            let check = &buf[offset + 4 + payload_len..offset + frame_len];
            let want = record_check(payload);
            if check != want {
                if offset + frame_len == buf.len() {
                    // Torn checksum on the final record.
                    file.set_len(offset as u64).map_err(|e| QChainError::Io(e.to_string()))?;
                    break;
                }
                return Err(QChainError::Io(format!(
                    "corrupt flat-log record at offset {offset} in {}",
                    path.display()
                )));
            }
            records.push(payload.to_vec());
            offset += frame_len;
        }
        Ok((Self { file }, records))
    }

    fn append(&mut self, payload: &[u8]) -> Result<(), QChainError> {
        let check = record_check(payload);
        let mut frame = Vec::with_capacity(4 + payload.len() + CHECK_LEN);
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&check);
        self.file.write_all(&frame).map_err(|e| QChainError::Io(e.to_string()))?;
        self.file.sync_data().map_err(|e| QChainError::Io(e.to_string()))?;
        Ok(())
    }
}

fn record_check(payload: &[u8]) -> [u8; CHECK_LEN] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, payload);
    let digest = h.finalize();
    let mut out = [0u8; CHECK_LEN];
    out.copy_from_slice(&digest[..CHECK_LEN]);
    out
}

struct QChainState {
    genesis_tip: Id,
    tip_hash: Id,
    tip_height: u64,
    preference: Id,
    blocks_by_height: BTreeMap<u64, QBlock>,
    blocks_by_id: BTreeMap<Id, QBlock>,
    pending: BTreeMap<Id, QBlock>,
    epochs: BTreeMap<u64, EpochCommitment>,
    latest_epoch: Option<u64>,
    block_log: Option<FlatLog>,
    epoch_log: Option<FlatLog>,
}

/// Native embedded LP-4015 Q-Chain VM (Strict-PQ unconditional default, flat
/// file storage, zero PebbleDB).
pub struct QChainVm {
    state: Mutex<QChainState>,
}

impl QChainVm {
    /// Construct an in-memory Q-Chain VM anchored at `genesis_tip`.
    pub fn new_in_memory(genesis_tip: Id) -> Self {
        Self {
            state: Mutex::new(QChainState {
                genesis_tip,
                tip_hash: genesis_tip,
                tip_height: 0,
                preference: genesis_tip,
                blocks_by_height: BTreeMap::new(),
                blocks_by_id: BTreeMap::new(),
                pending: BTreeMap::new(),
                epochs: BTreeMap::new(),
                latest_epoch: None,
                block_log: None,
                epoch_log: None,
            }),
        }
    }

    /// Open a durable Q-Chain VM backed by flat append-only logs in `dir`
    /// (`qblocks.log` and `epochs.log`, zero PebbleDB).
    pub fn open(dir: &Path, genesis_tip: Id) -> Result<Self, QChainError> {
        let (epoch_log, epoch_records) = FlatLog::open(&dir.join("epochs.log"))?;
        let (block_log, block_records) = FlatLog::open(&dir.join("qblocks.log"))?;

        let mut epochs = BTreeMap::new();
        let mut latest_epoch = None;
        for rec in epoch_records {
            let ec = EpochCommitment::decode_record(&rec)?;
            if let Some(prev) = latest_epoch {
                if ec.epoch != prev + 1 {
                    return Err(QChainError::EpochDiscontinuity {
                        expected: prev + 1,
                        got: ec.epoch,
                    });
                }
            }
            latest_epoch = Some(ec.epoch);
            epochs.insert(ec.epoch, ec);
        }

        let mut blocks_by_height = BTreeMap::new();
        let mut blocks_by_id = BTreeMap::new();
        let mut tip_hash = genesis_tip;
        let mut tip_height = 0u64;
        for rec in block_records {
            let blk = QBlock::unmarshal(&rec)?;
            if blk.parent_qblock_hash != tip_hash {
                return Err(QChainError::ParentMismatch);
            }
            if blk.height != tip_height + 1 {
                return Err(QChainError::HeightDiscontinuity {
                    expected: tip_height + 1,
                    got: blk.height,
                });
            }
            let id = blk.hash();
            tip_hash = id;
            tip_height = blk.height;
            blocks_by_height.insert(blk.height, blk.clone());
            blocks_by_id.insert(id, blk);
        }

        Ok(Self {
            state: Mutex::new(QChainState {
                genesis_tip,
                tip_hash,
                tip_height,
                preference: tip_hash,
                blocks_by_height,
                blocks_by_id,
                pending: BTreeMap::new(),
                epochs,
                latest_epoch,
                block_log: Some(block_log),
                epoch_log: Some(epoch_log),
            }),
        })
    }

    /// Crisp integration hook for `multi.rs` / `run.rs`: mounts this Q-Chain VM
    /// on `Rpc` under alias `"q"`, exposing both `/ext/bc/Q/rpc` and
    /// `/v1/chain/q/rpc`.
    pub fn register_on_rpc(rpc: Rpc, vm: Arc<Self>) -> Rpc {
        rpc.with("q", vm)
    }

    /// Register and durably persist the next Z-Chain [`EpochCommitment`].
    ///
    /// Enforces sequential epoch chaining (`epoch == prev + 1` once initialized)
    /// and validates the pinned ML-DSA-65 group public key against
    /// `group_public_key_hash`.
    pub fn register_epoch_commitment(&self, commitment: EpochCommitment) -> Result<[u8; 48], QChainError> {
        commitment.validate()?;
        let mut st = self.state.lock().unwrap();
        if let Some(prev) = st.latest_epoch {
            if commitment.epoch != prev + 1 {
                return Err(QChainError::EpochDiscontinuity {
                    expected: prev + 1,
                    got: commitment.epoch,
                });
            }
        }
        let root = commitment.commitment_root();
        let rec = commitment.encode_record();
        if let Some(log) = st.epoch_log.as_mut() {
            log.append(&rec)?;
        }
        st.latest_epoch = Some(commitment.epoch);
        st.epochs.insert(commitment.epoch, commitment);
        Ok(root)
    }

    /// Verify and durably accept a Q-Block at `tip_height + 1` extending `tip_hash`.
    pub fn accept_qblock(&self, block: QBlock) -> Result<Id, QChainError> {
        let mut st = self.state.lock().unwrap();
        let epoch_num = st.latest_epoch.ok_or(QChainError::MissingEpochCommitment)?;
        let epoch = st.epochs.get(&epoch_num).ok_or(QChainError::MissingEpochCommitment)?;
        block.validate_strict_pq(Some(st.tip_hash), Some(st.tip_height + 1), epoch)?;

        let wire = block.marshal();
        let id = block.hash();
        if let Some(log) = st.block_log.as_mut() {
            log.append(&wire)?;
        }
        st.tip_hash = id;
        st.tip_height = block.height;
        st.preference = id;
        st.blocks_by_height.insert(block.height, block.clone());
        st.blocks_by_id.insert(id, block);
        st.pending.remove(&id);
        Ok(id)
    }

    /// Verify a Q-Block against the latest accepted Z-Chain epoch commitment
    /// (and optionally against the current tip hash & height) without mutating state.
    pub fn verify_qblock(&self, block: &QBlock, check_parent: bool) -> Result<(), QChainError> {
        let st = self.state.lock().unwrap();
        let epoch_num = st.latest_epoch.ok_or(QChainError::MissingEpochCommitment)?;
        let epoch = st.epochs.get(&epoch_num).ok_or(QChainError::MissingEpochCommitment)?;
        let (parent, height) = if check_parent {
            (Some(st.tip_hash), Some(st.tip_height + 1))
        } else {
            (None, None)
        };
        block.validate_strict_pq(parent, height, epoch)
    }

    /// Current accepted Q-Chain height.
    pub fn height(&self) -> u64 {
        self.state.lock().unwrap().tip_height
    }

    /// Resolve a historical signing anchor from locally accepted Q history only.
    pub(crate) fn receipt_anchor(&self, epoch: u64, height: u64, tip: Id) -> Option<EpochCommitment> {
        let (block, commitment) = {
            let st = self.state.lock().unwrap();
            (st.blocks_by_height.get(&height)?.clone(), st.epochs.get(&epoch)?.clone())
        };
        if block.hash() != tip || block.finality_scheme_id != FINALITY_SCHEME_PULSAR65 {
            return None;
        }
        block.validate_strict_pq(None, Some(height), &commitment).ok()?;
        Some(commitment)
    }

    /// Latest accepted Z-Chain epoch commitment, if any.
    pub fn latest_epoch_commitment(&self) -> Option<EpochCommitment> {
        let st = self.state.lock().unwrap();
        st.latest_epoch.and_then(|e| st.epochs.get(&e).cloned())
    }

    /// Lock-minimized Quasar finality snapshot `(height, tip_hash, epoch, zchain_state_root)`
    /// consumed by embedded sibling native chains (`B`, `M`/`T`, `F`, `Z`, `A`).
    pub fn tip_snapshot(&self) -> (u64, Id, u64, Option<[u8; 48]>) {
        let st = self.state.lock().unwrap();
        let epoch = st.latest_epoch.unwrap_or(0);
        let zstate = st
            .latest_epoch
            .and_then(|e| st.epochs.get(&e))
            .map(|ec| ec.zchain_state_root);
        (st.tip_height, st.tip_hash, epoch, zstate)
    }

    fn genesis_block_json(st: &QChainState) -> Value {
        json!({
            "version": 1,
            "chain": "Q",
            "profileId": PROFILE_STRICT_PQ,
            "height": 0,
            "hash": format!("0x{}", hex_encode(&st.genesis_tip)),
            "qblockHash": format!("0x{}", hex_encode(&st.genesis_tip)),
            "parentHash": format!("0x{}", hex_encode(&[0u8; 32])),
            "parentQBlockHash": format!("0x{}", hex_encode(&[0u8; 32])),
            "epoch": st.latest_epoch.unwrap_or(0),
            "hashSuiteId": HASH_SUITE_SHA3_NIST,
            "identitySchemeId": IDENTITY_SCHEME_MLDSA65,
            "finalitySchemeId": FINALITY_SCHEME_PULSAR65,
            "proofPolicyId": PROOF_POLICY_STARK_FRI_SHA3_PQ,
        })
    }
}

impl Vm for QChainVm {
    fn name(&self) -> &'static str {
        "Q"
    }

    fn version(&self) -> String {
        "qchain/lp-4015-v1".to_string()
    }

    fn build(&self) -> Result<Box<dyn Block>, Error> {
        Err(Error::Empty)
    }

    fn parse(&self, raw: &[u8]) -> Result<Box<dyn Block>, Error> {
        let blk = QBlock::unmarshal(raw)?;
        let handle = QBlockHandle::new(blk.clone());
        self.state.lock().unwrap().pending.insert(handle.id(), blk);
        Ok(Box::new(handle))
    }

    fn get(&self, id: &Id) -> Result<Box<dyn Block>, Error> {
        let st = self.state.lock().unwrap();
        if let Some(b) = st.blocks_by_id.get(id).or_else(|| st.pending.get(id)) {
            return Ok(Box::new(QBlockHandle::new(b.clone())));
        }
        Err(Error::NotFound)
    }

    fn verify(&self, id: &Id) -> Result<(), Error> {
        let blk = {
            let st = self.state.lock().unwrap();
            st.pending
                .get(id)
                .or_else(|| st.blocks_by_id.get(id))
                .cloned()
                .ok_or(Error::NotFound)?
        };
        self.verify_qblock(&blk, true)?;
        Ok(())
    }

    fn accept(&self, id: &Id) -> Result<(), Error> {
        let blk = {
            let st = self.state.lock().unwrap();
            if st.blocks_by_id.contains_key(id) {
                return Ok(());
            }
            st.pending.get(id).cloned().ok_or(Error::NotFound)?
        };
        self.accept_qblock(blk)?;
        Ok(())
    }

    fn reject(&self, id: &Id) -> Result<(), Error> {
        self.state.lock().unwrap().pending.remove(id);
        Ok(())
    }

    fn set_preference(&self, id: &Id) -> Result<(), Error> {
        self.state.lock().unwrap().preference = *id;
        Ok(())
    }

    fn last_accepted(&self) -> Id {
        self.state.lock().unwrap().tip_hash
    }

    fn block_id_at(&self, height: u64) -> Result<Id, Error> {
        let st = self.state.lock().unwrap();
        if height == 0 {
            return Ok(st.genesis_tip);
        }
        st.blocks_by_height
            .get(&height)
            .map(QBlock::hash)
            .ok_or(Error::NotFound)
    }

    fn call(&self, method: &str, params: &Value) -> Result<Value, Error> {
        match method {
            "qvm.getHeight" => {
                let st = self.state.lock().unwrap();
                Ok(json!({
                    "height": st.tip_height,
                    "tipHash": format!("0x{}", hex_encode(&st.tip_hash)),
                    "epoch": st.latest_epoch.unwrap_or(0),
                }))
            }
            "qvm.getBlock" => {
                let st = self.state.lock().unwrap();
                let item = match params {
                    Value::Array(arr) if arr.is_empty() => {
                        return if st.tip_height == 0 {
                            Ok(Self::genesis_block_json(&st))
                        } else {
                            st.blocks_by_height
                                .get(&st.tip_height)
                                .map(QBlock::to_json)
                                .ok_or(Error::NotFound)
                        };
                    }
                    Value::Array(arr) => &arr[0],
                    Value::Object(_) => params,
                    _ => return Err(Error::BadRequest("invalid getBlock params".into())),
                };
                if let Some(h) = item.as_u64() {
                    return if h == 0 {
                        Ok(Self::genesis_block_json(&st))
                    } else {
                        st.blocks_by_height.get(&h).map(QBlock::to_json).ok_or(Error::NotFound)
                    };
                }
                if let Some(s) = item.as_str() {
                    return lookup_qblock_str(&st, s);
                }
                if let Some(obj) = item.as_object() {
                    for k in ["hash", "qblockHash", "blockHash", "blockId", "id"] {
                        if let Some(s) = obj.get(k).and_then(Value::as_str) {
                            return lookup_qblock_str(&st, s);
                        }
                    }
                    if let Some(v) = obj.get("height") {
                        if v.as_str().is_some_and(|s| s.trim().eq_ignore_ascii_case("latest")) {
                            return if st.tip_height == 0 {
                                Ok(Self::genesis_block_json(&st))
                            } else {
                                st.blocks_by_height
                                    .get(&st.tip_height)
                                    .map(QBlock::to_json)
                                    .ok_or(Error::NotFound)
                            };
                        }
                        let h = parse_u64_param(params, "height")?;
                        return if h == 0 {
                            Ok(Self::genesis_block_json(&st))
                        } else {
                            st.blocks_by_height
                                .get(&h)
                                .map(QBlock::to_json)
                                .ok_or(Error::NotFound)
                        };
                    }
                    return if st.tip_height == 0 {
                        Ok(Self::genesis_block_json(&st))
                    } else {
                        st.blocks_by_height
                            .get(&st.tip_height)
                            .map(QBlock::to_json)
                            .ok_or(Error::NotFound)
                    };
                }
                Err(Error::BadRequest("invalid getBlock selector".into()))
            }
            "qvm.getBlockByHeight" => {
                let st = self.state.lock().unwrap();
                let is_latest = match params {
                    Value::Array(arr) if arr.is_empty() => true,
                    Value::Array(arr) => arr[0]
                        .as_str()
                        .is_some_and(|s| s.trim().eq_ignore_ascii_case("latest"))
                        || arr[0]
                            .as_object()
                            .and_then(|o| o.get("height"))
                            .and_then(Value::as_str)
                            .is_some_and(|s| s.trim().eq_ignore_ascii_case("latest")),
                    Value::Object(o) => o
                        .get("height")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.trim().eq_ignore_ascii_case("latest")),
                    _ => false,
                };
                let height = if is_latest {
                    st.tip_height
                } else {
                    parse_u64_param(params, "height")?
                };
                if height == 0 {
                    return Ok(Self::genesis_block_json(&st));
                }
                let blk = st.blocks_by_height.get(&height).ok_or(Error::NotFound)?;
                Ok(blk.to_json())
            }
            "qvm.getStatus" => {
                let st = self.state.lock().unwrap();
                let epoch = st.latest_epoch.unwrap_or(0);
                let ec = st.latest_epoch.and_then(|e| st.epochs.get(&e));
                Ok(json!({
                    "chain": "Q",
                    "vm": self.version(),
                    "healthy": true,
                    "height": st.tip_height,
                    "tipHash": format!("0x{}", hex_encode(&st.tip_hash)),
                    "genesisHash": format!("0x{}", hex_encode(&st.genesis_tip)),
                    "epoch": epoch,
                    "epochCommitmentRoot": ec.map(|e| format!("0x{}", hex_encode(&e.commitment_root()))),
                    "zchainStateRoot": ec.map(|e| format!("0x{}", hex_encode(&e.zchain_state_root))),
                    "blockCount": st.blocks_by_height.len(),
                    "profile": "strict-pq",
                    "hashSuite": "sha3-nist",
                    "identityScheme": "ml-dsa-65",
                    "finalityScheme": "pulsar-65",
                    "proofPolicy": "stark-fri-sha3-pq",
                }))
            }
            "qvm.getLatestAnchors" => {
                let st = self.state.lock().unwrap();
                let epoch_num = st.latest_epoch.ok_or(Error::NotFound)?;
                let epoch = st.epochs.get(&epoch_num).ok_or(Error::NotFound)?;
                let Some(blk) = st.blocks_by_height.get(&st.tip_height) else {
                    return Ok(json!({
                        "height": 0,
                        "qblockHash": format!("0x{}", hex_encode(&st.genesis_tip)),
                        "epoch": epoch.epoch,
                        "zchainStateRoot": format!("0x{}", hex_encode(&epoch.zchain_state_root)),
                        "validatorSetRoot": format!("0x{}", hex_encode(&epoch.validator_set_root)),
                        "committeeRoot": format!("0x{}", hex_encode(&epoch.committee_root)),
                        "dkgTranscriptRoot": format!("0x{}", hex_encode(&epoch.dkg_transcript_root)),
                        "groupPublicKeyHash": format!("0x{}", hex_encode(&epoch.group_public_key_hash)),
                        "epochCommitmentRoot": format!("0x{}", hex_encode(&epoch.commitment_root())),
                    }));
                };
                Ok(json!({
                    "height": blk.height,
                    "qblockHash": format!("0x{}", hex_encode(&blk.hash())),
                    "transcriptHash": format!("0x{}", hex_encode(&blk.transcript_hash())),
                    "stateRoot": format!("0x{}", hex_encode(&blk.state_root)),
                    "zchainStateRoot": format!("0x{}", hex_encode(&blk.zchain_state_root)),
                    "validatorSetRoot": format!("0x{}", hex_encode(&blk.validator_set_root)),
                    "committeeRoot": format!("0x{}", hex_encode(&blk.committee_root)),
                    "dkgTranscriptRoot": format!("0x{}", hex_encode(&blk.dkg_transcript_root)),
                    "groupPublicKeyHash": format!("0x{}", hex_encode(&blk.group_public_key_hash)),
                    "payloadRoot": format!("0x{}", hex_encode(&blk.payload_root)),
                    "daRoot": format!("0x{}", hex_encode(&blk.da_root)),
                    "epoch": epoch.epoch,
                    "epochCommitmentRoot": format!("0x{}", hex_encode(&epoch.commitment_root())),
                }))
            }
            "qvm.getEpochCommitment" => {
                let st = self.state.lock().unwrap();
                let target = match parse_optional_u64_param(params, "epoch")? {
                    Some(e) => e,
                    None => st.latest_epoch.ok_or(Error::NotFound)?,
                };
                let epoch = st.epochs.get(&target).ok_or(Error::NotFound)?;
                Ok(epoch.to_json())
            }
            "qvm.verifyQBlock" => {
                let (wire, check_parent) = parse_qblock_rpc_input(params)?;
                let blk = match QBlock::unmarshal(&wire) {
                    Ok(b) => b,
                    Err(e) => {
                        return Ok(json!({
                            "valid": false,
                            "error": e.to_string(),
                        }));
                    }
                };
                let th = blk.transcript_hash();
                let qhash = blk.hash();
                match self.verify_qblock(&blk, check_parent) {
                    Ok(()) => {
                        let epoch_root = self
                            .latest_epoch_commitment()
                            .map(|e| format!("0x{}", hex_encode(&e.commitment_root())))
                            .unwrap_or_default();
                        Ok(json!({
                            "valid": true,
                            "height": blk.height,
                            "transcriptHash": format!("0x{}", hex_encode(&th)),
                            "qblockHash": format!("0x{}", hex_encode(&qhash)),
                            "epochCommitmentRoot": epoch_root,
                        }))
                    }
                    Err(e) => Ok(json!({
                        "valid": false,
                        "height": blk.height,
                        "transcriptHash": format!("0x{}", hex_encode(&th)),
                        "qblockHash": format!("0x{}", hex_encode(&qhash)),
                        "error": e.to_string(),
                    })),
                }
            }
            "qvm.submitQBlock" => {
                let (wire, _) = parse_qblock_rpc_input(params)?;
                let blk = QBlock::unmarshal(&wire)?;
                let id = self.accept_qblock(blk.clone())?;
                Ok(json!({
                    "accepted": true,
                    "height": blk.height,
                    "qblockHash": format!("0x{}", hex_encode(&id)),
                    "transcriptHash": format!("0x{}", hex_encode(&blk.transcript_hash())),
                }))
            }
            other => Err(Error::NoMethod(other.to_string())),
        }
    }
}

// ============================================================================
// SP 800-185 TupleHash256 + binary cursor + RPC param helpers
// ============================================================================

fn left_encode(x: u64) -> Vec<u8> {
    if x == 0 {
        return vec![0x01, 0x00];
    }
    let be = x.to_be_bytes();
    let lead = be.iter().take(7).take_while(|&&b| b == 0).count();
    let mut out = Vec::with_capacity(9 - lead);
    out.push((8 - lead) as u8);
    out.extend_from_slice(&be[lead..]);
    out
}

fn right_encode(x: u64) -> Vec<u8> {
    if x == 0 {
        return vec![0x00, 0x01];
    }
    let be = x.to_be_bytes();
    let lead = be.iter().take(7).take_while(|&&b| b == 0).count();
    let mut out = Vec::with_capacity(9 - lead);
    out.extend_from_slice(&be[lead..]);
    out.push((8 - lead) as u8);
    out
}

fn encode_string(s: &[u8]) -> Vec<u8> {
    let mut out = left_encode((s.len() as u64) * 8);
    out.extend_from_slice(s);
    out
}

fn tuplehash256_32(parts: &[&[u8]], customization: &[u8]) -> [u8; 32] {
    let mut x = Vec::with_capacity(1024);
    for p in parts {
        x.extend_from_slice(&encode_string(p));
    }
    x.extend_from_slice(&right_encode(32 * 8));

    let mut h = CoreWrapper::from_core(CShake256Core::new_with_function_name(
        b"TupleHash",
        customization,
    ));
    h.update(&x);
    let mut out = [0u8; 32];
    XofReader::read(&mut h.finalize_xof(), &mut out);
    out
}

struct Cursor<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, at: 0 }
    }
    fn remaining(&self) -> usize {
        self.buf.len() - self.at
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], QChainError> {
        if self.remaining() < n {
            return Err(QChainError::Truncated);
        }
        let s = &self.buf[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }
    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], QChainError> {
        let s = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, QChainError> {
        Ok(self.take(1)?[0])
    }
}

fn lookup_qblock_str(st: &QChainState, s: &str) -> Result<Value, Error> {
    let s = s.trim();
    if s.eq_ignore_ascii_case("latest") {
        return if st.tip_height == 0 {
            Ok(QChainVm::genesis_block_json(st))
        } else {
            st.blocks_by_height
                .get(&st.tip_height)
                .map(QBlock::to_json)
                .ok_or(Error::NotFound)
        };
    }
    let hex_body = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"));
    if hex_body.is_some_and(|h| h.len() == 64) || s.len() == 64 {
        let raw = hex_decode(s).map_err(|e| Error::BadRequest(format!("bad block hash: {e}")))?;
        let id: Id = raw
            .try_into()
            .map_err(|_| Error::BadRequest("block hash must be 32 bytes".into()))?;
        if id == st.genesis_tip {
            return Ok(QChainVm::genesis_block_json(st));
        }
        return st.blocks_by_id.get(&id).map(QBlock::to_json).ok_or(Error::NotFound);
    }
    let parsed = if let Some(hex) = hex_body {
        u64::from_str_radix(hex, 16)
    } else {
        s.parse::<u64>()
    }
    .map_err(|_| Error::BadRequest("invalid block height or hash".into()))?;
    if parsed == 0 {
        return Ok(QChainVm::genesis_block_json(st));
    }
    st.blocks_by_height.get(&parsed).map(QBlock::to_json).ok_or(Error::NotFound)
}

fn parse_u64_param(params: &Value, key: &str) -> Result<u64, Error> {
    parse_optional_u64_param(params, key)?
        .ok_or_else(|| Error::BadRequest(format!("missing required parameter {key:?}")))
}

fn parse_optional_u64_param(params: &Value, key: &str) -> Result<Option<u64>, Error> {
    let val = match params {
        Value::Array(arr) if arr.is_empty() => return Ok(None),
        Value::Array(arr) => {
            if let Some(obj) = arr[0].as_object() {
                match obj.get(key) {
                    Some(v) => v,
                    None => return Ok(None),
                }
            } else {
                &arr[0]
            }
        }
        Value::Object(obj) => match obj.get(key) {
            Some(v) => v,
            None => return Ok(None),
        },
        _ => return Err(Error::BadRequest("params must be an array or object".into())),
    };
    if let Some(n) = val.as_u64() {
        return Ok(Some(n));
    }
    if let Some(s) = val.as_str() {
        let parsed = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)
        } else {
            s.parse::<u64>()
        };
        return parsed
            .map(Some)
            .map_err(|_| Error::BadRequest(format!("invalid integer for {key:?}")));
    }
    Err(Error::BadRequest(format!("invalid type for {key:?}")))
}

fn parse_qblock_rpc_input(params: &Value) -> Result<(Vec<u8>, bool), Error> {
    let item = match params {
        Value::Array(arr) if !arr.is_empty() => &arr[0],
        Value::Object(_) => params,
        _ => return Err(Error::BadRequest("expected wire hex string or Q-Block object".into())),
    };
    // Enforce LP-4015 hard exclusion BEFORE decoding or signature verification.
    reject_forbidden_qblock_json(item)?;

    let check_parent = item
        .as_object()
        .and_then(|o| o.get("checkParent").or_else(|| o.get("check_parent")))
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let hex_str = if let Some(s) = item.as_str() {
        s
    } else if let Some(obj) = item.as_object() {
        obj.get("wireHex")
            .or_else(|| obj.get("wire_hex"))
            .or_else(|| obj.get("qblock"))
            .and_then(Value::as_str)
            .ok_or_else(|| Error::BadRequest("missing wireHex field".into()))?
    } else {
        return Err(Error::BadRequest("expected wireHex string or object".into()));
    };

    let bytes = hex_decode(hex_str).map_err(|e| Error::BadRequest(format!("bad wireHex: {e}")))?;
    Ok((bytes, check_parent))
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, &'static str> {
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if s.len() % 2 != 0 {
        return Err("odd hex length");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = nib(b[i])?;
        let lo = nib(b[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nib(c: u8) -> Result<u8, &'static str> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(10 + c - b'a'),
        b'A'..=b'F' => Ok(10 + c - b'A'),
        _ => Err("invalid hex character"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpStream};

    const GOLDEN_VECTORS: &str = include_str!("../tests/vectors/qblock_lp4015_vectors.json");

    fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
        hex_decode(s).expect("hex").try_into().expect("array len")
    }

    fn load_golden_epoch(root: &Value) -> (EpochCommitment, [u8; 32]) {
        let group_pk = hex_decode(root["group_public_key_hex"].as_str().unwrap()).unwrap();
        let ec = &root["epoch_commitment"];
        let commitment = EpochCommitment {
            epoch: ec["epoch"].as_u64().unwrap(),
            zchain_state_root: hex_arr::<48>(ec["zchain_state_root_hex"].as_str().unwrap()),
            validator_set_root: hex_arr::<48>(ec["validator_set_root_hex"].as_str().unwrap()),
            committee_root: hex_arr::<48>(ec["committee_root_hex"].as_str().unwrap()),
            dkg_transcript_root: hex_arr::<48>(ec["dkg_transcript_root_hex"].as_str().unwrap()),
            group_public_key_hash: hex_arr::<48>(ec["group_public_key_hash_hex"].as_str().unwrap()),
            group_public_key: group_pk,
        };
        let genesis_tip = hex_arr::<32>(root["cases"][0]["chain_tip_hash_hex"].as_str().unwrap());
        (commitment, genesis_tip)
    }

    fn rpc_call(addr: SocketAddr, path: &str, body: &str) -> (u16, Value) {
        let mut s = TcpStream::connect(addr).expect("connect");
        write!(
            s,
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .expect("write");
        let mut r = BufReader::new(s);
        let mut status = String::new();
        r.read_line(&mut status).expect("status");
        let code = status.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        let mut rest = String::new();
        r.read_to_string(&mut rest).expect("body");
        let body = rest.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
        (code, serde_json::from_str(body).unwrap_or(Value::Null))
    }

    #[test]
    fn shared_go_rust_cpp_lp4015_golden_vectors_verify() {
        let root: Value = serde_json::from_str(GOLDEN_VECTORS).expect("parse golden JSON");
        assert_eq!(root["standard"].as_str(), Some("LP-4015"));
        assert_eq!(root["customization"].as_str(), Some("QUASAR-Q-BLOCK-V1"));
        assert_eq!(root["protocol_tag"].as_str(), Some("Q-Chain"));

        let (epoch, genesis_tip) = load_golden_epoch(&root);
        assert_eq!(
            group_public_key_hash(&epoch.group_public_key),
            hex_arr::<48>(root["group_public_key_hash_hex"].as_str().unwrap())
        );
        assert_eq!(
            epoch.commitment_root(),
            hex_arr::<48>(root["epoch_commitment"]["commitment_root_hex"].as_str().unwrap())
        );

        let vm = QChainVm::new_in_memory(genesis_tip);
        vm.register_epoch_commitment(epoch.clone()).expect("register epoch");

        for tc in root["cases"].as_array().unwrap() {
            let name = tc["name"].as_str().unwrap();
            let accept = tc["accept"].as_bool().unwrap();
            let expected_err = tc.get("expected_error").and_then(Value::as_str).unwrap_or("");

            if let Some(raw_json) = tc.get("raw_json") {
                let err = reject_forbidden_qblock_json(raw_json).unwrap_err();
                assert!(matches!(err, QChainError::IndividualSignaturesForbidden(_)), "{name}: {err}");
                continue;
            }

            let wire = hex_decode(tc["wire_hex"].as_str().unwrap()).unwrap();
            let blk = match QBlock::unmarshal(&wire) {
                Ok(b) => b,
                Err(e) => {
                    assert!(!accept && expected_err == "trailing_bytes_or_individual_signatures", "{name}: {e}");
                    assert_eq!(e, QChainError::TrailingBytes);
                    continue;
                }
            };

            assert_eq!(blk.marshal(), wire, "{name}: marshal roundtrip");
            assert_eq!(
                blk.transcript_hash(),
                hex_arr::<32>(tc["transcript_hash_hex"].as_str().unwrap()),
                "{name}: transcript hash"
            );
            assert_eq!(
                blk.hash(),
                hex_arr::<32>(tc["qblock_hash_hex"].as_str().unwrap()),
                "{name}: qblock hash"
            );

            let tip = hex_arr::<32>(tc["chain_tip_hash_hex"].as_str().unwrap());
            let res = blk.validate_strict_pq(Some(tip), Some(blk.height), &epoch);
            if accept {
                assert_eq!(res, Ok(()), "{name}: expected accept");
            } else {
                let err = res.expect_err(&format!("{name}: expected reject"));
                match expected_err {
                    "pulsar_signature_invalid" => assert_eq!(err, QChainError::PulsarSignatureInvalid),
                    "epoch_commitment_mismatch" => {
                        assert!(matches!(err, QChainError::EpochCommitmentMismatch(_)))
                    }
                    "forbidden_proof_system" => {
                        assert!(matches!(err, QChainError::ForbiddenProofSystem(_)))
                    }
                    other => panic!("unexpected expected_error {other}: got {err}"),
                }
            }
        }
    }

    #[test]
    fn durable_flat_ledger_persists_chains_and_recovers_torn_tail() {
        let root: Value = serde_json::from_str(GOLDEN_VECTORS).unwrap();
        let (epoch, genesis_tip) = load_golden_epoch(&root);
        let b1 = QBlock::unmarshal(&hex_decode(root["cases"][0]["wire_hex"].as_str().unwrap()).unwrap()).unwrap();
        let b2 = QBlock::unmarshal(&hex_decode(root["cases"][1]["wire_hex"].as_str().unwrap()).unwrap()).unwrap();

        let dir = std::env::temp_dir().join(format!("qchain-lp4015-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        {
            let vm = QChainVm::open(&dir, genesis_tip).expect("open");
            vm.register_epoch_commitment(epoch.clone()).expect("epoch 1");
            // Height-2 before height-1 must fail parent continuity.
            assert_eq!(vm.accept_qblock(b2.clone()), Err(QChainError::ParentMismatch));
            let id1 = vm.accept_qblock(b1.clone()).expect("accept h1");
            let id2 = vm.accept_qblock(b2.clone()).expect("accept h2");
            assert_eq!(id1, b1.hash());
            assert_eq!(id2, b2.hash());
            assert_eq!(vm.height(), 2);
        }

        // Simulate a torn crash write at the tail of qblocks.log.
        {
            let mut f = OpenOptions::new().append(true).open(dir.join("qblocks.log")).unwrap();
            f.write_all(&[0x00, 0x00, 0x01, 0x20, 0xde, 0xad]).unwrap();
        }

        // Reopen recovers both blocks cleanly and truncates the torn tail.
        let reopened = QChainVm::open(&dir, genesis_tip).expect("reopen");
        assert_eq!(reopened.height(), 2);
        assert_eq!(reopened.last_accepted(), b2.hash());
        assert_eq!(reopened.block_id_at(1).unwrap(), b1.hash());
        assert_eq!(reopened.block_id_at(2).unwrap(), b2.hash());
        assert_eq!(reopened.latest_epoch_commitment().unwrap().epoch, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rpc_serves_both_ext_bc_q_and_v1_chain_q_routes() {
        let root: Value = serde_json::from_str(GOLDEN_VECTORS).unwrap();
        let (epoch, genesis_tip) = load_golden_epoch(&root);
        let wire1 = root["cases"][0]["wire_hex"].as_str().unwrap();
        let wire2 = root["cases"][1]["wire_hex"].as_str().unwrap();
        let bad_sig_wire = root["cases"][2]["wire_hex"].as_str().unwrap();

        let vm = Arc::new(QChainVm::new_in_memory(genesis_tip));
        vm.register_epoch_commitment(epoch.clone()).unwrap();
        let b1 = QBlock::unmarshal(&hex_decode(wire1).unwrap()).unwrap();
        vm.accept_qblock(b1).unwrap();

        let serving = QChainVm::register_on_rpc(Rpc::new(96369, "hanzod/qchain-test"), Arc::clone(&vm))
            .listen("127.0.0.1:0".parse().unwrap())
            .expect("listen");

        for path in ["/ext/bc/Q/rpc", "/v1/chain/q/rpc"] {
            let (code, res) = rpc_call(
                serving.addr(),
                path,
                r#"{"jsonrpc":"2.0","id":1,"method":"qvm.getHeight","params":[]}"#,
            );
            assert_eq!(code, 200, "{path}");
            assert_eq!(res["result"]["height"], 1, "{path}");
            assert_eq!(res["result"]["epoch"], 1, "{path}");

            let (code, blk_res) = rpc_call(
                serving.addr(),
                path,
                r#"{"jsonrpc":"2.0","id":2,"method":"qvm.getBlockByHeight","params":[1]}"#,
            );
            assert_eq!(code, 200, "{path}");
            assert_eq!(blk_res["result"]["height"], 1, "{path}");
            assert_eq!(
                blk_res["result"]["transcriptHash"],
                format!("0x{}", root["cases"][0]["transcript_hash_hex"].as_str().unwrap()),
                "{path}"
            );

            let (code, anchors) = rpc_call(
                serving.addr(),
                path,
                r#"{"jsonrpc":"2.0","id":3,"method":"qvm.getLatestAnchors","params":[]}"#,
            );
            assert_eq!(code, 200, "{path}");
            assert_eq!(
                anchors["result"]["epochCommitmentRoot"],
                format!("0x{}", root["epoch_commitment"]["commitment_root_hex"].as_str().unwrap()),
                "{path}"
            );

            let (code, ec_res) = rpc_call(
                serving.addr(),
                path,
                r#"{"jsonrpc":"2.0","id":4,"method":"qvm.getEpochCommitment","params":[1]}"#,
            );
            assert_eq!(code, 200, "{path}");
            assert_eq!(ec_res["result"]["epoch"], 1, "{path}");

            // Valid height-2 Q-Block verifies cleanly over RPC.
            let verify_ok_req = json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "qvm.verifyQBlock",
                "params": [format!("0x{wire2}")]
            });
            let (code, v_ok) = rpc_call(serving.addr(), path, &verify_ok_req.to_string());
            assert_eq!(code, 200, "{path}");
            assert_eq!(v_ok["result"]["valid"], true, "{path}: {v_ok}");

            // Tampered signature is rejected.
            let verify_bad_req = json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "qvm.verifyQBlock",
                "params": [{"wireHex": format!("0x{bad_sig_wire}"), "checkParent": false}]
            });
            let (code, v_bad) = rpc_call(serving.addr(), path, &verify_bad_req.to_string());
            assert_eq!(code, 200, "{path}");
            assert_eq!(v_bad["result"]["valid"], false, "{path}: {v_bad}");

            // Individual validator signatures inside Q-Block JSON MUST be rejected with error!
            let forbidden_req = json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "qvm.verifyQBlock",
                "params": [{"wireHex": format!("0x{wire2}"), "validator_signatures": ["0xdeadbeef"]}]
            });
            let (code, v_forb) = rpc_call(serving.addr(), path, &forbidden_req.to_string());
            assert_eq!(code, 200, "{path}");
            assert!(v_forb["error"]["message"].as_str().unwrap_or("").contains("LP-4015"), "{v_forb}");
        }
    }
}

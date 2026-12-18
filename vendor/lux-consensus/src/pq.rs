// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Versioned Post-Quantum ML-DSA-65 validator votes, QuorumCerts (version 4),
//! and Corona threshold finality certificate framing.
//!
//! Byte-identical to `engine/chain/cert_pq.go` across every wire field, domain
//! tag, FIPS 204 context string, proof-of-possession preimage, and verification
//! clause:
//!
//! - Historical version 3 (`QUORUM_CERT_VERSION = 3`, `LUX/chain/vote/v2\0`) is
//!   preserved for pre-upgrade BLS12-381 finalized certificates.
//! - Post-Quantum version 4 (`QUORUM_CERT_VERSION_PQ = 4`,
//!   `LUX/chain/vote/v3-mldsa65\0`) uses pure FIPS 204 ML-DSA-65 signatures from
//!   independent validator consensus keys (separate from P2P node identity keys).
//! - Corona threshold finality certificates (`QC_CORONA_THRESHOLD = 2`, magic
//!   `"CORS"`) carry compact lattice threshold witnesses under the identical
//!   weighted quorum predicate.
//! - **X-Wing is EXPLICITLY EXCLUDED** from strict PQ suites because X-Wing
//!   incorporates classical X25519.

use std::collections::{BTreeMap, BTreeSet};

use ml_dsa::{
    common::Generate, EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Seed,
    Signature, SigningKey, VerifyingKey,
};

use crate::cert::{
    CertError, NodeId, QuorumCert, StakeSource, Vote, VoteVerifier,
    SIGNATURE_LEN as LEGACY_BLS_SIGNATURE_LEN,
};
use crate::finality::{
    half_stake_floor, signer_floor, two_thirds_stake_floor, Finality, Id, Position, EMPTY,
    MIN_BFT_COMMITTEE, QC_FINALITY, QUORUM_CERT_VERSION,
};
use crate::sha256;
use crate::vote::Slot;
use crate::zap;

/// Wire/struct version for pure Post-Quantum ML-DSA-65 finality certificates.
/// Distinct from historical BLS12-381 `QUORUM_CERT_VERSION = 3`.
pub const QUORUM_CERT_VERSION_PQ: u16 = 4;

/// Certificate role byte for a Corona lattice threshold finality certificate.
pub const QC_CORONA_THRESHOLD: u8 = 2;

/// 26-byte NUL-terminated domain tag for ML-DSA-65 Quasar consensus votes.
pub const PQ_VOTE_TAG: &[u8] = b"LUX/chain/vote/v3-mldsa65\0";

/// FIPS 204 ML-DSA-65 context string for Quasar finality votes.
pub const PQ_VOTE_CONTEXT: &[u8] = b"LUX_QUASAR_VOTE_V3_MLDSA65";

/// FIPS 204 ML-DSA-65 context string for chain-scoped committee PoP binding an
/// independent ML-DSA-65 consensus key to a validator NodeID.
pub const PQ_POP_CONTEXT: &[u8] = b"LUX_QUASAR_COMMITTEE_POP_V3_MLDSA65";

/// 20-byte NUL-terminated domain tag for Corona threshold finality messages.
pub const CORONA_THRESHOLD_TAG: &[u8] = b"LUX/chain/corona/v1\0";

/// Domain context for Corona threshold finality certificates.
pub const CORONA_THRESHOLD_CONTEXT: &[u8] = b"LUX_QUASAR_CORONA_V1";

/// 4-byte canonical wire magic for Corona threshold certificates.
pub const CORONA_CERT_MAGIC: &[u8; 4] = b"CORS";

/// FIPS 204 ML-DSA-65 public key length in bytes.
pub const PQ_PUBLIC_KEY_LEN: usize = 1952;

/// FIPS 204 ML-DSA-65 signature length in bytes.
pub const PQ_SIGNATURE_LEN: usize = 3309;

/// Exact byte length of [`canonical_pq_vote_message`].
pub const PQ_VOTE_MESSAGE_LEN: usize = 26 + 2 + 1 + 32 + 8 + 4 + 32 * 5 + 1; // 234

/// Exact byte length of [`canonical_corona_message`].
pub const CORONA_THRESHOLD_MESSAGE_LEN: usize = 20 + 2 + 1 + 32 + 8 + 4 + 32 * 5 + 1; // 228

/// Exact byte length of a ZAP PQ vote frame payload:
/// `bytes(234) || bytes(20) || bytes(3309)`.
pub const PQ_VOTE_PAYLOAD_LEN: usize = 4 + PQ_VOTE_MESSAGE_LEN + 4 + 20 + 4 + PQ_SIGNATURE_LEN;

/// Fixed header width of an encoded `QuorumCert` ahead of its votes.
const CERT_HEADER_LEN: usize = 2 + 1 + 1 + 32 + 8 + 4 + 32 * 7 + 4 + 4;

/// Fixed width per vote entry ahead of the signature bytes.
const VOTE_FIXED_LEN: usize = 20 + 1 + 4;

/// Consensus cryptographic suite identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PqSuite {
    /// Legacy pre-upgrade BLS12-381 (version 3 historical verification only).
    HistoricalBls12381 = 1,
    /// Pure FIPS 204 ML-DSA-65 (version 4).
    MlDsa65 = 2,
    /// Pure post-quantum Corona lattice threshold signing.
    Corona = 3,
    /// Hybrid X25519 + ML-KEM-768 — EXPLICITLY EXCLUDED from strict PQ.
    XWing = 0x91,
}

impl PqSuite {
    /// Enforce that only pure post-quantum suites (ML-DSA-65 and Corona) are
    /// admitted under strict PQ policy. X-Wing is explicitly excluded because
    /// it incorporates classical X25519.
    pub fn validate_strict_pq(self) -> Result<(), PqCertError> {
        match self {
            Self::MlDsa65 | Self::Corona => Ok(()),
            Self::XWing => Err(PqCertError::XWingExcluded),
            Self::HistoricalBls12381 => Err(PqCertError::ClassicalRejected(0)),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HistoricalBls12381 => "bls12-381-historical",
            Self::MlDsa65 => "ml-dsa-65",
            Self::Corona => "corona-pq",
            Self::XWing => "x-wing-excluded",
        }
    }
}

/// Every fail-closed refusal reason for versioned PQ Quasar votes, sets,
/// certificates, and Corona threshold certificates.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqCertError {
    Version { got: u16, want: u16 },
    Type { got: u8, want: u8 },
    UnknownTier(Finality),
    ChainMismatch,
    ThresholdZero,
    ThresholdNotDerived { declared: u32, derived: i64, n: i64 },
    NoVotes,
    NotStrictlyIncreasing(usize),
    DuplicateVoter(NodeId),
    VoteNotAccept(usize),
    UnknownValidator(usize),
    ClassicalRejected(usize),
    XWingExcluded,
    InvalidSignatureLength { index: usize, got: usize, want: usize },
    SigInvalid(usize),
    BelowThreshold { have: u32, need: u32 },
    UnresolvedSet { n: i64 },
    MinCommittee { n: i64, need: i64 },
    StakeZero,
    StakeBelowMajority { voted: u64, total: u64, need_above: u64 },
    StakeBelowSupermajority { voted: u64, total: u64, need_above: u64 },
    WeightOverflow,
    InvalidPublicKey,
    ZeroWeight,
    DuplicateNode,
    DuplicateKey,
    PopInvalid,
    PositionMismatch,
    NotAccept,
    CoronaSigInvalid,
    HistoricalCert(CertError),
    Wire(&'static str),
}

impl From<CertError> for PqCertError {
    fn from(e: CertError) -> Self {
        Self::HistoricalCert(e)
    }
}

impl core::fmt::Display for PqCertError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Version { got, want } => write!(f, "pq cert version {got} != {want}"),
            Self::Type { got, want } => write!(f, "pq cert type {got} != {want}"),
            Self::UnknownTier(t) => write!(f, "unsupported finality tier {t:?}"),
            Self::ChainMismatch => f.write_str("pq cert chain_id mismatch"),
            Self::ThresholdZero => f.write_str("pq cert threshold is zero"),
            Self::ThresholdNotDerived { declared, derived, n } => {
                write!(f, "pq cert threshold {declared} != derived floor {derived} for n={n}")
            }
            Self::NoVotes => f.write_str("pq cert has no votes"),
            Self::NotStrictlyIncreasing(i) => {
                write!(f, "vote {i}: voter node_ids not strictly increasing")
            }
            Self::DuplicateVoter(n) => write!(f, "duplicate voter {}", hex::encode(n)),
            Self::VoteNotAccept(i) => write!(f, "vote {i}: non-accept vote in finality cert"),
            Self::UnknownValidator(i) => write!(f, "vote {i}: unknown validator"),
            Self::ClassicalRejected(i) => {
                write!(f, "vote {i}: classical BLS12-381 vote/cert rejected under PQ finality")
            }
            Self::XWingExcluded => {
                f.write_str("X-Wing is excluded from strict PQ policy (contains classical X25519)")
            }
            Self::InvalidSignatureLength { index, got, want } => {
                write!(f, "vote {index}: ML-DSA-65 signature length {got} != {want}")
            }
            Self::SigInvalid(i) => write!(f, "vote {i}: invalid ML-DSA-65 signature"),
            Self::BelowThreshold { have, need } => {
                write!(f, "distinct voters {have} < threshold {need}")
            }
            Self::UnresolvedSet { n } => write!(f, "unresolved PQ validator set (n={n})"),
            Self::MinCommittee { n, need } => {
                write!(f, "quasar requires at least {need} validators, got {n}")
            }
            Self::StakeZero => f.write_str("validator set total stake is zero"),
            Self::StakeBelowMajority { voted, total, need_above } => {
                write!(f, "nova voted stake {voted} <= half ({need_above}) of {total}")
            }
            Self::StakeBelowSupermajority { voted, total, need_above } => {
                write!(f, "quasar voted stake {voted} <= two-thirds ({need_above}) of {total}")
            }
            Self::WeightOverflow => f.write_str("validator set weight overflow"),
            Self::InvalidPublicKey => f.write_str("invalid ML-DSA-65 public key"),
            Self::ZeroWeight => f.write_str("zero-weight validator refused"),
            Self::DuplicateNode => f.write_str("duplicate validator node_id"),
            Self::DuplicateKey => f.write_str("duplicate ML-DSA-65 public key"),
            Self::PopInvalid => f.write_str("invalid ML-DSA-65 chain-scoped proof of possession"),
            Self::PositionMismatch => f.write_str("vote is over another position"),
            Self::NotAccept => f.write_str("a reject is not a finality vote"),
            Self::CoronaSigInvalid => f.write_str("corona threshold signature invalid"),
            Self::HistoricalCert(e) => write!(f, "historical BLS cert error: {e}"),
            Self::Wire(why) => write!(f, "malformed PQ frame: {why}"),
        }
    }
}

impl std::error::Error for PqCertError {}

/// Canonical 234-byte ML-DSA-65 Quasar vote message (byte-identical to Go
/// `CanonicalPQVoteMessage` / `CanonicalPQRejectMessage`).
pub fn canonical_pq_vote_message(pos: &Position, accept: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(PQ_VOTE_MESSAGE_LEN);
    buf.extend_from_slice(PQ_VOTE_TAG);
    buf.extend_from_slice(&QUORUM_CERT_VERSION_PQ.to_be_bytes());
    buf.push(QC_FINALITY);
    buf.extend_from_slice(&pos.chain_id);
    buf.extend_from_slice(&pos.height.to_be_bytes());
    buf.extend_from_slice(&pos.round.to_be_bytes());

    let canonical = pos.signed_identity();
    let parent =
        if pos.parent_canonical_id == EMPTY { &pos.parent_id } else { &pos.parent_canonical_id };
    buf.extend_from_slice(&canonical);
    buf.extend_from_slice(parent);
    buf.extend_from_slice(&pos.execution_state_root);
    buf.extend_from_slice(&pos.payload_root);
    buf.extend_from_slice(&pos.validator_set_root);
    buf.push(if accept { 0x01 } else { 0x00 });
    debug_assert_eq!(buf.len(), PQ_VOTE_MESSAGE_LEN);
    buf
}

/// Recover `(Position, accept)` from canonical 234-byte PQ ML-DSA-65 vote bytes.
pub fn read_pq_vote_message(message: &[u8]) -> Result<(Position, bool), PqCertError> {
    if message.len() != PQ_VOTE_MESSAGE_LEN {
        return Err(PqCertError::Wire("wrong PQ vote message length"));
    }
    let tag_len = PQ_VOTE_TAG.len(); // 26
    if &message[..tag_len] != PQ_VOTE_TAG {
        return Err(PqCertError::Wire("wrong PQ vote domain tag"));
    }
    let version = u16::from_be_bytes([message[tag_len], message[tag_len + 1]]);
    if version != QUORUM_CERT_VERSION_PQ {
        return Err(PqCertError::Version { got: version, want: QUORUM_CERT_VERSION_PQ });
    }
    let role = message[tag_len + 2];
    if role != QC_FINALITY {
        return Err(PqCertError::Type { got: role, want: QC_FINALITY });
    }
    let id = |at: usize| -> Id { message[at..at + 32].try_into().expect("32 bytes") };
    let chain_id = id(29);
    let height = u64::from_be_bytes(message[61..69].try_into().expect("8 bytes"));
    let round = u32::from_be_bytes(message[69..73].try_into().expect("4 bytes"));
    let canonical_id = id(73);
    let parent_canonical_id = id(105);
    let execution_state_root = id(137);
    let payload_root = id(169);
    let validator_set_root = id(201);
    let accept = match message[233] {
        0x00 => false,
        0x01 => true,
        _ => return Err(PqCertError::Wire("accept byte is neither 0 nor 1")),
    };
    Ok((
        Position {
            chain_id,
            height,
            round,
            block_id: EMPTY,
            parent_id: EMPTY,
            canonical_id,
            parent_canonical_id,
            execution_state_root,
            payload_root,
            validator_set_root,
        },
        accept,
    ))
}

/// Extract the non-equivocation [`Slot`] directly from canonical PQ vote bytes.
pub fn pq_slot_read(message: &[u8]) -> Result<Slot, PqCertError> {
    read_pq_vote_message(message).map(|(pos, _)| Slot::of(&pos))
}

/// Canonical chain-scoped claim preimage binding an independent ML-DSA-65
/// consensus key to a validator NodeID on `chain`:
/// `chain(32) || node(20) || pq_consensus_pk(1952)`.
pub fn pq_pop_claim(chain: &Id, node: &NodeId, public_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(chain.len() + node.len() + public_key.len());
    out.extend_from_slice(chain);
    out.extend_from_slice(node);
    out.extend_from_slice(public_key);
    out
}

/// Independent FIPS 204 ML-DSA-65 consensus signing key (kept separate from the
/// validator's P2P node identity key).
pub struct PqSigningKey {
    seed: Seed,
    signing: Box<ExpandedSigningKey<MlDsa65>>,
    public_key: Vec<u8>,
}

impl PqSigningKey {
    /// Generate a fresh random ML-DSA-65 consensus signing key.
    pub fn generate() -> Result<Self, String> {
        let sk = SigningKey::<MlDsa65>::try_generate()
            .map_err(|e| format!("no entropy for PQ consensus key: {e}"))?;
        Ok(Self::from_seed(&sk.to_seed()))
    }

    /// Deterministically expand a 32-byte FIPS 204 seed into a consensus key.
    pub fn from_seed(seed: &Seed) -> Self {
        let signing = Box::new(ExpandedSigningKey::<MlDsa65>::from_seed(seed));
        let public_key = signing.verifying_key().encode().to_vec();
        Self { seed: *seed, signing, public_key }
    }

    pub fn from_seed_bytes(seed: &[u8; 32]) -> Self {
        Self::from_seed(&(*seed).into())
    }

    /// The 32-byte FIPS 204 seed stored on disk (mode 0600).
    pub fn seed_bytes(&self) -> &[u8] {
        self.seed.as_ref()
    }

    /// The 1,952-byte FIPS 204 ML-DSA-65 public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Deterministically sign `message` under FIPS 204 `context`.
    pub fn sign_ctx(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, PqCertError> {
        self.signing
            .sign_deterministic(message, context)
            .map(|s| s.encode().to_vec())
            .map_err(|_| PqCertError::Wire("ML-DSA-65 context too long"))
    }

    /// Sign a canonical PQ Quasar vote message under [`PQ_VOTE_CONTEXT`].
    pub fn sign_vote_message(&self, message: &[u8]) -> Result<Vec<u8>, PqCertError> {
        self.sign_ctx(message, PQ_VOTE_CONTEXT)
    }

    /// Sign a chain-scoped ML-DSA-65 proof of possession binding this
    /// independent consensus key to `node` on `chain`.
    pub fn sign_pop(&self, chain: &Id, node: &NodeId) -> Result<Vec<u8>, PqCertError> {
        let claim = pq_pop_claim(chain, node, &self.public_key);
        self.sign_ctx(&claim, PQ_POP_CONTEXT)
    }
}

/// Verify a chain-scoped ML-DSA-65 proof of possession binding an independent
/// consensus public key to `(chain, node)` under [`PQ_POP_CONTEXT`].
pub fn verify_pq_pop(
    chain: &Id,
    node: &NodeId,
    public_key: &[u8],
    proof: &[u8],
) -> Result<(), PqCertError> {
    let encoded_pk: &EncodedVerifyingKey<MlDsa65> =
        public_key.try_into().map_err(|_| PqCertError::InvalidPublicKey)?;
    let encoded_sig: &EncodedSignature<MlDsa65> =
        proof.try_into().map_err(|_| PqCertError::PopInvalid)?;
    let Some(sig) = Signature::<MlDsa65>::decode(encoded_sig) else {
        return Err(PqCertError::PopInvalid);
    };
    let vk = VerifyingKey::<MlDsa65>::decode(encoded_pk);
    let claim = pq_pop_claim(chain, node, public_key);
    if vk.verify_with_context(&claim, PQ_POP_CONTEXT, &sig) {
        Ok(())
    } else {
        Err(PqCertError::PopInvalid)
    }
}

#[derive(Clone)]
struct PqValidator {
    node: NodeId,
    weight: u64,
    public_key: Vec<u8>,
    verifying_key: Box<VerifyingKey<MlDsa65>>,
}

/// Pure Post-Quantum ML-DSA-65 validator set keyed by independent validator
/// consensus keys (separate from P2P node identity keys).
#[derive(Clone, Default)]
pub struct PqValidatorSet {
    members: BTreeMap<NodeId, PqValidator>,
    keys: BTreeSet<Vec<u8>>,
    total_stake: u64,
}

impl core::fmt::Debug for PqValidatorSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqValidatorSet")
            .field("len", &self.members.len())
            .field("total_stake", &self.total_stake)
            .finish()
    }
}

impl PqValidatorSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Admit a validator with an independent ML-DSA-65 consensus public key and
    /// stake weight after verifying its chain-scoped ML-DSA-65 PoP.
    pub fn insert_with_pop(
        &mut self,
        chain: &Id,
        node: NodeId,
        weight: u64,
        public_key: &[u8],
        proof: &[u8],
    ) -> Result<(), PqCertError> {
        verify_pq_pop(chain, &node, public_key, proof)?;
        self.insert_unchecked_pop(node, weight, public_key)
    }

    /// Admit a validator whose ML-DSA-65 consensus key has already been
    /// authenticated out-of-band (e.g. genesis / P-chain snapshot).
    pub fn insert_unchecked_pop(
        &mut self,
        node: NodeId,
        weight: u64,
        public_key: &[u8],
    ) -> Result<(), PqCertError> {
        if weight == 0 {
            return Err(PqCertError::ZeroWeight);
        }
        let encoded: &EncodedVerifyingKey<MlDsa65> =
            public_key.try_into().map_err(|_| PqCertError::InvalidPublicKey)?;
        if self.members.contains_key(&node) {
            return Err(PqCertError::DuplicateNode);
        }
        if self.keys.contains(public_key) {
            return Err(PqCertError::DuplicateKey);
        }
        let new_total = self.total_stake.checked_add(weight).ok_or(PqCertError::WeightOverflow)?;
        let verifying_key = Box::new(VerifyingKey::<MlDsa65>::decode(encoded));
        self.keys.insert(public_key.to_vec());
        self.members.insert(
            node,
            PqValidator { node, weight, public_key: public_key.to_vec(), verifying_key },
        );
        self.total_stake = new_total;
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    pub fn carried(&self) -> u64 {
        self.total_stake
    }

    pub fn total_stake(&self) -> u64 {
        self.total_stake
    }

    pub fn contains(&self, node: &NodeId) -> bool {
        self.members.contains_key(node)
    }

    pub fn weight(&self, node: &NodeId) -> u64 {
        self.members.get(node).map_or(0, |m| m.weight)
    }

    pub fn public_key(&self, node: &NodeId) -> Option<&[u8]> {
        self.members.get(node).map(|m| m.public_key.as_slice())
    }

    /// Verify one ML-DSA-65 vote signature from `node` over `message` under
    /// [`PQ_VOTE_CONTEXT`]. Rejects non-3309-byte signatures immediately.
    pub fn verify_vote(&self, node: &NodeId, message: &[u8], signature: &[u8]) -> bool {
        let Some(member) = self.members.get(node) else {
            return false;
        };
        let Ok(encoded) = <&EncodedSignature<MlDsa65>>::try_from(signature) else {
            return false;
        };
        let Some(sig) = Signature::<MlDsa65>::decode(encoded) else {
            return false;
        };
        member.verifying_key.verify_with_context(message, PQ_VOTE_CONTEXT, &sig)
    }

    /// Canonical SHA-256 commitment over sorted independent ML-DSA-65 consensus
    /// keys (byte-identical to Go `HashPQValidatorSet`):
    /// `node(20) || weight(u64 BE) || len(pk)(u64 BE) || pk(1952)`.
    pub fn root(&self) -> Id {
        if self.members.is_empty() {
            return EMPTY;
        }
        let mut buf = Vec::with_capacity(self.members.len() * (20 + 8 + 8 + PQ_PUBLIC_KEY_LEN));
        for m in self.members.values() {
            buf.extend_from_slice(&m.node);
            buf.extend_from_slice(&m.weight.to_be_bytes());
            buf.extend_from_slice(&(m.public_key.len() as u64).to_be_bytes());
            buf.extend_from_slice(&m.public_key);
        }
        sha256(&buf)
    }
}

impl StakeSource for PqValidatorSet {
    fn weight(&self, node: &NodeId, _epoch_height: u64) -> u64 {
        PqValidatorSet::weight(self, node)
    }
    fn signer_stake(&self, _epoch_height: u64) -> u64 {
        self.total_stake
    }
    fn signer_count(&self, _epoch_height: u64) -> i64 {
        self.members.len() as i64
    }
}

/// One validator's ML-DSA-65 signed Quasar vote over a canonical position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqSignedVote {
    pub position: Position,
    pub accept: bool,
    pub node: NodeId,
    /// 3,309-byte FIPS 204 ML-DSA-65 signature.
    pub signature: Vec<u8>,
}

impl PqSignedVote {
    /// Sign a canonical PQ vote message with this validator's independent
    /// ML-DSA-65 consensus key.
    pub fn sign(
        key: &PqSigningKey,
        node: NodeId,
        position: Position,
        accept: bool,
    ) -> Result<Self, PqCertError> {
        let msg = canonical_pq_vote_message(&position, accept);
        let signature = key.sign_vote_message(&msg)?;
        Ok(Self { position, accept, node, signature })
    }

    pub fn message(&self) -> Vec<u8> {
        canonical_pq_vote_message(&self.position, self.accept)
    }

    pub fn verify(&self, set: &PqValidatorSet) -> bool {
        self.signature.len() == PQ_SIGNATURE_LEN
            && set.verify_vote(&self.node, &self.message(), &self.signature)
    }

    pub fn record(&self) -> PqVote {
        PqVote { node_id: self.node, accept: self.accept, signature: self.signature.clone() }
    }

    /// Encode into the canonical ZAP payload (`bytes(234) || bytes(20) || bytes(3309)`).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = zap::Writer::with_capacity(PQ_VOTE_PAYLOAD_LEN);
        w.bytes(&self.message()).bytes(&self.node).bytes(&self.signature);
        w.take()
    }

    /// Decode from a ZAP frame payload, refusing classical BLS payloads and
    /// malformed widths.
    pub fn decode(payload: &[u8]) -> Result<Self, PqCertError> {
        if payload.len() != PQ_VOTE_PAYLOAD_LEN {
            return Err(PqCertError::Wire("unexpected PQ vote payload length"));
        }
        let mut r = zap::Reader::new(payload);
        let message = r.bytes().ok_or(PqCertError::Wire("missing message"))?;
        let node = r.bytes().ok_or(PqCertError::Wire("missing node"))?;
        let signature = r.bytes().ok_or(PqCertError::Wire("missing signature"))?;
        if r.remaining() != 0 {
            return Err(PqCertError::Wire("trailing bytes"));
        }
        if node.len() != 20 {
            return Err(PqCertError::Wire("node id is not 20 bytes"));
        }
        if signature.len() == LEGACY_BLS_SIGNATURE_LEN {
            return Err(PqCertError::ClassicalRejected(0));
        }
        if signature.len() != PQ_SIGNATURE_LEN {
            return Err(PqCertError::InvalidSignatureLength {
                index: 0,
                got: signature.len(),
                want: PQ_SIGNATURE_LEN,
            });
        }
        let (position, accept) = read_pq_vote_message(message)?;
        Ok(Self {
            position,
            accept,
            node: node.try_into().expect("20 bytes"),
            signature: signature.to_vec(),
        })
    }
}

/// One validator's ML-DSA-65 signature record inside a [`PqQuorumCert`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqVote {
    pub node_id: NodeId,
    pub accept: bool,
    pub signature: Vec<u8>,
}

/// Pure Post-Quantum ML-DSA-65 Quasar Quorum Certificate (version 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqQuorumCert {
    pub version: u16,
    pub qc_type: u8,
    pub tier: Finality,
    pub position: Position,
    pub threshold: u32,
    pub votes: Vec<PqVote>,
}

impl PqQuorumCert {
    /// Canonical 234-byte signed message committed to by every vote.
    pub fn message(&self) -> Vec<u8> {
        canonical_pq_vote_message(&self.position, true)
    }

    /// SHA-256 digest of this certificate's canonical binary wire encoding.
    pub fn cert_hash(&self) -> Id {
        sha256(&self.encode())
    }

    /// Assemble a version-4 [`PqQuorumCert`] with strictly-ordered votes by `NodeId`.
    pub fn assemble(
        tier: Finality,
        position: Position,
        threshold: u32,
        votes: &[PqVote],
    ) -> Result<Self, PqCertError> {
        if tier != Finality::Nova && tier != Finality::Quasar {
            return Err(PqCertError::UnknownTier(tier));
        }
        if threshold == 0 {
            return Err(PqCertError::ThresholdZero);
        }
        if votes.is_empty() {
            return Err(PqCertError::NoVotes);
        }
        let mut sorted = votes.to_vec();
        sorted.sort_by_key(|v| v.node_id);
        for (i, v) in sorted.iter().enumerate() {
            if i > 0 && v.node_id == sorted[i - 1].node_id {
                return Err(PqCertError::DuplicateVoter(v.node_id));
            }
            if !v.accept {
                return Err(PqCertError::VoteNotAccept(i));
            }
            if v.signature.len() == LEGACY_BLS_SIGNATURE_LEN {
                return Err(PqCertError::ClassicalRejected(i));
            }
            if v.signature.len() != PQ_SIGNATURE_LEN {
                return Err(PqCertError::InvalidSignatureLength {
                    index: i,
                    got: v.signature.len(),
                    want: PQ_SIGNATURE_LEN,
                });
            }
        }
        if (sorted.len() as u32) < threshold {
            return Err(PqCertError::BelowThreshold { have: sorted.len() as u32, need: threshold });
        }
        Ok(Self {
            version: QUORUM_CERT_VERSION_PQ,
            qc_type: QC_FINALITY,
            tier,
            position,
            threshold,
            votes: sorted,
        })
    }

    /// Fail-closed verification against `set` (enforcing derived signer floor,
    /// `MIN_BFT_COMMITTEE = 4` for Quasar, strict `> 2/3` stake for Quasar or
    /// `> 1/2` for Nova, and pure ML-DSA-65 signatures).
    pub fn verify(
        &self,
        set: &PqValidatorSet,
        expected_chain: Option<Id>,
    ) -> Result<(), PqCertError> {
        if self.version == QUORUM_CERT_VERSION {
            return Err(PqCertError::ClassicalRejected(0));
        }
        if self.version != QUORUM_CERT_VERSION_PQ {
            return Err(PqCertError::Version {
                got: self.version,
                want: QUORUM_CERT_VERSION_PQ,
            });
        }
        if self.qc_type != QC_FINALITY {
            return Err(PqCertError::Type { got: self.qc_type, want: QC_FINALITY });
        }
        if self.tier != Finality::Nova && self.tier != Finality::Quasar {
            return Err(PqCertError::UnknownTier(self.tier));
        }
        if let Some(chain) = expected_chain {
            if self.position.chain_id != chain {
                return Err(PqCertError::ChainMismatch);
            }
        }
        if self.threshold == 0 {
            return Err(PqCertError::ThresholdZero);
        }
        if self.votes.is_empty() {
            return Err(PqCertError::NoVotes);
        }

        let n = set.len() as i64;
        let total_stake = set.total_stake();
        if n < 1 {
            return Err(PqCertError::UnresolvedSet { n });
        }
        if total_stake == 0 {
            return Err(PqCertError::StakeZero);
        }
        let derived = signer_floor(self.tier, n);
        if derived <= 0 || i64::from(self.threshold) != derived {
            return Err(PqCertError::ThresholdNotDerived {
                declared: self.threshold,
                derived,
                n,
            });
        }

        let msg = self.message();
        let mut voted_stake: u64 = 0;
        let mut prev: Option<NodeId> = None;

        for (i, v) in self.votes.iter().enumerate() {
            if let Some(p) = prev {
                if v.node_id == p {
                    return Err(PqCertError::DuplicateVoter(v.node_id));
                }
                if v.node_id < p {
                    return Err(PqCertError::NotStrictlyIncreasing(i));
                }
            }
            prev = Some(v.node_id);
            if !v.accept {
                return Err(PqCertError::VoteNotAccept(i));
            }
            if v.signature.len() == LEGACY_BLS_SIGNATURE_LEN {
                return Err(PqCertError::ClassicalRejected(i));
            }
            if v.signature.len() != PQ_SIGNATURE_LEN {
                return Err(PqCertError::InvalidSignatureLength {
                    index: i,
                    got: v.signature.len(),
                    want: PQ_SIGNATURE_LEN,
                });
            }
            if !set.contains(&v.node_id) {
                return Err(PqCertError::UnknownValidator(i));
            }
            if !set.verify_vote(&v.node_id, &msg, &v.signature) {
                return Err(PqCertError::SigInvalid(i));
            }
            voted_stake =
                voted_stake.checked_add(set.weight(&v.node_id)).ok_or(PqCertError::WeightOverflow)?;
        }

        let distinct = self.votes.len() as u32;
        if distinct < self.threshold {
            return Err(PqCertError::BelowThreshold { have: distinct, need: self.threshold });
        }

        match self.tier {
            Finality::Nova => {
                let floor = half_stake_floor(total_stake);
                if voted_stake <= floor {
                    return Err(PqCertError::StakeBelowMajority {
                        voted: voted_stake,
                        total: total_stake,
                        need_above: floor,
                    });
                }
            }
            Finality::Quasar => {
                if n < MIN_BFT_COMMITTEE {
                    return Err(PqCertError::MinCommittee { n, need: MIN_BFT_COMMITTEE });
                }
                let floor = two_thirds_stake_floor(total_stake);
                if voted_stake <= floor {
                    return Err(PqCertError::StakeBelowSupermajority {
                        voted: voted_stake,
                        total: total_stake,
                        need_above: floor,
                    });
                }
            }
            other => return Err(PqCertError::UnknownTier(other)),
        }
        Ok(())
    }

    /// Convert to wire [`QuorumCert`] container (`version = 4`, 3,309-byte ML-DSA-65 sigs).
    pub fn to_wire_cert(&self) -> QuorumCert {
        QuorumCert {
            version: self.version,
            qc_type: self.qc_type,
            tier: self.tier,
            position: self.position.clone(),
            threshold: self.threshold,
            votes: self
                .votes
                .iter()
                .map(|v| Vote {
                    node_id: v.node_id,
                    accept: v.accept,
                    signature: v.signature.clone(),
                })
                .collect(),
        }
    }

    /// Convert from a decoded wire [`QuorumCert`], rejecting classical v3 BLS certs.
    pub fn from_wire_cert(cert: &QuorumCert) -> Result<Self, PqCertError> {
        if cert.version == QUORUM_CERT_VERSION {
            return Err(PqCertError::ClassicalRejected(0));
        }
        if cert.version != QUORUM_CERT_VERSION_PQ {
            return Err(PqCertError::Version {
                got: cert.version,
                want: QUORUM_CERT_VERSION_PQ,
            });
        }
        let mut votes = Vec::with_capacity(cert.votes.len());
        for (i, v) in cert.votes.iter().enumerate() {
            if v.signature.len() == LEGACY_BLS_SIGNATURE_LEN {
                return Err(PqCertError::ClassicalRejected(i));
            }
            if v.signature.len() != PQ_SIGNATURE_LEN {
                return Err(PqCertError::InvalidSignatureLength {
                    index: i,
                    got: v.signature.len(),
                    want: PQ_SIGNATURE_LEN,
                });
            }
            votes.push(PqVote {
                node_id: v.node_id,
                accept: v.accept,
                signature: v.signature.clone(),
            });
        }
        Ok(Self {
            version: cert.version,
            qc_type: cert.qc_type,
            tier: cert.tier,
            position: cert.position.clone(),
            threshold: cert.threshold,
            votes,
        })
    }

    /// Canonical binary wire encoding (byte-identical to Go `QuorumCert.MarshalBinary`).
    pub fn encode(&self) -> Vec<u8> {
        let p = &self.position;
        let votes_len: usize = self.votes.iter().map(|v| VOTE_FIXED_LEN + v.signature.len()).sum();
        let mut out = Vec::with_capacity(CERT_HEADER_LEN + votes_len);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(self.qc_type);
        out.push(self.tier as u8);
        out.extend_from_slice(&p.chain_id);
        out.extend_from_slice(&p.height.to_be_bytes());
        out.extend_from_slice(&p.round.to_be_bytes());
        out.extend_from_slice(&p.block_id);
        out.extend_from_slice(&p.parent_id);
        out.extend_from_slice(&p.canonical_id);
        out.extend_from_slice(&p.parent_canonical_id);
        out.extend_from_slice(&p.execution_state_root);
        out.extend_from_slice(&p.payload_root);
        out.extend_from_slice(&p.validator_set_root);
        out.extend_from_slice(&self.threshold.to_be_bytes());
        out.extend_from_slice(&(self.votes.len() as u32).to_be_bytes());
        for v in &self.votes {
            out.extend_from_slice(&v.node_id);
            out.push(u8::from(v.accept));
            out.extend_from_slice(&(v.signature.len() as u32).to_be_bytes());
            out.extend_from_slice(&v.signature);
        }
        out
    }

    /// Decode a version-4 [`PqQuorumCert`] from canonical binary wire bytes.
    pub fn decode(raw: &[u8]) -> Result<Self, PqCertError> {
        let mut r = Cursor(raw);
        let version = u16::from_be_bytes(r.take()?);
        if version == QUORUM_CERT_VERSION {
            return Err(PqCertError::ClassicalRejected(0));
        }
        if version != QUORUM_CERT_VERSION_PQ {
            return Err(PqCertError::Version { got: version, want: QUORUM_CERT_VERSION_PQ });
        }
        let qc_type = r.u8()?;
        let tier = decode_tier(r.u8()?)?;
        let position = decode_position(&mut r)?;
        let threshold = u32::from_be_bytes(r.take()?);
        let count = u32::from_be_bytes(r.take()?) as usize;
        if count.saturating_mul(VOTE_FIXED_LEN) > r.0.len() {
            return Err(PqCertError::Wire("vote_count exceeds remaining buffer"));
        }
        let mut votes = Vec::with_capacity(count);
        for i in 0..count {
            let node_id: NodeId = r.take()?;
            let accept = match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(PqCertError::Wire("accept byte is neither 0 nor 1")),
            };
            let sig_len = u32::from_be_bytes(r.take()?) as usize;
            let sig = r.bytes(sig_len)?.to_vec();
            if sig.len() == LEGACY_BLS_SIGNATURE_LEN {
                return Err(PqCertError::ClassicalRejected(i));
            }
            if sig.len() != PQ_SIGNATURE_LEN {
                return Err(PqCertError::InvalidSignatureLength {
                    index: i,
                    got: sig.len(),
                    want: PQ_SIGNATURE_LEN,
                });
            }
            votes.push(PqVote { node_id, accept, signature: sig });
        }
        if !r.0.is_empty() {
            return Err(PqCertError::Wire("trailing bytes"));
        }
        Ok(Self { version, qc_type, tier, position, threshold, votes })
    }
}

/// Collects verified ML-DSA-65 votes for one canonical position and issues a
/// verified [`PqQuorumCert`] once quorum and stake floors are met.
#[derive(Clone, Debug)]
pub struct PqTally {
    position: Position,
    tier: Finality,
    epoch_height: u64,
    message: Vec<u8>,
    votes: BTreeMap<NodeId, Vec<u8>>,
}

impl PqTally {
    pub fn new(position: Position, tier: Finality, epoch_height: u64) -> Result<Self, PqCertError> {
        if tier != Finality::Nova && tier != Finality::Quasar {
            return Err(PqCertError::UnknownTier(tier));
        }
        let message = canonical_pq_vote_message(&position, true);
        Ok(Self { position, tier, epoch_height, message, votes: BTreeMap::new() })
    }

    pub fn message(&self) -> &[u8] {
        &self.message
    }

    pub fn position(&self) -> &Position {
        &self.position
    }

    pub fn tier(&self) -> Finality {
        self.tier
    }

    pub fn epoch_height(&self) -> u64 {
        self.epoch_height
    }

    pub fn len(&self) -> usize {
        self.votes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.votes.is_empty()
    }

    pub fn add(&mut self, vote: &PqSignedVote, set: &PqValidatorSet) -> Result<bool, PqCertError> {
        if !vote.accept {
            return Err(PqCertError::NotAccept);
        }
        if vote.message() != self.message {
            return Err(PqCertError::PositionMismatch);
        }
        if self.votes.contains_key(&vote.node) {
            return Ok(false);
        }
        if vote.signature.len() == LEGACY_BLS_SIGNATURE_LEN {
            return Err(PqCertError::ClassicalRejected(0));
        }
        if vote.signature.len() != PQ_SIGNATURE_LEN {
            return Err(PqCertError::InvalidSignatureLength {
                index: 0,
                got: vote.signature.len(),
                want: PQ_SIGNATURE_LEN,
            });
        }
        if !set.verify_vote(&vote.node, &self.message, &vote.signature) {
            return Err(PqCertError::SigInvalid(0));
        }
        self.votes.insert(vote.node, vote.signature.clone());
        Ok(true)
    }

    pub fn cert(&self, set: &PqValidatorSet) -> Result<PqQuorumCert, PqCertError> {
        let n = set.len() as i64;
        let derived = signer_floor(self.tier, n);
        let threshold = u32::try_from(derived).map_err(|_| PqCertError::UnresolvedSet { n })?;
        let votes: Vec<PqVote> = self
            .votes
            .iter()
            .map(|(node_id, signature)| PqVote {
                node_id: *node_id,
                accept: true,
                signature: signature.clone(),
            })
            .collect();
        let cert = PqQuorumCert::assemble(self.tier, self.position.clone(), threshold, &votes)?;
        cert.verify(set, Some(self.position.chain_id))?;
        Ok(cert)
    }
}

/// Height-gated activation policy transitioning from historical BLS12-381 (v3)
/// to pure Post-Quantum ML-DSA-65 (v4).
///
/// Default (`held()`) holds production PQ activation until conformance passes;
/// historical BLS12-381 verification remains active for all pre-upgrade blocks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PqActivationPolicy {
    pub activation_height: Option<u64>,
}

impl PqActivationPolicy {
    /// Hold production PQ activation (pre-upgrade historical BLS12-381 only).
    pub const fn held() -> Self {
        Self { activation_height: None }
    }

    /// Pure PQ ML-DSA-65 active from genesis (height 0).
    pub const fn pq_only() -> Self {
        Self { activation_height: Some(0) }
    }

    /// Transition from historical BLS12-381 (`height < H`) to pure ML-DSA-65 (`height >= H`).
    pub const fn upgrade_at(height: u64) -> Self {
        Self { activation_height: Some(height) }
    }

    pub const fn is_pq_active(self, height: u64) -> bool {
        match self.activation_height {
            Some(h) => height >= h,
            None => false,
        }
    }
}

/// Verify a wire [`QuorumCert`] according to `policy`:
/// - Below `activation_height` (or while held): verifies historical BLS12-381 v3.
/// - At or above `activation_height`: requires pure ML-DSA-65 v4 and rejects BLS12-381 v3.
pub fn verify_versioned_weighted(
    cert: &QuorumCert,
    policy: PqActivationPolicy,
    expected_chain: Id,
    historical_verifier: Option<(&dyn VoteVerifier, &dyn StakeSource)>,
    pq_set: Option<&PqValidatorSet>,
    epoch_height: u64,
) -> Result<(), PqCertError> {
    if cert.position.chain_id != expected_chain {
        return Err(PqCertError::ChainMismatch);
    }
    if policy.is_pq_active(cert.position.height) {
        let pq_cert = PqQuorumCert::from_wire_cert(cert)?;
        let set = pq_set.ok_or(PqCertError::UnresolvedSet { n: 0 })?;
        pq_cert.verify(set, Some(expected_chain))
    } else {
        if cert.version != QUORUM_CERT_VERSION {
            return Err(PqCertError::Version { got: cert.version, want: QUORUM_CERT_VERSION });
        }
        let (verifier, stake) = historical_verifier.ok_or(PqCertError::UnresolvedSet { n: 0 })?;
        cert.verify_weighted(verifier, stake, epoch_height).map_err(PqCertError::from)
    }
}

/// Canonical 228-byte domain-separated message for Corona threshold finality
/// certificates (byte-identical to Go `CanonicalCoronaMessage`).
pub fn canonical_corona_message(pos: &Position) -> Vec<u8> {
    let mut buf = Vec::with_capacity(CORONA_THRESHOLD_MESSAGE_LEN);
    buf.extend_from_slice(CORONA_THRESHOLD_TAG);
    buf.extend_from_slice(&QUORUM_CERT_VERSION_PQ.to_be_bytes());
    buf.push(QC_CORONA_THRESHOLD);
    buf.extend_from_slice(&pos.chain_id);
    buf.extend_from_slice(&pos.height.to_be_bytes());
    buf.extend_from_slice(&pos.round.to_be_bytes());

    let canonical = pos.signed_identity();
    let parent =
        if pos.parent_canonical_id == EMPTY { &pos.parent_id } else { &pos.parent_canonical_id };
    buf.extend_from_slice(&canonical);
    buf.extend_from_slice(parent);
    buf.extend_from_slice(&pos.execution_state_root);
    buf.extend_from_slice(&pos.payload_root);
    buf.extend_from_slice(&pos.validator_set_root);
    buf.push(0x01);
    debug_assert_eq!(buf.len(), CORONA_THRESHOLD_MESSAGE_LEN);
    buf
}

/// Verifier seam for a Corona lattice threshold signature over
/// [`canonical_corona_message`].
pub trait CoronaVerifier {
    fn verify_corona(
        &self,
        message: &[u8],
        signers: &[NodeId],
        corona_sig: &[u8],
        epoch_height: u64,
    ) -> bool;
}

/// Canonical wire container for a pure post-quantum Corona lattice threshold
/// finality certificate (byte-identical to Go `CoronaThresholdCert`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoronaThresholdCert {
    pub version: u16,
    pub qc_type: u8,
    pub tier: Finality,
    pub position: Position,
    pub threshold: u32,
    pub signers: Vec<NodeId>,
    pub corona_sig: Vec<u8>,
}

impl CoronaThresholdCert {
    /// Assemble a canonical CoronaThresholdCert with strictly-increasing
    /// distinct signers and a CORS-framed Corona signature.
    pub fn assemble(
        tier: Finality,
        position: Position,
        threshold: u32,
        signers: &[NodeId],
        corona_sig: &[u8],
    ) -> Result<Self, PqCertError> {
        if tier != Finality::Nova && tier != Finality::Quasar {
            return Err(PqCertError::UnknownTier(tier));
        }
        if threshold == 0 {
            return Err(PqCertError::ThresholdZero);
        }
        if signers.is_empty() {
            return Err(PqCertError::NoVotes);
        }
        if corona_sig.len() < CORONA_CERT_MAGIC.len() || &corona_sig[..4] != CORONA_CERT_MAGIC {
            return Err(PqCertError::CoronaSigInvalid);
        }
        let mut sorted = signers.to_vec();
        sorted.sort();
        for i in 1..sorted.len() {
            if sorted[i] == sorted[i - 1] {
                return Err(PqCertError::DuplicateVoter(sorted[i]));
            }
        }
        if (sorted.len() as u32) < threshold {
            return Err(PqCertError::BelowThreshold {
                have: sorted.len() as u32,
                need: threshold,
            });
        }
        Ok(Self {
            version: QUORUM_CERT_VERSION_PQ,
            qc_type: QC_CORONA_THRESHOLD,
            tier,
            position,
            threshold,
            signers: sorted,
            corona_sig: corona_sig.to_vec(),
        })
    }

    /// Verify under the identical weighted quorum predicate and Corona verifier.
    pub fn verify_weighted(
        &self,
        expected_chain: Id,
        verifier: &dyn CoronaVerifier,
        stake: &dyn StakeSource,
        epoch_height: u64,
    ) -> Result<(), PqCertError> {
        if self.position.chain_id != expected_chain {
            return Err(PqCertError::ChainMismatch);
        }
        if self.version != QUORUM_CERT_VERSION_PQ {
            return Err(PqCertError::Version {
                got: self.version,
                want: QUORUM_CERT_VERSION_PQ,
            });
        }
        if self.qc_type != QC_CORONA_THRESHOLD {
            return Err(PqCertError::Type { got: self.qc_type, want: QC_CORONA_THRESHOLD });
        }
        if self.tier != Finality::Nova && self.tier != Finality::Quasar {
            return Err(PqCertError::UnknownTier(self.tier));
        }
        if self.threshold == 0 {
            return Err(PqCertError::ThresholdZero);
        }
        if self.signers.is_empty() {
            return Err(PqCertError::NoVotes);
        }
        if self.corona_sig.len() < CORONA_CERT_MAGIC.len()
            || &self.corona_sig[..4] != CORONA_CERT_MAGIC
        {
            return Err(PqCertError::CoronaSigInvalid);
        }
        for i in 1..self.signers.len() {
            if self.signers[i] == self.signers[i - 1] {
                return Err(PqCertError::DuplicateVoter(self.signers[i]));
            }
            if self.signers[i] < self.signers[i - 1] {
                return Err(PqCertError::NotStrictlyIncreasing(i));
            }
        }
        if (self.signers.len() as u32) < self.threshold {
            return Err(PqCertError::BelowThreshold {
                have: self.signers.len() as u32,
                need: self.threshold,
            });
        }
        let n = stake.signer_count(epoch_height);
        if n < 1 {
            return Err(PqCertError::UnresolvedSet { n });
        }
        let derived = signer_floor(self.tier, n);
        if derived <= 0 || i64::from(self.threshold) != derived {
            return Err(PqCertError::ThresholdNotDerived {
                declared: self.threshold,
                derived,
                n,
            });
        }
        let total_stake = stake.signer_stake(epoch_height);
        if total_stake == 0 {
            return Err(PqCertError::StakeZero);
        }
        let mut voted_stake: u64 = 0;
        for (i, node) in self.signers.iter().enumerate() {
            let w = stake.weight(node, epoch_height);
            if w == 0 {
                return Err(PqCertError::UnknownValidator(i));
            }
            voted_stake = voted_stake.checked_add(w).ok_or(PqCertError::WeightOverflow)?;
        }
        match self.tier {
            Finality::Nova => {
                let floor = half_stake_floor(total_stake);
                if voted_stake <= floor {
                    return Err(PqCertError::StakeBelowMajority {
                        voted: voted_stake,
                        total: total_stake,
                        need_above: floor,
                    });
                }
            }
            Finality::Quasar => {
                if n < MIN_BFT_COMMITTEE {
                    return Err(PqCertError::MinCommittee { n, need: MIN_BFT_COMMITTEE });
                }
                let floor = two_thirds_stake_floor(total_stake);
                if voted_stake <= floor {
                    return Err(PqCertError::StakeBelowSupermajority {
                        voted: voted_stake,
                        total: total_stake,
                        need_above: floor,
                    });
                }
            }
            other => return Err(PqCertError::UnknownTier(other)),
        }
        let msg = canonical_corona_message(&self.position);
        if !verifier.verify_corona(&msg, &self.signers, &self.corona_sig, epoch_height) {
            return Err(PqCertError::CoronaSigInvalid);
        }
        Ok(())
    }

    /// Encode deterministically (byte-identical to Go `CoronaThresholdCert.MarshalBinary`).
    pub fn encode(&self) -> Vec<u8> {
        let p = &self.position;
        let mut out =
            Vec::with_capacity(4 + CERT_HEADER_LEN + self.signers.len() * 20 + 4 + self.corona_sig.len());
        out.extend_from_slice(CORONA_CERT_MAGIC);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(self.qc_type);
        out.push(self.tier as u8);
        out.extend_from_slice(&p.chain_id);
        out.extend_from_slice(&p.height.to_be_bytes());
        out.extend_from_slice(&p.round.to_be_bytes());
        out.extend_from_slice(&p.block_id);
        out.extend_from_slice(&p.parent_id);
        out.extend_from_slice(&p.canonical_id);
        out.extend_from_slice(&p.parent_canonical_id);
        out.extend_from_slice(&p.execution_state_root);
        out.extend_from_slice(&p.payload_root);
        out.extend_from_slice(&p.validator_set_root);
        out.extend_from_slice(&self.threshold.to_be_bytes());
        out.extend_from_slice(&(self.signers.len() as u32).to_be_bytes());
        for s in &self.signers {
            out.extend_from_slice(s);
        }
        out.extend_from_slice(&(self.corona_sig.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.corona_sig);
        out
    }

    /// Decode strictly from canonical CORS-framed wire bytes.
    pub fn decode(raw: &[u8]) -> Result<Self, PqCertError> {
        if raw.len() < 4 || &raw[..4] != CORONA_CERT_MAGIC {
            return Err(PqCertError::Wire("bad corona magic"));
        }
        let mut r = Cursor(&raw[4..]);
        let version = u16::from_be_bytes(r.take()?);
        let qc_type = r.u8()?;
        let tier = decode_tier(r.u8()?)?;
        let position = decode_position(&mut r)?;
        let threshold = u32::from_be_bytes(r.take()?);
        let signer_count = u32::from_be_bytes(r.take()?) as usize;
        if signer_count.saturating_mul(20) > r.0.len() {
            return Err(PqCertError::Wire("signer_count exceeds buffer"));
        }
        let mut signers = Vec::with_capacity(signer_count);
        for _ in 0..signer_count {
            signers.push(r.take()?);
        }
        let sig_len = u32::from_be_bytes(r.take()?) as usize;
        let corona_sig = r.bytes(sig_len)?.to_vec();
        if !r.0.is_empty() {
            return Err(PqCertError::Wire("trailing bytes"));
        }
        Ok(Self { version, qc_type, tier, position, threshold, signers, corona_sig })
    }
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], PqCertError> {
        if self.0.len() < n {
            return Err(PqCertError::Wire("short"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn take<const N: usize>(&mut self) -> Result<[u8; N], PqCertError> {
        Ok(self.bytes(N)?.try_into().expect("N bytes"))
    }

    fn u8(&mut self) -> Result<u8, PqCertError> {
        Ok(self.take::<1>()?[0])
    }
}

fn decode_tier(b: u8) -> Result<Finality, PqCertError> {
    match b {
        0 => Ok(Finality::Photon),
        1 => Ok(Finality::Wave),
        2 => Ok(Finality::Nova),
        3 => Ok(Finality::Quasar),
        4 => Ok(Finality::Horizon),
        _ => Err(PqCertError::Wire("unknown tier")),
    }
}

fn decode_position(r: &mut Cursor<'_>) -> Result<Position, PqCertError> {
    Ok(Position {
        chain_id: r.take()?,
        height: u64::from_be_bytes(r.take()?),
        round: u32::from_be_bytes(r.take()?),
        block_id: r.take()?,
        parent_id: r.take()?,
        canonical_id: r.take()?,
        parent_canonical_id: r.take()?,
        execution_state_root: r.take()?,
        payload_root: r.take()?,
        validator_set_root: r.take()?,
    })
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Full Lux Quasar 4-Voter BFT Consensus & Durable State Persistence.
//!
//! Wires upstream `lux-consensus` (`luxfi/consensus@44e5c476`) directly into `hanzod`:
//! - `MIN_BFT_COMMITTEE = 4`: fails closed if `< 4` validators can sign.
//! - Dual export gates via `QuorumCert::verify_weighted`:
//!   1. Signing stake strictly exceeds `floor(2 * total_signer_stake / 3)`
//!   2. Distinct `ACCEPT` voters `>= floor(2 * n / 3) + 1` (`two_thirds_count(n)`)
//!   3. Derived threshold exact equality (`ThresholdNotDerived`)
//!   4. Canonical ordering / distinctness (`NotStrictlyIncreasing`)
//!   5. BLS12-381 `min_pk` signatures + node-bound Proofs of Possession (`pop::verify`)
//! - **Durable vote persistence BEFORE signing**: every vote statement is written to
//!   ZAPDB and flushed with `PersistMode::SyncAll` (`fsync`) before the BLS secret key
//!   signs it. Conflicting statements for the same `(chain_id, height, round)` slot are
//!   refused as equivocation even across process crashes/restarts.
//! - **Durable commit persistence BEFORE ack**: finalized `QuorumCert`s, committed
//!   height/digest metadata, and monotonic term advances are flushed with
//!   `PersistMode::SyncData` before acknowledging any commit.

use crate::ha::backend::BackendError;
use crate::ha::zap::{encode_wal_record, BinReader, BinWriter, WalRecord};
use blst::min_pk::SecretKey;
use lux_consensus::cert::{
    CertError, NodeId, QuorumCert, Registration, StakeSource, ValidatorSet, Vote,
    DST, PUBLIC_KEY_LEN, SIGNATURE_LEN,
};
use lux_consensus::finality::{
    canonical_vote_message, two_thirds_count, Finality, Id, Position, EMPTY, QC_FINALITY,
    QUORUM_CERT_VERSION, VOTE_MESSAGE_LEN,
};
use lux_consensus::pop;
use lux_consensus::sha256;
use lux_consensus::vote::{SignedVote, Slot, Tally, VoteError};
use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::Path;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use zapdb::{Database, Keyspace, KeyspaceCreateOptions, PersistMode};

/// Minimum Byzantine-fault-tolerant committee size (`f = floor((n - 1) / 3) >= 1`).
/// Matches `lux_consensus::finality::MIN_BFT_COMMITTEE` and Go's `minBFTCommittee`.
pub const MIN_BFT_COMMITTEE: usize = 4;

const BFT_STATE_DIR: &str = "quasar_bft_state";
const KS_VOTES: &str = "bft_votes";
const KS_HEIGHT_LOCKS: &str = "bft_height_locks";
const KS_CERTS: &str = "bft_certs";
const KS_BUNDLES: &str = "bft_bundles";
const KS_META: &str = "bft_meta";

const META_TERM: &[u8] = b"term";
const META_COMMITTED_HEIGHT: &[u8] = b"committed_height";
const META_COMMITTED_ID: &[u8] = b"committed_id";
const META_STATE_ROOT: &[u8] = b"state_root";

/// Computes `floor(2n / 3) + 1` using upstream `lux_consensus::finality::two_thirds_count`.
pub fn bft_quorum_count(n: usize) -> usize {
    two_thirds_count(n as i64).max(1) as usize
}

/// Derives a deterministic 20-byte `NodeId` from a peer identifier string.
pub fn derive_node_id(peer_id: &str) -> NodeId {
    let mut preimage = Vec::with_capacity(21 + peer_id.len());
    preimage.extend_from_slice(b"hanzo-quasar-node-v1:");
    preimage.extend_from_slice(peer_id.as_bytes());
    let h = sha256(&preimage);
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[..20]);
    out
}

/// Derives a deterministic 32-byte `Id` for a Quasar cluster chain label.
pub fn derive_chain_id(label: &str) -> Id {
    let mut preimage = Vec::with_capacity(22 + label.len());
    preimage.extend_from_slice(b"hanzo-quasar-chain-v1:");
    preimage.extend_from_slice(label.as_bytes());
    sha256(&preimage)
}

/// Validator keypair with node-bound Proof of Possession (`lux_consensus::pop`).
#[derive(Clone)]
pub struct ValidatorKeypair {
    pub peer_id: String,
    pub node_id: NodeId,
    pub secret_key: [u8; 32],
    pub public_key: Vec<u8>,
    pub proof: Vec<u8>,
}

impl ValidatorKeypair {
    /// Generates a deterministic BLS12-381 `min_pk` keypair and node-bound PoP from `seed`.
    pub fn from_seed(peer_id: &str, seed: &[u8; 32]) -> Result<Self, BackendError> {
        let sk = SecretKey::key_gen(seed, &[])
            .map_err(|e| BackendError::Internal(format!("bls key_gen failed: {e:?}")))?;
        let node_id = derive_node_id(peer_id);
        let pk = sk.sk_to_pk().compress().to_vec();
        let proof = pop::sign(&sk, &node_id, &pk);
        Ok(Self {
            peer_id: peer_id.to_string(),
            node_id,
            secret_key: sk.to_bytes(),
            public_key: pk,
            proof,
        })
    }

    pub fn registration(&self, weight: u64) -> ValidatorIdentity {
        ValidatorIdentity {
            peer_id: self.peer_id.clone(),
            node_id: self.node_id,
            public_key: self.public_key.clone(),
            proof: self.proof.clone(),
            weight,
        }
    }
}

/// Public validator admission entry for a Quasar BFT committee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorIdentity {
    pub peer_id: String,
    pub node_id: NodeId,
    pub public_key: Vec<u8>,
    pub proof: Vec<u8>,
    pub weight: u64,
}

impl ValidatorIdentity {
    pub fn to_registration(&self) -> Registration {
        Registration {
            node: self.node_id,
            public_key: self.public_key.clone(),
            proof: self.proof.clone(),
            weight: self.weight,
        }
    }
}

/// Full Lux Quasar 4-Voter BFT configuration attached to `QuasarConfig`.
#[derive(Clone)]
pub struct QuasarBftConfig {
    pub chain_id: Id,
    pub epoch_height: u64,
    pub local_node_id: NodeId,
    pub local_secret_key: [u8; 32],
    pub validators: Vec<ValidatorIdentity>,
}

impl fmt::Debug for QuasarBftConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuasarBftConfig")
            .field("chain_id", &hex::encode(self.chain_id))
            .field("epoch_height", &self.epoch_height)
            .field("local_node_id", &hex::encode(self.local_node_id))
            .field("validators", &self.validators.len())
            .finish()
    }
}

impl QuasarBftConfig {
    /// Validates the committee against upstream `lux_consensus` invariants:
    /// - At least `MIN_BFT_COMMITTEE` (4) keyed validators with valid PoPs and non-zero stake
    /// - Local node is an admitted signer and `local_secret_key` matches its registered pubkey
    /// - Returns the validated `ValidatorSet` and deterministic `validator_set_root`.
    pub fn validate(&self) -> Result<(ValidatorSet, Id), BackendError> {
        if self.validators.len() < MIN_BFT_COMMITTEE {
            return Err(BackendError::Internal(format!(
                "quasar-bft: committee size {} is below MIN_BFT_COMMITTEE ({MIN_BFT_COMMITTEE})",
                self.validators.len()
            )));
        }

        let regs: Vec<Registration> = self
            .validators
            .iter()
            .map(ValidatorIdentity::to_registration)
            .collect();
        let set = ValidatorSet::register(regs)
            .map_err(|e| BackendError::Internal(format!("quasar-bft: validator set rejected: {e}")))?;

        let n = set.signer_count(self.epoch_height);
        if n < MIN_BFT_COMMITTEE as i64 {
            return Err(BackendError::Internal(format!(
                "quasar-bft: signer count {n} is below MIN_BFT_COMMITTEE ({MIN_BFT_COMMITTEE})"
            )));
        }

        let expected_pk = set.public_key(&self.local_node_id).ok_or_else(|| {
            BackendError::Internal("quasar-bft: local node_id is not in validator set".into())
        })?;
        let sk = SecretKey::from_bytes(&self.local_secret_key)
            .map_err(|e| BackendError::Internal(format!("quasar-bft: invalid local secret key: {e:?}")))?;
        if sk.sk_to_pk().compress() != expected_pk.compress() {
            return Err(BackendError::Internal(
                "quasar-bft: local secret key does not match registered public key".into(),
            ));
        }

        let set_root = compute_validator_set_root(&self.validators, &set);
        Ok((set, set_root))
    }
}

/// Deterministic commitment over the sorted `(node_id, weight, canonical_pubkey)` committee.
pub fn compute_validator_set_root(validators: &[ValidatorIdentity], set: &ValidatorSet) -> Id {
    let mut sorted = validators.to_vec();
    sorted.sort_by_key(|v| v.node_id);
    let mut buf = Vec::with_capacity(24 + sorted.len() * (20 + 8 + PUBLIC_KEY_LEN));
    buf.extend_from_slice(b"HANZO/quasar/valset/v1\0");
    buf.extend_from_slice(&(sorted.len() as u64).to_be_bytes());
    for v in &sorted {
        buf.extend_from_slice(&v.node_id);
        buf.extend_from_slice(&v.weight.to_be_bytes());
        if let Some(pk) = set.public_key(&v.node_id) {
            buf.extend_from_slice(&pk.compress());
        } else {
            buf.extend_from_slice(&v.public_key);
        }
    }
    sha256(&buf)
}

/// Deterministic payload digest over an ordered batch of `WalRecord`s.
pub fn compute_records_digest(records: &[WalRecord]) -> Id {
    let mut buf = Vec::with_capacity(28 + records.len() * 64);
    buf.extend_from_slice(b"HANZO/quasar/records/v1\0");
    buf.extend_from_slice(&(records.len() as u64).to_be_bytes());
    for rec in records {
        let frame = encode_wal_record(rec);
        buf.push(frame.msg_type);
        buf.extend_from_slice(&(frame.payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(&frame.payload);
    }
    sha256(&buf)
}

/// Deterministic state-root transition commitment.
pub fn compute_state_root(prev_state_root: &Id, payload_root: &Id, height: u64, term: u64) -> Id {
    let mut buf = Vec::with_capacity(24 + 32 + 32 + 8 + 8);
    buf.extend_from_slice(b"HANZO/quasar/state/v1\0");
    buf.extend_from_slice(prev_state_root);
    buf.extend_from_slice(payload_root);
    buf.extend_from_slice(&height.to_be_bytes());
    buf.extend_from_slice(&term.to_be_bytes());
    sha256(&buf)
}

/// Deterministic canonical block commitment bound into `Position`.
pub fn compute_block_id(
    chain_id: &Id,
    height: u64,
    round: u32,
    parent_id: &Id,
    execution_state_root: &Id,
    payload_root: &Id,
    validator_set_root: &Id,
) -> Id {
    let mut buf = Vec::with_capacity(24 + 32 * 5 + 12);
    buf.extend_from_slice(b"HANZO/quasar/block/v1\0");
    buf.extend_from_slice(chain_id);
    buf.extend_from_slice(&height.to_be_bytes());
    buf.extend_from_slice(&round.to_be_bytes());
    buf.extend_from_slice(parent_id);
    buf.extend_from_slice(execution_state_root);
    buf.extend_from_slice(payload_root);
    buf.extend_from_slice(validator_set_root);
    sha256(&buf)
}

#[derive(Debug)]
pub enum BftError {
    NotDurable(io::Error),
    Equivocation { height: u64, round: u32 },
    InvalidPosition(String),
    NonExportTier(Finality),
    ChainMismatch,
    ValidatorSetMismatch,
    CertRejected(CertError),
    ReplayOrStaleHeight { height: u64, committed: u64 },
    ForkDetected { height: u64 },
    BrokenJournal,
    Wire(String),
}

impl fmt::Display for BftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotDurable(e) => write!(f, "quasar-bft: durability fsync failed: {e}"),
            Self::Equivocation { height, round } => write!(
                f,
                "quasar-bft: refused conflicting vote at slot height={height} round={round}"
            ),
            Self::InvalidPosition(m) => write!(f, "quasar-bft: invalid position: {m}"),
            Self::NonExportTier(t) => write!(
                f,
                "quasar-bft: tier {} is not export-grade Quasar finality",
                t.name()
            ),
            Self::ChainMismatch => write!(f, "quasar-bft: certificate chain_id mismatch"),
            Self::ValidatorSetMismatch => {
                write!(f, "quasar-bft: certificate validator_set_root mismatch")
            }
            Self::CertRejected(e) => write!(f, "quasar-bft: certificate rejected: {e}"),
            Self::ReplayOrStaleHeight { height, committed } => write!(
                f,
                "quasar-bft: replayed or stale certificate height {height} <= committed {committed}"
            ),
            Self::ForkDetected { height } => {
                write!(f, "quasar-bft: conflicting certificate at height {height}")
            }
            Self::BrokenJournal => {
                write!(f, "quasar-bft: durable vote journal is halted after I/O failure")
            }
            Self::Wire(m) => write!(f, "quasar-bft: wire decode error: {m}"),
        }
    }
}

impl std::error::Error for BftError {}

impl From<BftError> for BackendError {
    fn from(e: BftError) -> Self {
        BackendError::Internal(e.to_string())
    }
}

fn zapdb_io(err: zapdb::Error) -> io::Error {
    match err {
        zapdb::Error::Locked => io::Error::new(io::ErrorKind::WouldBlock, "zapdb locked"),
        zapdb::Error::Io(e) => e,
        other => io::Error::other(format!("zapdb: {other}")),
    }
}

fn slot_key(slot: &Slot) -> [u8; 44] {
    let mut k = [0u8; 44];
    k[0..32].copy_from_slice(&slot.chain);
    k[32..40].copy_from_slice(&slot.height.to_be_bytes());
    k[40..44].copy_from_slice(&slot.round.to_be_bytes());
    k
}

fn height_lock_key(chain_id: &Id, height: u64) -> [u8; 40] {
    let mut k = [0u8; 40];
    k[0..32].copy_from_slice(chain_id);
    k[32..40].copy_from_slice(&height.to_be_bytes());
    k
}

/// Durable per-height vote lock persisted with `PersistMode::SyncAll` before
/// signing in single-phase BFT. Prevents a voter from signing a conflicting value
/// or block identity at another round of the same height when a prior round's
/// `QuorumCert` was delayed or withheld across crash/restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeightVoteLock {
    pub chain_id: Id,
    pub height: u64,
    pub locked_round: u32,
    pub canonical_id: Id,
    pub parent_canonical_id: Id,
    pub execution_state_root: Id,
    pub payload_root: Id,
    pub validator_set_root: Id,
    pub accept: bool,
}

const HEIGHT_LOCK_LEN: usize = 32 + 8 + 4 + 32 * 5 + 1;

impl HeightVoteLock {
    fn from_position(pos: &Position, accept: bool) -> Self {
        let parent_canonical_id = if pos.parent_canonical_id == EMPTY {
            pos.parent_id
        } else {
            pos.parent_canonical_id
        };
        Self {
            chain_id: pos.chain_id,
            height: pos.height,
            locked_round: pos.round,
            canonical_id: pos.signed_identity(),
            parent_canonical_id,
            execution_state_root: pos.execution_state_root,
            payload_root: pos.payload_root,
            validator_set_root: pos.validator_set_root,
            accept,
        }
    }

    fn from_vote_message(msg: &[u8; VOTE_MESSAGE_LEN]) -> Result<Self, BftError> {
        let slot = Slot::read(msg).map_err(|e| BftError::InvalidPosition(e.to_string()))?;
        let mut canonical_id = [0u8; 32];
        canonical_id.copy_from_slice(&msg[65..97]);
        let mut parent_canonical_id = [0u8; 32];
        parent_canonical_id.copy_from_slice(&msg[97..129]);
        let mut execution_state_root = [0u8; 32];
        execution_state_root.copy_from_slice(&msg[129..161]);
        let mut payload_root = [0u8; 32];
        payload_root.copy_from_slice(&msg[161..193]);
        let mut validator_set_root = [0u8; 32];
        validator_set_root.copy_from_slice(&msg[193..225]);
        let accept = match msg[225] {
            0x01 => true,
            0x00 => false,
            other => {
                return Err(BftError::InvalidPosition(format!(
                    "invalid vote accept byte {other}"
                )))
            }
        };
        Ok(Self {
            chain_id: slot.chain,
            height: slot.height,
            locked_round: slot.round,
            canonical_id,
            parent_canonical_id,
            execution_state_root,
            payload_root,
            validator_set_root,
            accept,
        })
    }

    fn encode(&self) -> [u8; HEIGHT_LOCK_LEN] {
        let mut out = [0u8; HEIGHT_LOCK_LEN];
        out[0..32].copy_from_slice(&self.chain_id);
        out[32..40].copy_from_slice(&self.height.to_be_bytes());
        out[40..44].copy_from_slice(&self.locked_round.to_be_bytes());
        out[44..76].copy_from_slice(&self.canonical_id);
        out[76..108].copy_from_slice(&self.parent_canonical_id);
        out[108..140].copy_from_slice(&self.execution_state_root);
        out[140..172].copy_from_slice(&self.payload_root);
        out[172..204].copy_from_slice(&self.validator_set_root);
        out[204] = if self.accept { 0x01 } else { 0x00 };
        out
    }

    fn decode(raw: &[u8]) -> Result<Self, BftError> {
        if raw.len() != HEIGHT_LOCK_LEN {
            return Err(BftError::InvalidPosition(format!(
                "corrupt height vote lock length {}, expected {HEIGHT_LOCK_LEN}",
                raw.len()
            )));
        }
        let mut chain_id = [0u8; 32];
        chain_id.copy_from_slice(&raw[0..32]);
        let height = u64::from_be_bytes(raw[32..40].try_into().unwrap());
        let locked_round = u32::from_be_bytes(raw[40..44].try_into().unwrap());
        let mut canonical_id = [0u8; 32];
        canonical_id.copy_from_slice(&raw[44..76]);
        let mut parent_canonical_id = [0u8; 32];
        parent_canonical_id.copy_from_slice(&raw[76..108]);
        let mut execution_state_root = [0u8; 32];
        execution_state_root.copy_from_slice(&raw[108..140]);
        let mut payload_root = [0u8; 32];
        payload_root.copy_from_slice(&raw[140..172]);
        let mut validator_set_root = [0u8; 32];
        validator_set_root.copy_from_slice(&raw[172..204]);
        let accept = match raw[204] {
            0x01 => true,
            0x00 => false,
            other => {
                return Err(BftError::InvalidPosition(format!(
                    "corrupt height vote lock accept byte {other}"
                )))
            }
        };
        Ok(Self {
            chain_id,
            height,
            locked_round,
            canonical_id,
            parent_canonical_id,
            execution_state_root,
            payload_root,
            validator_set_root,
            accept,
        })
    }

    fn same_locked_statement(&self, other: &Self) -> bool {
        self.chain_id == other.chain_id
            && self.height == other.height
            && self.locked_round == other.locked_round
            && self.canonical_id == other.canonical_id
            && self.parent_canonical_id == other.parent_canonical_id
            && self.execution_state_root == other.execution_state_root
            && self.payload_root == other.payload_root
            && self.validator_set_root == other.validator_set_root
            && self.accept == other.accept
    }
}

fn read_u64_meta(ks: &Keyspace, key: &[u8]) -> io::Result<u64> {
    match ks.get(key).map_err(zapdb_io)? {
        Some(v) => {
            let arr: [u8; 8] = v
                .as_ref()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bft meta u64 len"))?;
            Ok(u64::from_be_bytes(arr))
        }
        None => Ok(0),
    }
}

fn read_id_meta(ks: &Keyspace, key: &[u8]) -> io::Result<Id> {
    match ks.get(key).map_err(zapdb_io)? {
        Some(v) => {
            let arr: [u8; 32] = v
                .as_ref()
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bft meta id len"))?;
            Ok(arr)
        }
        None => Ok(EMPTY),
    }
}

/// Encodes a `QuorumCert` into canonical fixed-order bytes.
pub fn encode_quorum_cert(cert: &QuorumCert) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(320 + cert.votes.len() * (20 + 1 + 4 + SIGNATURE_LEN));
    w.u8((cert.version >> 8) as u8);
    w.u8((cert.version & 0xff) as u8);
    w.u8(cert.qc_type);
    w.u8(cert.tier as u8);
    w.u32(cert.threshold);
    w.buf.extend_from_slice(&cert.position.chain_id);
    w.u64(cert.position.height);
    w.u32(cert.position.round);
    w.buf.extend_from_slice(&cert.position.block_id);
    w.buf.extend_from_slice(&cert.position.parent_id);
    w.buf.extend_from_slice(&cert.position.canonical_id);
    w.buf.extend_from_slice(&cert.position.parent_canonical_id);
    w.buf.extend_from_slice(&cert.position.execution_state_root);
    w.buf.extend_from_slice(&cert.position.payload_root);
    w.buf.extend_from_slice(&cert.position.validator_set_root);
    w.u32(cert.votes.len() as u32);
    for v in &cert.votes {
        w.buf.extend_from_slice(&v.node_id);
        w.bool(v.accept);
        w.opt_bytes(Some(&v.signature));
    }
    w.buf
}

fn decode_tier(b: u8) -> Result<Finality, BftError> {
    match b {
        0 => Ok(Finality::Photon),
        1 => Ok(Finality::Wave),
        2 => Ok(Finality::Nova),
        3 => Ok(Finality::Quasar),
        4 => Ok(Finality::Horizon),
        other => Err(BftError::Wire(format!("unknown finality tier {other}"))),
    }
}

fn read_id(r: &mut BinReader<'_>) -> io::Result<Id> {
    let mut out = [0u8; 32];
    for byte in &mut out {
        *byte = r.u8()?;
    }
    Ok(out)
}

fn read_node_id(r: &mut BinReader<'_>) -> io::Result<NodeId> {
    let mut out = [0u8; 20];
    for byte in &mut out {
        *byte = r.u8()?;
    }
    Ok(out)
}

/// Decodes a `QuorumCert` from canonical bytes; rejects malformed or truncated payloads.
pub fn decode_quorum_cert(bytes: &[u8]) -> Result<QuorumCert, BftError> {
    let mut r = BinReader::new(bytes);
    let ver_hi = r.u8().map_err(|e| BftError::Wire(e.to_string()))?;
    let ver_lo = r.u8().map_err(|e| BftError::Wire(e.to_string()))?;
    let version = u16::from_be_bytes([ver_hi, ver_lo]);
    let qc_type = r.u8().map_err(|e| BftError::Wire(e.to_string()))?;
    let tier = decode_tier(r.u8().map_err(|e| BftError::Wire(e.to_string()))?)?;
    let threshold = r.u32().map_err(|e| BftError::Wire(e.to_string()))?;

    let chain_id = read_id(&mut r).map_err(|e| BftError::Wire(e.to_string()))?;
    let height = r.u64().map_err(|e| BftError::Wire(e.to_string()))?;
    let round = r.u32().map_err(|e| BftError::Wire(e.to_string()))?;
    let block_id = read_id(&mut r).map_err(|e| BftError::Wire(e.to_string()))?;
    let parent_id = read_id(&mut r).map_err(|e| BftError::Wire(e.to_string()))?;
    let canonical_id = read_id(&mut r).map_err(|e| BftError::Wire(e.to_string()))?;
    let parent_canonical_id = read_id(&mut r).map_err(|e| BftError::Wire(e.to_string()))?;
    let execution_state_root = read_id(&mut r).map_err(|e| BftError::Wire(e.to_string()))?;
    let payload_root = read_id(&mut r).map_err(|e| BftError::Wire(e.to_string()))?;
    let validator_set_root = read_id(&mut r).map_err(|e| BftError::Wire(e.to_string()))?;

    let vote_count = r.u32().map_err(|e| BftError::Wire(e.to_string()))? as usize;
    let mut votes = Vec::with_capacity(vote_count.min(4096));
    for _ in 0..vote_count {
        let node_id = read_node_id(&mut r).map_err(|e| BftError::Wire(e.to_string()))?;
        let accept = r.bool().map_err(|e| BftError::Wire(e.to_string()))?;
        let signature = r
            .opt_bytes()
            .map_err(|e| BftError::Wire(e.to_string()))?
            .ok_or_else(|| BftError::Wire("missing vote signature".into()))?;
        votes.push(Vote {
            node_id,
            accept,
            signature,
        });
    }
    if r.u8().is_ok() {
        return Err(BftError::Wire("trailing bytes after QuorumCert".into()));
    }

    Ok(QuorumCert {
        version,
        qc_type,
        tier,
        position: Position {
            chain_id,
            height,
            round,
            block_id,
            parent_id,
            canonical_id,
            parent_canonical_id,
            execution_state_root,
            payload_root,
            validator_set_root,
        },
        threshold,
        votes,
    })
}

struct BftDbHandles {
    db: Database,
    votes: Keyspace,
    height_locks: Keyspace,
    certs: Keyspace,
    bundles: Keyspace,
    meta: Keyspace,
}

struct BftStateInner {
    storage: Option<BftDbHandles>,
    /// In-memory mirror of durably persisted vote statements per slot.
    said: BTreeMap<Slot, [u8; VOTE_MESSAGE_LEN]>,
    /// Durable per-height vote locks (`(chain_id, height)`) persisted before signing.
    height_locks: BTreeMap<(Id, u64), HeightVoteLock>,
    /// Durably persisted finalized certificates indexed by height.
    committed_certs: BTreeMap<u64, QuorumCert>,
    persisted_term: u64,
    committed_height: u64,
    committed_id: Id,
    state_root: Id,
    broken: bool,
}

/// Full Lux Quasar 4-Voter BFT engine with durable vote journal and cert store.
pub struct QuasarBftEngine {
    cfg: QuasarBftConfig,
    validator_set: ValidatorSet,
    validator_set_root: Id,
    secret_key: SecretKey,
    inner: Mutex<BftStateInner>,
    #[cfg(test)]
    inject_vote_fsync_failure: AtomicBool,
    #[cfg(test)]
    inject_commit_fsync_failure: AtomicBool,
}

impl QuasarBftEngine {
    /// Opens the BFT engine and replays durable votes, certificates, and term state from ZAPDB.
    pub fn open(data_dir: &Path, cfg: QuasarBftConfig) -> Result<Self, BackendError> {
        let (validator_set, validator_set_root) = cfg.validate()?;
        let secret_key = SecretKey::from_bytes(&cfg.local_secret_key)
            .map_err(|e| BackendError::Internal(format!("quasar-bft: secret key: {e:?}")))?;

        let state_dir = data_dir.join(BFT_STATE_DIR);
        std::fs::create_dir_all(&state_dir)
            .map_err(|e| BackendError::Internal(format!("quasar-bft mkdir: {e}")))?;

        let bft_ks_opts = || KeyspaceCreateOptions::default().max_memtable_size(1024 * 1024);
        let db = Database::builder(&state_dir)
            .cache_size(2 * 1024 * 1024)
            .max_write_buffer_size(Some(2 * 1024 * 1024))
            .max_journaling_size(64 * 1024 * 1024)
            .worker_threads(1)
            .max_cached_files(Some(32))
            .open()
            .map_err(zapdb_io)
            .map_err(|e| BackendError::Internal(format!("quasar-bft open zapdb: {e}")))?;
        let votes = db
            .keyspace(KS_VOTES, bft_ks_opts)
            .map_err(zapdb_io)
            .map_err(|e| BackendError::Internal(format!("quasar-bft ks votes: {e}")))?;
        let height_locks_ks = db
            .keyspace(KS_HEIGHT_LOCKS, bft_ks_opts)
            .map_err(zapdb_io)
            .map_err(|e| BackendError::Internal(format!("quasar-bft ks height_locks: {e}")))?;
        let certs = db
            .keyspace(KS_CERTS, bft_ks_opts)
            .map_err(zapdb_io)
            .map_err(|e| BackendError::Internal(format!("quasar-bft ks certs: {e}")))?;
        let bundles = db
            .keyspace(KS_BUNDLES, bft_ks_opts)
            .map_err(zapdb_io)
            .map_err(|e| BackendError::Internal(format!("quasar-bft ks bundles: {e}")))?;
        let meta = db
            .keyspace(KS_META, bft_ks_opts)
            .map_err(zapdb_io)
            .map_err(|e| BackendError::Internal(format!("quasar-bft ks meta: {e}")))?;

        let mut height_locks: BTreeMap<(Id, u64), HeightVoteLock> = BTreeMap::new();
        for item in height_locks_ks.iter() {
            let (k, v) = item.into_inner().map_err(zapdb_io)
                .map_err(|e| BackendError::Internal(format!("quasar-bft replay height_lock: {e}")))?;
            let lock = HeightVoteLock::decode(v.as_ref()).map_err(BackendError::from)?;
            if k.as_ref() != &height_lock_key(&lock.chain_id, lock.height)[..] {
                return Err(BackendError::Internal(
                    "quasar-bft: height vote lock key mismatch in durable store".into(),
                ));
            }
            height_locks.insert((lock.chain_id, lock.height), lock);
        }

        let mut said = BTreeMap::new();
        for item in votes.iter() {
            let val = item.value().map_err(zapdb_io)
                .map_err(|e| BackendError::Internal(format!("quasar-bft replay vote: {e}")))?;
            let msg: [u8; VOTE_MESSAGE_LEN] = val.as_ref().try_into().map_err(|_| {
                BackendError::Internal("quasar-bft: corrupt vote message length in journal".into())
            })?;
            let slot = Slot::read(&msg).map_err(|e| {
                BackendError::Internal(format!("quasar-bft: invalid vote message in journal: {e}"))
            })?;
            if let Some(prev) = said.insert(slot, msg) {
                if prev != msg {
                    return Err(BackendError::Internal(
                        "quasar-bft: conflicting votes persisted for same slot".into(),
                    ));
                }
            }
            let derived_lock = HeightVoteLock::from_vote_message(&msg).map_err(BackendError::from)?;
            if let Some(existing_lock) = height_locks.get(&(derived_lock.chain_id, derived_lock.height)) {
                if !existing_lock.same_locked_statement(&derived_lock) {
                    return Err(BackendError::Internal(
                        "quasar-bft: conflicting cross-round votes persisted for same height".into(),
                    ));
                }
            } else {
                height_locks.insert((derived_lock.chain_id, derived_lock.height), derived_lock);
            }
        }

        let mut committed_certs = BTreeMap::new();
        for item in certs.iter() {
            let (k, v) = item.into_inner().map_err(zapdb_io)
                .map_err(|e| BackendError::Internal(format!("quasar-bft replay cert: {e}")))?;
            let h_arr: [u8; 8] = k.as_ref().try_into().map_err(|_| {
                BackendError::Internal("quasar-bft: invalid cert height key".into())
            })?;
            let height = u64::from_be_bytes(h_arr);
            let cert = decode_quorum_cert(v.as_ref()).map_err(BackendError::from)?;
            if cert.position.height != height {
                return Err(BackendError::Internal(
                    "quasar-bft: cert height mismatch in durable store".into(),
                ));
            }
            cert.verify_weighted(&validator_set, &validator_set, cfg.epoch_height)
                .map_err(|e| BackendError::Internal(format!("quasar-bft replay cert invalid: {e}")))?;
            committed_certs.insert(height, cert);
        }

        const BFT_MEM_CERT_WINDOW: u64 = 1024;
        let persisted_term = read_u64_meta(&meta, META_TERM)
            .map_err(|e| BackendError::Internal(format!("quasar-bft replay term: {e}")))?;
        let committed_height = read_u64_meta(&meta, META_COMMITTED_HEIGHT)
            .map_err(|e| BackendError::Internal(format!("quasar-bft replay height: {e}")))?;
        let committed_id = read_id_meta(&meta, META_COMMITTED_ID)
            .map_err(|e| BackendError::Internal(format!("quasar-bft replay id: {e}")))?;
        let state_root = read_id_meta(&meta, META_STATE_ROOT)
            .map_err(|e| BackendError::Internal(format!("quasar-bft replay state_root: {e}")))?;
        let min_keep_h = committed_height.saturating_sub(BFT_MEM_CERT_WINDOW);
        if min_keep_h > 0 {
            committed_certs = committed_certs.split_off(&min_keep_h);
        }

        Ok(Self {
            cfg,
            validator_set,
            validator_set_root,
            secret_key,
            inner: Mutex::new(BftStateInner {
                storage: Some(BftDbHandles {
                    db,
                    votes,
                    height_locks: height_locks_ks,
                    certs,
                    bundles,
                    meta,
                }),
                said,
                height_locks,
                committed_certs,
                persisted_term,
                committed_height,
                committed_id,
                state_root,
                broken: false,
            }),
            #[cfg(test)]
            inject_vote_fsync_failure: AtomicBool::new(false),
            #[cfg(test)]
            inject_commit_fsync_failure: AtomicBool::new(false),
        })
    }

    pub fn config(&self) -> &QuasarBftConfig {
        &self.cfg
    }

    #[allow(dead_code)]
    pub fn validator_set(&self) -> &ValidatorSet {
        &self.validator_set
    }

    pub fn validator_set_root(&self) -> Id {
        self.validator_set_root
    }

    pub fn quorum_count(&self) -> usize {
        bft_quorum_count(self.validator_set.signer_count(self.cfg.epoch_height) as usize)
    }

    pub fn persisted_term(&self) -> u64 {
        self.inner.lock().unwrap().persisted_term
    }

    pub fn committed_tip(&self) -> (u64, Id, Id) {
        let guard = self.inner.lock().unwrap();
        (guard.committed_height, guard.committed_id, guard.state_root)
    }

    pub fn get_cert(&self, height: u64) -> Option<QuorumCert> {
        let guard = self.inner.lock().unwrap();
        if let Some(c) = guard.committed_certs.get(&height) {
            return Some(c.clone());
        }
        let st = guard.storage.as_ref()?;
        let raw = st.certs.get(height.to_be_bytes()).ok()??;
        decode_quorum_cert(raw.as_ref()).ok()
    }

    pub fn standing_vote_count(&self) -> usize {
        self.inner.lock().unwrap().said.len()
    }

    pub fn height_lock(&self, height: u64) -> Option<HeightVoteLock> {
        self.inner
            .lock()
            .unwrap()
            .height_locks
            .get(&(self.cfg.chain_id, height))
            .cloned()
    }

    /// Returns the next unused round `>= min_round` (and `>= 1`) for `height` on this chain,
    /// ensuring a retry after an uncertified round advances to a fresh consensus round
    /// without violating `(chain_id, height, round)` non-equivocation.
    pub fn next_round_for_height(&self, height: u64, min_round: u32) -> u32 {
        let guard = self.inner.lock().unwrap();
        let max_used = guard
            .said
            .keys()
            .filter(|s| s.chain == self.cfg.chain_id && s.height == height)
            .map(|s| s.round)
            .max();
        match max_used {
            Some(r) => min_round.max(r.saturating_add(1)).max(1),
            None => min_round.max(1),
        }
    }

    /// Builds a `Position` chained onto the current durable tip.
    pub fn build_next_position(
        &self,
        height: u64,
        round: u32,
        term: u64,
        records: &[WalRecord],
    ) -> Position {
        let (_, parent_id, prev_state_root) = self.committed_tip();
        let payload_root = compute_records_digest(records);
        let execution_state_root = compute_state_root(&prev_state_root, &payload_root, height, term);
        let block_id = compute_block_id(
            &self.cfg.chain_id,
            height,
            round,
            &parent_id,
            &execution_state_root,
            &payload_root,
            &self.validator_set_root,
        );
        Position {
            chain_id: self.cfg.chain_id,
            height,
            round,
            block_id,
            parent_id,
            canonical_id: block_id,
            parent_canonical_id: parent_id,
            execution_state_root,
            payload_root,
            validator_set_root: self.validator_set_root,
        }
    }

    /// Durably persists a higher term (`PersistMode::SyncData`) so fenced stale writers
    /// cannot regain authority across restarts.
    pub fn persist_term(&self, new_term: u64) -> Result<(), BftError> {
        let mut guard = self.inner.lock().unwrap();
        if guard.broken {
            return Err(BftError::BrokenJournal);
        }
        if new_term <= guard.persisted_term {
            return Ok(());
        }
        {
            let st = guard.storage.as_ref().ok_or(BftError::BrokenJournal)?;
            let mut batch = st.db.batch();
            batch.insert(&st.meta, META_TERM, new_term.to_be_bytes());
            batch
                .commit()
                .map_err(zapdb_io)
                .map_err(BftError::NotDurable)?;
            st.db
                .persist(PersistMode::SyncData)
                .map_err(zapdb_io)
                .map_err(BftError::NotDurable)?;
        }
        guard.persisted_term = new_term;
        Ok(())
    }

    /// **Durable vote persistence BEFORE signing.**
    ///
    /// Persists the exact 226-byte `canonical_vote_message` to ZAPDB with
    /// `PersistMode::SyncAll` (`fsync`) BEFORE signing with the BLS12-381 secret key.
    /// - Re-voting the exact same statement at the same `(chain, height, round)` is
    ///   idempotent (clone recovery).
    /// - Voting a conflicting statement at the same slot is refused (`BftError::Equivocation`).
    /// - If `PersistMode::SyncAll` fails, marks the journal broken and returns `NotDurable`
    ///   without ever invoking `SecretKey::sign`.
    pub fn reserve_and_sign(&self, pos: &Position, accept: bool) -> Result<SignedVote, BftError> {
        if pos.chain_id != self.cfg.chain_id {
            return Err(BftError::ChainMismatch);
        }
        if pos.validator_set_root != self.validator_set_root {
            return Err(BftError::ValidatorSetMismatch);
        }
        let msg = canonical_vote_message(pos, accept);
        let msg_arr: [u8; VOTE_MESSAGE_LEN] = msg
            .as_slice()
            .try_into()
            .map_err(|_| BftError::InvalidPosition("canonical vote length mismatch".into()))?;
        let slot = Slot::read(&msg).map_err(|e| BftError::InvalidPosition(e.to_string()))?;

        let mut guard = self.inner.lock().unwrap();
        if guard.broken {
            return Err(BftError::BrokenJournal);
        }

        if let Some(existing) = guard.said.get(&slot) {
            if existing == &msg_arr {
                let sig = self.secret_key.sign(&msg, DST, &[]).compress().to_vec();
                return Ok(SignedVote {
                    position: pos.clone(),
                    accept,
                    node: self.cfg.local_node_id,
                    signature: sig,
                });
            }
            return Err(BftError::Equivocation {
                height: pos.height,
                round: pos.round,
            });
        }

        let candidate_lock = HeightVoteLock::from_position(pos, accept);
        if let Some(existing_lock) = guard.height_locks.get(&(pos.chain_id, pos.height)) {
            if !existing_lock.same_locked_statement(&candidate_lock) {
                return Err(BftError::Equivocation {
                    height: pos.height,
                    round: pos.round,
                });
            }
        }

        // Refuse voting for a height that is already finalized on a different block.
        let committed_for_height = guard.committed_certs.get(&pos.height).cloned().or_else(|| {
            if pos.height <= guard.committed_height {
                guard
                    .storage
                    .as_ref()
                    .and_then(|st| st.certs.get(pos.height.to_be_bytes()).ok().flatten())
                    .and_then(|raw| decode_quorum_cert(raw.as_ref()).ok())
            } else {
                None
            }
        });
        if let Some(committed) = committed_for_height {
            if committed.position.signed_identity() != pos.signed_identity() {
                return Err(BftError::Equivocation {
                    height: pos.height,
                    round: pos.round,
                });
            }
        }

        #[cfg(test)]
        if self.inject_vote_fsync_failure.swap(false, Ordering::SeqCst) {
            guard.broken = true;
            return Err(BftError::NotDurable(io::Error::new(
                io::ErrorKind::Other,
                "injected vote PersistMode::SyncAll failure",
            )));
        }

        // Persist slot vote AND per-height vote lock BEFORE signing.
        {
            let st = guard.storage.as_ref().ok_or(BftError::BrokenJournal)?;
            let lock_bytes = candidate_lock.encode();
            let mut batch = st.db.batch();
            batch.insert(&st.votes, slot_key(&slot), &msg_arr[..]);
            batch.insert(
                &st.height_locks,
                height_lock_key(&pos.chain_id, pos.height),
                &lock_bytes[..],
            );
            if let Err(e) = batch.commit().map_err(zapdb_io) {
                guard.broken = true;
                return Err(BftError::NotDurable(e));
            }
            if let Err(e) = st.db.persist(PersistMode::SyncAll).map_err(zapdb_io) {
                guard.broken = true;
                return Err(BftError::NotDurable(e));
            }
        }
        guard.said.insert(slot, msg_arr);
        guard
            .height_locks
            .insert((pos.chain_id, pos.height), candidate_lock);

        // Only sign AFTER durable fsync succeeded.
        let sig = self.secret_key.sign(&msg, DST, &[]).compress().to_vec();
        Ok(SignedVote {
            position: pos.clone(),
            accept,
            node: self.cfg.local_node_id,
            signature: sig,
        })
    }

    /// Opens a fresh `lux_consensus::vote::Tally` for `pos` at `Finality::Quasar`.
    pub fn new_tally(&self, pos: Position) -> Result<Tally, VoteError> {
        Tally::new(pos, Finality::Quasar, self.cfg.epoch_height)
    }

    /// Verifies a `SignedVote` against the live `ValidatorSet` and adds it to `tally`.
    pub fn record_vote(&self, tally: &mut Tally, vote: &SignedVote) -> Result<bool, VoteError> {
        tally.add(vote, &self.validator_set)
    }

    /// Issues a `QuorumCert` from `tally` after passing the full `QuorumCert::verify_weighted`
    /// predicate (`MIN_BFT_COMMITTEE = 4`, `> 2/3` stake, `>= floor(2n/3) + 1` distinct voters).
    pub fn finalize_tally(&self, tally: &Tally) -> Result<QuorumCert, VoteError> {
        tally.cert(&self.validator_set, &self.validator_set)
    }

    /// Verifies a `QuorumCert` against all Lux Quasar BFT gates without mutating durable state.
    pub fn verify_cert(&self, cert: &QuorumCert) -> Result<(), BftError> {
        if cert.tier != Finality::Quasar {
            return Err(BftError::NonExportTier(cert.tier));
        }
        if cert.version != QUORUM_CERT_VERSION {
            return Err(BftError::CertRejected(CertError::Version {
                got: cert.version,
                want: QUORUM_CERT_VERSION,
            }));
        }
        if cert.qc_type != QC_FINALITY {
            return Err(BftError::CertRejected(CertError::Type {
                got: cert.qc_type,
                want: QC_FINALITY,
            }));
        }
        if cert.position.chain_id != self.cfg.chain_id {
            return Err(BftError::ChainMismatch);
        }
        if cert.position.validator_set_root != self.validator_set_root {
            return Err(BftError::ValidatorSetMismatch);
        }
        cert.verify_weighted(&self.validator_set, &self.validator_set, self.cfg.epoch_height)
            .map_err(BftError::CertRejected)
    }

    /// Verifies `cert` via `QuorumCert::verify_weighted`, rejects replays/forks, and
    /// **durably persists the committed certificate and state metadata (`PersistMode::SyncData`)
    /// BEFORE returning**.
    pub fn admit_and_persist_cert(&self, cert: &QuorumCert) -> Result<(), BftError> {
        self.admit_and_persist_cert_with_bundle(cert, None)
    }

    /// Same as [`Self::admit_and_persist_cert`], additionally verifying that `records`
    /// match `cert.position.payload_root` and persisting the encoded records bundle for
    /// BFT-verified follower catch-up.
    pub fn admit_and_persist_cert_with_bundle(
        &self,
        cert: &QuorumCert,
        records_bundle: Option<&[u8]>,
    ) -> Result<(), BftError> {
        self.verify_cert(cert)?;
        let cert_bytes = encode_quorum_cert(cert);
        let h = cert.position.height;
        let id = cert.position.signed_identity();

        let mut guard = self.inner.lock().unwrap();
        if guard.broken {
            return Err(BftError::BrokenJournal);
        }

        let existing_cert = guard.committed_certs.get(&h).cloned().or_else(|| {
            if h <= guard.committed_height {
                guard
                    .storage
                    .as_ref()
                    .and_then(|st| st.certs.get(h.to_be_bytes()).ok().flatten())
                    .and_then(|raw| decode_quorum_cert(raw.as_ref()).ok())
            } else {
                None
            }
        });
        if let Some(existing) = existing_cert {
            if existing.position.signed_identity() != id {
                return Err(BftError::ForkDetected { height: h });
            }
            return Err(BftError::ReplayOrStaleHeight {
                height: h,
                committed: guard.committed_height,
            });
        }
        if h <= guard.committed_height {
            return Err(BftError::ReplayOrStaleHeight {
                height: h,
                committed: guard.committed_height,
            });
        }

        #[cfg(test)]
        if self.inject_commit_fsync_failure.swap(false, Ordering::SeqCst) {
            guard.broken = true;
            return Err(BftError::NotDurable(io::Error::new(
                io::ErrorKind::Other,
                "injected commit PersistMode::SyncData failure",
            )));
        }

        {
            let st = guard.storage.as_ref().ok_or(BftError::BrokenJournal)?;
            let mut batch = st.db.batch();
            batch.insert(&st.certs, h.to_be_bytes(), cert_bytes);
            if let Some(bundle) = records_bundle {
                batch.insert(&st.bundles, h.to_be_bytes(), bundle);
            }
            batch.insert(&st.meta, META_COMMITTED_HEIGHT, h.to_be_bytes());
            batch.insert(&st.meta, META_COMMITTED_ID, id);
            batch.insert(
                &st.meta,
                META_STATE_ROOT,
                cert.position.execution_state_root,
            );
            if let Err(e) = batch.commit().map_err(zapdb_io) {
                guard.broken = true;
                return Err(BftError::NotDurable(e));
            }
            if let Err(e) = st.db.persist(PersistMode::SyncData).map_err(zapdb_io) {
                guard.broken = true;
                return Err(BftError::NotDurable(e));
            }
        }

        guard.committed_certs.insert(h, cert.clone());
        let min_keep = h.saturating_sub(1024);
        if min_keep > 0 && guard.committed_certs.len() > 1024 {
            guard.committed_certs = guard.committed_certs.split_off(&min_keep);
        }
        guard.committed_height = h;
        guard.committed_id = id;
        guard.state_root = cert.position.execution_state_root;
        Ok(())
    }

    /// Reads certified `(cert_bytes, bundle_bytes)` pairs strictly above `from_height`
    /// for BFT-verified follower catch-up. Falls back to disk when `from_height` predates
    /// the in-memory sliding window.
    pub fn certified_bundles_after(&self, from_height: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
        let guard = self.inner.lock().unwrap();
        let Some(ref st) = guard.storage else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let start_h = from_height.saturating_add(1);
        let in_ram_window = guard
            .committed_certs
            .keys()
            .next()
            .copied()
            .map_or(false, |min_h| start_h >= min_h);
        if in_ram_window {
            for (&h, cert) in guard.committed_certs.range(start_h..) {
                if let Ok(Some(bundle)) = st.bundles.get(h.to_be_bytes()) {
                    out.push((encode_quorum_cert(cert), bundle.to_vec()));
                }
            }
        } else {
            let start_key = start_h.to_be_bytes();
            for item in st.certs.range(start_key..) {
                let Ok((k, v)) = item.into_inner() else {
                    continue;
                };
                if let Ok(Some(bundle)) = st.bundles.get(k.as_ref()) {
                    out.push((v.to_vec(), bundle.to_vec()));
                }
            }
        }
        out
    }

    /// Flushes and releases the underlying ZAPDB lock so an immediate reopen succeeds.
    pub fn close(&self) {
        let mut guard = self.inner.lock().unwrap();
        if let Some(st) = guard.storage.take() {
            let _ = st.db.persist(PersistMode::SyncAll);
            drop(st);
        }
    }

    pub async fn close_async(self: &std::sync::Arc<Self>) {
        let this = std::sync::Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || this.close()).await;
    }

    #[cfg(test)]
    pub fn inject_next_vote_persist_failure(&self) {
        self.inject_vote_fsync_failure.store(true, Ordering::SeqCst);
    }

    #[cfg(test)]
    pub fn inject_next_commit_persist_failure(&self) {
        self.inject_commit_fsync_failure.store(true, Ordering::SeqCst);
    }
}

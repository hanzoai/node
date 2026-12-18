// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Canonical versioned ZAP/PQ Validator Wire Codec (`wire_v2`, LP-10602 &
//! HIP-1484 aligned), shared byte-for-byte across Go, Rust, and C++ nodes.
//!
//! All fixed-width integers are big-endian. Post-handshake ZAP frames carry a
//! 5-byte header (`[4-byte BE payload_len][1-byte raw_msg_type][payload]`).
//! When [`FLAG_AEAD_SEALED`] is negotiated in [`MSG_GREETING`] (63), every
//! subsequent frame payload is sealed with RFC 8439 ChaCha20-Poly1305 under
//! directional keys derived via `cSHAKE256("WireV2Key", "LUX_WIRE_V2_I2R" |
//! "LUX_WIRE_V2_R2I")` from the PQ handshake's 32-byte `aead_key` and 32-byte
//! `chain_id`, with nonce `[0,0,0,0] || u64be(seq)` and 33-byte AAD
//! `[raw_msg_type] || chain_id[32]`.

use std::io::{self, Read, Write};

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use lux_consensus::cert::NodeId;
use lux_consensus::zap;

use crate::pq::{
    self, GreetOptions, Identity, Role, CHAIN_ID_LEN, IDENTITY_SIGNATURE_LEN, NODE_ID_LEN,
};

pub const WIRE_VERSION_V1: u16 = 1;
pub const WIRE_VERSION_V2: u16 = 2;

pub const GREETING_MAGIC: [u8; 4] = *b"LWV2";
pub const VOTE_DOMAIN_PREFIX: &[u8; 18] = b"LUX/chain/vote/v2\0";

// Unified ZAP consensus message type IDs (lower 6 bits, zero collision with
// luxfi/api/zap service bands).
pub const MSG_ASK: u8 = 57;
pub const MSG_ANSWER: u8 = MSG_ASK | zap::RESPONSE_FLAG; // 185 (0xB9)
pub const MSG_TX: u8 = 58;
pub const MSG_PROPOSAL: u8 = 59;
pub const MSG_VOTE: u8 = 62;
pub const MSG_GREETING: u8 = 63;

// Canonical frame and payload bounds.
pub const BLOCK_MAX: u32 = 2 * 1024 * 1024;
pub const PROPOSAL_VERSION: u8 = 1;
pub const PROPOSAL_SIG_SIZE: usize = IDENTITY_SIGNATURE_LEN;
pub const PROPOSAL_HEAD: usize = 1 + 8 + 8 + PROPOSAL_SIG_SIZE;
pub const LINK_MAX: u32 = BLOCK_MAX + PROPOSAL_HEAD as u32;
pub const AEAD_TAG_SIZE: u32 = 16;
pub const SEALED_LINK_MAX: u32 = LINK_MAX + AEAD_TAG_SIZE;
pub const TX_MAX: u32 = 128 * 1024;
pub const BATCH_MAX: u32 = 64;
pub const ASK_LEN: usize = 12;
pub const ANSWER_HEAD_LEN: usize = 20;
pub const VOTE_MESSAGE_LEN: usize = 226;
pub const BLS_SIG_LEN: usize = 96;
pub const VOTE_PAYLOAD_LEN: usize = (4 + VOTE_MESSAGE_LEN) + (4 + NODE_ID_LEN) + (4 + BLS_SIG_LEN);
pub const GREETING_LEN: usize = 4 + 2 + 4 + CHAIN_ID_LEN + 4 + NODE_ID_LEN;

// Capability flags carried in MSG_GREETING (u32be).
pub const FLAG_AEAD_SEALED: u32 = 1 << 0;
pub const FLAG_SIGNED_PROPOSAL: u32 = 1 << 1;
pub const FLAG_LP0117_VOTE: u32 = 1 << 2;
pub const KNOWN_FLAGS_MASK: u32 = FLAG_AEAD_SEALED | FLAG_SIGNED_PROPOSAL | FLAG_LP0117_VOTE;

const KEY_DERIVE_FUNC: &[u8] = b"WireV2Key";
const KEY_CUSTOM_I2R: &[u8] = b"LUX_WIRE_V2_I2R";
const KEY_CUSTOM_R2I: &[u8] = b"LUX_WIRE_V2_R2I";
const KEY_REKEY_FUNC: &[u8] = b"WireV2Rekey";
const KEY_REKEY_CUSTOM: &[u8] = b"LUX_WIRE_V2_REKEY";

/// Default number of AEAD-sealed frames per directional key epoch before
/// deterministic cSHAKE256 rekeying resets the per-epoch sequence counter.
pub const REKEY_INTERVAL: u64 = 1u64 << 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Io(String),
    FrameTooLarge { got: usize, max: usize },
    Truncated,
    TrailingBytes,
    BadMagic,
    UnsupportedVersion(u16),
    UnknownFlags(u32),
    InvalidMaxFrame(u32),
    ZeroNodeId,
    ZeroChainId,
    ChainMismatch,
    ReflectedPeer,
    AeadRequired,
    PeerMismatch,
    UnexpectedMsgType { want: u8, got: u8 },
    BadAsk,
    BadAnswer,
    BadTx,
    BadProposal,
    BadVote,
    NonceExhausted,
    CiphertextInvalid,
    DecryptFailed,
    SessionClosed,
    Handshake(String),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e.to_string())
    }
}

impl From<pq::Error> for Error {
    fn from(e: pq::Error) -> Self {
        Error::Handshake(e.to_string())
    }
}

/// Encode a ZAP frame (`[4-byte BE len][1-byte msg_type][payload]`).
pub fn encode_frame(msg_type: u8, payload: &[u8]) -> Result<Vec<u8>, Error> {
    if payload.len() as u64 > zap::MAX_MESSAGE as u64 {
        return Err(Error::FrameTooLarge { got: payload.len(), max: zap::MAX_MESSAGE as usize });
    }
    let mut out = Vec::with_capacity(zap::HEADER_LEN + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.push(msg_type);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode a single ZAP frame from `raw`, enforcing `max_payload` and zero
/// trailing bytes.
pub fn decode_frame(raw: &[u8], max_payload: u32) -> Result<(u8, Vec<u8>), Error> {
    if raw.len() < zap::HEADER_LEN {
        return Err(Error::Truncated);
    }
    let cap = max_payload.min(zap::MAX_MESSAGE) as usize;
    let n = u32::from_be_bytes(raw[0..4].try_into().expect("4 bytes")) as usize;
    if n > cap {
        return Err(Error::FrameTooLarge { got: n, max: cap });
    }
    let expected = zap::HEADER_LEN + n;
    if raw.len() < expected {
        return Err(Error::Truncated);
    }
    if raw.len() > expected {
        return Err(Error::TrailingBytes);
    }
    Ok((raw[4], raw[zap::HEADER_LEN..].to_vec()))
}

/// Read one ZAP frame from `r`, rejecting announced sizes above `max_payload`
/// before allocating.
pub fn read_frame<R: Read>(r: &mut R, max_payload: u32) -> Result<(u8, Vec<u8>), Error> {
    let cap = max_payload.min(zap::MAX_MESSAGE);
    let mut hdr = [0u8; zap::HEADER_LEN];
    r.read_exact(&mut hdr)?;
    let n = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if n > cap {
        return Err(Error::FrameTooLarge { got: n as usize, max: cap as usize });
    }
    let mut payload = vec![0u8; n as usize];
    r.read_exact(&mut payload)?;
    Ok((hdr[4], payload))
}

/// Write one ZAP frame to `w`.
pub fn write_frame<W: Write>(w: &mut W, msg_type: u8, payload: &[u8]) -> Result<(), Error> {
    let frame = encode_frame(msg_type, payload)?;
    w.write_all(&frame)?;
    w.flush()?;
    Ok(())
}

/// 66-byte `MSG_GREETING` (63) payload for wire_v2 capability negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Greeting {
    pub wire_version: u16,
    pub flags: u32,
    pub chain_id: [u8; CHAIN_ID_LEN],
    pub max_frame: u32,
    pub node_id: NodeId,
}

/// Mutually agreed wire_v2 link parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Negotiated {
    pub wire_version: u16,
    pub flags: u32,
    pub chain_id: [u8; CHAIN_ID_LEN],
    pub max_frame: u32,
    pub peer_node_id: NodeId,
}

impl Negotiated {
    pub fn aead_enabled(&self) -> bool {
        self.flags & FLAG_AEAD_SEALED != 0
    }
}

impl Greeting {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.wire_version < WIRE_VERSION_V2 {
            return Err(Error::UnsupportedVersion(self.wire_version));
        }
        if self.flags & !KNOWN_FLAGS_MASK != 0 {
            return Err(Error::UnknownFlags(self.flags));
        }
        if self.max_frame < VOTE_PAYLOAD_LEN as u32 || self.max_frame > LINK_MAX {
            return Err(Error::InvalidMaxFrame(self.max_frame));
        }
        if self.node_id == [0u8; NODE_ID_LEN] {
            return Err(Error::ZeroNodeId);
        }
        let mut out = Vec::with_capacity(GREETING_LEN);
        out.extend_from_slice(&GREETING_MAGIC);
        out.extend_from_slice(&self.wire_version.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.chain_id);
        out.extend_from_slice(&self.max_frame.to_be_bytes());
        out.extend_from_slice(&self.node_id);
        Ok(out)
    }

    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() < GREETING_LEN {
            return Err(Error::Truncated);
        }
        if b.len() > GREETING_LEN {
            return Err(Error::TrailingBytes);
        }
        if b[0..4] != GREETING_MAGIC {
            return Err(Error::BadMagic);
        }
        let wire_version = u16::from_be_bytes([b[4], b[5]]);
        if wire_version < WIRE_VERSION_V2 {
            return Err(Error::UnsupportedVersion(wire_version));
        }
        let flags = u32::from_be_bytes([b[6], b[7], b[8], b[9]]);
        if flags & !KNOWN_FLAGS_MASK != 0 {
            return Err(Error::UnknownFlags(flags));
        }
        let mut chain_id = [0u8; CHAIN_ID_LEN];
        chain_id.copy_from_slice(&b[10..42]);
        let max_frame = u32::from_be_bytes([b[42], b[43], b[44], b[45]]);
        if max_frame < VOTE_PAYLOAD_LEN as u32 || max_frame > LINK_MAX {
            return Err(Error::InvalidMaxFrame(max_frame));
        }
        let mut node_id = [0u8; NODE_ID_LEN];
        node_id.copy_from_slice(&b[46..66]);
        if node_id == [0u8; NODE_ID_LEN] {
            return Err(Error::ZeroNodeId);
        }
        Ok(Self { wire_version, flags, chain_id, max_frame, node_id })
    }
}

pub fn negotiate(
    local: &Greeting,
    remote: &Greeting,
    require_aead: bool,
) -> Result<Negotiated, Error> {
    if local.chain_id != remote.chain_id {
        return Err(Error::ChainMismatch);
    }
    if remote.node_id == [0u8; NODE_ID_LEN] {
        return Err(Error::ZeroNodeId);
    }
    if local.node_id == remote.node_id {
        return Err(Error::ReflectedPeer);
    }
    let wire_version = local.wire_version.min(remote.wire_version);
    if wire_version < WIRE_VERSION_V2 {
        return Err(Error::UnsupportedVersion(wire_version));
    }
    let flags = local.flags & remote.flags;
    if require_aead && (flags & FLAG_AEAD_SEALED == 0) {
        return Err(Error::AeadRequired);
    }
    let max_frame = local.max_frame.min(remote.max_frame);
    if max_frame < VOTE_PAYLOAD_LEN as u32 || max_frame > LINK_MAX {
        return Err(Error::InvalidMaxFrame(max_frame));
    }
    Ok(Negotiated {
        wire_version,
        flags,
        chain_id: local.chain_id,
        max_frame,
        peer_node_id: remote.node_id,
    })
}

/// 12-byte big-endian `MSG_ASK` (57) payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ask {
    pub from: u64,
    pub count: u32,
}

impl Ask {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.from == u64::MAX || self.count == 0 || self.count > BATCH_MAX {
            return Err(Error::BadAsk);
        }
        let mut out = Vec::with_capacity(ASK_LEN);
        out.extend_from_slice(&self.from.to_be_bytes());
        out.extend_from_slice(&self.count.to_be_bytes());
        Ok(out)
    }

    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() != ASK_LEN {
            return Err(Error::BadAsk);
        }
        let from = u64::from_be_bytes(b[0..8].try_into().expect("8 bytes"));
        let count = u32::from_be_bytes(b[8..12].try_into().expect("4 bytes"));
        if from == u64::MAX || count == 0 || count > BATCH_MAX {
            return Err(Error::BadAsk);
        }
        Ok(Self { from, count })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub block: Vec<u8>,
    pub cert: Vec<u8>,
}

/// Canonical big-endian `MSG_ANSWER` (57 | 0x80) payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub from: u64,
    pub tip: u64,
    pub records: Vec<Record>,
}

impl Answer {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.records.len() > BATCH_MAX as usize {
            return Err(Error::BadAnswer);
        }
        let mut total = ANSWER_HEAD_LEN;
        for r in &self.records {
            total = total
                .checked_add(8)
                .and_then(|s| s.checked_add(r.block.len()))
                .and_then(|s| s.checked_add(r.cert.len()))
                .ok_or(Error::FrameTooLarge { got: usize::MAX, max: LINK_MAX as usize })?;
            if total > LINK_MAX as usize {
                return Err(Error::FrameTooLarge { got: total, max: LINK_MAX as usize });
            }
        }
        let mut w = zap::Writer::with_capacity(total);
        w.u64(self.from).u64(self.tip).u32(self.records.len() as u32);
        for r in &self.records {
            w.bytes(&r.block).bytes(&r.cert);
        }
        Ok(w.take())
    }

    pub fn decode(b: &[u8], max_count: u32) -> Result<Self, Error> {
        if b.len() < ANSWER_HEAD_LEN {
            return Err(Error::Truncated);
        }
        if b.len() > LINK_MAX as usize {
            return Err(Error::FrameTooLarge { got: b.len(), max: LINK_MAX as usize });
        }
        let mut r = zap::Reader::new(b);
        let from = r.u64().ok_or(Error::Truncated)?;
        let tip = r.u64().ok_or(Error::Truncated)?;
        let n = r.u32().ok_or(Error::Truncated)?;
        let cap_n = if max_count > 0 { max_count.min(BATCH_MAX) } else { BATCH_MAX };
        if n > cap_n {
            return Err(Error::BadAnswer);
        }
        let mut records = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let block = r.bytes().ok_or(Error::Truncated)?.to_vec();
            let cert = r.bytes().ok_or(Error::Truncated)?.to_vec();
            records.push(Record { block, cert });
        }
        if r.remaining() != 0 {
            return Err(Error::TrailingBytes);
        }
        Ok(Self { from, tip, records })
    }
}

pub fn validate_tx(tx: &[u8]) -> Result<(), Error> {
    if tx.is_empty() || tx.len() > TX_MAX as usize {
        return Err(Error::BadTx);
    }
    Ok(())
}

/// Canonical `MSG_PROPOSAL` (59) signed block proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub height: u64,
    pub slot: u64,
    pub signature: Vec<u8>,
    pub block: Vec<u8>,
}

impl Proposal {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.signature.len() != PROPOSAL_SIG_SIZE
            || self.block.is_empty()
            || self.block.len() > BLOCK_MAX as usize
        {
            return Err(Error::BadProposal);
        }
        let mut out = Vec::with_capacity(PROPOSAL_HEAD + self.block.len());
        out.push(PROPOSAL_VERSION);
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.slot.to_be_bytes());
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(&self.block);
        Ok(out)
    }

    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() <= PROPOSAL_HEAD {
            return Err(Error::BadProposal);
        }
        if b.len() > LINK_MAX as usize {
            return Err(Error::FrameTooLarge { got: b.len(), max: LINK_MAX as usize });
        }
        if b[0] != PROPOSAL_VERSION {
            return Err(Error::BadProposal);
        }
        let height = u64::from_be_bytes(b[1..9].try_into().expect("8 bytes"));
        let slot = u64::from_be_bytes(b[9..17].try_into().expect("8 bytes"));
        let signature = b[17..PROPOSAL_HEAD].to_vec();
        let block = b[PROPOSAL_HEAD..].to_vec();
        Ok(Self { height, slot, signature, block })
    }
}

/// 354-byte `MSG_VOTE` (62) LP-0117 `LUX/chain/vote/v2` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub signed_message: [u8; VOTE_MESSAGE_LEN],
    pub node_id: NodeId,
    pub signature: [u8; BLS_SIG_LEN],
}

fn validate_vote_fields(msg: &[u8; VOTE_MESSAGE_LEN], node_id: &NodeId) -> Result<(), Error> {
    if &msg[0..18] != VOTE_DOMAIN_PREFIX {
        return Err(Error::BadVote);
    }
    if msg[VOTE_MESSAGE_LEN - 1] > 1 {
        return Err(Error::BadVote);
    }
    if *node_id == [0u8; NODE_ID_LEN] {
        return Err(Error::ZeroNodeId);
    }
    Ok(())
}

impl Vote {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        validate_vote_fields(&self.signed_message, &self.node_id)?;
        let mut w = zap::Writer::with_capacity(VOTE_PAYLOAD_LEN);
        w.bytes(&self.signed_message).bytes(&self.node_id).bytes(&self.signature);
        Ok(w.take())
    }

    pub fn decode(b: &[u8]) -> Result<Self, Error> {
        if b.len() < VOTE_PAYLOAD_LEN {
            return Err(Error::Truncated);
        }
        if b.len() > VOTE_PAYLOAD_LEN {
            return Err(Error::TrailingBytes);
        }
        let mut r = zap::Reader::new(b);
        let msg_slice = r.bytes().ok_or(Error::BadVote)?;
        let node_slice = r.bytes().ok_or(Error::BadVote)?;
        let sig_slice = r.bytes().ok_or(Error::BadVote)?;
        if r.remaining() != 0 {
            return Err(Error::TrailingBytes);
        }
        if msg_slice.len() != VOTE_MESSAGE_LEN
            || node_slice.len() != NODE_ID_LEN
            || sig_slice.len() != BLS_SIG_LEN
        {
            return Err(Error::BadVote);
        }
        let mut signed_message = [0u8; VOTE_MESSAGE_LEN];
        signed_message.copy_from_slice(msg_slice);
        let mut node_id = [0u8; NODE_ID_LEN];
        node_id.copy_from_slice(node_slice);
        let mut signature = [0u8; BLS_SIG_LEN];
        signature.copy_from_slice(sig_slice);
        validate_vote_fields(&signed_message, &node_id)?;
        Ok(Self { signed_message, node_id, signature })
    }
}

/// Derive `(i2r_key, r2i_key)` via SP 800-185 cSHAKE256 from `aead_key` and
/// `chain_id`.
pub fn derive_direction_keys(
    aead_key: &[u8; 32],
    chain_id: &[u8; CHAIN_ID_LEN],
) -> ([u8; 32], [u8; 32]) {
    let mut input = [0u8; 64];
    input[..32].copy_from_slice(aead_key);
    input[32..].copy_from_slice(chain_id);
    let mut i2r = [0u8; 32];
    let mut r2i = [0u8; 32];
    pq::cshake256_xof(KEY_DERIVE_FUNC, KEY_CUSTOM_I2R, &input, &mut i2r);
    pq::cshake256_xof(KEY_DERIVE_FUNC, KEY_CUSTOM_R2I, &input, &mut r2i);
    (i2r, r2i)
}

/// Derive the next directional AEAD key for `epoch` via SP 800-185 cSHAKE256.
pub fn derive_rekey(
    current_key: &[u8; 32],
    chain_id: &[u8; CHAIN_ID_LEN],
    next_epoch: u64,
) -> [u8; 32] {
    let mut input = [0u8; 32 + CHAIN_ID_LEN + 8];
    input[..32].copy_from_slice(current_key);
    input[32..32 + CHAIN_ID_LEN].copy_from_slice(chain_id);
    input[32 + CHAIN_ID_LEN..].copy_from_slice(&next_epoch.to_be_bytes());
    let mut next = [0u8; 32];
    pq::cshake256_xof(KEY_REKEY_FUNC, KEY_REKEY_CUSTOM, &input, &mut next);
    scrub(&mut input);
    next
}

fn scrub(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized byte.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Outbound half of a directional ChaCha20-Poly1305 sealer.
pub struct SendSealer {
    cipher: ChaCha20Poly1305,
    key: [u8; 32],
    chain_id: [u8; CHAIN_ID_LEN],
    seq: u64,
    epoch: u64,
    rekey_after: u64,
}

impl Drop for SendSealer {
    fn drop(&mut self) {
        scrub(&mut self.key);
    }
}

impl SendSealer {
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Override the directional rekey cadence (frames per key epoch).
    pub fn with_rekey_after(mut self, frames: u64) -> Self {
        self.rekey_after = frames.max(1);
        self
    }

    /// Deterministically ratchet the directional key to the next epoch and
    /// reset `seq` to 0.
    pub fn rekey(&mut self) -> Result<(), Error> {
        let next_epoch = self.epoch.checked_add(1).ok_or(Error::NonceExhausted)?;
        let next_key = derive_rekey(&self.key, &self.chain_id, next_epoch);
        scrub(&mut self.key);
        self.key = next_key;
        self.cipher = ChaCha20Poly1305::new((&self.key).into());
        self.epoch = next_epoch;
        self.seq = 0;
        Ok(())
    }

    pub fn seal(&mut self, msg_type: u8, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        if plaintext.len() > LINK_MAX as usize {
            return Err(Error::FrameTooLarge { got: plaintext.len(), max: LINK_MAX as usize });
        }
        if self.seq == u64::MAX {
            return Err(Error::NonceExhausted);
        }
        if self.seq >= self.rekey_after {
            self.rekey()?;
        }
        let nonce = Sealer::make_nonce(self.seq);
        let mut aad = [0u8; 1 + CHAIN_ID_LEN];
        aad[0] = msg_type;
        aad[1..].copy_from_slice(&self.chain_id);
        let ct = self
            .cipher
            .encrypt(&nonce, Payload { msg: plaintext, aad: &aad })
            .map_err(|_| Error::CiphertextInvalid)?;
        self.seq += 1;
        Ok(ct)
    }

    pub fn write_sealed_frame<W: Write>(
        &mut self,
        w: &mut W,
        msg_type: u8,
        plaintext: &[u8],
    ) -> Result<(), Error> {
        let ct = self.seal(msg_type, plaintext)?;
        write_frame(w, msg_type, &ct)
    }
}

/// Inbound half of a directional ChaCha20-Poly1305 sealer.
pub struct RecvSealer {
    cipher: ChaCha20Poly1305,
    key: [u8; 32],
    chain_id: [u8; CHAIN_ID_LEN],
    seq: u64,
    epoch: u64,
    rekey_after: u64,
}

impl Drop for RecvSealer {
    fn drop(&mut self) {
        scrub(&mut self.key);
    }
}

impl RecvSealer {
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Override the directional rekey cadence (frames per key epoch).
    pub fn with_rekey_after(mut self, frames: u64) -> Self {
        self.rekey_after = frames.max(1);
        self
    }

    /// Deterministically ratchet the directional key to the next epoch and
    /// reset `seq` to 0.
    pub fn rekey(&mut self) -> Result<(), Error> {
        let next_epoch = self.epoch.checked_add(1).ok_or(Error::NonceExhausted)?;
        let next_key = derive_rekey(&self.key, &self.chain_id, next_epoch);
        scrub(&mut self.key);
        self.key = next_key;
        self.cipher = ChaCha20Poly1305::new((&self.key).into());
        self.epoch = next_epoch;
        self.seq = 0;
        Ok(())
    }

    pub fn open(&mut self, msg_type: u8, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        if ciphertext.len() < AEAD_TAG_SIZE as usize {
            return Err(Error::CiphertextInvalid);
        }
        if ciphertext.len() > SEALED_LINK_MAX as usize {
            return Err(Error::FrameTooLarge {
                got: ciphertext.len(),
                max: SEALED_LINK_MAX as usize,
            });
        }
        if self.seq == u64::MAX {
            return Err(Error::NonceExhausted);
        }
        if self.seq >= self.rekey_after {
            self.rekey()?;
        }
        let nonce = Sealer::make_nonce(self.seq);
        let mut aad = [0u8; 1 + CHAIN_ID_LEN];
        aad[0] = msg_type;
        aad[1..].copy_from_slice(&self.chain_id);
        let pt = self
            .cipher
            .decrypt(&nonce, Payload { msg: ciphertext, aad: &aad })
            .map_err(|_| Error::DecryptFailed)?;
        self.seq += 1;
        Ok(pt)
    }

    pub fn read_sealed_frame<R: Read>(
        &mut self,
        r: &mut R,
        max_plain: u32,
    ) -> Result<(u8, Vec<u8>), Error> {
        let cap = max_plain.min(LINK_MAX) + AEAD_TAG_SIZE;
        let (msg_type, ct) = read_frame(r, cap)?;
        let pt = self.open(msg_type, &ct)?;
        Ok((msg_type, pt))
    }
}

/// Stateful directional ChaCha20-Poly1305 sealer for post-greeting ZAP frames.
pub struct Sealer {
    send_cipher: ChaCha20Poly1305,
    recv_cipher: ChaCha20Poly1305,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    chain_id: [u8; CHAIN_ID_LEN],
    send_seq: u64,
    recv_seq: u64,
    send_epoch: u64,
    recv_epoch: u64,
    rekey_after: u64,
}

impl Drop for Sealer {
    fn drop(&mut self) {
        scrub(&mut self.send_key);
        scrub(&mut self.recv_key);
    }
}

impl Sealer {
    pub fn new(aead_key: &[u8; 32], chain_id: [u8; CHAIN_ID_LEN], is_initiator: bool) -> Self {
        let (i2r, r2i) = derive_direction_keys(aead_key, &chain_id);
        let (send_key, recv_key) = if is_initiator { (i2r, r2i) } else { (r2i, i2r) };
        Self {
            send_cipher: ChaCha20Poly1305::new((&send_key).into()),
            recv_cipher: ChaCha20Poly1305::new((&recv_key).into()),
            send_key,
            recv_key,
            chain_id,
            send_seq: 0,
            recv_seq: 0,
            send_epoch: 0,
            recv_epoch: 0,
            rekey_after: REKEY_INTERVAL,
        }
    }

    /// Override the directional rekey cadence (frames per key epoch).
    pub fn with_rekey_after(mut self, frames: u64) -> Self {
        self.rekey_after = frames.max(1);
        self
    }

    /// Split into independent send and receive halves for full-duplex mesh threads.
    pub fn split(self) -> (SendSealer, RecvSealer) {
        let send = SendSealer {
            cipher: self.send_cipher.clone(),
            key: self.send_key,
            chain_id: self.chain_id,
            seq: self.send_seq,
            epoch: self.send_epoch,
            rekey_after: self.rekey_after,
        };
        let recv = RecvSealer {
            cipher: self.recv_cipher.clone(),
            key: self.recv_key,
            chain_id: self.chain_id,
            seq: self.recv_seq,
            epoch: self.recv_epoch,
            rekey_after: self.rekey_after,
        };
        (send, recv)
    }

    pub fn send_seq(&self) -> u64 {
        self.send_seq
    }

    pub fn recv_seq(&self) -> u64 {
        self.recv_seq
    }

    pub fn send_epoch(&self) -> u64 {
        self.send_epoch
    }

    pub fn recv_epoch(&self) -> u64 {
        self.recv_epoch
    }

    fn rekey_send(&mut self) -> Result<(), Error> {
        let next_epoch = self.send_epoch.checked_add(1).ok_or(Error::NonceExhausted)?;
        let next_key = derive_rekey(&self.send_key, &self.chain_id, next_epoch);
        scrub(&mut self.send_key);
        self.send_key = next_key;
        self.send_cipher = ChaCha20Poly1305::new((&self.send_key).into());
        self.send_epoch = next_epoch;
        self.send_seq = 0;
        Ok(())
    }

    fn rekey_recv(&mut self) -> Result<(), Error> {
        let next_epoch = self.recv_epoch.checked_add(1).ok_or(Error::NonceExhausted)?;
        let next_key = derive_rekey(&self.recv_key, &self.chain_id, next_epoch);
        scrub(&mut self.recv_key);
        self.recv_key = next_key;
        self.recv_cipher = ChaCha20Poly1305::new((&self.recv_key).into());
        self.recv_epoch = next_epoch;
        self.recv_seq = 0;
        Ok(())
    }

    fn make_nonce(seq: u64) -> Nonce {
        let mut raw = [0u8; 12];
        raw[4..12].copy_from_slice(&seq.to_be_bytes());
        raw.into()
    }

    fn make_aad(&self, msg_type: u8) -> [u8; 1 + CHAIN_ID_LEN] {
        let mut aad = [0u8; 1 + CHAIN_ID_LEN];
        aad[0] = msg_type;
        aad[1..].copy_from_slice(&self.chain_id);
        aad
    }

    pub fn seal(&mut self, msg_type: u8, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        if plaintext.len() > LINK_MAX as usize {
            return Err(Error::FrameTooLarge { got: plaintext.len(), max: LINK_MAX as usize });
        }
        if self.send_seq == u64::MAX {
            return Err(Error::NonceExhausted);
        }
        if self.send_seq >= self.rekey_after {
            self.rekey_send()?;
        }
        let nonce = Self::make_nonce(self.send_seq);
        let aad = self.make_aad(msg_type);
        let ct = self
            .send_cipher
            .encrypt(&nonce, Payload { msg: plaintext, aad: &aad })
            .map_err(|_| Error::CiphertextInvalid)?;
        self.send_seq += 1;
        Ok(ct)
    }

    pub fn open(&mut self, msg_type: u8, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        if ciphertext.len() < AEAD_TAG_SIZE as usize {
            return Err(Error::CiphertextInvalid);
        }
        if ciphertext.len() > SEALED_LINK_MAX as usize {
            return Err(Error::FrameTooLarge {
                got: ciphertext.len(),
                max: SEALED_LINK_MAX as usize,
            });
        }
        if self.recv_seq == u64::MAX {
            return Err(Error::NonceExhausted);
        }
        if self.recv_seq >= self.rekey_after {
            self.rekey_recv()?;
        }
        let nonce = Self::make_nonce(self.recv_seq);
        let aad = self.make_aad(msg_type);
        let pt = self
            .recv_cipher
            .decrypt(&nonce, Payload { msg: ciphertext, aad: &aad })
            .map_err(|_| Error::DecryptFailed)?;
        self.recv_seq += 1;
        Ok(pt)
    }

    pub fn write_sealed_frame<W: Write>(
        &mut self,
        w: &mut W,
        msg_type: u8,
        plaintext: &[u8],
    ) -> Result<(), Error> {
        let ct = self.seal(msg_type, plaintext)?;
        write_frame(w, msg_type, &ct)
    }

    pub fn read_sealed_frame<R: Read>(
        &mut self,
        r: &mut R,
        max_plain: u32,
    ) -> Result<(u8, Vec<u8>), Error> {
        let cap = max_plain.min(LINK_MAX) + AEAD_TAG_SIZE;
        let (msg_type, ct) = read_frame(r, cap)?;
        let pt = self.open(msg_type, &ct)?;
        Ok((msg_type, pt))
    }
}

/// An authenticated wire_v2 validator session over any `Read + Write` stream.
pub struct Session<L> {
    pub stream: L,
    pub peer_node_id: NodeId,
    pub aead_key: [u8; 32],
    pub negotiated: Negotiated,
    pub sealer: Option<Sealer>,
    closed: bool,
}

impl<L: Read + Write> Session<L> {
    /// Open a strict-PQ wire_v2 session: enforces non-zero `chain_id`,
    /// LP-10602 v2 ONLY (zero legacy v1 / classical / X-Wing fallback), and
    /// mandatory ChaCha20-Poly1305 AEAD frame sealing.
    pub fn open_strict_pq(
        stream: L,
        chain_id: [u8; CHAIN_ID_LEN],
        channel: Vec<u8>,
        me: &Identity,
        role: Role,
        expect: Option<NodeId>,
        max_frame: u32,
    ) -> Result<Self, Error> {
        if chain_id == [0u8; CHAIN_ID_LEN] {
            return Err(Error::ZeroChainId);
        }
        let opts = GreetOptions::strict_pq_v2(chain_id, channel);
        let flags = FLAG_AEAD_SEALED | FLAG_SIGNED_PROPOSAL | FLAG_LP0117_VOTE;
        Self::open(stream, &opts, me, role, expect, flags, max_frame, true)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open(
        mut stream: L,
        opts: &GreetOptions,
        me: &Identity,
        role: Role,
        expect: Option<NodeId>,
        flags: u32,
        max_frame: u32,
        require_aead: bool,
    ) -> Result<Self, Error> {
        let pq_sess = pq::greet_with(&mut stream, opts, me, role, expect)?;
        let local = Greeting {
            wire_version: WIRE_VERSION_V2,
            flags,
            chain_id: opts.config.chain,
            max_frame,
            node_id: me.node(),
        };
        let local_payload = local.encode()?;
        let (remote_type, remote_payload) = match role {
            Role::Initiator => {
                write_frame(&mut stream, MSG_GREETING, &local_payload)?;
                read_frame(&mut stream, GREETING_LEN as u32)?
            }
            Role::Responder => {
                let frame = read_frame(&mut stream, GREETING_LEN as u32)?;
                write_frame(&mut stream, MSG_GREETING, &local_payload)?;
                frame
            }
        };
        if remote_type != MSG_GREETING {
            return Err(Error::UnexpectedMsgType { want: MSG_GREETING, got: remote_type });
        }
        let remote = Greeting::decode(&remote_payload)?;
        if remote.node_id != pq_sess.peer {
            return Err(Error::PeerMismatch);
        }
        let negotiated = negotiate(&local, &remote, require_aead)?;
        let sealer = if negotiated.aead_enabled() {
            Some(Sealer::new(&pq_sess.secret, opts.config.chain, role == Role::Initiator))
        } else {
            None
        };
        Ok(Self {
            stream,
            peer_node_id: pq_sess.peer,
            aead_key: pq_sess.secret,
            negotiated,
            sealer,
            closed: false,
        })
    }

    /// Whether this session has failed closed (e.g. after an AEAD authentication failure).
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn write_message(&mut self, msg_type: u8, payload: &[u8]) -> Result<(), Error> {
        if self.closed {
            return Err(Error::SessionClosed);
        }
        if payload.len() > self.negotiated.max_frame as usize {
            return Err(Error::FrameTooLarge {
                got: payload.len(),
                max: self.negotiated.max_frame as usize,
            });
        }
        let res = if let Some(sealer) = self.sealer.as_mut() {
            sealer.write_sealed_frame(&mut self.stream, msg_type, payload)
        } else {
            write_frame(&mut self.stream, msg_type, payload)
        };
        if res.is_err() {
            self.closed = true;
        }
        res
    }

    pub fn read_message(&mut self) -> Result<(u8, Vec<u8>), Error> {
        if self.closed {
            return Err(Error::SessionClosed);
        }
        let res = if let Some(sealer) = self.sealer.as_mut() {
            sealer.read_sealed_frame(&mut self.stream, self.negotiated.max_frame)
        } else {
            read_frame(&mut self.stream, self.negotiated.max_frame)
        };
        if res.is_err() {
            self.closed = true;
        }
        res
    }
}

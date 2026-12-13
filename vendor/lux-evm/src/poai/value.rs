// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! The values of Proof-of-AI emission: parameters, the claim id, the attested
//! record, the anchor attestation, the era schedule and the reward split.
//!
//! This is `github.com/luxfi/precompile/poai`, byte for byte. Nothing here
//! holds state or touches a key, so Go and Rust compute the same encodings and
//! the same amounts from the same inputs. HIP-0001 and HIP-1479 are the spec.

use alloy_primitives::{keccak256, U256};
use sha3::{Digest, Sha3_256};

/// Version byte of the params encoding.
pub const VERSION: u8 = 1;
/// Version byte of the record encoding: 2 adds the fee.
pub const RECORD_VERSION: u8 = 2;
/// Fixed encoded length of a [`Record`].
pub const RECORD_SIZE: usize =
    1 + 32 + 8 + 20 + 20 + 1 + 4 + 4 + 4 + 4 + 8 + 8 + 32 + 32 + 32 + 32 + 8 + 8 + 8 + 8;
/// Fixed encoded length of [`Params`].
pub const PARAMS_SIZE: usize = 1 + 8 + 32 + 1 + 2 + 2 + 8 + 4 + 8 + 8;
/// Fixed encoded length of an [`AnchorAttestation`].
pub const ANCHOR_ATTESTATION_SIZE: usize = 8 + 4 + 32 + 8 + 4 + 4 + 32 + 32;
/// 100% in basis points.
pub const BPS: u32 = 10_000;

const DOMAIN_CLAIM: &[u8] = b"lux/poai/claim/v1";
const DOMAIN_RECORD: &[u8] = b"lux/poai/record/v2";

/// Governance bounds. A vote may move a parameter anywhere inside them.
pub const MIN_ERA_SECONDS: u64 = 365 * 24 * 3600;
pub const MAX_ERA_SECONDS: u64 = 8 * 365 * 24 * 3600;
pub const MIN_CLAIM_TTL: u64 = 3600;
pub const MAX_CLAIM_TTL: u64 = 30 * 24 * 3600;
pub const MIN_ERA_EPOCHS: u32 = 1;
pub const MAX_ERA_EPOCHS: u32 = 4096;

/// Epochs in a default era: one a day over four 365.25-day years.
pub const DAY_EPOCHS: u32 = 1461;

const ONE_AI: u128 = 1_000_000_000_000_000_000;

/// The emission pool, which is the whole supply: 1T $AI. No premine.
pub fn pool() -> U256 {
    U256::from(1_000_000_000_000u64) * U256::from(ONE_AI)
}

fn min_ceiling() -> U256 {
    U256::from(1_000_000_000_000_000u64) // 0.001 $AI
}

fn max_ceiling() -> U256 {
    U256::from(ONE_AI) // 1 $AI
}

/// Why a value was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// `poai: parameters out of bounds`.
    Params,
    /// `poai: malformed record`.
    Record,
    /// `poai: record violates the schedule`.
    RecordFields,
    /// `poai: fee burned is below the emission it earns`.
    Fee,
    /// `poai: malformed or inadmissible genesis anchor`.
    Anchor,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Params => "poai: parameters out of bounds",
            Error::Record => "poai: malformed record",
            Error::RecordFields => "poai: record violates the schedule",
            Error::Fee => "poai: fee burned is below the emission it earns",
            Error::Anchor => "poai: malformed or inadmissible genesis anchor",
        })
    }
}

/// The governed parameter set. Immutable; a vote produces a new one with a
/// higher epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub epoch: u64,
    /// Most wei one request may earn in an epoch.
    pub ceiling: U256,
    pub quality_min: u8,
    pub user_bps: u16,
    pub provider_bps: u16,
    pub era_seconds: u64,
    pub era_epochs: u32,
    pub claim_ttl: u64,
    pub genesis_start: u64,
}

impl Params {
    /// The all-zero set, what an unconfigured chain reads as its current one.
    pub const fn zero() -> Self {
        Self {
            epoch: 0,
            ceiling: U256::ZERO,
            quality_min: 0,
            user_bps: 0,
            provider_bps: 0,
            era_seconds: 0,
            era_epochs: 0,
            claim_ttl: 0,
            genesis_start: 0,
        }
    }

    /// HIP-0001: ceiling 1 $AI per request, 70/30, 4-year eras of 1461 daily epochs.
    pub fn default_at(genesis_start: u64) -> Self {
        Self {
            epoch: 1,
            ceiling: max_ceiling(),
            quality_min: 0,
            user_bps: 7000,
            provider_bps: 3000,
            era_seconds: 126_230_400,
            era_epochs: DAY_EPOCHS,
            claim_ttl: 7 * 24 * 3600,
            genesis_start,
        }
    }

    /// Whether the set lies inside the governance bounds.
    pub fn validate(&self) -> Result<(), Error> {
        if self.epoch == 0
            || self.ceiling < min_ceiling()
            || self.ceiling > max_ceiling()
            || self.era_epochs < MIN_ERA_EPOCHS
            || self.era_epochs > MAX_ERA_EPOCHS
            || self.quality_min > 100
            || u32::from(self.user_bps) + u32::from(self.provider_bps) != BPS
            || self.era_seconds < MIN_ERA_SECONDS
            || self.era_seconds > MAX_ERA_SECONDS
            || self.claim_ttl < MIN_CLAIM_TTL
            || self.claim_ttl > MAX_CLAIM_TTL
        {
            return Err(Error::Params);
        }
        Ok(())
    }

    /// The canonical fixed-width big-endian encoding.
    pub fn marshal(&self) -> [u8; PARAMS_SIZE] {
        let mut b = [0u8; PARAMS_SIZE];
        b[0] = VERSION;
        b[1..9].copy_from_slice(&self.epoch.to_be_bytes());
        b[9..41].copy_from_slice(&self.ceiling.to_be_bytes::<32>());
        b[41] = self.quality_min;
        b[42..44].copy_from_slice(&self.user_bps.to_be_bytes());
        b[44..46].copy_from_slice(&self.provider_bps.to_be_bytes());
        b[46..54].copy_from_slice(&self.era_seconds.to_be_bytes());
        b[54..58].copy_from_slice(&self.era_epochs.to_be_bytes());
        b[58..66].copy_from_slice(&self.claim_ttl.to_be_bytes());
        b[66..74].copy_from_slice(&self.genesis_start.to_be_bytes());
        b
    }

    /// Strict decode: exact length, known version. Bounds are [`validate`]'s.
    ///
    /// [`validate`]: Self::validate
    pub fn unmarshal(b: &[u8]) -> Result<Self, Error> {
        if b.len() != PARAMS_SIZE || b[0] != VERSION {
            return Err(Error::Params);
        }
        Ok(Self {
            epoch: be64(&b[1..]),
            ceiling: U256::from_be_slice(&b[9..41]),
            quality_min: b[41],
            user_bps: be16(&b[42..]),
            provider_bps: be16(&b[44..]),
            era_seconds: be64(&b[46..]),
            era_epochs: be32(&b[54..]),
            claim_ttl: be64(&b[58..]),
            genesis_start: be64(&b[66..]),
        })
    }
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

fn sha3(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Names one unit of work independent of any chain.
pub fn claim_id(device_id: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
    sha3(&[DOMAIN_CLAIM, device_id, nonce])
}

/// The most era `k` may emit: `pool * 2^-(k+1)`, rounded down.
pub fn era_cap(k: u32) -> U256 {
    if k >= 255 {
        return U256::ZERO;
    }
    pool() >> (k as usize + 1)
}

/// What one epoch of era `k` may emit: `era_cap(k) / epochs`, rounded down.
pub fn epoch_budget(k: u32, epochs: u32) -> U256 {
    if epochs == 0 {
        return U256::ZERO;
    }
    era_cap(k) / U256::from(epochs)
}

/// One claim's pro-rata share of the epoch budget, capped per request:
/// `min(budget * work / epoch_work, ceiling * requests)`, rounded down.
pub fn payout(budget: &U256, ceiling: &U256, requests: u32, work: u64, epoch_work: u64) -> U256 {
    if epoch_work == 0 || work > epoch_work {
        return U256::ZERO;
    }
    // MulDivOverflow: a product wider than 256 bits is computed in full.
    let g = budget.widening_mul(U256::from(work)) / alloy_primitives::U512::from(epoch_work);
    let g = U256::from(g);
    let cap = ceiling.wrapping_mul(U256::from(requests));
    if g > cap {
        cap
    } else {
        g
    }
}

/// User share first; the provider takes the remainder, so `user + provider ==
/// payout` exactly. There is no emission burn.
pub fn split(payout: &U256, p: &Params) -> (U256, U256) {
    let user = payout * U256::from(p.user_bps) / U256::from(BPS);
    (user, payout - user)
}

/// What the A-chain attests for one claim after its epoch closes; the whole
/// authority a chain needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub claim_id: [u8; 32],
    pub dest_chain: u64,
    pub user: [u8; 20],
    pub provider: [u8; 20],
    pub quality: u8,
    pub requests: u32,
    pub era: u32,
    pub epoch: u32,
    pub era_epochs: u32,
    pub work: u64,
    pub epoch_work: u64,
    pub epoch_budget: U256,
    pub gross: U256,
    /// $AI the A-chain burned for this claim's requests; at least `gross`.
    pub fee: U256,
    pub cumulative_after: U256,
    pub params_epoch: u64,
    pub seq: u64,
    pub issued: u64,
    pub expiry: u64,
}

impl Record {
    /// The canonical fixed-width big-endian encoding.
    pub fn marshal(&self) -> [u8; RECORD_SIZE] {
        let mut b = [0u8; RECORD_SIZE];
        let mut o = 0;
        let mut put = |bytes: &[u8]| {
            b[o..o + bytes.len()].copy_from_slice(bytes);
            o += bytes.len();
        };
        put(&[RECORD_VERSION]);
        put(&self.claim_id);
        put(&self.dest_chain.to_be_bytes());
        put(&self.user);
        put(&self.provider);
        put(&[self.quality]);
        put(&self.requests.to_be_bytes());
        put(&self.era.to_be_bytes());
        put(&self.epoch.to_be_bytes());
        put(&self.era_epochs.to_be_bytes());
        put(&self.work.to_be_bytes());
        put(&self.epoch_work.to_be_bytes());
        put(&self.epoch_budget.to_be_bytes::<32>());
        put(&self.gross.to_be_bytes::<32>());
        put(&self.fee.to_be_bytes::<32>());
        put(&self.cumulative_after.to_be_bytes::<32>());
        put(&self.params_epoch.to_be_bytes());
        put(&self.seq.to_be_bytes());
        put(&self.issued.to_be_bytes());
        put(&self.expiry.to_be_bytes());
        b
    }

    /// Strict decode: exact length, known version, nothing trailing.
    pub fn unmarshal(b: &[u8]) -> Result<Self, Error> {
        if b.len() != RECORD_SIZE || b[0] != RECORD_VERSION {
            return Err(Error::Record);
        }
        let mut o = 1;
        let mut take = |n: usize| {
            let s = &b[o..o + n];
            o += n;
            s
        };
        Ok(Self {
            claim_id: take(32).try_into().expect("32 bytes"),
            dest_chain: be64(take(8)),
            user: take(20).try_into().expect("20 bytes"),
            provider: take(20).try_into().expect("20 bytes"),
            quality: take(1)[0],
            requests: be32(take(4)),
            era: be32(take(4)),
            epoch: be32(take(4)),
            era_epochs: be32(take(4)),
            work: be64(take(8)),
            epoch_work: be64(take(8)),
            epoch_budget: U256::from_be_slice(take(32)),
            gross: U256::from_be_slice(take(32)),
            fee: U256::from_be_slice(take(32)),
            cumulative_after: U256::from_be_slice(take(32)),
            params_epoch: be64(take(8)),
            seq: be64(take(8)),
            issued: be64(take(8)),
            expiry: be64(take(8)),
        })
    }

    /// The domain-separated hash that names the record.
    pub fn digest(&self) -> [u8; 32] {
        sha3(&[DOMAIN_RECORD, &self.marshal()])
    }

    /// Every arithmetic invariant of a record against the params it names.
    pub fn check(&self, p: &Params) -> Result<(), Error> {
        let bad = p.epoch != self.params_epoch
            || self.quality > 100
            || self.quality < p.quality_min
            || self.requests == 0
            || self.era_epochs < MIN_ERA_EPOCHS
            || self.era_epochs > MAX_ERA_EPOCHS
            || self.epoch >= self.era_epochs
            || self.work != u64::from(self.requests) * u64::from(self.quality)
            || self.work == 0
            || self.work > self.epoch_work
            || self.expiry <= self.issued;
        if bad {
            return Err(Error::RecordFields);
        }
        let budget = epoch_budget(self.era, self.era_epochs);
        if self.epoch_budget != budget {
            return Err(Error::RecordFields);
        }
        let want = payout(
            &budget,
            &p.ceiling,
            self.requests,
            self.work,
            self.epoch_work,
        );
        if self.gross != want || self.gross.is_zero() {
            return Err(Error::RecordFields);
        }
        if self.cumulative_after < self.gross || self.cumulative_after > budget {
            return Err(Error::RecordFields);
        }
        // The fee burned covers the emission earned, so emission is a rebate on
        // paid compute and never a subsidy.
        if self.fee < self.gross {
            return Err(Error::Fee);
        }
        Ok(())
    }
}

/// Size of one ML-DSA-65 attester key.
pub const MLDSA65_PK: usize = 1952;
/// Most attesters a signer set may pin: the largest handoff (31 keys, 60,547
/// bytes) plus its 21-signature quorum stays under the transaction cap.
pub const MAX_ATTESTERS: usize = 31;
/// Most bytes of a pinned Corona group key.
pub const MAX_CORONA_KEY_BYTES: usize = 1 << 20;
const HANDOFF_HEADER: usize = 1 + 8 + 8 + 4 + 8 + 2 + 4;
/// A handoff never shares a length with a fixed-size payload.
pub const MIN_HANDOFF_SIZE: usize = 1024;

/// The signer-set rotation the A-chain's CURRENT set signs for one chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handoff {
    pub chain_id: u64,
    pub generation: u64,
    pub threshold: u32,
    pub key_era: u64,
    pub attesters: Vec<Vec<u8>>,
    pub corona_key: Vec<u8>,
}

/// `poai: malformed or invalid attester handoff`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandoffError;

impl Handoff {
    /// Strict decode: known version, exact length, nothing trailing. It does
    /// not validate.
    pub fn unmarshal(b: &[u8]) -> Result<Self, HandoffError> {
        if b.len() < HANDOFF_HEADER || b[0] != VERSION {
            return Err(HandoffError);
        }
        let n = usize::from(u16::from_be_bytes([b[29], b[30]]));
        let cl = be32(&b[31..]) as usize;
        if n > MAX_ATTESTERS
            || cl > MAX_CORONA_KEY_BYTES
            || b.len() != HANDOFF_HEADER + n * MLDSA65_PK + cl
        {
            return Err(HandoffError);
        }
        let mut o = HANDOFF_HEADER;
        let mut attesters = Vec::with_capacity(n);
        for _ in 0..n {
            attesters.push(b[o..o + MLDSA65_PK].to_vec());
            o += MLDSA65_PK;
        }
        Ok(Self {
            chain_id: be64(&b[1..]),
            generation: be64(&b[9..]),
            threshold: be32(&b[17..]),
            key_era: be64(&b[21..]),
            attesters,
            corona_key: b[o..].to_vec(),
        })
    }

    /// 1..=31 distinct 1952-byte keys and a threshold from `quorum(n)` to `n`.
    /// A handoff carries ML-DSA-65 attesters only: the Corona field stays on the
    /// wire, reserved, and must be empty, so every implementation agrees.
    pub fn validate(&self) -> Result<(), HandoffError> {
        let n = self.attesters.len();
        if self.chain_id == 0
            || self.generation == 0
            || n == 0
            || n > MAX_ATTESTERS
            || !self.corona_key.is_empty()
            || self.threshold < quorum(n)
            || self.threshold as usize > n
        {
            return Err(HandoffError);
        }
        let mut seen = std::collections::HashSet::new();
        for k in &self.attesters {
            if k.len() != MLDSA65_PK || !seen.insert(k) {
                return Err(HandoffError);
            }
        }
        if HANDOFF_HEADER + n * MLDSA65_PK < MIN_HANDOFF_SIZE {
            return Err(HandoffError);
        }
        Ok(())
    }
}

/// The least threshold that exceeds two thirds of `n` signers: `floor(2n/3)+1`.
pub fn quorum(n: usize) -> u32 {
    (2 * n / 3 + 1) as u32
}

/// The last era that emits anything worth minting; a record for a later era is
/// refused, which also bounds the work of locating an era's start.
pub const MAX_ERA: u32 = 63;

/// When an era begins, given the lengths of the eras before it. An unseen
/// length is passed as `MIN_ERA_SECONDS`, so the result is a lower bound.
pub fn era_start(genesis_start: u64, lens: &[u64]) -> u64 {
    lens.iter().fold(genesis_start, |t, l| t.wrapping_add(*l))
}

/// The soonest epoch `epoch` of an era that starts at `start`, lasts `secs` and
/// has `era_epochs` epochs can have ended: `start + (epoch+1)*secs/era_epochs`.
pub fn epoch_end(start: u64, secs: u64, epoch: u32, era_epochs: u32) -> u64 {
    if era_epochs == 0 {
        return u64::MAX;
    }
    start.wrapping_add((u64::from(epoch) + 1).wrapping_mul(secs) / u64::from(era_epochs))
}

/// The most the first `n` epochs of era `k` may emit.
pub fn replay_room(k: u32, era_epochs: u32, n: u32) -> U256 {
    epoch_budget(k, era_epochs).wrapping_mul(U256::from(n))
}

/// `keccak256(key || amount)`: one replay claim's leaf.
pub fn claim_leaf(key: &[u8; 32], amount: &U256) -> [u8; 32] {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(key);
    b[32..].copy_from_slice(&amount.to_be_bytes::<32>());
    keccak(&b)
}

/// Merkle inclusion under the OpenZeppelin sorted-pair keccak256 convention.
pub fn verify_claim(root: &[u8; 32], key: &[u8; 32], amount: &U256, proof: &[[u8; 32]]) -> bool {
    let mut n = claim_leaf(key, amount);
    for s in proof {
        let mut b = [0u8; 64];
        if n[..] > s[..] {
            b[..32].copy_from_slice(s);
            b[32..].copy_from_slice(&n);
        } else {
            b[..32].copy_from_slice(&n);
            b[32..].copy_from_slice(s);
        }
        n = keccak(&b);
    }
    n == *root
}

/// What the A-chain tells a chain once it has accepted that chain's genesis
/// emission anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorAttestation {
    pub chain_id: u64,
    pub generation: u32,
    pub anchor_digest: [u8; 32],
    pub seq_floor: u64,
    /// The era the genesis anchor replayed into.
    pub era: u32,
    /// Epochs `0..replay_epochs` of `era` are closed to live mints.
    pub replay_epochs: u32,
    /// keccak256 Merkle root of the replay claims.
    pub claims_root: [u8; 32],
    /// The most the replay claims may credit on this chain in total.
    pub cumulative: U256,
}

impl AnchorAttestation {
    /// Strict decode: exact length, no version byte.
    pub fn unmarshal(b: &[u8]) -> Result<Self, Error> {
        if b.len() != ANCHOR_ATTESTATION_SIZE {
            return Err(Error::Anchor);
        }
        Ok(Self {
            chain_id: be64(b),
            generation: be32(&b[8..]),
            anchor_digest: b[12..44].try_into().expect("32 bytes"),
            seq_floor: be64(&b[44..]),
            era: be32(&b[52..]),
            replay_epochs: be32(&b[56..]),
            claims_root: b[60..92].try_into().expect("32 bytes"),
            cumulative: U256::from_be_slice(&b[92..124]),
        })
    }

    /// The canonical encoding.
    pub fn marshal(&self) -> [u8; ANCHOR_ATTESTATION_SIZE] {
        let mut b = [0u8; ANCHOR_ATTESTATION_SIZE];
        b[..8].copy_from_slice(&self.chain_id.to_be_bytes());
        b[8..12].copy_from_slice(&self.generation.to_be_bytes());
        b[12..44].copy_from_slice(&self.anchor_digest);
        b[44..52].copy_from_slice(&self.seq_floor.to_be_bytes());
        b[52..56].copy_from_slice(&self.era.to_be_bytes());
        b[56..60].copy_from_slice(&self.replay_epochs.to_be_bytes());
        b[60..92].copy_from_slice(&self.claims_root);
        b[92..].copy_from_slice(&self.cumulative.to_be_bytes::<32>());
        b
    }
}

/// keccak256 of a string: an event signature, or a storage-slot preimage.
pub fn keccak(s: &[u8]) -> [u8; 32] {
    keccak256(s).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sizes_are_the_wire_sizes() {
        assert_eq!(RECORD_SIZE, 274);
        assert_eq!(PARAMS_SIZE, 74);
        assert_eq!(ANCHOR_ATTESTATION_SIZE, 124);
    }

    fn record() -> Record {
        let p = Params::default_at(0);
        let budget = epoch_budget(0, DAY_EPOCHS);
        let g = payout(&budget, &p.ceiling, 1, 80, 80);
        Record {
            claim_id: [1; 32],
            dest_chain: 36963,
            user: [2; 20],
            provider: [3; 20],
            quality: 80,
            requests: 1,
            era: 0,
            epoch: 0,
            era_epochs: DAY_EPOCHS,
            work: 80,
            epoch_work: 80,
            epoch_budget: budget,
            gross: g,
            fee: g,
            cumulative_after: g,
            params_epoch: 1,
            seq: 1,
            issued: 10,
            expiry: 20,
        }
    }

    #[test]
    fn a_record_round_trips_and_checks() {
        let r = record();
        assert_eq!(Record::unmarshal(&r.marshal()), Ok(r));
        assert_eq!(r.check(&Params::default_at(0)), Ok(()));
        // The per-request ceiling binds: one request earns at most 1 $AI.
        assert_eq!(r.gross, max_ceiling());
        let mut bad = r;
        bad.gross += U256::from(1);
        assert_eq!(bad.check(&Params::default_at(0)), Err(Error::RecordFields));
        assert_eq!(Record::unmarshal(&r.marshal()[1..]), Err(Error::Record));
    }

    #[test]
    fn params_round_trip_and_stay_in_bounds() {
        let p = Params::default_at(7);
        assert_eq!(Params::unmarshal(&p.marshal()), Ok(p));
        assert_eq!(p.validate(), Ok(()));
        let mut q = p;
        q.user_bps = 6999;
        assert_eq!(q.validate(), Err(Error::Params));
        q = p;
        q.era_epochs = 0;
        assert_eq!(q.validate(), Err(Error::Params));
    }

    #[test]
    fn era_caps_sum_below_the_pool() {
        let mut sum = U256::ZERO;
        for k in 0..255 {
            sum += era_cap(k);
        }
        assert!(sum < pool());
        assert_eq!(era_cap(0), pool() >> 1);
    }

    #[test]
    fn split_is_exact() {
        let p = Params::default_at(0);
        let (u, v) = split(&U256::from(1001u64), &p);
        assert_eq!(u + v, U256::from(1001u64));
    }
}

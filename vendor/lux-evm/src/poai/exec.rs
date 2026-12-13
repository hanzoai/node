// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! The calls of the Proof-of-AI precompile: `mint`, `applyParams`,
//! `applyAnchor`, the views, and `verifyMLDSA`.
//!
//! Each call reads its input, charges a flat price, and either succeeds or
//! leaves no trace: the caller reverts the journal on an error, so a failed
//! `mint` has credited nobody. The order of the checks is the order of
//! `luxfi/precompile/ai/credit.go`, because the first check to fail names the
//! error and the vectors compare names.

use alloy_primitives::{Address, Log, LogData, B256, U256};

use super::envelope::{self, verify_mldsa};
use super::store::slot as slot_of;
use super::store::{Active, Ledger, Store};
use super::value::{self, AnchorAttestation, Record};
use super::{selector, Error};

/// `GasVerifyMLDSA`.
pub const GAS_VERIFY_MLDSA: u64 = 3000;
/// The flat, worst-case price of an attested entry point: the state writes and
/// a quorum of up to the most attesters a config may pin.
pub const GAS_ATTESTED: u64 = 60_000 + super::store::MAX_ATTESTERS as u64 * GAS_VERIFY_MLDSA;
/// Verifying the old quorum and rewriting a whole signer set.
pub const GAS_HANDOFF: u64 = 4_000_000;
/// The price of a view.
pub const GAS_VIEW: u64 = 2_000;
/// One Merkle proof of up to `MAX_REPLAY_PROOF` hashes and a credit.
pub const GAS_REPLAY: u64 = 200_000;
/// A claims-root proof is bounded at 2^64 leaves.
pub const MAX_REPLAY_PROOF: usize = 64;

/// `Credited(bytes32,address,address,uint256,uint256)`.
fn credited_topic() -> B256 {
    B256::from(value::keccak(
        b"Credited(bytes32,address,address,uint256,uint256)",
    ))
}

/// What a call can ask of the chain beyond its own storage.
pub trait Host: Ledger {
    /// The block's timestamp.
    fn timestamp(&self) -> u64;
    /// Add `amount` to `to`'s native balance (`AddBalance`).
    fn credit_native(&mut self, to: Address, amount: U256);
    /// Append a log.
    fn log(&mut self, log: Log);
}

/// A call's result and what is left of its gas, as Go's `Run` returns them.
#[derive(Debug, PartialEq, Eq)]
pub struct Outcome {
    pub result: Result<Vec<u8>, Error>,
    pub gas: u64,
}

fn fail(gas: u64, e: Error) -> Outcome {
    Outcome {
        result: Err(e),
        gas,
    }
}

fn done(gas: u64, out: Vec<u8>) -> Outcome {
    Outcome {
        result: Ok(out),
        gas,
    }
}

/// Run the precompile on `input` with `gas` supplied.
pub fn run<H: Host>(
    h: &mut H,
    caller: Address,
    input: &[u8],
    gas: u64,
    read_only: bool,
) -> Outcome {
    if input.len() < 4 {
        return fail(gas, Error::Short);
    }
    let selector = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
    let data = &input[4..];
    match selector {
        selector::VERIFY_MLDSA => verify_mldsa_call(data, gas),
        selector::MINT => mint(h, data, gas, read_only),
        selector::CLAIMED => claimed(h, data, gas),
        selector::PARAMS => params(h, data, gas),
        selector::APPLY_PARAMS => apply_params(h, data, gas, read_only),
        selector::APPLY_ANCHOR => apply_anchor(h, data, gas, read_only),
        selector::APPLY_ATTESTERS => apply_attesters(h, data, gas, read_only),
        selector::ERA_MINTED => era_minted(h, data, gas),
        selector::CLAIM_REPLAY => claim_replay(h, caller, data, gas, read_only),
        _ => fail(gas, Error::UnknownSelector),
    }
}

/// The price of `input`, for the caller that charges before running.
pub fn required_gas(input: &[u8]) -> u64 {
    if input.len() < 4 {
        return GAS_VIEW;
    }
    match u32::from_be_bytes([input[0], input[1], input[2], input[3]]) {
        selector::VERIFY_MLDSA => GAS_VERIFY_MLDSA,
        selector::MINT | selector::APPLY_PARAMS | selector::APPLY_ANCHOR => GAS_ATTESTED,
        selector::APPLY_ATTESTERS => GAS_HANDOFF,
        selector::CLAIM_REPLAY => GAS_REPLAY,
        _ => GAS_VIEW,
    }
}

/// `[4]len | blob` repeated. Every length is widened before it is bounded.
fn blobs(input: &[u8], count: usize) -> Result<Vec<&[u8]>, Error> {
    let mut out = Vec::with_capacity(count);
    let mut off = 0usize;
    for _ in 0..count {
        let head = input.get(off..off + 4).ok_or(Error::Short)?;
        let n = u32::from_be_bytes(head.try_into().expect("4 bytes")) as usize;
        off += 4;
        let end = off
            .checked_add(n)
            .filter(|&e| e <= input.len())
            .ok_or(Error::Short)?;
        out.push(&input[off..end]);
        off = end;
    }
    Ok(out)
}

fn verify_mldsa_call(data: &[u8], gas: u64) -> Outcome {
    if gas < GAS_VERIFY_MLDSA {
        return fail(0, Error::OutOfGas);
    }
    let rem = gas - GAS_VERIFY_MLDSA;
    let parts = match blobs(data, 3) {
        Ok(p) => p,
        Err(e) => return fail(rem, e),
    };
    let (pk, msg, sig) = (parts[0], parts[1], parts[2]);
    let want = match pk.len() {
        1312 => 2420,
        1952 => 3309,
        2592 => 4627,
        _ => return fail(rem, Error::InvalidPublicKeySize),
    };
    if sig.len() != want {
        return fail(rem, Error::InvalidSignatureSize);
    }
    let mut out = vec![0u8; 32];
    out[31] = u8::from(verify_mldsa(pk, msg, sig));
    done(rem, out)
}

/// `mint(envelope) -> (user, provider)`.
///
/// Nothing in the calldata is trusted except the envelope: destination,
/// recipients, amounts and era all come out of the signed record, and the claim
/// identity is the record's chain-independent claim id.
fn mint<H: Host>(h: &mut H, input: &[u8], gas: u64, read_only: bool) -> Outcome {
    if read_only {
        return fail(gas, Error::ReadOnly);
    }
    if gas < GAS_ATTESTED {
        return fail(0, Error::OutOfGas);
    }
    let rem = gas - GAS_ATTESTED;
    let now = h.timestamp();
    match mint_inner(h, input, now) {
        Ok(out) => done(rem, out),
        Err(e) => fail(rem, e),
    }
}

fn open(s: &mut Store<'_, impl Ledger>, input: &[u8]) -> Result<(Active, Vec<u8>), Error> {
    let cfg = s.active()?;
    let payload = envelope::open(input, &cfg.pin).map_err(|e| match e {
        envelope::Error::Bad => Error::BadEnvelope,
        envelope::Error::NotStrictPq => Error::NotStrictPq,
    })?;
    Ok((cfg, payload))
}

fn mint_inner<H: Host>(h: &mut H, input: &[u8], now: u64) -> Result<Vec<u8>, Error> {
    let (cfg, payload) = open(&mut Store(h), input)?;
    let rec = Record::unmarshal(&payload).map_err(|_| Error::BadEnvelope)?;
    if rec.dest_chain != cfg.chain_id {
        return Err(Error::WrongChain);
    }
    if now > rec.expiry {
        return Err(Error::Expired);
    }
    let mut s = Store(h);
    if s.get_u64(slot_of("anchor.gen", &[])) == 0 {
        return Err(Error::NoAnchor);
    }
    if rec.seq < s.get_u64(slot_of("anchor.floor", &[])) {
        return Err(Error::VoidedGeneration);
    }
    let p = s.params(rec.params_epoch).ok_or(Error::UnknownParams)?;
    // Replayed epochs are closed: the anchor consumed their budgets, so live
    // mints into them would charge the same emission twice.
    if u64::from(rec.era) == s.get_u64(slot_of("anchor.era", &[]))
        && u64::from(rec.epoch) < s.get_u64(slot_of("anchor.replay", &[]))
    {
        return Err(Error::ScheduleViolation);
    }
    // The clock bound: an era's start, length and epoch count are those of the
    // parameters the chain had applied when it began, and epoch e of it ends no
    // earlier than start + (e+1)*length/epochs.
    if rec.era > value::MAX_ERA {
        return Err(Error::ScheduleViolation);
    }
    let (start, secs, epochs) = era_schedule(&mut s, rec.era);
    if rec.era_epochs != epochs || now < value::epoch_end(start, secs, rec.epoch, epochs) {
        return Err(Error::ScheduleViolation);
    }
    rec.check(&p).map_err(|e| match e {
        value::Error::Fee => Error::Fee,
        _ => Error::ScheduleViolation,
    })?;
    if rec.user == [0u8; 20] || rec.provider == [0u8; 20] {
        return Err(Error::Recipient);
    }
    if s.claimed(&rec.claim_id) {
        return Err(Error::AlreadyClaimed);
    }
    // One sequence number names one claim. Two claims under one number mean the
    // attester set signed conflicting histories.
    let seq_key = slot_of("seq", &[&rec.seq.to_be_bytes()]);
    let prev = s.get(seq_key);
    if prev != B256::ZERO && prev != B256::from(rec.claim_id) {
        return Err(Error::ScheduleViolation);
    }

    // Emission accounting. Every attested cumulative already includes every
    // earlier claim of the epoch, on every chain, so what this chain has minted
    // in the epoch, plus this claim, can never exceed the highest cumulative it
    // has been shown, nor the epoch budget. The era total is bounded by the era
    // cap as well.
    let ep = ep_key(rec.era, rec.epoch);
    let mut ep_minted = s.get_u256(slot_of("ep.local", &[ep.as_slice()]));
    let mut ep_max = s.get_u256(slot_of("ep.max", &[ep.as_slice()]));
    if rec.cumulative_after > ep_max {
        ep_max = rec.cumulative_after;
    }
    let (sum, over) = ep_minted.overflowing_add(rec.gross);
    if over || sum > ep_max || sum > rec.epoch_budget {
        return Err(Error::ScheduleViolation);
    }
    ep_minted = sum;
    let era_key = u64::from(rec.era).to_be_bytes();
    let (era_minted, over) = s.local(rec.era).overflowing_add(rec.gross);
    if over {
        return Err(Error::Overflow);
    }
    if era_minted > value::era_cap(rec.era) {
        return Err(Error::ScheduleViolation);
    }

    let (user, prov) = value::split(&rec.gross, &p);

    let mut one = [0u8; 32];
    one[0] = 1;
    s.set(slot_of("spent", &[&rec.claim_id]), B256::from(one));
    s.set(seq_key, B256::from(rec.claim_id));
    s.set_u256(slot_of("ep.local", &[ep.as_slice()]), &ep_minted);
    s.set_u256(slot_of("ep.max", &[ep.as_slice()]), &ep_max);
    s.set_u256(slot_of("era.local", &[&era_key]), &era_minted);

    credit(h, &cfg, Address::from(rec.user), user)?;
    credit(h, &cfg, Address::from(rec.provider), prov)?;
    log_credited(h, &rec, user, prov);

    let mut out = Vec::with_capacity(64);
    for v in [user, prov] {
        out.extend_from_slice(&v.to_be_bytes::<32>());
    }
    Ok(out)
}

/// `slot("ep", era, epoch)`: the root of one epoch's counters.
fn ep_key(era: u32, epoch: u32) -> B256 {
    slot_of(
        "ep",
        &[
            &u64::from(era).to_be_bytes(),
            &u64::from(epoch).to_be_bytes(),
        ],
    )
}

/// Put `amount` into `to`'s balance of the chain's $AI: its own coin in native
/// mode, the canonical token's storage in erc20 mode. The host coin of an
/// erc20-mode chain is never touched.
fn credit<H: Host>(h: &mut H, cfg: &Active, to: Address, amount: U256) -> Result<(), Error> {
    if amount.is_zero() {
        return Ok(());
    }
    if !cfg.erc20 {
        h.credit_native(to, amount);
        return Ok(());
    }
    // balances[to] at keccak256(abi.encode(to, balanceSlot)).
    let mut pre = [0u8; 64];
    pre[12..32].copy_from_slice(to.as_slice());
    pre[56..].copy_from_slice(&cfg.balance_slot.to_be_bytes());
    add_at(h, cfg.token, B256::from(value::keccak(&pre)), amount)?;
    add_at(
        h,
        cfg.token,
        B256::from(U256::from(cfg.supply_slot)),
        amount,
    )?;
    // ERC-20 `Transfer(0x0, to, amount)` from the token, so indexers see the mint.
    h.log(Log {
        address: cfg.token,
        data: LogData::new_unchecked(
            vec![
                transfer_topic(),
                B256::ZERO,
                B256::left_padding_from(to.as_slice()),
            ],
            amount.to_be_bytes::<32>().to_vec().into(),
        ),
    });
    Ok(())
}

fn transfer_topic() -> B256 {
    B256::from(value::keccak(b"Transfer(address,address,uint256)"))
}

fn add_at<H: Host>(h: &mut H, token: Address, k: B256, amount: U256) -> Result<(), Error> {
    let v = U256::from_be_bytes(h.get(token, k).0);
    let (v, over) = v.overflowing_add(amount);
    if over {
        return Err(Error::Overflow);
    }
    h.set(token, k, B256::from(v));
    Ok(())
}

fn log_credited<H: Host>(h: &mut H, r: &Record, user: U256, prov: U256) {
    let mut data = Vec::with_capacity(64);
    for v in [user, prov] {
        data.extend_from_slice(&v.to_be_bytes::<32>());
    }
    let topics = vec![
        credited_topic(),
        B256::from(r.claim_id),
        B256::left_padding_from(&r.user),
        B256::left_padding_from(&r.provider),
    ];
    h.log(Log {
        address: super::ADDRESS,
        data: LogData::new_unchecked(topics, data.into()),
    });
}

/// `applyParams(envelope)`: install the next governed parameter set. The epoch
/// must be the current one plus one, so a set can be neither skipped, replayed
/// nor rolled back, and the era anchor can never move.
fn apply_params<H: Host>(h: &mut H, input: &[u8], gas: u64, read_only: bool) -> Outcome {
    if read_only {
        return fail(gas, Error::ReadOnly);
    }
    if gas < GAS_ATTESTED {
        return fail(0, Error::OutOfGas);
    }
    let rem = gas - GAS_ATTESTED;
    let now = h.timestamp();
    let r = (|| {
        let mut s = Store(h);
        let (_, payload) = open(&mut s, input)?;
        let np = value::Params::unmarshal(&payload).map_err(|_| Error::Params)?;
        let cur_epoch = s.epoch();
        let cur = s.params(cur_epoch).unwrap_or(value::Params::zero());
        if np.epoch != cur.epoch + 1 {
            return Err(Error::ParamsStep);
        }
        if np.genesis_start != cur.genesis_start {
            return Err(Error::Params);
        }
        np.validate().map_err(|_| Error::Params)?;
        s.put_params_at(&np, now);
        Ok(Vec::new())
    })();
    Outcome {
        result: r,
        gas: rem,
    }
}

/// `applyAnchor(envelope)`: record the A-chain's acceptance of this chain's
/// genesis emission anchor. The generation only advances; `seq_floor` is the
/// first record sequence valid under it.
fn apply_anchor<H: Host>(h: &mut H, input: &[u8], gas: u64, read_only: bool) -> Outcome {
    if read_only {
        return fail(gas, Error::ReadOnly);
    }
    if gas < GAS_ATTESTED {
        return fail(0, Error::OutOfGas);
    }
    let rem = gas - GAS_ATTESTED;
    let now = h.timestamp();
    let r = (|| {
        let mut s = Store(h);
        let (cfg, payload) = open(&mut s, input)?;
        let a = AnchorAttestation::unmarshal(&payload).map_err(|_| Error::BadEnvelope)?;
        if a.chain_id != cfg.chain_id {
            return Err(Error::WrongChain);
        }
        if u64::from(a.generation) <= s.get_u64(slot_of("anchor.gen", &[])) {
            return Err(Error::StaleAnchor);
        }
        if a.seq_floor < s.get_u64(slot_of("anchor.floor", &[])) {
            return Err(Error::VoidedGeneration);
        }
        if s.get_u64(slot_of("anchor.gen", &[])) != 0 {
            // The replay is fixed by the first anchor: era, epochs, root and
            // cumulative never change; a later generation moves the floor and
            // the digest only.
            if u64::from(a.era) != s.get_u64(slot_of("anchor.era", &[]))
                || u64::from(a.replay_epochs) != s.get_u64(slot_of("anchor.replay", &[]))
                || B256::from(a.claims_root) != s.get(slot_of("anchor.root", &[]))
                || a.cumulative != s.get_u256(slot_of("anchor.cum", &[]))
            {
                return Err(Error::VoidedGeneration);
            }
        } else {
            // First anchor: the replayed epochs must have ended by the applied
            // clock, and the cumulative must fit their budgets.
            if a.era > value::MAX_ERA {
                return Err(Error::Anchor);
            }
            let (start, secs, epochs) = era_schedule(&mut s, a.era);
            if a.replay_epochs > epochs {
                return Err(Error::Anchor);
            }
            if a.replay_epochs > 0
                && now < value::epoch_end(start, secs, a.replay_epochs - 1, epochs)
            {
                return Err(Error::Anchor);
            }
            if a.cumulative > value::replay_room(a.era, epochs, a.replay_epochs) {
                return Err(Error::Anchor);
            }
        }
        s.set_u256(slot_of("anchor.cum", &[]), &a.cumulative);
        s.set(slot_of("anchor.root", &[]), B256::from(a.claims_root));
        s.set_u64(slot_of("anchor.era", &[]), u64::from(a.era));
        s.set_u64(slot_of("anchor.replay", &[]), u64::from(a.replay_epochs));
        s.set_u64(slot_of("anchor.gen", &[]), u64::from(a.generation));
        s.set_u64(slot_of("anchor.floor", &[]), a.seq_floor);
        s.set(slot_of("anchor.digest", &[]), B256::from(a.anchor_digest));
        Ok(Vec::new())
    })();
    Outcome {
        result: r,
        gas: rem,
    }
}

/// `params(uint64 epoch)`: epoch 0 is the current set.
fn params<H: Host>(h: &mut H, input: &[u8], gas: u64) -> Outcome {
    if gas < GAS_VIEW {
        return fail(0, Error::OutOfGas);
    }
    let rem = gas - GAS_VIEW;
    if input.len() != 8 {
        return fail(rem, Error::Short);
    }
    let mut s = Store(h);
    let mut e = u64::from_be_bytes(input.try_into().expect("8 bytes"));
    if e == 0 {
        e = s.epoch();
    }
    match s.params(e) {
        Some(p) => done(rem, p.marshal().to_vec()),
        None => fail(rem, Error::UnknownParams),
    }
}

/// `eraMinted(uint32 era)`: what this chain has minted in the era, gross.
fn era_minted<H: Host>(h: &mut H, input: &[u8], gas: u64) -> Outcome {
    if gas < GAS_VIEW {
        return fail(0, Error::OutOfGas);
    }
    let rem = gas - GAS_VIEW;
    if input.len() != 4 {
        return fail(rem, Error::Short);
    }
    let era = u32::from_be_bytes(input.try_into().expect("4 bytes"));
    done(rem, Store(h).local(era).to_be_bytes::<32>().to_vec())
}

/// `claimed(bytes32 claimId)`.
fn claimed<H: Host>(h: &mut H, input: &[u8], gas: u64) -> Outcome {
    if gas < GAS_VIEW {
        return fail(0, Error::OutOfGas);
    }
    let rem = gas - GAS_VIEW;
    if input.len() != 32 {
        return fail(rem, Error::Short);
    }
    let id: [u8; 32] = input.try_into().expect("32 bytes");
    let mut out = vec![0u8; 32];
    out[31] = u8::from(Store(h).claimed(&id));
    done(rem, out)
}

/// Era `era`'s start, length and epoch count, derived from the chain's own
/// history of applied parameters: era j begins when era j-1 ends and runs the
/// length and epoch count of the set in force at its start.
fn era_schedule<L: Ledger>(s: &mut Store<'_, L>, era: u32) -> (u64, u64, u32) {
    let mut start = s.params_at(0).genesis_start;
    let mut j = 0;
    loop {
        let p = s.params_at(start);
        if j == era {
            return (start, p.era_seconds, p.era_epochs);
        }
        start = start.wrapping_add(p.era_seconds);
        j += 1;
    }
}

fn replay_credited_topic() -> B256 {
    B256::from(value::keccak(b"ReplayCredited(bytes32,address,uint256)"))
}

/// `claimReplay(bytes32 key, uint256 amount, bytes32[] proof)`: credit one
/// genesis replay claim against the claims root the A-chain attested. The
/// credit goes to the key's address whoever submits. A claim is one-shot (the
/// spent mark is keyed by the key alone) and the sum of all replay credits never
/// exceeds the anchor's cumulative.
fn claim_replay<H: Host>(
    h: &mut H,
    caller: Address,
    input: &[u8],
    gas: u64,
    read_only: bool,
) -> Outcome {
    if read_only {
        return fail(gas, Error::ReadOnly);
    }
    if gas < GAS_REPLAY {
        return fail(0, Error::OutOfGas);
    }
    let rem = gas - GAS_REPLAY;
    let r = (|| {
        if input.len() < 64
            || !(input.len() - 64).is_multiple_of(32)
            || (input.len() - 64) / 32 > MAX_REPLAY_PROOF
        {
            return Err(Error::Short);
        }
        let mut s = Store(h);
        let cfg = s.active()?;
        let root = s.get(slot_of("anchor.root", &[]));
        if s.get_u64(slot_of("anchor.gen", &[])) == 0 || root == B256::ZERO {
            return Err(Error::NoAnchor);
        }
        let key: [u8; 32] = input[..32].try_into().expect("32 bytes");
        let amount = U256::from_be_slice(&input[32..64]);
        if key[..12] != [0u8; 12] || Address::from_slice(&key[12..]) != caller {
            return Err(Error::Recipient);
        }
        if amount.is_zero() {
            return Err(Error::Recipient);
        }
        let proof: Vec<[u8; 32]> = input[64..].as_chunks::<32>().0.to_vec();
        if !value::verify_claim(&root.0, &key, &amount, &proof) {
            return Err(Error::ReplayProof);
        }
        let spent = slot_of("rspent", &[&key]);
        if s.get(spent) != B256::ZERO {
            return Err(Error::AlreadyClaimed);
        }
        let claimed = s.get_u256(slot_of("replay.claimed", &[]));
        let cum = s.get_u256(slot_of("anchor.cum", &[]));
        let (claimed, over) = claimed.overflowing_add(amount);
        if over || claimed > cum {
            return Err(Error::ReplayCap);
        }
        let to = Address::from_slice(&key[12..]);
        let mut one = [0u8; 32];
        one[0] = 1;
        s.set(spent, B256::from(one));
        s.set_u256(slot_of("replay.claimed", &[]), &claimed);
        credit(h, &cfg, to, amount)?;
        h.log(Log {
            address: super::ADDRESS,
            data: LogData::new_unchecked(
                vec![
                    replay_credited_topic(),
                    B256::from(key),
                    B256::left_padding_from(to.as_slice()),
                ],
                amount.to_be_bytes::<32>().to_vec().into(),
            ),
        });
        Ok(amount.to_be_bytes::<32>().to_vec())
    })();
    Outcome {
        result: r,
        gas: rem,
    }
}

/// `applyAttesters(envelope)`: rotate the pinned A-chain signer set. The
/// envelope must verify under the CURRENT set, carry a handoff for this chain
/// and name generation current + 1 with a valid next set, so a rotation can
/// neither skip a generation nor be replayed. A handoff never carries a Corona
/// key: Go refuses one too, so every implementation agrees on every handoff.
fn apply_attesters<H: Host>(h: &mut H, input: &[u8], gas: u64, read_only: bool) -> Outcome {
    if read_only {
        return fail(gas, Error::ReadOnly);
    }
    if gas < GAS_HANDOFF {
        return fail(0, Error::OutOfGas);
    }
    let rem = gas - GAS_HANDOFF;
    let r = (|| {
        let mut s = Store(h);
        let (cfg, payload) = open(&mut s, input)?;
        let ho = value::Handoff::unmarshal(&payload).map_err(|_| Error::BadEnvelope)?;
        if ho.chain_id != cfg.chain_id {
            return Err(Error::WrongChain);
        }
        if ho.generation != cfg.pin.generation.wrapping_add(1) {
            return Err(Error::Generation);
        }
        ho.validate().map_err(|_| Error::Handoff)?;
        s.put_signers(
            ho.generation,
            ho.threshold,
            &ho.attesters,
            &ho.corona_key,
            ho.key_era,
        );
        Ok(Vec::new())
    })();
    Outcome {
        result: r,
        gas: rem,
    }
}

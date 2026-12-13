// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! The precompile's durable facts, and what a chain says to turn it on.
//!
//! Every fact lives in the precompile account's storage, in one namespace:
//! `key = SHA3-256("lux/ai/state/v1/" || tag || parts)`. It is consensus state,
//! so a restart, a reorg and a state-sync reproduce it exactly, and the layout
//! is the one `luxfi/precompile/ai` writes — a Go node and this crate read the
//! same slots.

use alloy_primitives::{Address, B256, U256};
use sha3::{Digest, Sha3_256};

use super::envelope::{Pin, PK65};
use super::value::{self, Params};
use super::{Error, ADDRESS};

/// Most attesters a config or handoff may pin. 31 is what fits: the largest
/// handoff plus the quorum that must sign it stays under the transaction cap.
pub const MAX_ATTESTERS: usize = super::value::MAX_ATTESTERS;
const PK_WORDS: usize = PK65 / 32;

/// Where the chain's $AI lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asset {
    /// The chain's own coin is $AI.
    Native,
    /// The canonical $AI token: balances at `keccak256(abi.encode(holder,
    /// balance_slot))`, total supply at `supply_slot`. The host coin is never
    /// touched.
    Erc20 {
        token: Address,
        balance_slot: u64,
        supply_slot: u64,
    },
}

/// What a chain says to activate Proof-of-AI crediting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub chain_id: u64,
    pub network_id: u32,
    pub a_chain: [u8; 32],
    pub generation: u64,
    /// The A-chain's Corona group key. This crate has no Ringtail verifier, so
    /// it must be empty: [`verify`](Self::verify) fails closed on any other.
    pub corona_group_key: Vec<u8>,
    pub corona_key_era: u64,
    /// ML-DSA-65 public keys of the A-chain signers.
    pub attesters: Vec<Vec<u8>>,
    pub threshold: u32,
    pub asset: Asset,
    pub genesis_start: u64,
    /// The attested epoch-1 parameters; `None` seeds the HIP-0001 defaults.
    pub params: Option<Params>,
}

impl Config {
    /// What `Configure` refuses, plus what only this crate cannot run: a chain
    /// that pins no attester set would answer every envelope with a refusal, so
    /// it is refused at start instead.
    pub fn verify(&self) -> Result<(), Error> {
        let n = self.attesters.len();
        // Duplicate keys would let one signer fill a quorum twice over.
        let distinct = self
            .attesters
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len();
        if self.chain_id == 0
            || distinct != n
            || self.a_chain == [0u8; 32]
            // This crate has no Ringtail verifier. A pinned Corona key would let
            // a Go node accept envelopes this node refuses, so it is refused at
            // configure time rather than forking at the first Corona-signed mint.
            || !self.corona_group_key.is_empty()
            || n == 0
            || n > MAX_ATTESTERS
            || self.attesters.iter().any(|k| k.len() != PK65)
            // More than two thirds: two conflicting attestations cannot both be
            // signed unless more than a third of the set signs both.
            || self.threshold as usize > n
            || u64::from(self.threshold) * 3 <= n as u64 * 2
        {
            return Err(Error::Config);
        }
        if let Asset::Erc20 {
            token,
            balance_slot,
            supply_slot,
        } = &self.asset
        {
            if token.is_zero() || balance_slot == supply_slot {
                return Err(Error::Config);
            }
        }
        self.genesis_params().map(|_| ())
    }

    /// The epoch-1 set this config seeds: the attested record when given,
    /// otherwise the HIP-0001 defaults. Either way in bounds, for this start.
    pub fn genesis_params(&self) -> Result<Params, Error> {
        let p = match &self.params {
            None => Params::default_at(self.genesis_start),
            Some(p) if p.epoch == 1 && p.genesis_start == self.genesis_start => *p,
            Some(_) => return Err(Error::Config),
        };
        p.validate().map_err(|_| Error::Config)?;
        Ok(p)
    }
}

/// Reads and writes slots of one account, and credits native balances.
pub trait Ledger {
    /// A storage word of `who`.
    fn get(&mut self, who: Address, key: B256) -> B256;
    /// Write a storage word of `who`.
    fn set(&mut self, who: Address, key: B256, value: B256);
}

pub(super) fn slot(tag: &str, parts: &[&[u8]]) -> B256 {
    let mut h = Sha3_256::new();
    h.update(b"lux/ai/state/v1/");
    h.update(tag.as_bytes());
    for p in parts {
        h.update(p);
    }
    B256::from_slice(&h.finalize())
}

fn slot_idx(k: &B256, i: usize) -> B256 {
    slot("idx", &[k.as_slice(), &(i as u64).to_be_bytes()])
}

fn u64_word(v: u64) -> B256 {
    B256::from(U256::from(v))
}

/// The precompile account's namespace over a [`Ledger`].
pub struct Store<'a, L: Ledger>(pub &'a mut L);

impl<L: Ledger> Store<'_, L> {
    pub fn get(&mut self, k: B256) -> B256 {
        self.0.get(ADDRESS, k)
    }

    pub fn set(&mut self, k: B256, v: B256) {
        self.0.set(ADDRESS, k, v);
    }

    pub fn get_u64(&mut self, k: B256) -> u64 {
        let w = self.get(k);
        // A word that does not fit reads as its low 64 bits, as Go's
        // `Big().Uint64()` does.
        u64::from_be_bytes(w.0[24..].try_into().expect("8 bytes"))
    }

    pub fn set_u64(&mut self, k: B256, v: u64) {
        self.set(k, u64_word(v));
    }

    pub fn get_u256(&mut self, k: B256) -> U256 {
        U256::from_be_bytes(self.get(k).0)
    }

    pub fn set_u256(&mut self, k: B256, v: &U256) {
        self.set(k, B256::from(*v));
    }

    pub fn claimed(&mut self, id: &[u8; 32]) -> bool {
        self.get(slot("spent", &[id])) != B256::ZERO
    }

    pub fn epoch(&mut self) -> u64 {
        self.get_u64(slot("par.epoch", &[]))
    }

    pub fn put_params(&mut self, p: &Params) {
        let k = slot("par", &[&p.epoch.to_be_bytes()]);
        let b = p.marshal();
        for i in 0..b.len().div_ceil(32) {
            let mut w = [0u8; 32];
            let end = b.len().min((i + 1) * 32);
            w[..end - i * 32].copy_from_slice(&b[i * 32..end]);
            self.set(slot_idx(&k, i), B256::from(w));
        }
        self.set_u64(slot("par.epoch", &[]), p.epoch);
    }

    /// Store a governed set and the block time the chain applied it. The time
    /// never decreases with the epoch, so `params_at` can bisect.
    pub fn put_params_at(&mut self, p: &Params, now: u64) {
        let prev = self.get_u64(slot("par.at", &[&(p.epoch - 1).to_be_bytes()]));
        self.set_u64(slot("par.at", &[&p.epoch.to_be_bytes()]), now.max(prev));
        self.put_params(p);
    }

    /// The set in force at time `t`: the highest epoch applied by then (epoch 1
    /// is the genesis set, applied at time 0).
    pub fn params_at(&mut self, t: u64) -> Params {
        let (mut lo, mut hi) = (1u64, self.epoch());
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if self.get_u64(slot("par.at", &[&mid.to_be_bytes()])) <= t {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        self.params(lo).unwrap_or(Params::zero())
    }

    /// The set of `epoch`, or `None` if that epoch was never governed in.
    pub fn params(&mut self, epoch: u64) -> Option<Params> {
        if epoch == 0 || epoch > self.epoch() {
            return None;
        }
        let k = slot("par", &[&epoch.to_be_bytes()]);
        let mut b = Vec::with_capacity(96);
        for i in 0..value::PARAMS_SIZE.div_ceil(32) {
            b.extend_from_slice(self.get(slot_idx(&k, i)).as_slice());
        }
        Params::unmarshal(&b[..value::PARAMS_SIZE]).ok()
    }

    /// What this chain has credited in an era, plus its anchored genesis emission.
    pub fn local(&mut self, era: u32) -> U256 {
        self.get_u256(slot("era.local", &[&u64::from(era).to_be_bytes()]))
    }

    fn put_blob(&mut self, tag: &str, b: &[u8]) {
        let old = self.get_u64(slot(&format!("{tag}.len"), &[]));
        for i in 0..b.len().div_ceil(32) {
            let mut w = [0u8; 32];
            let end = b.len().min((i + 1) * 32);
            w[..end - i * 32].copy_from_slice(&b[i * 32..end]);
            self.set(slot(tag, &[&(i as u64).to_be_bytes()]), B256::from(w));
        }
        let mut i = b.len().div_ceil(32);
        while (i as u64) * 32 < old {
            self.set(slot(tag, &[&(i as u64).to_be_bytes()]), B256::ZERO);
            i += 1;
        }
        self.set_u64(slot(&format!("{tag}.len"), &[]), b.len() as u64);
    }

    /// Install one generation of the A-chain signer set: the ML-DSA-65
    /// attesters and threshold, and the Corona group key and its era.
    pub fn put_signers(
        &mut self,
        generation: u64,
        threshold: u32,
        attesters: &[Vec<u8>],
        corona: &[u8],
        key_era: u64,
    ) {
        self.set_u64(slot("cfg.gen", &[]), generation);
        self.set_u64(slot("cfg.thr", &[]), u64::from(threshold));
        let old = self.get_u64(slot("cfg.n", &[]));
        for (i, k) in attesters.iter().enumerate() {
            for w in 0..PK_WORDS {
                let key = slot(
                    "cfg.pk",
                    &[&(i as u64).to_be_bytes(), &(w as u64).to_be_bytes()],
                );
                self.set(key, B256::from_slice(&k[w * 32..(w + 1) * 32]));
            }
        }
        // Shrink: clear the tail.
        let mut i = attesters.len();
        while (i as u64) < old {
            for w in 0..PK_WORDS {
                let key = slot(
                    "cfg.pk",
                    &[&(i as u64).to_be_bytes(), &(w as u64).to_be_bytes()],
                );
                self.set(key, B256::ZERO);
            }
            i += 1;
        }
        self.set_u64(slot("cfg.n", &[]), attesters.len() as u64);
        self.put_blob("cfg.ck", corona);
        self.set_u64(slot("cfg.keyera", &[]), key_era);
    }

    /// Write the chain's config. A later activation never resets governed
    /// parameters, the claim set or the era accounting.
    pub fn put_config(&mut self, c: &Config) {
        self.set_u64(slot("cfg.chain", &[]), c.chain_id);
        self.set_u64(slot("cfg.net", &[]), u64::from(c.network_id));
        self.set(slot("cfg.achain", &[]), B256::from(c.a_chain));
        // The signer set lives in state and is rotated by a signed handoff. A
        // config installs it only the first time, or when it names a newer
        // generation: a re-run never rolls a rotation back.
        let cur = self.get_u64(slot("cfg.gen", &[]));
        if cur == 0 || c.generation > cur {
            self.put_signers(
                c.generation,
                c.threshold,
                &c.attesters,
                &c.corona_group_key,
                c.corona_key_era,
            );
        }
        match &c.asset {
            Asset::Erc20 {
                token,
                balance_slot,
                supply_slot,
            } => {
                self.set(
                    slot("cfg.token", &[]),
                    B256::left_padding_from(token.as_slice()),
                );
                self.set_u64(slot("cfg.mode", &[]), 2);
                self.set_u64(slot("cfg.bslot", &[]), *balance_slot);
                self.set_u64(slot("cfg.sslot", &[]), *supply_slot);
            }
            Asset::Native => {
                self.set_u64(slot("cfg.mode", &[]), 1);
                self.set(slot("cfg.token", &[]), B256::ZERO);
            }
        }
    }

    /// The config as the chain sees it on every call, read back from state.
    pub fn active(&mut self) -> Result<Active, Error> {
        let chain_id = self.get_u64(slot("cfg.chain", &[]));
        if chain_id == 0 {
            return Err(Error::NotConfigured);
        }
        let n = self.get_u64(slot("cfg.n", &[]));
        let mut attesters = Vec::new();
        for i in 0..n {
            let mut k = Vec::with_capacity(PK65);
            for w in 0..PK_WORDS {
                let key = slot("cfg.pk", &[&i.to_be_bytes(), &(w as u64).to_be_bytes()]);
                k.extend_from_slice(self.get(key).as_slice());
            }
            attesters.push(k);
        }
        let token = self.get(slot("cfg.token", &[]));
        let erc20 = self.get_u64(slot("cfg.mode", &[])) == 2;
        Ok(Active {
            chain_id,
            pin: Pin {
                network_id: self.get_u64(slot("cfg.net", &[])) as u32,
                a_chain: self.get(slot("cfg.achain", &[])).0,
                generation: self.get_u64(slot("cfg.gen", &[])),
                corona_key_era: self.get_u64(slot("cfg.keyera", &[])),
                attesters,
                threshold: self.get_u64(slot("cfg.thr", &[])) as u32,
            },
            erc20,
            token: Address::from_slice(&token.0[12..]),
            balance_slot: self.get_u64(slot("cfg.bslot", &[])),
            supply_slot: self.get_u64(slot("cfg.sslot", &[])),
        })
    }
}

/// A [`Config`] as read back from state.
pub struct Active {
    pub chain_id: u64,
    pub pin: Pin,
    pub erc20: bool,
    pub token: Address,
    pub balance_slot: u64,
    pub supply_slot: u64,
}

/// `Configure`: write the config and, on the first activation, the HIP-0001
/// default parameters as epoch 1. A later activation never resets governed
/// parameters, and can never retarget the chain id.
pub fn configure<L: Ledger>(ledger: &mut L, c: &Config) -> Result<(), Error> {
    c.verify()?;
    let gp = c.genesis_params()?;
    let mut s = Store(ledger);
    let prev = s.get_u64(slot("cfg.chain", &[]));
    if prev != 0 && prev != c.chain_id {
        return Err(Error::Config);
    }
    // A config that names its epoch-1 params may not contradict what is held.
    if let (Some(cur), Some(_)) = (s.params(1), &c.params) {
        if cur.marshal() != gp.marshal() {
            return Err(Error::Config);
        }
    }
    s.put_config(c);
    if s.epoch() == 0 {
        s.put_params(&gp);
    }
    Ok(())
}

/// A [`World`](crate::state::World) as a ledger, for the block that turns
/// Proof-of-AI on: genesis and the activating transition write its config
/// before any call can read it.
pub struct WorldLedger<'a>(pub &'a mut crate::state::World);

impl Ledger for WorldLedger<'_> {
    fn get(&mut self, who: Address, key: B256) -> B256 {
        B256::from(self.0.storage(&who, key.into()))
    }

    fn set(&mut self, who: Address, key: B256, value: B256) {
        let mut account = self.0.get(&who).cloned().unwrap_or_default();
        // A nonzero nonce keeps an account holding only storage from being
        // pruned as empty (EIP-161), as Go's `Configure` sets it.
        account.nonce = account.nonce.max(1);
        account.storage.set(&key.into(), value.into());
        self.0.insert(who, account, None);
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The chain as the signer reads it: the precompile's own state layout over
//! whatever can read a storage word.

use alloy_primitives::{Address, B256};
use lux_evm::poai::store::{Active, Store};
use lux_evm::poai::value::Params;
use lux_evm::poai::Ledger;
use sha3::{Digest, Sha3_256};

/// One validator's view of its own chain.
pub trait Chain: Send + Sync {
    fn word(&self, who: Address, key: B256) -> Result<B256, String>;
    /// The next nonce of `who`, pending transactions counted.
    fn nonce(&self, who: Address) -> Result<u64, String>;
    fn send(&self, raw: &[u8]) -> Result<(), String>;
    /// Unix seconds.
    fn now(&self) -> u64;
}

struct Reader<'a> {
    chain: &'a dyn Chain,
    failed: Option<String>,
}

impl Ledger for Reader<'_> {
    fn get(&mut self, who: Address, key: B256) -> B256 {
        self.chain.word(who, key).unwrap_or_else(|e| {
            self.failed = Some(e);
            B256::ZERO
        })
    }
    /// Never called: every use below is a read.
    fn set(&mut self, _who: Address, _key: B256, _value: B256) {
        self.failed = Some("the chain view is read-only".into());
    }
}

fn read<T>(
    chain: &dyn Chain,
    f: impl FnOnce(&mut Store<'_, Reader<'_>>) -> T,
) -> Result<T, String> {
    let mut r = Reader {
        chain,
        failed: None,
    };
    let out = f(&mut Store(&mut r));
    match r.failed {
        Some(e) => Err(format!("cannot read the chain: {e}")),
        None => Ok(out),
    }
}

fn slot(tag: &str) -> B256 {
    let mut h = Sha3_256::new();
    h.update(b"lux/ai/state/v1/");
    h.update(tag.as_bytes());
    B256::from_slice(&h.finalize())
}

/// What the chain holds that a record is derived from.
pub struct View {
    pub active: Active,
    pub params: Params,
    /// The applied anchor's generation; zero before `applyAnchor`.
    pub anchor_gen: u64,
    pub anchor_floor: u64,
    pub anchor_era: u64,
    pub anchor_replay: u64,
}

pub fn view(chain: &dyn Chain) -> Result<View, String> {
    let (active, params, anchor) = read(chain, |s| {
        let epoch = s.epoch();
        let anchor = ["anchor.gen", "anchor.floor", "anchor.era", "anchor.replay"]
            .map(|t| s.get_u64(slot(t)));
        (s.active(), s.params(epoch), anchor)
    })?;
    let [gen, floor, era, replay] = anchor;
    Ok(View {
        active: active.map_err(|e| e.to_string())?,
        params: params.ok_or("the chain holds no parameters")?,
        anchor_gen: gen,
        anchor_floor: floor,
        anchor_era: era,
        anchor_replay: replay,
    })
}

pub fn claimed(chain: &dyn Chain, claim: &[u8; 32]) -> Result<bool, String> {
    read(chain, |s| s.claimed(claim))
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What a validator trusts (`Policy`) and what it accepts as evidence (`Pair`).

use std::collections::HashMap;

use lux_evm::poai::value::{self, AnchorAttestation};
use serde::{Deserialize, Serialize};

use crate::receipt::{self, Compute, Id, Usage};

/// Seconds in one epoch of the HIP-0001 schedule is derived from the chain's
/// parameters; this is how long after an epoch closes before it is settled, so
/// that its evidence has arrived everywhere.
pub const SETTLE: u64 = 3600;

/// `<data>/hanzo/<network>/poai.json`: the inputs no validator may take from a submitter. It
/// must be identical on every validator, or they derive different payloads and
/// reach no quorum.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Policy {
    /// ML-DSA-65 public keys of the Usage issuers, hex, in cert-set index order.
    pub issuers: Vec<String>,
    /// Distinct issuers that must sign a Usage statement.
    pub quorum: usize,
    /// $AI wei one micro-USD of metered usage is worth: the record's fee.
    pub wei_per_micro_usd: u128,
    /// Receipt node id (hex) to the address its provider share is paid to.
    pub operators: HashMap<String, String>,
    /// The one `AnchorAttestation` (124 bytes, hex) this validator signs. An
    /// anchor accepts the genesis supply as replayed emission, so it is signed
    /// only once the owner pins it here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
}

/// A `Policy` decoded.
#[derive(Clone, Debug)]
pub struct Trust {
    pub issuers: Vec<Vec<u8>>,
    pub quorum: usize,
    pub rate: u128,
    pub operators: HashMap<Id, [u8; 20]>,
    pub anchor: Option<AnchorAttestation>,
}

pub fn fixed<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    hex::decode_to_slice(s.strip_prefix("0x").unwrap_or(s), &mut out)
        .map_err(|_| format!("expected {N} bytes of hex"))?;
    Ok(out)
}

pub fn bytes(s: &str) -> Result<Vec<u8>, String> {
    hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|_| "bad hex".to_string())
}

impl Policy {
    pub fn trust(&self) -> Result<Trust, String> {
        let issuers = self
            .issuers
            .iter()
            .map(|k| bytes(k))
            .collect::<Result<Vec<_>, _>>()?;
        if self.quorum == 0 || self.quorum > issuers.len() {
            return Err("poai.json: quorum must be 1 to the number of issuers".into());
        }
        if self.wei_per_micro_usd == 0 {
            return Err("poai.json: wei_per_micro_usd must be set".into());
        }
        let mut operators = HashMap::new();
        for (node, pay) in &self.operators {
            let pay: [u8; 20] = fixed(pay)?;
            if pay == [0; 20] {
                return Err("poai.json: an operator address is zero".into());
            }
            operators.insert(fixed(node)?, pay);
        }
        let anchor = self
            .anchor
            .as_deref()
            .map(|a| AnchorAttestation::unmarshal(&bytes(a)?).map_err(|e| e.to_string()))
            .transpose()?;
        Ok(Trust {
            anchor,
            issuers,
            quorum: self.quorum,
            rate: self.wei_per_micro_usd,
            operators,
        })
    }
}

/// The two statements about one workload, hex on the wire and on disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pair {
    pub compute: String,
    pub node_key: String,
    pub compute_sig: String,
    pub usage: String,
    pub usage_sig: String,
}

/// A verified pair: all a record is derived from.
#[derive(Clone, Copy, Debug)]
pub struct Work {
    pub claim: Id,
    pub leaf: Id,
    pub epoch: u32,
    pub user: [u8; 20],
    pub provider: [u8; 20],
    pub paid_micro_usd: u64,
    pub issued_at: u64,
}

impl Trust {
    /// Join the node's statement and the issuer's for one workload.
    pub fn verify(&self, pair: &Pair, network: u32) -> Result<Work, String> {
        let (cb, ub) = (bytes(&pair.compute)?, bytes(&pair.usage)?);
        let key = bytes(&pair.node_key)?;
        let c = Compute::unmarshal(&cb)?;
        let u = Usage::unmarshal(&ub)?;
        receipt::open_set(
            receipt::DOMAIN_COMPUTE,
            &cb,
            &bytes(&pair.compute_sig)?,
            std::slice::from_ref(&key),
            1,
        )?;
        receipt::open_set(
            receipt::DOMAIN_USAGE,
            &ub,
            &bytes(&pair.usage_sig)?,
            &self.issuers,
            self.quorum,
        )?;
        if c.node != receipt::node_id(&key) {
            return Err("compute names a node other than its signing key".into());
        }
        if c.network != network || u.network != network {
            return Err("statements are for another network".into());
        }
        if (c.workload, c.node, c.model, c.epoch) != (u.workload, u.node, u.model, u.epoch)
            || (c.input_tokens, c.output_tokens) != (u.input_tokens, u.output_tokens)
        {
            return Err("node and issuer describe different work".into());
        }
        if self.operators.get(&c.node) != Some(&u.provider) {
            return Err("not a registered operator and its payout address".into());
        }
        if u.user == [0; 20] {
            return Err("no user".into());
        }
        if c.model == [0; 32]
            || c.compute_ms == 0
            || (c.input_tokens == 0 && c.output_tokens == 0)
            || u.paid_micro_usd == 0
        {
            return Err("no model, compute, tokens or payment".into());
        }
        let claim = value::claim_id(&c.node, &c.workload);
        Ok(Work {
            claim,
            leaf: receipt::leaf(&claim, &cb, &ub),
            epoch: c.epoch,
            user: u.user,
            provider: u.provider,
            paid_micro_usd: u.paid_micro_usd,
            issued_at: c.issued_at,
        })
    }
}

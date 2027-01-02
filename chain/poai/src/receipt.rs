// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Receipt wire version 3 (HIP-1483): the node-signed `Compute` statement and
//! the issuer-signed `Usage` statement, byte for byte as `attestor/receipt`
//! encodes and signs them.
//!
//! A signature is ML-DSA-65, empty context, over the warp ML-DSA lane bytes of
//! `SHA-256(domain || 0 || body)`, carried as a cert set of
//! `[u16 index | 3309-byte signature]` with strictly increasing indices.

use lux_evm::poai::envelope::{signing_bytes, verify_mldsa, CERT_ENTRY, PK65};
use sha2::{Digest, Sha256};

pub const VERSION: u8 = 3;
pub const COMPUTE_SIZE: usize = 1 + 4 + 32 + 32 + 32 + 8 + 8 + 8 + 4 + 8 + 16;
pub const USAGE_SIZE: usize = 1 + 4 + 32 + 32 + 32 + 8 + 8 + 4 + 20 + 20 + 8 + 8;

pub const DOMAIN_COMPUTE: &str = "hanzo/receipt/compute/v3";
pub const DOMAIN_USAGE: &str = "hanzo/receipt/usage/v3";
const DOMAIN_LEAF: &[u8] = b"hanzo/receipt/leaf/v3";
const DOMAIN_NODE: &[u8] = b"hanzo/receipt/node/v3";

pub type Id = [u8; 32];

/// What a node measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Compute {
    pub network: u32,
    pub workload: Id,
    pub node: Id,
    pub model: Id,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub compute_ms: u64,
    pub epoch: u32,
    pub issued_at: u64,
    pub nonce: [u8; 16],
}

/// What the issuer metered and billed for the same workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub network: u32,
    pub workload: Id,
    pub node: Id,
    pub model: Id,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub epoch: u32,
    pub user: [u8; 20],
    pub provider: [u8; 20],
    pub paid_micro_usd: u64,
    pub issued_at: u64,
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let (head, tail) = self.0.split_at(N);
        self.0 = tail;
        head.try_into().expect("N bytes")
    }
    fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.take())
    }
    fn u64(&mut self) -> u64 {
        u64::from_be_bytes(self.take())
    }
}

fn body(b: &[u8], size: usize) -> Result<Reader<'_>, String> {
    if b.len() != size || b[0] != VERSION {
        return Err("receipt: wrong length or version".into());
    }
    Ok(Reader(&b[1..]))
}

impl Compute {
    pub fn marshal(&self) -> Vec<u8> {
        let mut b = vec![VERSION];
        b.extend(self.network.to_be_bytes());
        b.extend(self.workload);
        b.extend(self.node);
        b.extend(self.model);
        b.extend(self.input_tokens.to_be_bytes());
        b.extend(self.output_tokens.to_be_bytes());
        b.extend(self.compute_ms.to_be_bytes());
        b.extend(self.epoch.to_be_bytes());
        b.extend(self.issued_at.to_be_bytes());
        b.extend(self.nonce);
        b
    }

    pub fn unmarshal(b: &[u8]) -> Result<Self, String> {
        let mut r = body(b, COMPUTE_SIZE)?;
        Ok(Self {
            network: r.u32(),
            workload: r.take(),
            node: r.take(),
            model: r.take(),
            input_tokens: r.u64(),
            output_tokens: r.u64(),
            compute_ms: r.u64(),
            epoch: r.u32(),
            issued_at: r.u64(),
            nonce: r.take(),
        })
    }
}

impl Usage {
    pub fn marshal(&self) -> Vec<u8> {
        let mut b = vec![VERSION];
        b.extend(self.network.to_be_bytes());
        b.extend(self.workload);
        b.extend(self.node);
        b.extend(self.model);
        b.extend(self.input_tokens.to_be_bytes());
        b.extend(self.output_tokens.to_be_bytes());
        b.extend(self.epoch.to_be_bytes());
        b.extend(self.user);
        b.extend(self.provider);
        b.extend(self.paid_micro_usd.to_be_bytes());
        b.extend(self.issued_at.to_be_bytes());
        b
    }

    pub fn unmarshal(b: &[u8]) -> Result<Self, String> {
        let mut r = body(b, USAGE_SIZE)?;
        Ok(Self {
            network: r.u32(),
            workload: r.take(),
            node: r.take(),
            model: r.take(),
            input_tokens: r.u64(),
            output_tokens: r.u64(),
            epoch: r.u32(),
            user: r.take(),
            provider: r.take(),
            paid_micro_usd: r.u64(),
            issued_at: r.u64(),
        })
    }
}

/// Names a node by its ML-DSA-65 public key.
pub fn node_id(public: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(DOMAIN_NODE);
    h.update(public);
    h.finalize().into()
}

/// The commitment to one pair: the claim and the exact bytes both parties signed.
pub fn leaf(claim: &Id, compute: &[u8], usage: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(DOMAIN_LEAF);
    h.update(claim);
    h.update(compute);
    h.update(usage);
    h.finalize().into()
}

/// The bytes every signer of a statement signs.
pub fn message(domain: &str, body: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update([0u8]);
    h.update(body);
    signing_bytes(&h.finalize().into())
}

/// At least `quorum` distinct keys of `pinned` signed `body` under `domain`.
pub fn open_set(
    domain: &str,
    body: &[u8],
    set: &[u8],
    pinned: &[Vec<u8>],
    quorum: usize,
) -> Result<(), String> {
    let distinct: std::collections::HashSet<_> = pinned.iter().collect();
    if quorum == 0
        || quorum > pinned.len()
        || distinct.len() != pinned.len()
        || pinned.iter().any(|k| k.len() != PK65)
    {
        return Err("receipt: bad pinned keys".into());
    }
    if set.is_empty() || !set.len().is_multiple_of(CERT_ENTRY) {
        return Err("receipt: signature set is not whole entries".into());
    }
    let msg = message(domain, body);
    let (mut next, mut n) = (0, 0);
    for entry in set.chunks(CERT_ENTRY) {
        let i = usize::from(u16::from_be_bytes([entry[0], entry[1]]));
        if i < next || i >= pinned.len() || !verify_mldsa(&pinned[i], &msg, &entry[2..]) {
            return Err("receipt: invalid signature".into());
        }
        next = i + 1;
        n += 1;
    }
    if n < quorum {
        return Err("receipt: below the issuer quorum".into());
    }
    Ok(())
}

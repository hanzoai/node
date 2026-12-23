// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Settlement: the proposer of an epoch brings every validator the same
//! evidence, collects their signatures and sends the mints.

use std::collections::{BTreeMap, BTreeSet};

use alloy_eips::eip2930::AccessList;
use alloy_primitives::{Bytes, U256};
use lux_evm::poai::envelope::{signing_bytes, verify_mldsa, Message};
use lux_evm::poai::{selector, ADDRESS};
use lux_evm::pq_tx::{derive_pq_address, PqSigScheme, TxPq};
use serde_json::{json, Value};

use crate::evidence::{Pair, SETTLE};
use crate::{attestation, close, envelope, message, records, state, Line, Validator};

/// How long one proposer has before the next attester takes the epoch.
pub const TURN: u64 = 600;
/// Gas of a mint: the precompile's flat price and the calldata of five
/// signatures, under the fee-exempt cap.
pub const GAS: u64 = 1_000_000;

/// Another validator, asked by method name.
pub trait Peer {
    fn call(&self, method: &str, params: Value) -> Result<Value, String>;
}

impl Peer for Validator {
    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        self.handle(method, &params)
    }
}

impl Validator {
    /// Settle every closed epoch this validator is proposing now. Returns the
    /// mints sent, and why each epoch that has evidence sent none.
    pub fn settle(&self, peers: &[&dyn Peer]) -> Result<(usize, Vec<String>), String> {
        let view = state::view(self.chain.as_ref())?;
        let me = self.index(&view)?;
        let n = view.active.pin.attesters.len() as u64;
        let now = self.chain.now();
        let mut sent = 0;
        let mut held_back = Vec::new();
        let address = derive_pq_address(PqSigScheme::MlDsa65, &self.sender_public());
        let mut nonce = self.chain.nonce(address)?;
        if let Some(a) = self.trust.anchor {
            if u64::from(a.generation) == view.anchor_gen + 1 {
                if (now / TURN) % n == me as u64 {
                    match self.anchor(&view, peers, nonce) {
                        Ok(()) => sent += 1,
                        Err(e) => held_back.push(format!("anchor: {e}")),
                    }
                }
                return Ok((sent, held_back));
            }
        }
        if view.anchor_gen == 0 {
            held_back.push("the chain holds no anchor and none is pinned".into());
            return Ok((sent, held_back));
        }
        // Era 0 epochs the anchor replayed are closed to mints.
        for epoch in view.anchor_replay as u32..view.params.era_epochs {
            let cutoff = close(&view, epoch) + SETTLE;
            if cutoff > now {
                break;
            }
            if now > cutoff + view.params.claim_ttl
                || (u64::from(epoch) + (now - cutoff) / TURN) % n != me as u64
            {
                continue;
            }
            match self.epoch(&view, epoch, peers, &mut nonce) {
                Ok(k) => sent += k,
                Err(e) => held_back.push(format!("epoch {epoch}: {e}")),
            }
        }
        Ok((sent, held_back))
    }

    fn epoch(
        &self,
        view: &state::View,
        epoch: u32,
        peers: &[&dyn Peer],
        nonce: &mut u64,
    ) -> Result<usize, String> {
        let ask = json!({ "epoch": epoch });
        let mine = self.status(epoch)?;
        let others: Vec<(&dyn Peer, Value)> = peers
            .iter()
            .filter_map(|p| Some((*p, p.call("poai_status", ask.clone()).ok()?)))
            .collect();

        // What anyone already signed for the epoch is what is proposed again.
        let line: Option<Line> = std::iter::once(&mine)
            .chain(others.iter().map(|(_, s)| s))
            .find_map(|s| serde_json::from_value(s["line"].clone()).ok());
        let held = |s: &Value| -> BTreeSet<String> {
            serde_json::from_value(s["leaves"].clone()).unwrap_or_default()
        };
        let mut want = held(&mine);
        match &line {
            Some(l) => want = l.leaves.iter().cloned().collect(),
            None => others.iter().for_each(|(_, s)| want.extend(held(s))),
        }
        if want.is_empty() {
            return Ok(0);
        }
        // Bring every validator, this one first, the pairs it lacks. A pair a
        // validator refuses stays out, and that validator then refuses to sign.
        let have = held(&mine);
        for leaf in want.difference(&have) {
            for (peer, status) in &others {
                if !held(status).contains(leaf) {
                    continue;
                }
                let Ok(v) = peer.call("poai_pair", json!({ "leaf": leaf })) else {
                    continue;
                };
                let pair: Pair = serde_json::from_value(v).map_err(|e| e.to_string())?;
                if self.put(pair).is_ok() {
                    break;
                }
            }
        }
        let leaves: Vec<String> = want.into_iter().collect();
        for (peer, status) in &others {
            let theirs = held(status);
            for leaf in leaves.iter().filter(|l| !theirs.contains(*l)) {
                if let Ok(pair) = self.pair(leaf) {
                    let value = serde_json::to_value(pair).map_err(|e| e.to_string())?;
                    let _ = peer.call("poai_evidence", value);
                }
            }
        }

        let seq_base = match &line {
            Some(l) => l.seq_base,
            None => std::iter::once(&mine)
                .chain(others.iter().map(|(_, s)| s))
                .filter_map(|s| s["next_seq"].as_u64())
                .fold(view.anchor_floor, u64::max),
        };
        let works = leaves
            .iter()
            .map(|l| {
                let pair = self.pair(l)?;
                self.trust.verify(&pair, self.network)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let records = records(view, self.trust.rate, epoch, seq_base, &works)?;
        let mut open = Vec::new();
        for (i, r) in records.iter().enumerate() {
            if !state::claimed(self.chain.as_ref(), &r.claim_id)? {
                open.push(i);
            }
        }
        if open.is_empty() {
            return Ok(0);
        }

        let candidate = self.candidate(view, epoch, seq_base, leaves)?;
        let candidate = serde_json::to_value(candidate).map_err(|e| e.to_string())?;
        let messages: Vec<_> = records.iter().map(|r| message(view, r)).collect();
        let asked = others.iter().map(|(p, _)| *p).collect();
        let certs = self.collect(view, asked, "poai_sign", candidate, &messages)?;
        for &i in &open {
            let mut data = selector::MINT.to_be_bytes().to_vec();
            data.extend(envelope(messages[i].clone(), &certs[i]));
            self.chain
                .send(&self.transaction(view, *nonce, data.into()))?;
            *nonce += 1;
        }
        Ok(open.len())
    }

    /// Collect the pinned anchor's signatures and send `applyAnchor`.
    fn anchor(&self, view: &state::View, peers: &[&dyn Peer], nonce: u64) -> Result<(), String> {
        let candidate = self.anchor_candidate(view)?;
        let payload = hex::decode(&candidate.payload).map_err(|e| e.to_string())?;
        let messages = [attestation(view, payload)];
        let candidate = serde_json::to_value(candidate).map_err(|e| e.to_string())?;
        let certs = self.collect(
            view,
            peers.to_vec(),
            "poai_sign_anchor",
            candidate,
            &messages,
        )?;
        let mut data = selector::APPLY_ANCHOR.to_be_bytes().to_vec();
        data.extend(envelope(messages[0].clone(), &certs[0]));
        self.chain.send(&self.transaction(view, nonce, data.into()))
    }

    /// Ask this validator and `peers` to sign. Each answer is checked against
    /// the pinned key it claims before it counts; fewer than the threshold is
    /// no certificate.
    fn collect(
        &self,
        view: &state::View,
        peers: Vec<&dyn Peer>,
        method: &str,
        candidate: Value,
        messages: &[Message],
    ) -> Result<Vec<BTreeMap<usize, Vec<u8>>>, String> {
        let mut certs: Vec<BTreeMap<usize, Vec<u8>>> = vec![BTreeMap::new(); messages.len()];
        let mut refusals = Vec::new();
        for peer in std::iter::once(self as &dyn Peer).chain(peers) {
            let answer = match peer.call(method, candidate.clone()) {
                Ok(a) => a,
                Err(e) => {
                    refusals.push(e);
                    continue;
                }
            };
            let Some(i) = answer["index"].as_u64().map(|i| i as usize) else {
                continue;
            };
            let Some(key) = view.active.pin.attesters.get(i) else {
                continue;
            };
            let sigs: Vec<Vec<u8>> = answer["signatures"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| hex::decode(s.as_str()?).ok())
                .collect();
            let good = sigs.len() == messages.len()
                && sigs
                    .iter()
                    .zip(messages)
                    .all(|(s, m)| verify_mldsa(key, &signing_bytes(&m.id()), s));
            if good {
                for (cert, sig) in certs.iter_mut().zip(sigs) {
                    cert.insert(i, sig);
                }
            }
        }
        let threshold = view.active.pin.threshold as usize;
        let signed = certs.first().map_or(0, BTreeMap::len);
        if signed < threshold {
            return Err(format!(
                "{signed} of {threshold} signatures: {}",
                refusals.join("; ")
            ));
        }
        Ok(certs)
    }

    fn sender_public(&self) -> Vec<u8> {
        use ml_dsa::Keypair as _;
        self.sender.verifying_key().encode().to_vec()
    }

    /// The zero-fee type-0x50 call to the precompile.
    fn transaction(&self, view: &state::View, nonce: u64, data: Bytes) -> Vec<u8> {
        TxPq {
            chain_id: view.active.chain_id,
            nonce,
            max_priority_fee_per_gas: 0,
            max_fee_per_gas: 0,
            gas_limit: GAS,
            to: Some(ADDRESS),
            value: U256::ZERO,
            data,
            access_list: AccessList::default(),
            sig_scheme: PqSigScheme::MlDsa65,
            public_key: Bytes::new(),
        }
        .sign_mldsa65(&self.sender)
        .encoded_2718()
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#![deny(warnings)]

//! Proof-of-AI attestation (HIP-0001, HIP-1479): one validator's evidence, its
//! signer, and the settlement of a closed epoch into `mint` transactions.
//!
//! A record is never taken from a caller. A validator derives every record of
//! an epoch from the pairs it verified itself and the chain it runs, and signs
//! those with its own `pq_consensus.key`. It journals what it signed before the
//! signature leaves, so one claim, one sequence number and one epoch each have
//! one payload.

pub mod evidence;
pub mod issuer;
pub mod node;
pub mod receipt;
pub mod settle;
pub mod state;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use lux_consensus::pq::PqSigningKey;
use lux_evm::poai::envelope::{signing_bytes, Envelope, Message, HASH_SUITE, PK65};
use lux_evm::poai::value::{self, AnchorAttestation, Record};
use lux_node::Identity;
use ml_dsa::{MlDsa65, Seed, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};

use evidence::{fixed, Pair, Policy, Trust, Work, SETTLE};
use receipt::{Compute, Id};
use state::{Chain, View};

/// Every verified claim covers one request at full quality: no work verifier
/// scores quality, and a claim is one engine run.
pub const REQUESTS: u32 = 1;
pub const QUALITY: u8 = 100;
/// Most claims of one epoch a validator holds.
pub const EPOCH_MAX: usize = 1024;
/// The context a proposer signs a candidate under; no other signature here uses
/// it, so a candidate is never an attestation.
const CANDIDATE: &[u8] = b"hanzo/poai/candidate/v1";

/// What a proposer asks each attester to sign.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Candidate {
    pub epoch: u32,
    pub seq_base: u64,
    /// Pair leaves, hex, sorted.
    pub leaves: Vec<String>,
    /// The proposer's index in the pinned attester set, and its signature.
    pub proposer: usize,
    pub signature: String,
}

impl Candidate {
    fn digest(&self) -> Vec<u8> {
        let mut h = Sha3_256::new();
        h.update(self.epoch.to_be_bytes());
        h.update(self.seq_base.to_be_bytes());
        for l in &self.leaves {
            h.update((l.len() as u64).to_be_bytes());
            h.update(l.as_bytes());
        }
        h.finalize().to_vec()
    }
}

/// One signed epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Line {
    pub epoch: u32,
    pub seq_base: u64,
    pub leaves: Vec<String>,
    pub claims: Vec<String>,
    /// SHA3-256 over the records, in order.
    pub digest: String,
    /// The first sequence number after this epoch's records.
    pub next_seq: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct Held {
    pair: Pair,
    /// When this validator first held it, unix seconds.
    at: u64,
}

/// What a proposer asks each attester to sign before any mint: the anchor
/// every validator pins.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AnchorCandidate {
    /// The 124-byte `AnchorAttestation`, hex.
    pub payload: String,
    pub proposer: usize,
    pub signature: String,
}

/// The one anchor signed under a generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchored {
    pub generation: u32,
    pub payload: String,
}

/// One journal line.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Entry {
    Epoch(Line),
    Anchor(Anchored),
}

struct Store {
    pairs: BTreeMap<String, (Held, Work)>,
    lines: HashMap<u32, Line>,
    anchors: HashMap<u32, String>,
    journal: File,
}

impl Store {
    fn next_seq(&self) -> u64 {
        self.lines.values().map(|l| l.next_seq).max().unwrap_or(0)
    }
}

/// The signed subject of one record under the chain's pin.
pub fn message(view: &View, record: &Record) -> Message {
    attestation(view, record.marshal().to_vec())
}

/// The signed subject of any attestation payload under the chain's pin.
pub fn attestation(view: &View, payload: Vec<u8>) -> Message {
    let pin = &view.active.pin;
    Message {
        network_id: pin.network_id,
        source_chain: pin.a_chain,
        nebula_root: [0; 32],
        key_era: 0,
        generation: pin.generation,
        hash_suite: HASH_SUITE.into(),
        payload,
    }
}

/// The envelope `mint` takes: the message and its cert set, entries in index
/// order.
pub fn envelope(message: Message, signatures: &BTreeMap<usize, Vec<u8>>) -> Vec<u8> {
    let mut set = Vec::new();
    for (i, sig) in signatures {
        set.extend((*i as u16).to_be_bytes());
        set.extend(sig);
    }
    Envelope {
        message,
        beam_signers: Vec::new(),
        beam_sig: [0; 96],
        corona_sig: Vec::new(),
        mldsa_cert_set: set,
    }
    .marshal()
}

/// When epoch `epoch` of era 0 ends. Settlement is of era 0 only.
pub fn close(view: &View, epoch: u32) -> u64 {
    let p = &view.params;
    value::epoch_end(p.genesis_start, p.era_seconds, epoch, p.era_epochs)
}

/// The records an epoch's work earns, in claim order: the pro-rata share of the
/// epoch budget, under the per-request ceiling, for each claim whose metered
/// payment covers it.
pub fn records(
    view: &View,
    rate: u128,
    epoch: u32,
    seq_base: u64,
    works: &[Work],
) -> Result<Vec<Record>, String> {
    let p = &view.params;
    let chain = view.active.chain_id;
    if view.anchor_gen == 0 {
        return Err("the chain holds no anchor".into());
    }
    if epoch >= p.era_epochs {
        return Err("the epoch is past era 0".into());
    }
    if view.anchor_era == 0 && u64::from(epoch) < view.anchor_replay {
        return Err("the anchor replayed this epoch".into());
    }
    let mut works = works.to_vec();
    works.sort_by_key(|w| w.claim);
    let each = u64::from(REQUESTS) * u64::from(QUALITY);
    let epoch_work = each * works.len() as u64;
    let budget = value::epoch_budget(0, p.era_epochs);
    let issued = close(view, epoch) + SETTLE;
    let mut cumulative = alloy_primitives::U256::ZERO;
    let mut out = Vec::new();
    for w in &works {
        let gross = value::payout(&budget, &p.ceiling, REQUESTS, each, epoch_work);
        let fee = alloy_primitives::U256::from(w.paid_micro_usd)
            .saturating_mul(alloy_primitives::U256::from(rate));
        if gross.is_zero() || fee < gross {
            continue;
        }
        cumulative += gross;
        let r = Record {
            claim_id: w.claim,
            dest_chain: chain,
            user: w.user,
            provider: w.provider,
            quality: QUALITY,
            requests: REQUESTS,
            era: 0,
            epoch,
            era_epochs: p.era_epochs,
            work: each,
            epoch_work,
            epoch_budget: budget,
            gross,
            fee,
            cumulative_after: cumulative,
            params_epoch: p.epoch,
            seq: seq_base + out.len() as u64,
            issued,
            expiry: issued + p.claim_ttl,
        };
        r.check(p).map_err(|e| e.to_string())?;
        out.push(r);
    }
    Ok(out)
}

/// A node-signed v3 `Compute` statement awaiting pairing with an issuer-signed
/// `Usage` statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeStatement {
    pub compute: String,
    pub node_key: String,
    pub compute_sig: String,
}

/// One validator's half of settlement.
pub struct Validator {
    dir: PathBuf,
    identity: Arc<Identity>,
    consensus: Arc<PqSigningKey>,
    sender: SigningKey<MlDsa65>,
    pub trust: Trust,
    pub chain: Arc<dyn Chain>,
    /// The network id receipts name: the chain id.
    pub network: u32,
    /// The chain's native supply at genesis: what an anchor must replay.
    supply: alloy_primitives::U256,
    store: Mutex<Store>,
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut o = OpenOptions::new();
    o.create(true).write(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(tmp, path)
}

fn random() -> Result<[u8; 32], String> {
    let mut b = [0u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(err)?;
    Ok(b)
}

/// The key that sends this validator's mints. It holds no balance and signs
/// nothing but the zero-fee transaction.
fn sender_key(path: &Path) -> Result<SigningKey<MlDsa65>, String> {
    let seed: [u8; 32] = match std::fs::read(path) {
        Ok(raw) => raw
            .try_into()
            .map_err(|_| format!("{} is not a 32-byte seed", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let seed = random()?;
            write_new(path, &seed).map_err(err)?;
            seed
        }
        Err(e) => return Err(err(e)),
    };
    Ok(SigningKey::<MlDsa65>::from_seed(&Seed::from(seed)))
}

type Journal = (HashMap<u32, Line>, HashMap<u32, String>, File);

fn append(journal: &mut File, entry: &Entry) -> Result<(), String> {
    let mut raw = serde_json::to_vec(entry).map_err(err)?;
    raw.push(b'\n');
    journal.write_all(&raw).map_err(err)?;
    journal.sync_all().map_err(err)
}

/// Read the journal. A line without its newline never had its signature
/// returned and is dropped; any other line that does not parse refuses to open.
fn open_journal(path: &Path) -> Result<Journal, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(err(e)),
    };
    let whole = text.rfind('\n').map_or(0, |i| i + 1);
    let mut lines = HashMap::new();
    let mut anchors = HashMap::new();
    for l in text[..whole].lines() {
        match serde_json::from_str(l).map_err(|e| format!("{}: {e}", path.display()))? {
            Entry::Epoch(line) => {
                lines.insert(line.epoch, line);
            }
            Entry::Anchor(a) => {
                anchors.insert(a.generation, a.payload);
            }
        }
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(err)?;
    file.set_len(whole as u64).map_err(err)?;
    file.sync_all().map_err(err)?;
    Ok((lines, anchors, file))
}

impl Validator {
    pub fn open(
        dir: impl Into<PathBuf>,
        identity: Arc<Identity>,
        consensus: Arc<PqSigningKey>,
        policy: &Policy,
        network: u32,
        supply: alloy_primitives::U256,
        chain: Arc<dyn Chain>,
    ) -> Result<Self, String> {
        let dir: PathBuf = dir.into();
        for sub in ["evidence", "compute"] {
            std::fs::create_dir_all(dir.join(sub)).map_err(err)?;
        }
        let trust = policy.trust()?;
        let (lines, anchors, journal) = open_journal(&dir.join("journal"))?;
        let mut pairs = BTreeMap::new();
        for entry in std::fs::read_dir(dir.join("evidence")).map_err(err)? {
            let path = entry.map_err(err)?.path();
            if path.extension().is_none_or(|x| x != "json") {
                continue;
            }
            let held: Held = serde_json::from_slice(&std::fs::read(&path).map_err(err)?)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            // A pair the current policy refuses is not evidence.
            if let Ok(work) = trust.verify(&held.pair, network) {
                pairs.insert(hex::encode(work.leaf), (held, work));
            }
        }
        Ok(Self {
            sender: sender_key(&dir.join("sender.key"))?,
            dir,
            identity,
            consensus,
            trust,
            chain,
            network,
            supply,
            store: Mutex::new(Store {
                pairs,
                lines,
                anchors,
                journal,
            }),
        })
    }

    /// The pinned index of this validator's consensus key.
    pub fn index(&self, view: &View) -> Result<usize, String> {
        view.active
            .pin
            .attesters
            .iter()
            .position(|k| k == self.consensus.public_key())
            .ok_or_else(|| "this validator is not a pinned attester".into())
    }

    /// The compute statement of one engine run on this node, signed with the
    /// node identity key and kept under its workload for the issuer to meter.
    pub fn observe(
        &self,
        workload: Id,
        model: Id,
        input_tokens: u64,
        output_tokens: u64,
        compute_ms: u64,
    ) -> Result<(), String> {
        let path = self
            .dir
            .join("compute")
            .join(format!("{}.json", hex::encode(workload)));
        if path.exists() {
            return Ok(());
        }
        let view = state::view(self.chain.as_ref())?;
        let now = self.chain.now();
        let p = &view.params;
        let secs = p.era_seconds / u64::from(p.era_epochs);
        let since = now
            .checked_sub(p.genesis_start)
            .ok_or("emission has not started")?;
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&random()?[..16]);
        let body = Compute {
            network: self.network,
            workload,
            node: receipt::node_id(self.identity.public()),
            model,
            input_tokens,
            output_tokens,
            compute_ms,
            epoch: u32::try_from(since / secs).map_err(err)?,
            issued_at: now,
            nonce,
        }
        .marshal();
        let sig = self
            .identity
            .sign(&receipt::message(receipt::DOMAIN_COMPUTE, &body), &[])
            .map_err(err)?;
        let mut set = vec![0u8, 0];
        set.extend(sig);
        let out = json!({
            "compute": hex::encode(&body),
            "node_key": hex::encode(self.identity.public()),
            "compute_sig": hex::encode(set),
        });
        write_new(&path, out.to_string().as_bytes()).map_err(err)
    }

    pub fn compute(&self, workload: &str) -> Result<Value, String> {
        let workload: Id = fixed(workload)?;
        let path = self
            .dir
            .join("compute")
            .join(format!("{}.json", hex::encode(workload)));
        let raw = std::fs::read(path).map_err(|_| "no compute receipt for that workload")?;
        serde_json::from_slice(&raw).map_err(err)
    }

    /// Node-signed `Compute` statements recorded on this node that have not yet
    /// been paired into `evidence` or signed into an epoch line.
    pub fn unpaired(&self, limit: usize) -> Result<Vec<ComputeStatement>, String> {
        let limit = limit.clamp(1, 256);
        let s = self.store.lock().map_err(err)?;
        let mut claimed_ids: BTreeSet<String> = s
            .pairs
            .values()
            .map(|(_, w)| hex::encode(w.claim))
            .collect();
        for line in s.lines.values() {
            for c in &line.claims {
                claimed_ids.insert(c.clone());
            }
        }
        drop(s);

        let mut rows: Vec<(u32, u64, String, ComputeStatement)> = Vec::new();
        for entry in std::fs::read_dir(self.dir.join("compute")).map_err(err)? {
            let path = entry.map_err(err)?.path();
            if path.extension().is_none_or(|x| x != "json") {
                continue;
            }
            let Ok(raw) = std::fs::read(&path) else {
                continue;
            };
            let Ok(stmt) = serde_json::from_slice::<ComputeStatement>(&raw) else {
                continue;
            };
            let Ok(cb) = evidence::bytes(&stmt.compute) else {
                continue;
            };
            let Ok(c) = Compute::unmarshal(&cb) else {
                continue;
            };
            let claim_hex = hex::encode(value::claim_id(&c.node, &c.workload));
            if claimed_ids.contains(&claim_hex) {
                continue;
            }
            rows.push((c.epoch, c.issued_at, hex::encode(c.workload), stmt));
        }
        rows.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
        rows.truncate(limit);
        Ok(rows.into_iter().map(|(_, _, _, stmt)| stmt).collect())
    }

    /// Read-only operational summary of this validator's PoAI state.
    pub fn info(&self) -> Result<Value, String> {
        let view = state::view(self.chain.as_ref())?;
        let now = self.chain.now();
        let epoch_secs = view.params.era_seconds / u64::from(view.params.era_epochs);
        let current_epoch = now.saturating_sub(view.params.genesis_start) / epoch_secs;
        let attester_index = self.index(&view).ok();
        let unpaired = self.unpaired(256).map(|v| v.len()).unwrap_or(0);
        let s = self.store.lock().map_err(err)?;
        Ok(json!({
            "network": self.network,
            "chain_id": view.active.chain_id,
            "attesters": view.active.pin.attesters.len(),
            "threshold": view.active.pin.threshold,
            "attester_index": attester_index,
            "anchor_pinned": self.trust.anchor.is_some(),
            "anchor_gen": view.anchor_gen,
            "anchor_floor": view.anchor_floor,
            "anchor_era": view.anchor_era,
            "anchor_replay": view.anchor_replay,
            "current_epoch": current_epoch,
            "issuers": self.trust.issuers.len(),
            "operators": self.trust.operators.len(),
            "held_pairs": s.pairs.len(),
            "settled_epochs": s.lines.len(),
            "next_seq": s.next_seq(),
            "unpaired_compute": unpaired,
        }))
    }

    /// Verify a pair and keep it. Returns its leaf.
    pub fn put(&self, pair: Pair) -> Result<String, String> {
        let work = self.trust.verify(&pair, self.network)?;
        let leaf = hex::encode(work.leaf);
        let claim = hex::encode(work.claim);
        let mut s = self.store.lock().map_err(err)?;
        if s.pairs.contains_key(&leaf) {
            return Ok(leaf);
        }
        if s.lines.contains_key(&work.epoch) {
            return Err("the epoch is already signed".into());
        }
        if s.lines.values().any(|l| l.claims.contains(&claim))
            || s.pairs.values().any(|(_, w)| w.claim == work.claim)
        {
            return Err("the workload is already claimed".into());
        }
        if s.pairs
            .values()
            .filter(|(_, w)| w.epoch == work.epoch)
            .count()
            >= EPOCH_MAX
        {
            return Err("the epoch is full".into());
        }
        let held = Held {
            pair,
            at: self.chain.now(),
        };
        let raw = serde_json::to_vec(&held).map_err(err)?;
        write_new(
            &self.dir.join("evidence").join(format!("{leaf}.json")),
            &raw,
        )
        .map_err(err)?;
        s.pairs.insert(leaf.clone(), (held, work));
        Ok(leaf)
    }

    pub fn pair(&self, leaf: &str) -> Result<Pair, String> {
        let s = self.store.lock().map_err(err)?;
        s.pairs
            .get(leaf)
            .map(|(h, _)| h.pair.clone())
            .ok_or_else(|| "no such pair".into())
    }

    /// The pairs held for an epoch, what this validator signed for it, and the
    /// first sequence number it has not used.
    pub fn status(&self, epoch: u32) -> Result<Value, String> {
        let s = self.store.lock().map_err(err)?;
        let leaves: Vec<&String> = s
            .pairs
            .iter()
            .filter(|(_, (_, w))| w.epoch == epoch)
            .map(|(l, _)| l)
            .collect();
        Ok(json!({ "leaves": leaves, "line": s.lines.get(&epoch), "next_seq": s.next_seq() }))
    }

    /// Sign a proposer's candidate.
    pub fn candidate(
        &self,
        view: &View,
        epoch: u32,
        seq_base: u64,
        leaves: Vec<String>,
    ) -> Result<Candidate, String> {
        let mut c = Candidate {
            epoch,
            seq_base,
            leaves,
            proposer: self.index(view)?,
            signature: String::new(),
        };
        let sig = self
            .consensus
            .sign_ctx(&c.digest(), CANDIDATE)
            .map_err(|e| format!("{e:?}"))?;
        c.signature = hex::encode(sig);
        Ok(c)
    }

    /// Re-derive the candidate's records from this validator's own evidence and
    /// chain, journal them, and sign them. The answer is one signature per
    /// record, in record order.
    pub fn sign(&self, c: &Candidate) -> Result<(usize, Vec<Vec<u8>>), String> {
        let view = state::view(self.chain.as_ref())?;
        let me = self.index(&view)?;
        proposed(&view, c.proposer, &c.digest(), &c.signature)?;
        // No honest sequence runs past every claim an era can hold.
        let last = u64::from(view.params.era_epochs) * EPOCH_MAX as u64;
        if c.epoch >= view.params.era_epochs || c.seq_base > view.anchor_floor.saturating_add(last)
        {
            return Err("epoch or sequence out of range".into());
        }
        let cutoff = close(&view, c.epoch) + SETTLE;
        let now = self.chain.now();
        if now < cutoff {
            return Err("the epoch is not ready to settle".into());
        }
        if now > cutoff + view.params.claim_ttl {
            return Err("the epoch's records would already have expired".into());
        }
        if c.leaves.is_empty() || !c.leaves.windows(2).all(|w| w[0] < w[1]) {
            return Err("leaves must be sorted and distinct".into());
        }

        let mut s = self.store.lock().map_err(err)?;
        let mut works = Vec::with_capacity(c.leaves.len());
        for leaf in &c.leaves {
            let (_, w) = s
                .pairs
                .get(leaf)
                .ok_or_else(|| format!("missing pair {leaf}"))?;
            if w.epoch != c.epoch {
                return Err("a pair belongs to another epoch".into());
            }
            if w.issued_at < view.params.genesis_start || w.issued_at >= close(&view, c.epoch) {
                return Err("work is outside its epoch".into());
            }
            works.push(*w);
        }
        let records = records(&view, self.trust.rate, c.epoch, c.seq_base, &works)?;
        if records.is_empty() {
            return Err("no claim's payment covers its emission".into());
        }
        let mut h = Sha3_256::new();
        for r in &records {
            h.update(r.marshal());
        }
        let line = Line {
            epoch: c.epoch,
            seq_base: c.seq_base,
            leaves: c.leaves.clone(),
            claims: records.iter().map(|r| hex::encode(r.claim_id)).collect(),
            digest: hex::encode(h.finalize()),
            next_seq: c.seq_base + records.len() as u64,
        };
        match s.lines.get(&c.epoch) {
            Some(signed) if *signed == line => {}
            Some(_) => return Err("another payload is already signed for this epoch".into()),
            None => {
                let asked: BTreeSet<&String> = c.leaves.iter().collect();
                if s.pairs
                    .iter()
                    .any(|(l, (h, w))| w.epoch == c.epoch && h.at < cutoff && !asked.contains(l))
                {
                    return Err("the candidate omits evidence held before the cutoff".into());
                }
                if c.seq_base < s.next_seq().max(view.anchor_floor) {
                    return Err("sequence numbers already used or below the anchor floor".into());
                }
                if s.lines
                    .values()
                    .any(|l| l.claims.iter().any(|x| line.claims.contains(x)))
                {
                    return Err("a claim is already signed in another epoch".into());
                }
                append(&mut s.journal, &Entry::Epoch(line.clone()))?;
                s.lines.insert(c.epoch, line);
            }
        }
        let signatures = records
            .iter()
            .map(|r| {
                self.consensus
                    .sign_ctx(&signing_bytes(&message(&view, r).id()), &[])
                    .map_err(|e| format!("{e:?}"))
            })
            .collect::<Result<_, _>>()?;
        Ok((me, signatures))
    }

    /// The pinned anchor as a proposer's candidate.
    pub fn anchor_candidate(&self, view: &View) -> Result<AnchorCandidate, String> {
        let payload = self.trust.anchor.ok_or("no anchor is pinned")?.marshal();
        let proposer = self.index(view)?;
        let sig = self
            .consensus
            .sign_ctx(&payload, CANDIDATE)
            .map_err(|e| format!("{e:?}"))?;
        Ok(AnchorCandidate {
            payload: hex::encode(payload),
            proposer,
            signature: hex::encode(sig),
        })
    }

    /// Whether the chain would take `a` as its next anchor and it replays
    /// exactly the genesis supply.
    fn admissible(&self, view: &View, a: &AnchorAttestation) -> Result<(), String> {
        let p = &view.params;
        if a.chain_id != view.active.chain_id {
            return Err("the anchor is for another chain".into());
        }
        if u64::from(a.generation) != view.anchor_gen + 1 {
            return Err("the anchor is not the next generation".into());
        }
        if a.era != 0
            || a.replay_epochs > p.era_epochs
            || a.cumulative > value::replay_room(0, p.era_epochs, a.replay_epochs)
        {
            return Err("the anchor is outside the schedule".into());
        }
        if a.replay_epochs > 0 && self.chain.now() < close(view, a.replay_epochs - 1) {
            return Err("the replayed epochs have not ended".into());
        }
        if a.cumulative != self.supply {
            return Err("the anchor does not replay the genesis supply".into());
        }
        Ok(())
    }

    /// Sign the anchor this validator pins, once per generation.
    pub fn sign_anchor(&self, c: &AnchorCandidate) -> Result<(usize, Vec<u8>), String> {
        let view = state::view(self.chain.as_ref())?;
        let me = self.index(&view)?;
        let payload = evidence::bytes(&c.payload)?;
        proposed(&view, c.proposer, &payload, &c.signature)?;
        let pinned = self.trust.anchor.ok_or("no anchor is pinned")?;
        if payload != pinned.marshal() {
            return Err("not the anchor pinned here".into());
        }
        self.admissible(&view, &pinned)?;
        let mut s = self.store.lock().map_err(err)?;
        let hexed = hex::encode(&payload);
        match s.anchors.get(&pinned.generation) {
            Some(signed) if *signed == hexed => {}
            Some(_) => return Err("another anchor is signed for this generation".into()),
            None => {
                let entry = Entry::Anchor(Anchored {
                    generation: pinned.generation,
                    payload: hexed.clone(),
                });
                append(&mut s.journal, &entry)?;
                s.anchors.insert(pinned.generation, hexed);
            }
        }
        let sig = self
            .consensus
            .sign_ctx(&signing_bytes(&attestation(&view, payload).id()), &[])
            .map_err(|e| format!("{e:?}"))?;
        Ok((me, sig))
    }

    /// The node RPC methods, all `poai_*`.
    pub fn handle(&self, method: &str, params: &Value) -> Result<Value, String> {
        let p = params.get(0).unwrap_or(params);
        let text = |k: &str| {
            p.get(k)
                .and_then(Value::as_str)
                .ok_or(format!("missing {k}"))
        };
        match method {
            "poai_compute" => self.compute(text("workload")?),
            "poai_unpaired" => {
                let limit = p
                    .get("limit")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(64);
                serde_json::to_value(self.unpaired(limit)?).map_err(err)
            }
            "poai_info" => self.info(),
            "poai_evidence" => {
                let pair: Pair = serde_json::from_value(p.clone()).map_err(err)?;
                Ok(json!({ "leaf": self.put(pair)? }))
            }
            "poai_pair" => serde_json::to_value(self.pair(text("leaf")?)?).map_err(err),
            "poai_status" => {
                let epoch = p
                    .get("epoch")
                    .and_then(Value::as_u64)
                    .and_then(|e| u32::try_from(e).ok())
                    .ok_or("missing epoch")?;
                self.status(epoch)
            }
            "poai_sign" => {
                let c: Candidate = serde_json::from_value(p.clone()).map_err(err)?;
                let (index, sigs) = self.sign(&c)?;
                let sigs: Vec<String> = sigs.iter().map(hex::encode).collect();
                Ok(json!({ "index": index, "signatures": sigs }))
            }
            "poai_sign_anchor" => {
                let c: AnchorCandidate = serde_json::from_value(p.clone()).map_err(err)?;
                let (index, sig) = self.sign_anchor(&c)?;
                Ok(json!({ "index": index, "signatures": [hex::encode(sig)] }))
            }
            _ => Err("unknown method".into()),
        }
    }
}

/// The candidate comes from a pinned attester.
fn proposed(view: &View, proposer: usize, msg: &[u8], signature: &str) -> Result<(), String> {
    let key = view
        .active
        .pin
        .attesters
        .get(proposer)
        .filter(|k| k.len() == PK65)
        .ok_or("unknown proposer")?;
    if !verify_context(key, msg, CANDIDATE, &evidence::bytes(signature)?) {
        return Err("the proposer's signature does not verify".into());
    }
    Ok(())
}

fn verify_context(public: &[u8], msg: &[u8], context: &[u8], sig: &[u8]) -> bool {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, Signature, VerifyingKey};
    let Ok(pk) = EncodedVerifyingKey::<MlDsa65>::try_from(public) else {
        return false;
    };
    let Ok(sig) = EncodedSignature::<MlDsa65>::try_from(sig) else {
        return false;
    };
    let Some(sig) = Signature::<MlDsa65>::decode(&sig) else {
        return false;
    };
    VerifyingKey::<MlDsa65>::decode(&pk).verify_with_context(msg, context, &sig)
}

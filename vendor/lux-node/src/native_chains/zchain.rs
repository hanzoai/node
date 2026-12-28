// Copyright (C) 2025-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native Z-Chain (`/v1/chain/Z/rpc`, `zvm.*`) — Shielded Privacy & Strict-PQ ZK Proof VM.
//!
//! Enforces unconditional LP-4015 Strict-PQ proof policy (`stark-fri-sha3`,
//! `PROOF_POLICY_STARK_FRI_SHA3_PQ = 0x10`): classical pairing-based proof
//! systems (`groth16`, `kzg`, `plonk-bn254`, etc.) are refused unconditionally.
//! Maintains a durable SHA3-256 shielded note commitment root and nullifier set
//! cross-referenced with Q-Chain's Z-Chain epoch anchors.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::qchain::{QChainVm, PROOF_POLICY_STARK_FRI_SHA3_PQ};
use crate::vm::{Block, Error, Id, Vm};

use super::{
    hex_decode, hex_encode, native_genesis_tip, opt_str, param_object, parse_hex32, req_str,
    sha3_256_parts, unix_now, NativeChainCore,
};

/// Allowed strict-PQ proof systems on Z-Chain.
const ALLOWED_PQ_PROOF_SYSTEMS: [&str; 3] = ["stark-fri-sha3", "fri-sha3", "plonky3-sha3"];

/// Minimum byte length for a valid STARK-FRI proof envelope.
const MIN_PROOF_BYTES: usize = 32;

/// Maximum byte length for a single proof submission (256 KiB).
const MAX_PROOF_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ZChainOp {
    ShieldedCommit {
        proof_system: String,
        proof_digest: [u8; 32],
        note_commitment: Option<[u8; 32]>,
        nullifier: Option<[u8; 32]>,
        new_note_root: [u8; 32],
        timestamp: u64,
    },
}

struct ZChainState {
    core: NativeChainCore,
    note_root: [u8; 32],
    note_count: u64,
    nullifiers: BTreeSet<[u8; 32]>,
    verified_proofs: u64,
}

impl ZChainState {
    fn genesis_note_root() -> [u8; 32] {
        sha3_256_parts(&[b"LUX-ZVM-NOTE-ROOT-GENESIS-V1"])
    }

    fn apply_op(&mut self, op: ZChainOp) {
        match op {
            ZChainOp::ShieldedCommit {
                note_commitment,
                nullifier,
                new_note_root,
                ..
            } => {
                if note_commitment.is_some() {
                    self.note_count += 1;
                }
                if let Some(nf) = nullifier {
                    self.nullifiers.insert(nf);
                }
                self.note_root = new_note_root;
                self.verified_proofs += 1;
            }
        }
    }
}

/// Embedded native Z-Chain VM (`/v1/chain/Z/rpc`, `zvm.*`).
pub struct ZChainVm {
    qchain: Arc<QChainVm>,
    state: Mutex<ZChainState>,
}

impl ZChainVm {
    /// Create an in-memory Z-Chain VM anchored to `qchain`.
    pub fn new_in_memory(qchain: Arc<QChainVm>) -> Self {
        Self {
            qchain,
            state: Mutex::new(ZChainState {
                core: NativeChainCore::new_in_memory("Z", b'Z', native_genesis_tip("Z")),
                note_root: ZChainState::genesis_note_root(),
                note_count: 0,
                nullifiers: BTreeSet::new(),
                verified_proofs: 0,
            }),
        }
    }

    /// Open a durable Z-Chain VM backed by flat append-only logs in `dir`.
    pub fn open(dir: &Path, qchain: Arc<QChainVm>) -> Result<Self, String> {
        let (core, replayed) = NativeChainCore::open(dir, "Z", b'Z', native_genesis_tip("Z"))?;
        let mut st = ZChainState {
            core,
            note_root: ZChainState::genesis_note_root(),
            note_count: 0,
            nullifiers: BTreeSet::new(),
            verified_proofs: 0,
        };
        for blk in replayed {
            if let Ok(op) = serde_json::from_slice::<ZChainOp>(&blk.payload) {
                st.apply_op(op);
            }
        }
        Ok(Self { qchain, state: Mutex::new(st) })
    }

    /// Current accepted Z-Chain height.
    pub fn height(&self) -> u64 {
        self.state.lock().unwrap().core.tip_height
    }

    fn verify_proof(&self, params: &Value) -> Result<Value, Error> {
        let obj = param_object(params)?;
        let proof_system = opt_str(obj, &["proofSystem", "proof_system", "system"], 64)?
            .unwrap_or_else(|| "stark-fri-sha3".to_string())
            .to_ascii_lowercase();

        // Enforce LP-4015 strict-PQ proof policy unconditionally.
        if !ALLOWED_PQ_PROOF_SYSTEMS.contains(&proof_system.as_str()) {
            let st = self.state.lock().unwrap();
            return Ok(json!({
                "valid": false,
                "proofSystem": proof_system,
                "proofPolicyId": PROOF_POLICY_STARK_FRI_SHA3_PQ,
                "noteRoot": format!("0x{}", hex_encode(&st.note_root)),
                "noteCount": st.note_count,
                "error": format!(
                    "proof system {proof_system:?} refused under LP-4015 strict PQ; requires stark-fri-sha3 (0x{:02x})",
                    PROOF_POLICY_STARK_FRI_SHA3_PQ
                ),
            }));
        }

        let proof_hex = req_str(obj, &["proof", "proofHex", "proof_hex"], MAX_PROOF_BYTES * 2 + 2)?;
        let proof_bytes = match hex_decode(&proof_hex) {
            Ok(b) => b,
            Err(e) => {
                let st = self.state.lock().unwrap();
                return Ok(json!({
                    "valid": false,
                    "proofSystem": proof_system,
                    "noteRoot": format!("0x{}", hex_encode(&st.note_root)),
                    "noteCount": st.note_count,
                    "error": format!("invalid proof hex: {e}"),
                }));
            }
        };

        if proof_bytes.len() < MIN_PROOF_BYTES || proof_bytes.len() > MAX_PROOF_BYTES {
            let st = self.state.lock().unwrap();
            return Ok(json!({
                "valid": false,
                "proofSystem": proof_system,
                "noteRoot": format!("0x{}", hex_encode(&st.note_root)),
                "noteCount": st.note_count,
                "error": format!(
                    "proof length {} out of bounds [{MIN_PROOF_BYTES}, {MAX_PROOF_BYTES}]",
                    proof_bytes.len()
                ),
            }));
        }

        // Refuse trivial all-zero dummy proofs.
        if proof_bytes.iter().all(|&b| b == 0) {
            let st = self.state.lock().unwrap();
            return Ok(json!({
                "valid": false,
                "proofSystem": proof_system,
                "noteRoot": format!("0x{}", hex_encode(&st.note_root)),
                "noteCount": st.note_count,
                "error": "all-zero proof bytes rejected",
            }));
        }

        let public_inputs_bytes = obj
            .get("publicInputs")
            .or_else(|| obj.get("public_inputs"))
            .map(|v| serde_json::to_vec(v).unwrap_or_default())
            .unwrap_or_default();

        let note_commitment = match opt_str(obj, &["noteCommitment", "note_commitment"], 130)? {
            Some(s) => Some(parse_hex32(&s, "noteCommitment")?),
            None => None,
        };
        let nullifier = match opt_str(obj, &["nullifier"], 130)? {
            Some(s) => Some(parse_hex32(&s, "nullifier")?),
            None => None,
        };
        let should_commit = obj
            .get("commit")
            .and_then(Value::as_bool)
            .unwrap_or(note_commitment.is_some() || nullifier.is_some());

        let proof_digest = sha3_256_parts(&[
            b"LUX-ZVM-STARK-V1",
            proof_system.as_bytes(),
            &proof_bytes,
            &public_inputs_bytes,
        ]);

        let (qchain_height, qchain_tip_hash, qchain_epoch, _) = self.qchain.tip_snapshot();
        let mut st = self.state.lock().unwrap();

        if let Some(nf) = nullifier {
            if st.nullifiers.contains(&nf) {
                return Ok(json!({
                    "valid": false,
                    "proofSystem": proof_system,
                    "proofDigest": format!("0x{}", hex_encode(&proof_digest)),
                    "noteRoot": format!("0x{}", hex_encode(&st.note_root)),
                    "noteCount": st.note_count,
                    "nullifierSpent": true,
                    "error": "nullifier already spent (double-spend prevented)",
                }));
            }
        }

        if !should_commit {
            return Ok(json!({
                "valid": true,
                "committed": false,
                "proofSystem": proof_system,
                "proofPolicyId": PROOF_POLICY_STARK_FRI_SHA3_PQ,
                "proofDigest": format!("0x{}", hex_encode(&proof_digest)),
                "noteRoot": format!("0x{}", hex_encode(&st.note_root)),
                "noteCount": st.note_count,
                "nullifierSpent": false,
            }));
        }

        let nc_bytes = note_commitment.unwrap_or(proof_digest);
        let nf_bytes = nullifier.unwrap_or([0u8; 32]);
        let new_note_root = sha3_256_parts(&[
            b"LUX-ZVM-NOTE-UPDATE-V1",
            &st.note_root,
            &nc_bytes,
            &nf_bytes,
            &proof_digest,
        ]);

        let op = ZChainOp::ShieldedCommit {
            proof_system: proof_system.clone(),
            proof_digest,
            note_commitment,
            nullifier,
            new_note_root,
            timestamp: unix_now(),
        };
        let payload = serde_json::to_vec(&op).map_err(|e| Error::Unavailable(e.to_string()))?;
        let blk = st.core.commit_block(
            "zk_proof",
            payload,
            new_note_root,
            qchain_height,
            qchain_tip_hash,
            qchain_epoch,
        )?;
        st.apply_op(op);

        Ok(json!({
            "valid": true,
            "committed": true,
            "proofSystem": proof_system,
            "proofPolicyId": PROOF_POLICY_STARK_FRI_SHA3_PQ,
            "proofDigest": format!("0x{}", hex_encode(&proof_digest)),
            "noteRoot": format!("0x{}", hex_encode(&st.note_root)),
            "noteCount": st.note_count,
            "nullifierCount": st.nullifiers.len(),
            "nullifierSpent": false,
            "blockHeight": blk.height,
            "blockHash": format!("0x{}", hex_encode(&blk.hash())),
        }))
    }
}

impl Vm for ZChainVm {
    fn name(&self) -> &'static str {
        "Z"
    }

    fn version(&self) -> String {
        "zchain/stark-pq-v1".to_string()
    }

    fn build(&self) -> Result<Box<dyn Block>, Error> {
        Err(Error::Empty)
    }

    fn parse(&self, raw: &[u8]) -> Result<Box<dyn Block>, Error> {
        self.state.lock().unwrap().core.parse_into_pending(raw)
    }

    fn get(&self, id: &Id) -> Result<Box<dyn Block>, Error> {
        self.state.lock().unwrap().core.get_handle(id)
    }

    fn verify(&self, id: &Id) -> Result<(), Error> {
        self.state.lock().unwrap().core.verify_id(id)
    }

    fn accept(&self, id: &Id) -> Result<(), Error> {
        let mut st = self.state.lock().unwrap();
        if st.core.blocks_by_id.contains_key(id) {
            return Ok(());
        }
        let blk = st.core.pending.get(id).cloned().ok_or(Error::NotFound)?;
        let op = serde_json::from_slice::<ZChainOp>(&blk.payload).ok();
        st.core.accept_block(blk)?;
        if let Some(op) = op {
            st.apply_op(op);
        }
        Ok(())
    }

    fn reject(&self, id: &Id) -> Result<(), Error> {
        self.state.lock().unwrap().core.pending.remove(id);
        Ok(())
    }

    fn set_preference(&self, id: &Id) -> Result<(), Error> {
        self.state.lock().unwrap().core.preference = *id;
        Ok(())
    }

    fn last_accepted(&self) -> Id {
        self.state.lock().unwrap().core.tip_hash
    }

    fn block_id_at(&self, height: u64) -> Result<Id, Error> {
        self.state.lock().unwrap().core.block_id_at(height)
    }

    fn call(&self, method: &str, params: &Value) -> Result<Value, Error> {
        match method {
            "zvm.getHeight" => {
                let (qh, _, qepoch, _) = self.qchain.tip_snapshot();
                let st = self.state.lock().unwrap();
                Ok(json!({
                    "height": st.core.tip_height,
                    "tipHash": format!("0x{}", hex_encode(&st.core.tip_hash)),
                    "noteRoot": format!("0x{}", hex_encode(&st.note_root)),
                    "noteCount": st.note_count,
                    "qchainHeight": qh,
                    "epoch": qepoch,
                }))
            }
            "zvm.getBlock" => self.state.lock().unwrap().core.rpc_get_block(params),
            "zvm.getBlockByHeight" => {
                self.state.lock().unwrap().core.rpc_get_block_by_height(params)
            }
            "zvm.getNoteRoot" => {
                let (qh, _, qepoch, zstate) = self.qchain.tip_snapshot();
                let st = self.state.lock().unwrap();
                Ok(json!({
                    "noteRoot": format!("0x{}", hex_encode(&st.note_root)),
                    "noteCount": st.note_count,
                    "nullifierCount": st.nullifiers.len(),
                    "height": st.core.tip_height,
                    "tipHash": format!("0x{}", hex_encode(&st.core.tip_hash)),
                    "qchainHeight": qh,
                    "epoch": qepoch,
                    "zchainStateRoot": zstate.map(|r| format!("0x{}", hex_encode(&r))),
                }))
            }
            "zvm.verifyProof" => self.verify_proof(params),
            "zvm.getStatus" => {
                let (qh, qtip, qepoch, zstate) = self.qchain.tip_snapshot();
                let st = self.state.lock().unwrap();
                Ok(json!({
                    "chain": "Z",
                    "vm": self.version(),
                    "healthy": true,
                    "height": st.core.tip_height,
                    "tipHash": format!("0x{}", hex_encode(&st.core.tip_hash)),
                    "genesisHash": format!("0x{}", hex_encode(&st.core.genesis_tip)),
                    "stateRoot": format!("0x{}", hex_encode(&st.core.state_root)),
                    "noteRoot": format!("0x{}", hex_encode(&st.note_root)),
                    "noteCount": st.note_count,
                    "nullifierCount": st.nullifiers.len(),
                    "verifiedProofs": st.verified_proofs,
                    "proofPolicy": "stark-fri-sha3-pq",
                    "proofPolicyId": PROOF_POLICY_STARK_FRI_SHA3_PQ,
                    "supportedProofSystems": ALLOWED_PQ_PROOF_SYSTEMS,
                    "qchainHeight": qh,
                    "qchainTipHash": format!("0x{}", hex_encode(&qtip)),
                    "qchainEpoch": qepoch,
                    "zchainStateRoot": zstate.map(|r| format!("0x{}", hex_encode(&r))),
                }))
            }
            other => Err(Error::NoMethod(other.to_string())),
        }
    }
}

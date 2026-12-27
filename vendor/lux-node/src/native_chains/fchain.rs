// Copyright (C) 2025-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native F-Chain (`/v1/chain/F/rpc`, `fvm.*`) — Confidential FHE Compute VM.
//!
//! Coordinates encrypted ciphertext tasks across TFHE, CKKS, BFV, and BGV schemes
//! anchored to Quasar / Q-Chain finality headers. Only deterministic SHA3-256
//! ciphertext digests and verifiable result commitments are persisted to the
//! append-only flat journal — raw plaintext never exists on-chain.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::qchain::QChainVm;
use crate::vm::{Block, Error, Id, Vm};

use super::{
    hex_decode, hex_encode, native_genesis_tip, opt_str, opt_u64, param_object, parse_hex32,
    parse_string_param, req_str, sha3_256_parts, unix_now, NativeChainCore,
};

/// Supported lattice FHE schemes on F-Chain.
pub const SUPPORTED_FHE_SCHEMES: [&str; 4] = ["tfhe", "ckks", "bfv", "bgv"];

/// Maximum raw ciphertext payload size per RPC submission (512 KiB).
const MAX_CIPHERTEXT_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiphertextTask {
    pub task_id: [u8; 32],
    pub scheme: String,
    pub operation: String,
    pub ciphertext_digest: [u8; 32],
    pub ciphertext_bytes: usize,
    pub eval_key_id: String,
    pub requester: String,
    pub nonce: u64,
    pub status: String,
    pub result_commitment: [u8; 32],
    pub qchain_height: u64,
    pub block_height: u64,
    pub timestamp: u64,
}

impl CiphertextTask {
    pub fn to_json(&self) -> Value {
        json!({
            "taskId": format!("0x{}", hex_encode(&self.task_id)),
            "scheme": self.scheme,
            "operation": self.operation,
            "ciphertextDigest": format!("0x{}", hex_encode(&self.ciphertext_digest)),
            "ciphertextBytes": self.ciphertext_bytes,
            "evalKeyId": self.eval_key_id,
            "requester": self.requester,
            "nonce": self.nonce,
            "status": self.status,
            "resultCommitment": format!("0x{}", hex_encode(&self.result_commitment)),
            "qchainHeight": self.qchain_height,
            "blockHeight": self.block_height,
            "timestamp": self.timestamp,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum FChainOp {
    CiphertextTask { task: CiphertextTask },
}

struct FChainState {
    core: NativeChainCore,
    tasks: BTreeMap<[u8; 32], CiphertextTask>,
}

impl FChainState {
    fn apply_op(&mut self, op: FChainOp, block_height: u64) {
        match op {
            FChainOp::CiphertextTask { mut task } => {
                task.block_height = block_height;
                self.tasks.insert(task.task_id, task);
            }
        }
    }
}

/// Embedded native F-Chain VM (`/v1/chain/F/rpc`, `fvm.*`).
pub struct FChainVm {
    qchain: Arc<QChainVm>,
    state: Mutex<FChainState>,
}

impl FChainVm {
    /// Create an in-memory F-Chain VM anchored to `qchain`.
    pub fn new_in_memory(qchain: Arc<QChainVm>) -> Self {
        Self {
            qchain,
            state: Mutex::new(FChainState {
                core: NativeChainCore::new_in_memory("F", b'F', native_genesis_tip("F")),
                tasks: BTreeMap::new(),
            }),
        }
    }

    /// Open a durable F-Chain VM backed by flat append-only logs in `dir`.
    pub fn open(dir: &Path, qchain: Arc<QChainVm>) -> Result<Self, String> {
        let (core, replayed) = NativeChainCore::open(dir, "F", b'F', native_genesis_tip("F"))?;
        let mut st = FChainState { core, tasks: BTreeMap::new() };
        for blk in replayed {
            if let Ok(op) = serde_json::from_slice::<FChainOp>(&blk.payload) {
                st.apply_op(op, blk.height);
            }
        }
        Ok(Self { qchain, state: Mutex::new(st) })
    }

    /// Current accepted F-Chain height.
    pub fn height(&self) -> u64 {
        self.state.lock().unwrap().core.tip_height
    }

    fn submit_ciphertext_task(&self, params: &Value) -> Result<Value, Error> {
        let obj = param_object(params)?;
        let scheme = req_str(obj, &["scheme", "fheScheme", "fhe_scheme"], 32)?.to_ascii_lowercase();
        if !SUPPORTED_FHE_SCHEMES.contains(&scheme.as_str()) {
            return Err(Error::BadRequest(format!(
                "unsupported FHE scheme {scheme:?}; expected one of {:?}",
                SUPPORTED_FHE_SCHEMES
            )));
        }
        let operation = req_str(obj, &["operation", "op"], 64)?;
        let requester = req_str(obj, &["requester", "sender", "from"], 128)?;
        let nonce = opt_u64(obj, &["nonce"])?.unwrap_or(0);
        let eval_key_id = opt_str(obj, &["evalKeyId", "eval_key_id"], 128)?
            .unwrap_or_else(|| format!("{scheme}-eval-v1"));

        // Accept either raw hex ciphertext (`ciphertext` / `ciphertextHex`) or
        // a pre-hashed 32-byte `ciphertextDigest` / `ciphertextHash`.
        let (ciphertext_digest, ciphertext_bytes) = if let Some(ct_hex) =
            opt_str(obj, &["ciphertext", "ciphertextHex", "ciphertext_hex"], MAX_CIPHERTEXT_BYTES * 2 + 2)?
        {
            let raw = hex_decode(&ct_hex)
                .map_err(|e| Error::BadRequest(format!("invalid ciphertext hex: {e}")))?;
            if raw.is_empty() || raw.len() > MAX_CIPHERTEXT_BYTES {
                return Err(Error::BadRequest("ciphertext byte length out of bounds".into()));
            }
            let digest = sha3_256_parts(&[b"LUX-FVM-CT-V1", scheme.as_bytes(), &raw]);
            (digest, raw.len())
        } else if let Some(digest_hex) =
            opt_str(obj, &["ciphertextDigest", "ciphertextHash", "ciphertext_digest"], 130)?
        {
            let digest = parse_hex32(&digest_hex, "ciphertextDigest")?;
            let byte_len = opt_u64(obj, &["ciphertextBytes", "ciphertext_bytes"])?.unwrap_or(0) as usize;
            (digest, byte_len)
        } else {
            return Err(Error::BadRequest(
                "missing required field \"ciphertext\" or \"ciphertextDigest\"".into(),
            ));
        };

        let task_id = sha3_256_parts(&[
            b"LUX-FVM-TASK-V1",
            scheme.as_bytes(),
            b"|",
            operation.as_bytes(),
            &ciphertext_digest,
            requester.as_bytes(),
            &nonce.to_be_bytes(),
        ]);

        let (qchain_height, qchain_tip_hash, qchain_epoch, _) = self.qchain.tip_snapshot();
        let mut st = self.state.lock().unwrap();
        if st.tasks.contains_key(&task_id) {
            return Err(Error::Invalid(format!(
                "duplicate FHE ciphertext task 0x{}",
                hex_encode(&task_id)
            )));
        }

        let result_commitment = sha3_256_parts(&[
            b"LUX-FVM-RESULT-COMMIT-V1",
            &task_id,
            &ciphertext_digest,
            &qchain_tip_hash,
        ]);

        let next_height = st.core.tip_height + 1;
        let task = CiphertextTask {
            task_id,
            scheme,
            operation,
            ciphertext_digest,
            ciphertext_bytes,
            eval_key_id,
            requester,
            nonce,
            status: "queued".to_string(),
            result_commitment,
            qchain_height,
            block_height: next_height,
            timestamp: unix_now(),
        };

        let op = FChainOp::CiphertextTask { task };
        let payload = serde_json::to_vec(&op).map_err(|e| Error::Unavailable(e.to_string()))?;
        let next_state_root = sha3_256_parts(&[
            b"LUX-FVM-STATE-V1",
            &st.core.state_root,
            &task_id,
            &result_commitment,
        ]);
        let blk = st.core.commit_block(
            "ciphertext_task",
            payload,
            next_state_root,
            qchain_height,
            qchain_tip_hash,
            qchain_epoch,
        )?;
        st.apply_op(op, blk.height);

        let saved = st.tasks.get(&task_id).expect("inserted").to_json();
        Ok(json!({
            "accepted": true,
            "taskId": format!("0x{}", hex_encode(&task_id)),
            "ciphertextDigest": format!("0x{}", hex_encode(&ciphertext_digest)),
            "resultCommitment": format!("0x{}", hex_encode(&result_commitment)),
            "blockHeight": blk.height,
            "blockHash": format!("0x{}", hex_encode(&blk.hash())),
            "task": saved,
        }))
    }
}

impl Vm for FChainVm {
    fn name(&self) -> &'static str {
        "F"
    }

    fn version(&self) -> String {
        "fchain/fhe-v1".to_string()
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
        let height = blk.height;
        let op = serde_json::from_slice::<FChainOp>(&blk.payload).ok();
        st.core.accept_block(blk)?;
        if let Some(op) = op {
            st.apply_op(op, height);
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
            "fvm.getHeight" => {
                let (qh, qtip, _, _) = self.qchain.tip_snapshot();
                let st = self.state.lock().unwrap();
                Ok(json!({
                    "height": st.core.tip_height,
                    "tipHash": format!("0x{}", hex_encode(&st.core.tip_hash)),
                    "qchainHeight": qh,
                    "qchainTipHash": format!("0x{}", hex_encode(&qtip)),
                    "taskCount": st.tasks.len(),
                }))
            }
            "fvm.getBlock" => self.state.lock().unwrap().core.rpc_get_block(params),
            "fvm.getBlockByHeight" => {
                self.state.lock().unwrap().core.rpc_get_block_by_height(params)
            }
            "fvm.getTask" => {
                let id_hex = parse_string_param(params, &["taskId", "task_id", "id"])?;
                let id = parse_hex32(&id_hex, "taskId")?;
                let st = self.state.lock().unwrap();
                st.tasks
                    .get(&id)
                    .map(CiphertextTask::to_json)
                    .ok_or(Error::NotFound)
            }
            "fvm.submitCiphertextTask" => self.submit_ciphertext_task(params),
            "fvm.getStatus" => {
                let (qh, qtip, qepoch, _) = self.qchain.tip_snapshot();
                let st = self.state.lock().unwrap();
                let queued = st.tasks.values().filter(|t| t.status == "queued").count();
                let evaluated = st.tasks.values().filter(|t| t.status == "evaluated").count();
                Ok(json!({
                    "chain": "F",
                    "vm": self.version(),
                    "healthy": true,
                    "height": st.core.tip_height,
                    "tipHash": format!("0x{}", hex_encode(&st.core.tip_hash)),
                    "genesisHash": format!("0x{}", hex_encode(&st.core.genesis_tip)),
                    "stateRoot": format!("0x{}", hex_encode(&st.core.state_root)),
                    "qchainHeight": qh,
                    "qchainTipHash": format!("0x{}", hex_encode(&qtip)),
                    "qchainEpoch": qepoch,
                    "supportedSchemes": SUPPORTED_FHE_SCHEMES,
                    "totalTasks": st.tasks.len(),
                    "queuedTasks": queued,
                    "evaluatedTasks": evaluated,
                }))
            }
            other => Err(Error::NoMethod(other.to_string())),
        }
    }
}

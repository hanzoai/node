// Copyright (C) 2025-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native A-Chain (`/v1/chain/A/rpc`, `avm.*`) — Proof-of-AI (PoAI) Attestation
//! & Model Registry VM.
//!
//! Records verifiable PoAI compute attestations (with unmodified FIPS 204
//! ML-DSA-65 verification when public key + signature are supplied) and a
//! permissionless on-chain model registry committed into SHA3-256 state roots
//! and anchored to Quasar / Q-Chain finality headers.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::qchain::QChainVm;
use crate::vm::{Block, Error, Id, Vm};

use super::{
    hex_decode, hex_encode, native_genesis_tip, opt_str, opt_u64, param_object, parse_hex32,
    parse_string_param, req_str, sha3_256_parts, unix_now, verify_mldsa65, NativeChainCore,
    MLDSA65_PK_LEN, MLDSA65_SIG_LEN,
};

const MAX_LIST_LIMIT: usize = 256;
const DEFAULT_LIST_LIMIT: usize = 50;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoaiAttestation {
    pub attestation_id: [u8; 32],
    pub model_id: String,
    pub worker_id: String,
    pub input_hash: [u8; 32],
    pub output_hash: [u8; 32],
    pub tee_quote_hash: Option<[u8; 32]>,
    pub compute_units: u64,
    pub epoch: u64,
    pub nonce: u64,
    pub sig_scheme: String,
    pub verified: bool,
    pub qchain_height: u64,
    pub block_height: u64,
    pub timestamp: u64,
}

impl PoaiAttestation {
    pub fn to_json(&self) -> Value {
        json!({
            "attestationId": format!("0x{}", hex_encode(&self.attestation_id)),
            "modelId": self.model_id,
            "workerId": self.worker_id,
            "inputHash": format!("0x{}", hex_encode(&self.input_hash)),
            "outputHash": format!("0x{}", hex_encode(&self.output_hash)),
            "teeQuoteHash": self.tee_quote_hash.map(|h| format!("0x{}", hex_encode(&h))),
            "computeUnits": self.compute_units,
            "epoch": self.epoch,
            "nonce": self.nonce,
            "sigScheme": self.sig_scheme,
            "verified": self.verified,
            "qchainHeight": self.qchain_height,
            "blockHeight": self.block_height,
            "timestamp": self.timestamp,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRecord {
    pub model_id: String,
    pub weights_hash: [u8; 32],
    pub license: String,
    pub publisher: String,
    pub parameters: Option<String>,
    pub registered_at_height: u64,
    pub active: bool,
    pub timestamp: u64,
}

impl ModelRecord {
    pub fn to_json(&self) -> Value {
        json!({
            "modelId": self.model_id,
            "weightsHash": format!("0x{}", hex_encode(&self.weights_hash)),
            "license": self.license,
            "publisher": self.publisher,
            "parameters": self.parameters,
            "registeredAtHeight": self.registered_at_height,
            "active": self.active,
            "timestamp": self.timestamp,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum AChainOp {
    Attestation { attestation: PoaiAttestation },
    RegisterModel { model: ModelRecord },
}

struct AChainState {
    core: NativeChainCore,
    attestations: BTreeMap<[u8; 32], PoaiAttestation>,
    models: BTreeMap<String, ModelRecord>,
    registry_root: [u8; 32],
}

impl AChainState {
    fn genesis_registry_root() -> [u8; 32] {
        sha3_256_parts(&[b"LUX-AVM-MODEL-REGISTRY-GENESIS-V1"])
    }

    fn recompute_registry_root(&mut self) {
        let mut buf = Vec::with_capacity(64 + self.models.len() * 64);
        buf.extend_from_slice(b"LUX-AVM-MODEL-REGISTRY-V1");
        for (id, m) in &self.models {
            buf.extend_from_slice(id.as_bytes());
            buf.push(b'|');
            buf.extend_from_slice(&m.weights_hash);
            buf.push(if m.active { 1 } else { 0 });
        }
        self.registry_root = sha3_256_parts(&[&buf]);
    }

    fn apply_op(&mut self, op: AChainOp, block_height: u64) {
        match op {
            AChainOp::Attestation { mut attestation } => {
                attestation.block_height = block_height;
                self.attestations.insert(attestation.attestation_id, attestation);
            }
            AChainOp::RegisterModel { mut model } => {
                model.registered_at_height = block_height;
                self.models.insert(model.model_id.clone(), model);
                self.recompute_registry_root();
            }
        }
    }
}

/// Embedded native A-Chain VM (`/v1/chain/A/rpc`, `avm.*`).
pub struct AChainVm {
    qchain: Arc<QChainVm>,
    state: Mutex<AChainState>,
}

impl AChainVm {
    /// Create an in-memory A-Chain VM anchored to `qchain`.
    pub fn new_in_memory(qchain: Arc<QChainVm>) -> Self {
        Self {
            qchain,
            state: Mutex::new(AChainState {
                core: NativeChainCore::new_in_memory("A", b'A', native_genesis_tip("A")),
                attestations: BTreeMap::new(),
                models: BTreeMap::new(),
                registry_root: AChainState::genesis_registry_root(),
            }),
        }
    }

    /// Open a durable A-Chain VM backed by flat append-only logs in `dir`.
    pub fn open(dir: &Path, qchain: Arc<QChainVm>) -> Result<Self, String> {
        let (core, replayed) = NativeChainCore::open(dir, "A", b'A', native_genesis_tip("A"))?;
        let mut st = AChainState {
            core,
            attestations: BTreeMap::new(),
            models: BTreeMap::new(),
            registry_root: AChainState::genesis_registry_root(),
        };
        for blk in replayed {
            if let Ok(op) = serde_json::from_slice::<AChainOp>(&blk.payload) {
                st.apply_op(op, blk.height);
            }
        }
        Ok(Self { qchain, state: Mutex::new(st) })
    }

    /// Current accepted A-Chain height.
    pub fn height(&self) -> u64 {
        self.state.lock().unwrap().core.tip_height
    }

    /// Canonical PoAI attestation signing digest verified under FIPS 204 ML-DSA-65.
    pub fn attestation_digest(
        model_id: &str,
        worker_id: &str,
        input_hash: &[u8; 32],
        output_hash: &[u8; 32],
        compute_units: u64,
        epoch: u64,
        nonce: u64,
    ) -> [u8; 32] {
        sha3_256_parts(&[
            b"LUX-AVM-POAI-V1",
            model_id.as_bytes(),
            b"|",
            worker_id.as_bytes(),
            input_hash,
            output_hash,
            &compute_units.to_be_bytes(),
            &epoch.to_be_bytes(),
            &nonce.to_be_bytes(),
        ])
    }

    fn submit_attestation(&self, params: &Value) -> Result<Value, Error> {
        let obj = param_object(params)?;
        let model_id = req_str(obj, &["modelId", "model_id"], 128)?;
        let worker_id = req_str(obj, &["workerId", "worker_id", "nodeId", "nodeID"], 128)?;
        let input_hash = parse_hex32(&req_str(obj, &["inputHash", "input_hash"], 130)?, "inputHash")?;
        let output_hash =
            parse_hex32(&req_str(obj, &["outputHash", "output_hash"], 130)?, "outputHash")?;
        let tee_quote_hash = match opt_str(obj, &["teeQuoteHash", "tee_quote_hash"], 130)? {
            Some(h) => Some(parse_hex32(&h, "teeQuoteHash")?),
            None => None,
        };
        let compute_units = opt_u64(obj, &["computeUnits", "compute_units"])?.unwrap_or(1);
        let (qchain_height, qchain_tip_hash, qchain_epoch, _) = self.qchain.tip_snapshot();
        let epoch = opt_u64(obj, &["epoch"])?.unwrap_or(qchain_epoch.max(1));
        let nonce = opt_u64(obj, &["nonce"])?.unwrap_or(0);
        let sig_scheme = opt_str(obj, &["sigScheme", "sig_scheme", "scheme"], 32)?
            .unwrap_or_else(|| "ml-dsa-65".to_string())
            .to_ascii_lowercase();
        if !matches!(sig_scheme.as_str(), "ml-dsa-65" | "mldsa65" | "pulsar65") {
            return Err(Error::Invalid(format!(
                "unsupported PoAI signature scheme {sig_scheme:?}; strict PQ requires ml-dsa-65 or pulsar65"
            )));
        }

        let attestation_id = Self::attestation_digest(
            &model_id,
            &worker_id,
            &input_hash,
            &output_hash,
            compute_units,
            epoch,
            nonce,
        );

        let mut verified = false;
        let pk_opt = opt_str(obj, &["publicKey", "public_key", "pubkey"], MLDSA65_PK_LEN * 2 + 4)?;
        let sig_opt = opt_str(obj, &["signature", "signatureHex", "signature_hex"], MLDSA65_SIG_LEN * 2 + 4)?;
        if let (Some(pk_hex), Some(sig_hex)) = (pk_opt, sig_opt) {
            let pk = hex_decode(&pk_hex)
                .map_err(|e| Error::BadRequest(format!("invalid publicKey hex: {e}")))?;
            let sig = hex_decode(&sig_hex)
                .map_err(|e| Error::BadRequest(format!("invalid signature hex: {e}")))?;
            verify_mldsa65(&pk, &attestation_id, &sig).map_err(Error::Invalid)?;
            verified = true;
        }

        let mut st = self.state.lock().unwrap();
        if st.attestations.contains_key(&attestation_id) {
            return Err(Error::Invalid(format!(
                "duplicate PoAI attestation 0x{}",
                hex_encode(&attestation_id)
            )));
        }

        let next_height = st.core.tip_height + 1;
        let attestation = PoaiAttestation {
            attestation_id,
            model_id,
            worker_id,
            input_hash,
            output_hash,
            tee_quote_hash,
            compute_units,
            epoch,
            nonce,
            sig_scheme,
            verified,
            qchain_height,
            block_height: next_height,
            timestamp: unix_now(),
        };

        let op = AChainOp::Attestation { attestation };
        let payload = serde_json::to_vec(&op).map_err(|e| Error::Unavailable(e.to_string()))?;
        let next_state_root = sha3_256_parts(&[
            b"LUX-AVM-STATE-V1",
            &st.core.state_root,
            &attestation_id,
            b"POAI",
        ]);
        let blk = st.core.commit_block(
            "poai_attestation",
            payload,
            next_state_root,
            qchain_height,
            qchain_tip_hash,
            qchain_epoch,
        )?;
        st.apply_op(op, blk.height);

        let saved = st.attestations.get(&attestation_id).expect("inserted").to_json();
        Ok(json!({
            "accepted": true,
            "attestationId": format!("0x{}", hex_encode(&attestation_id)),
            "verified": verified,
            "blockHeight": blk.height,
            "blockHash": format!("0x{}", hex_encode(&blk.hash())),
            "attestation": saved,
        }))
    }

    fn register_model(&self, params: &Value) -> Result<Value, Error> {
        let obj = param_object(params)?;
        let model_id = req_str(obj, &["modelId", "model_id", "id"], 128)?;
        let weights_hash = parse_hex32(
            &req_str(obj, &["weightsHash", "weights_hash", "digest"], 130)?,
            "weightsHash",
        )?;
        let license = opt_str(obj, &["license"], 64)?.unwrap_or_else(|| "Apache-2.0".to_string());
        let publisher = req_str(obj, &["publisher", "owner"], 128)?;
        let parameters = opt_str(obj, &["parameters", "params"], 64)?;
        let active = obj.get("active").and_then(Value::as_bool).unwrap_or(true);

        let (qchain_height, qchain_tip_hash, qchain_epoch, _) = self.qchain.tip_snapshot();
        let mut st = self.state.lock().unwrap();
        let next_height = st.core.tip_height + 1;
        let record = ModelRecord {
            model_id: model_id.clone(),
            weights_hash,
            license,
            publisher,
            parameters,
            registered_at_height: next_height,
            active,
            timestamp: unix_now(),
        };

        let op = AChainOp::RegisterModel { model: record };
        let payload = serde_json::to_vec(&op).map_err(|e| Error::Unavailable(e.to_string()))?;
        let next_state_root = sha3_256_parts(&[
            b"LUX-AVM-STATE-V1",
            &st.core.state_root,
            model_id.as_bytes(),
            &weights_hash,
        ]);
        let blk = st.core.commit_block(
            "model_register",
            payload,
            next_state_root,
            qchain_height,
            qchain_tip_hash,
            qchain_epoch,
        )?;
        st.apply_op(op, blk.height);

        let saved = st.models.get(&model_id).expect("inserted").to_json();
        Ok(json!({
            "accepted": true,
            "modelId": model_id,
            "registryRoot": format!("0x{}", hex_encode(&st.registry_root)),
            "blockHeight": blk.height,
            "blockHash": format!("0x{}", hex_encode(&blk.hash())),
            "model": saved,
        }))
    }
}

impl Vm for AChainVm {
    fn name(&self) -> &'static str {
        "A"
    }

    fn version(&self) -> String {
        "achain/poai-v1".to_string()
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
        let op = serde_json::from_slice::<AChainOp>(&blk.payload).ok();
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
            "avm.getHeight" => {
                let (qh, qtip, _, _) = self.qchain.tip_snapshot();
                let st = self.state.lock().unwrap();
                Ok(json!({
                    "height": st.core.tip_height,
                    "tipHash": format!("0x{}", hex_encode(&st.core.tip_hash)),
                    "qchainHeight": qh,
                    "qchainTipHash": format!("0x{}", hex_encode(&qtip)),
                    "attestationCount": st.attestations.len(),
                    "modelCount": st.models.len(),
                }))
            }
            "avm.getBlock" => self.state.lock().unwrap().core.rpc_get_block(params),
            "avm.getBlockByHeight" => {
                self.state.lock().unwrap().core.rpc_get_block_by_height(params)
            }
            "avm.getAttestation" => {
                let id_hex =
                    parse_string_param(params, &["attestationId", "attestation_id", "id"])?;
                let id = parse_hex32(&id_hex, "attestationId")?;
                let st = self.state.lock().unwrap();
                st.attestations
                    .get(&id)
                    .map(PoaiAttestation::to_json)
                    .ok_or(Error::NotFound)
            }
            "avm.getModelRegistry" => {
                let filter_obj = match params {
                    Value::Object(m) => Some(m),
                    Value::Array(arr) => arr.first().and_then(Value::as_object),
                    _ => None,
                };
                // Single-model lookup when positional string or `modelId` is supplied.
                let single_id = match params {
                    Value::Array(arr) if !arr.is_empty() && arr[0].is_string() => {
                        arr[0].as_str().map(str::to_string)
                    }
                    _ => filter_obj.and_then(|o| opt_str(o, &["modelId", "model_id"], 128).ok().flatten()),
                };
                let st = self.state.lock().unwrap();
                if let Some(mid) = single_id {
                    return st.models.get(&mid).map(ModelRecord::to_json).ok_or(Error::NotFound);
                }
                let active_only = filter_obj
                    .and_then(|o| o.get("activeOnly").or_else(|| o.get("active_only")))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let offset = filter_obj
                    .and_then(|o| opt_u64(o, &["offset"]).ok().flatten())
                    .unwrap_or(0) as usize;
                let limit = filter_obj
                    .and_then(|o| opt_u64(o, &["limit"]).ok().flatten())
                    .unwrap_or(DEFAULT_LIST_LIMIT as u64)
                    .min(MAX_LIST_LIMIT as u64) as usize;

                let matching: Vec<&ModelRecord> = st
                    .models
                    .values()
                    .filter(|m| !active_only || m.active)
                    .collect();
                let total = matching.len();
                let models: Vec<Value> = matching
                    .into_iter()
                    .skip(offset)
                    .take(limit)
                    .map(ModelRecord::to_json)
                    .collect();
                Ok(json!({
                    "models": models,
                    "total": total,
                    "offset": offset,
                    "limit": limit,
                    "registryRoot": format!("0x{}", hex_encode(&st.registry_root)),
                    "height": st.core.tip_height,
                    "tipHash": format!("0x{}", hex_encode(&st.core.tip_hash)),
                }))
            }
            "avm.submitAttestation" => self.submit_attestation(params),
            "avm.registerModel" => self.register_model(params),
            "avm.getStatus" => {
                let (qh, qtip, qepoch, _) = self.qchain.tip_snapshot();
                let st = self.state.lock().unwrap();
                Ok(json!({
                    "chain": "A",
                    "vm": self.version(),
                    "healthy": true,
                    "height": st.core.tip_height,
                    "tipHash": format!("0x{}", hex_encode(&st.core.tip_hash)),
                    "genesisHash": format!("0x{}", hex_encode(&st.core.genesis_tip)),
                    "stateRoot": format!("0x{}", hex_encode(&st.core.state_root)),
                    "registryRoot": format!("0x{}", hex_encode(&st.registry_root)),
                    "attestationCount": st.attestations.len(),
                    "modelCount": st.models.len(),
                    "sigScheme": "ml-dsa-65",
                    "qchainHeight": qh,
                    "qchainTipHash": format!("0x{}", hex_encode(&qtip)),
                    "qchainEpoch": qepoch,
                }))
            }
            other => Err(Error::NoMethod(other.to_string())),
        }
    }
}

// Copyright (C) 2025-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native M-Chain / T-Chain (`/v1/chain/M/rpc` and alias `/v1/chain/T/rpc`,
//! `mvm.*` & `tvm.*`) — Permissionless Threshold / MPC Coordination VM.
//!
//! Anchored directly to the live validator committee's ML-DSA-65 public identities
//! and Q-Chain's Pulsar-65 epoch commitment, coordinating threshold key sets and
//! signing requests across CGGMP21, FROST, ML-DSA-65, and Pulsar-65.

mod receipt;
pub use receipt::receipt_digest;
use receipt::Receipt;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::qchain::QChainVm;
use crate::rpc::sanitize_public_value;
use crate::vm::{Block, Error, Id, Vm};

use super::{
    hex_encode, native_genesis_tip, opt_str, opt_u64, param_object, parse_hex32,
    parse_optional_string_param, parse_string_param, req_str, sha3_256_parts, unix_now,
    NativeChainCore,
};

/// Supported MPC / threshold signing protocols on M-Chain / T-Chain.
pub const SUPPORTED_PROTOCOLS: [&str; 4] = ["cggmp21", "frost", "mldsa65", "pulsar65"];

/// Public member descriptor of the threshold MPC committee (zero private IPs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MpcCommitteeMember {
    pub seat: usize,
    pub node_id: String,
    pub connected: bool,
}

/// Live snapshot of the validator committee anchoring M-Chain / T-Chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MpcCommitteeSnapshot {
    pub epoch: u64,
    pub threshold: usize,
    pub members: Vec<MpcCommitteeMember>,
}

impl MpcCommitteeSnapshot {
    /// Canonical 32-byte SHA3-256 commitment over all ordered committee seats.
    pub fn committee_root(&self) -> [u8; 32] {
        let mut parts: Vec<u8> = Vec::with_capacity(64 + self.members.len() * 44);
        parts.extend_from_slice(b"LUX-MVM-COMMITTEE-V1");
        parts.extend_from_slice(&self.epoch.to_be_bytes());
        parts.extend_from_slice(&(self.threshold as u64).to_be_bytes());
        for m in &self.members {
            parts.extend_from_slice(&(m.seat as u64).to_be_bytes());
            parts.extend_from_slice(m.node_id.as_bytes());
            parts.push(b'|');
        }
        sha3_256_parts(&[&parts])
    }
}

/// Provider callback supplying the live public validator committee snapshot.
pub type MpcCommitteeProvider = Arc<dyn Fn() -> MpcCommitteeSnapshot + Send + Sync>;

/// Threshold signing request persisted on M-Chain / T-Chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignRequest {
    pub request_id: [u8; 32],
    pub key_set_id: String,
    pub protocol: String,
    pub message_hash: [u8; 32],
    pub requester: String,
    pub nonce: u64,
    pub threshold: usize,
    pub committee_size: usize,
    pub status: String,
    pub qchain_height: u64,
    pub block_height: u64,
    pub timestamp: u64,
}

impl SignRequest {
    pub fn to_json(&self) -> Value {
        json!({
            "requestId": format!("0x{}", hex_encode(&self.request_id)),
            "keySetId": self.key_set_id,
            "protocol": self.protocol,
            "messageHash": format!("0x{}", hex_encode(&self.message_hash)),
            "requester": self.requester,
            "nonce": self.nonce,
            "threshold": self.threshold,
            "committeeSize": self.committee_size,
            "status": self.status,
            "qchainHeight": self.qchain_height,
            "blockHeight": self.block_height,
            "timestamp": self.timestamp,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum MChainOp {
    SignRequest { request: SignRequest },
    Complete { receipt: Receipt },
}

struct MChainState {
    core: NativeChainCore,
    requests: BTreeMap<[u8; 32], SignRequest>,
    receipts: BTreeMap<Id, Receipt>,
}

impl MChainState {
    fn apply_op(&mut self, op: MChainOp, block_height: u64) {
        match op {
            MChainOp::Complete { receipt } => {
                self.requests.get_mut(&receipt.id).expect("validated request").status = "completed".into();
                self.receipts.insert(receipt.id, receipt);
            }
            MChainOp::SignRequest { mut request } => {
                request.block_height = block_height;
                self.requests.insert(request.request_id, request);
            }
        }
    }
}

/// Embedded native M-Chain / T-Chain VM (`/v1/chain/M/rpc` & `/v1/chain/T/rpc`, `mvm.*` & `tvm.*`).
pub struct MChainVm {
    qchain: Arc<QChainVm>,
    committee_provider: MpcCommitteeProvider,
    state: Mutex<MChainState>,
}

impl MChainVm {
    /// Create an in-memory M-Chain / T-Chain VM anchored to `qchain` and `committee_provider`.
    pub fn new_in_memory(
        qchain: Arc<QChainVm>,
        committee_provider: MpcCommitteeProvider,
    ) -> Self {
        Self {
            qchain,
            committee_provider,
            state: Mutex::new(MChainState {
                core: NativeChainCore::new_in_memory("M", b'M', native_genesis_tip("M")),
                requests: BTreeMap::new(),
                receipts: BTreeMap::new(),
            }),
        }
    }

    /// Open a durable M-Chain / T-Chain VM backed by flat append-only logs in `dir`.
    pub fn open(
        dir: &Path,
        qchain: Arc<QChainVm>,
        committee_provider: MpcCommitteeProvider,
    ) -> Result<Self, String> {
        let (core, replayed) = NativeChainCore::open(dir, "M", b'M', native_genesis_tip("M"))?;
        let mut st = MChainState { core, requests: BTreeMap::new(), receipts: BTreeMap::new() };
        for blk in replayed {
            let op = st.checked_op(&qchain, &blk).map_err(|e| e.to_string())?;
            st.apply_op(op, blk.height);
        }
        Ok(Self { qchain, committee_provider, state: Mutex::new(st) })
    }

    /// Current accepted M-Chain height.
    pub fn height(&self) -> u64 {
        self.state.lock().unwrap().core.tip_height
    }

    fn effective_committee(&self) -> (MpcCommitteeSnapshot, u64, Option<[u8; 48]>) {
        let mut snap = (self.committee_provider)();
        let ec = self.qchain.latest_epoch_commitment();
        let qepoch = ec.as_ref().map(|e| e.epoch).unwrap_or(0);
        if qepoch > snap.epoch {
            snap.epoch = qepoch;
        }
        if snap.epoch == 0 {
            snap.epoch = 1;
        }
        let gpk_hash = ec.map(|e| e.group_public_key_hash);
        (snap, qepoch, gpk_hash)
    }

    fn build_keysets(&self) -> (u64, [u8; 32], Vec<Value>) {
        let (snap, _qepoch, gpk_hash) = self.effective_committee();
        let root = snap.committee_root();
        let ec = self.qchain.latest_epoch_commitment();
        let committee_size = snap.members.len();
        let threshold = snap.threshold;

        let sets = SUPPORTED_PROTOCOLS
            .iter()
            .map(|proto| {
                let key_set_id = format!("{proto}-epoch-{}", snap.epoch);
                let public_key_commitment = if *proto == "pulsar65" {
                    gpk_hash
                        .map(|h| format!("0x{}", hex_encode(&h)))
                        .unwrap_or_else(|| {
                            format!(
                                "0x{}",
                                hex_encode(&sha3_256_parts(&[
                                    b"LUX-MVM-KEYSET-V1",
                                    proto.as_bytes(),
                                    &root,
                                    &snap.epoch.to_be_bytes(),
                                ]))
                            )
                        })
                } else {
                    format!(
                        "0x{}",
                        hex_encode(&sha3_256_parts(&[
                            b"LUX-MVM-KEYSET-V1",
                            proto.as_bytes(),
                            &root,
                            &snap.epoch.to_be_bytes(),
                        ]))
                    )
                };
                let curve = match *proto {
                    "cggmp21" => "secp256k1",
                    "frost" => "ed25519",
                    "mldsa65" => "fips-204-ml-dsa-65",
                    "pulsar65" => "quasar-pulsar-65",
                    _ => "unknown",
                };
                let group_pk = if *proto == "pulsar65" {
                    ec.as_ref().map(|e| format!("0x{}", hex_encode(&e.group_public_key)))
                } else {
                    None
                };
                json!({
                    "keySetId": key_set_id,
                    "protocol": proto,
                    "curve": curve,
                    "epoch": snap.epoch,
                    "threshold": threshold,
                    "committeeSize": committee_size,
                    "committeeRoot": format!("0x{}", hex_encode(&root)),
                    "publicKeyCommitment": public_key_commitment,
                    "groupPublicKey": group_pk,
                    "status": "active",
                })
            })
            .collect();
        (snap.epoch, root, sets)
    }

    fn submit_sign_request(&self, params: &Value) -> Result<Value, Error> {
        let obj = param_object(params)?;
        let protocol = req_str(obj, &["protocol", "scheme"], 32)?.to_ascii_lowercase();
        if !SUPPORTED_PROTOCOLS.contains(&protocol.as_str()) {
            return Err(Error::BadRequest(format!(
                "unsupported MPC protocol {protocol:?}; expected one of {:?}",
                SUPPORTED_PROTOCOLS
            )));
        }
        let msg_hex = req_str(obj, &["messageHash", "message_hash", "digest"], 130)?;
        let message_hash = parse_hex32(&msg_hex, "messageHash")?;
        let requester = req_str(obj, &["requester", "sender", "from"], 128)?;
        let nonce = opt_u64(obj, &["nonce"])?.unwrap_or(0);

        let (snap, _, _) = self.effective_committee();
        let key_set_id = opt_str(obj, &["keySetId", "key_set_id"], 64)?
            .unwrap_or_else(|| format!("{protocol}-epoch-{}", snap.epoch));

        let request_id = sha3_256_parts(&[
            b"LUX-MVM-SIGNREQ-V1",
            key_set_id.as_bytes(),
            b"|",
            protocol.as_bytes(),
            &message_hash,
            requester.as_bytes(),
            &nonce.to_be_bytes(),
        ]);

        let (qchain_height, qchain_tip_hash, qchain_epoch, _) = self.qchain.tip_snapshot();
        let mut st = self.state.lock().unwrap();
        if st.requests.contains_key(&request_id) {
            return Err(Error::Invalid(format!(
                "duplicate signing request 0x{}",
                hex_encode(&request_id)
            )));
        }

        let next_height = st.core.tip_height + 1;
        let request = SignRequest {
            request_id,
            key_set_id,
            protocol,
            message_hash,
            requester,
            nonce,
            threshold: snap.threshold,
            committee_size: snap.members.len(),
            status: "pending".to_string(),
            qchain_height,
            block_height: next_height,
            timestamp: unix_now(),
        };

        let op = MChainOp::SignRequest { request: request.clone() };
        let payload = serde_json::to_vec(&op).map_err(|e| Error::Unavailable(e.to_string()))?;
        let next_state_root = sha3_256_parts(&[
            b"LUX-MVM-STATE-V1",
            &st.core.state_root,
            &request_id,
            b"SIGN_REQ",
        ]);
        let blk = st.core.commit_block(
            "sign_request",
            payload,
            next_state_root,
            qchain_height,
            qchain_tip_hash,
            qchain_epoch,
        )?;
        st.apply_op(op, blk.height);

        let saved = st.requests.get(&request_id).expect("inserted").to_json();
        Ok(json!({
            "accepted": true,
            "requestId": format!("0x{}", hex_encode(&request_id)),
            "blockHeight": blk.height,
            "blockHash": format!("0x{}", hex_encode(&blk.hash())),
            "request": saved,
        }))
    }
}

impl Vm for MChainVm {
    fn name(&self) -> &'static str {
        "M"
    }

    fn version(&self) -> String {
        "mchain/threshold-v1".to_string()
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
        let st = self.state.lock().unwrap();
        st.core.verify_id(id)?;
        if let Some(blk) = st.core.pending.get(id) {
            st.checked_op(&self.qchain, blk)?;
        }
        Ok(())
    }

    fn accept(&self, id: &Id) -> Result<(), Error> {
        let mut st = self.state.lock().unwrap();
        if st.core.blocks_by_id.contains_key(id) {
            return Ok(());
        }
        let blk = st.core.pending.get(id).cloned().ok_or(Error::NotFound)?;
        let height = blk.height;
        let op = st.checked_op(&self.qchain, &blk)?;
        st.core.accept_block(blk)?;
        st.apply_op(op, height);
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
        let Some(action) = method.strip_prefix("mvm.").or_else(|| method.strip_prefix("tvm.")) else {
            return Err(Error::NoMethod(method.to_string()));
        };
        match action {
            "getHeight" => {
                let (qh, _, qepoch, _) = self.qchain.tip_snapshot();
                let (snap, _, _) = self.effective_committee();
                let st = self.state.lock().unwrap();
                Ok(json!({
                    "height": st.core.tip_height,
                    "tipHash": format!("0x{}", hex_encode(&st.core.tip_hash)),
                    "epoch": snap.epoch,
                    "qchainHeight": qh,
                    "qchainEpoch": qepoch,
                    "requestCount": st.requests.len(),
                }))
            }
            "getBlock" => self.state.lock().unwrap().core.rpc_get_block(params),
            "getBlockByHeight" => {
                self.state.lock().unwrap().core.rpc_get_block_by_height(params)
            }
            "getCommittee" => {
                let (snap, qepoch, gpk_hash) = self.effective_committee();
                let root = snap.committee_root();
                let mut val = json!({
                    "epoch": snap.epoch,
                    "qchainEpoch": qepoch,
                    "committeeRoot": format!("0x{}", hex_encode(&root)),
                    "threshold": snap.threshold,
                    "committeeSize": snap.members.len(),
                    "protocols": SUPPORTED_PROTOCOLS,
                    "groupPublicKeyHash": gpk_hash.map(|h| format!("0x{}", hex_encode(&h))),
                    "members": snap.members.iter().map(|m| json!({
                        "seat": m.seat,
                        "nodeID": m.node_id,
                        "connected": m.connected,
                        "protocols": SUPPORTED_PROTOCOLS,
                    })).collect::<Vec<_>>(),
                });
                sanitize_public_value(&mut val);
                Ok(val)
            }
            "getKeySet" => {
                let (epoch, root, sets) = self.build_keysets();
                if let Some(selector) =
                    parse_optional_string_param(params, &["keySetId", "key_set_id", "protocol"])?
                {
                    let want = selector.trim().to_ascii_lowercase();
                    return sets
                        .into_iter()
                        .find(|ks| {
                            ks["keySetId"]
                                .as_str()
                                .is_some_and(|s| s.eq_ignore_ascii_case(&want))
                                || ks["protocol"]
                                    .as_str()
                                    .is_some_and(|s| s.eq_ignore_ascii_case(&want))
                        })
                        .ok_or(Error::NotFound);
                }
                Ok(json!({
                    "epoch": epoch,
                    "committeeRoot": format!("0x{}", hex_encode(&root)),
                    "keySets": sets,
                }))
            }
            "getSignRequest" => {
                let id_hex = parse_string_param(params, &["requestId", "request_id", "id"])?;
                let id = parse_hex32(&id_hex, "requestId")?;
                let st = self.state.lock().unwrap();
                st.result(&self.qchain, id)
            }
            "submitSignResult" => self.submit_result(params),
            "getReceiptDigest" => {
                let value = parse_string_param(params, &["requestId", "id"])?;
                let id = parse_hex32(&value, "requestId")?;
                let st = self.state.lock().unwrap();
                st.challenge(&self.qchain, id).map(|(json, _, _)| json)
            }
            "submitSignRequest" => self.submit_sign_request(params),
            "getStatus" => {
                let (qh, qtip, qepoch, _) = self.qchain.tip_snapshot();
                let (snap, _, _) = self.effective_committee();
                let st = self.state.lock().unwrap();
                let pending = st.requests.values().filter(|r| r.status == "pending").count();
                let completed = st.requests.values().filter(|r| r.status == "completed").count();
                Ok(json!({
                    "chain": "M",
                    "aliases": ["M", "T"],
                    "vm": self.version(),
                    "healthy": true,
                    "height": st.core.tip_height,
                    "tipHash": format!("0x{}", hex_encode(&st.core.tip_hash)),
                    "genesisHash": format!("0x{}", hex_encode(&st.core.genesis_tip)),
                    "stateRoot": format!("0x{}", hex_encode(&st.core.state_root)),
                    "epoch": snap.epoch,
                    "committeeSize": snap.members.len(),
                    "threshold": snap.threshold,
                    "supportedProtocols": SUPPORTED_PROTOCOLS,
                    "qchainHeight": qh,
                    "qchainTipHash": format!("0x{}", hex_encode(&qtip)),
                    "qchainEpoch": qepoch,
                    "totalSignRequests": st.requests.len(),
                    "pendingSignRequests": pending,
                    "completedSignRequests": completed,
                }))
            }
            _ => Err(Error::NoMethod(method.to_string())),
        }
    }
}

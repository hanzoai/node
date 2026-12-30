// Copyright (C) 2025-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native B-Chain (`/v1/chain/B/rpc`, `bvm.*`) — Permissionless Cross-Chain Bridge VM.
//!
//! State transitions are anchored to Q-Chain / Warp finality headers and persisted
//! in an append-only flat journal (`blocks.log`). Every lock proof is replay-protected
//! by its deterministic SHA3-256 `transferId`; mint attestations verify FIPS 204
//! ML-DSA-65 / Pulsar-65 signatures when key material or a Q-Chain epoch commitment
//! is present.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::qchain::{QBlock, QChainVm, PULSAR65_PK_LEN, PULSAR65_SIG_LEN};
use crate::vm::{Block, Error, Id, Vm};

use super::bchain_bridge_rpc::{
    rpc_bridge_estimate_fee, rpc_bridge_get_info, rpc_bvm_get_status, BridgeInfoInput,
};
use super::{
    hex_decode, hex_encode, native_genesis_tip, opt_str, opt_u64, param_object, parse_hex32,
    parse_string_param, req_str, req_u64, sha3_256_parts, unix_now, verify_mldsa65,
    NativeChainCore,
};

const MAX_LIST_LIMIT: usize = 256;
const DEFAULT_LIST_LIMIT: usize = 50;
const MAX_WARP_PROOF_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransferStatus {
    Locked,
    Attested,
    Minted,
}

impl TransferStatus {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Locked => "locked",
            Self::Attested => "attested",
            Self::Minted => "minted",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintAttestation {
    pub attester: String,
    pub scheme: String,
    pub signature_hex: String,
    pub qchain_height: u64,
    pub verified: bool,
    pub timestamp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeTransfer {
    pub transfer_id: [u8; 32],
    pub source_chain_id: u64,
    pub dest_chain_id: u64,
    pub token: String,
    pub sender: String,
    pub recipient: String,
    pub amount: String,
    pub nonce: u64,
    pub lock_tx_hash: [u8; 32],
    pub lock_block_height: u64,
    pub warp_proof_hash: [u8; 32],
    pub qchain_height: u64,
    pub qchain_tip_hash: [u8; 32],
    pub status: TransferStatus,
    pub attestations: Vec<MintAttestation>,
    pub mint_tx_hash: Option<[u8; 32]>,
    pub created_at_height: u64,
    pub updated_at_height: u64,
    pub timestamp: u64,
}

impl BridgeTransfer {
    pub fn to_json(&self) -> Value {
        json!({
            "transferId": format!("0x{}", hex_encode(&self.transfer_id)),
            "sourceChainId": self.source_chain_id,
            "destChainId": self.dest_chain_id,
            "token": self.token,
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": self.amount,
            "nonce": self.nonce,
            "lockTxHash": format!("0x{}", hex_encode(&self.lock_tx_hash)),
            "lockBlockHeight": self.lock_block_height,
            "warpProofHash": format!("0x{}", hex_encode(&self.warp_proof_hash)),
            "qchainHeight": self.qchain_height,
            "qchainTipHash": format!("0x{}", hex_encode(&self.qchain_tip_hash)),
            "status": self.status.as_str(),
            "attestationCount": self.attestations.len(),
            "attestations": self.attestations.iter().map(|a| json!({
                "attester": a.attester,
                "scheme": a.scheme,
                "signature": a.signature_hex,
                "qchainHeight": a.qchain_height,
                "verified": a.verified,
                "timestamp": a.timestamp,
            })).collect::<Vec<_>>(),
            "mintTxHash": self.mint_tx_hash.map(|h| format!("0x{}", hex_encode(&h))),
            "createdAtHeight": self.created_at_height,
            "updatedAtHeight": self.updated_at_height,
            "timestamp": self.timestamp,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum BChainOp {
    LockProof {
        transfer: BridgeTransfer,
    },
    MintAttestation {
        transfer_id: [u8; 32],
        attestation: MintAttestation,
        mint_tx_hash: Option<[u8; 32]>,
    },
}

struct BChainState {
    core: NativeChainCore,
    transfers: BTreeMap<[u8; 32], BridgeTransfer>,
    transfer_order: Vec<[u8; 32]>,
    threshold: usize,
}

impl BChainState {
    fn apply_op(&mut self, op: BChainOp, block_height: u64) {
        match op {
            BChainOp::LockProof { mut transfer } => {
                transfer.created_at_height = block_height;
                transfer.updated_at_height = block_height;
                let id = transfer.transfer_id;
                if !self.transfers.contains_key(&id) {
                    self.transfer_order.push(id);
                }
                self.transfers.insert(id, transfer);
            }
            BChainOp::MintAttestation { transfer_id, attestation, mint_tx_hash } => {
                if let Some(t) = self.transfers.get_mut(&transfer_id) {
                    if !t.attestations.iter().any(|a| a.attester == attestation.attester) {
                        t.attestations.push(attestation);
                    }
                    if let Some(mh) = mint_tx_hash {
                        t.mint_tx_hash = Some(mh);
                    }
                    t.status = if t.mint_tx_hash.is_some() {
                        TransferStatus::Minted
                    } else if t.attestations.len() >= self.threshold {
                        TransferStatus::Attested
                    } else {
                        TransferStatus::Locked
                    };
                    t.updated_at_height = block_height;
                }
            }
        }
    }
}

/// Embedded native B-Chain VM (`/v1/chain/B/rpc`, `bvm.*`).
pub struct BChainVm {
    qchain: Arc<QChainVm>,
    state: Mutex<BChainState>,
}

impl BChainVm {
    /// Create an in-memory B-Chain VM anchored to `qchain`.
    pub fn new_in_memory(qchain: Arc<QChainVm>) -> Self {
        Self {
            qchain,
            state: Mutex::new(BChainState {
                core: NativeChainCore::new_in_memory("B", b'B', native_genesis_tip("B")),
                transfers: BTreeMap::new(),
                transfer_order: Vec::new(),
                threshold: 1,
            }),
        }
    }

    /// Open a durable B-Chain VM backed by flat append-only logs in `dir`.
    pub fn open(dir: &Path, qchain: Arc<QChainVm>) -> Result<Self, String> {
        let (core, replayed) = NativeChainCore::open(dir, "B", b'B', native_genesis_tip("B"))?;
        let mut st = BChainState {
            core,
            transfers: BTreeMap::new(),
            transfer_order: Vec::new(),
            threshold: 1,
        };
        for blk in replayed {
            if let Ok(op) = serde_json::from_slice::<BChainOp>(&blk.payload) {
                st.apply_op(op, blk.height);
            }
        }
        Ok(Self { qchain, state: Mutex::new(st) })
    }

    pub(super) fn hold_validator_writes(&self) {
        self.state.lock().unwrap().core.validator_hold = true;
    }

    /// Current accepted B-Chain height.
    pub fn height(&self) -> u64 {
        self.state.lock().unwrap().core.tip_height
    }

    /// Compute canonical deterministic transfer ID for replay protection.
    pub fn compute_transfer_id(
        source_chain_id: u64,
        dest_chain_id: u64,
        token: &str,
        sender: &str,
        recipient: &str,
        amount: &str,
        nonce: u64,
        lock_tx_hash: &[u8; 32],
    ) -> [u8; 32] {
        sha3_256_parts(&[
            b"LUX-BVM-TRANSFER-V1",
            &source_chain_id.to_be_bytes(),
            &dest_chain_id.to_be_bytes(),
            token.as_bytes(),
            b"|",
            sender.as_bytes(),
            b"|",
            recipient.as_bytes(),
            b"|",
            amount.as_bytes(),
            &nonce.to_be_bytes(),
            lock_tx_hash,
        ])
    }

    /// Canonical message digest signed by ML-DSA-65 / Pulsar-65 mint attesters.
    pub fn mint_attestation_digest(
        transfer_id: &[u8; 32],
        dest_chain_id: u64,
        amount: &str,
    ) -> [u8; 32] {
        sha3_256_parts(&[
            b"LUX-BVM-MINT-V1",
            transfer_id,
            &dest_chain_id.to_be_bytes(),
            amount.as_bytes(),
        ])
    }

    fn submit_lock_proof(&self, params: &Value) -> Result<Value, Error> {
        let obj = param_object(params)?;
        let source_chain_id = req_u64(obj, &["sourceChainId", "source_chain_id"])?;
        let dest_chain_id = req_u64(obj, &["destChainId", "dest_chain_id"])?;
        if source_chain_id == dest_chain_id {
            return Err(Error::BadRequest(
                "sourceChainId and destChainId must be distinct".into(),
            ));
        }
        let token = req_str(obj, &["token", "asset"], 128)?;
        let sender = req_str(obj, &["sender", "from"], 128)?;
        let recipient = req_str(obj, &["recipient", "to"], 128)?;
        let amount = req_str(obj, &["amount", "value"], 128)?;
        if amount == "0" || amount == "0x0" {
            return Err(Error::BadRequest("amount must be non-zero".into()));
        }
        let nonce = opt_u64(obj, &["nonce"])?.unwrap_or(0);
        let lock_tx_hex = req_str(obj, &["lockTxHash", "lock_tx_hash", "txHash"], 130)?;
        let lock_tx_hash = parse_hex32(&lock_tx_hex, "lockTxHash")?;
        let lock_block_height = opt_u64(obj, &["lockBlockHeight", "lock_block_height"])?.unwrap_or(0);

        // Verify optional LP-4015 Q-Block finality proof if caller supplied one.
        let (qchain_height, qchain_tip_hash, qchain_epoch, _) = self.qchain.tip_snapshot();
        if let Some(qblock_hex) = opt_str(obj, &["qblockWireHex", "qblock_wire_hex"], 65536)? {
            let wire = hex_decode(&qblock_hex)
                .map_err(|e| Error::BadRequest(format!("bad qblockWireHex: {e}")))?;
            let qblk = QBlock::unmarshal(&wire)?;
            self.qchain.verify_qblock(&qblk, false)?;
        }
        if let Some(claimed_qh) = opt_u64(obj, &["qchainHeight", "qchain_height"])? {
            if qchain_height > 0 && claimed_qh > qchain_height {
                return Err(Error::Invalid(format!(
                    "claimed qchainHeight {claimed_qh} exceeds finalized Q-Chain height {qchain_height}"
                )));
            }
        }

        let transfer_id = Self::compute_transfer_id(
            source_chain_id,
            dest_chain_id,
            &token,
            &sender,
            &recipient,
            &amount,
            nonce,
            &lock_tx_hash,
        );

        let warp_proof_hash = match opt_str(obj, &["warpProof", "warp_proof", "proof"], MAX_WARP_PROOF_BYTES * 2 + 2)? {
            Some(proof_hex) => {
                let raw = hex_decode(&proof_hex)
                    .map_err(|e| Error::BadRequest(format!("invalid warpProof hex: {e}")))?;
                if raw.is_empty() || raw.len() > MAX_WARP_PROOF_BYTES {
                    return Err(Error::BadRequest("warpProof size out of bounds".into()));
                }
                sha3_256_parts(&[b"LUX-BVM-WARP-PROOF-V1", &raw, &qchain_tip_hash])
            }
            None => sha3_256_parts(&[b"LUX-BVM-WARP-LOCK-V1", &transfer_id, &qchain_tip_hash]),
        };

        let mut st = self.state.lock().unwrap();
        if st.transfers.contains_key(&transfer_id) {
            return Err(Error::Invalid(format!(
                "duplicate lock proof: transfer 0x{} already recorded",
                hex_encode(&transfer_id)
            )));
        }

        let next_height = st.core.tip_height + 1;
        let transfer = BridgeTransfer {
            transfer_id,
            source_chain_id,
            dest_chain_id,
            token,
            sender,
            recipient,
            amount,
            nonce,
            lock_tx_hash,
            lock_block_height,
            warp_proof_hash,
            qchain_height,
            qchain_tip_hash,
            status: TransferStatus::Locked,
            attestations: Vec::new(),
            mint_tx_hash: None,
            created_at_height: next_height,
            updated_at_height: next_height,
            timestamp: unix_now(),
        };

        let op = BChainOp::LockProof { transfer: transfer.clone() };
        let payload = serde_json::to_vec(&op).map_err(|e| Error::Unavailable(e.to_string()))?;
        let next_state_root = sha3_256_parts(&[
            b"LUX-BVM-STATE-V1",
            &st.core.state_root,
            &transfer_id,
            b"LOCK",
        ]);
        let blk = st.core.commit_block(
            "lock_proof",
            payload,
            next_state_root,
            qchain_height,
            qchain_tip_hash,
            qchain_epoch,
        )?;
        st.apply_op(op, blk.height);

        let saved = st.transfers.get(&transfer_id).expect("inserted").to_json();
        Ok(json!({
            "accepted": true,
            "transferId": format!("0x{}", hex_encode(&transfer_id)),
            "blockHeight": blk.height,
            "blockHash": format!("0x{}", hex_encode(&blk.hash())),
            "transfer": saved,
        }))
    }

    fn submit_mint_attestation(&self, params: &Value) -> Result<Value, Error> {
        let obj = param_object(params)?;
        let tid_hex = req_str(obj, &["transferId", "transfer_id"], 130)?;
        let transfer_id = parse_hex32(&tid_hex, "transferId")?;
        let attester = req_str(obj, &["attester", "signerId", "signer", "validatorId"], 128)?;
        let scheme = opt_str(obj, &["scheme", "sigScheme", "sig_scheme"], 32)?
            .unwrap_or_else(|| "mldsa65".to_string())
            .to_ascii_lowercase();
        if !matches!(scheme.as_str(), "mldsa65" | "pulsar65" | "warp-pq") {
            return Err(Error::Invalid(format!(
                "unsupported attestation scheme {scheme:?}; strict PQ requires mldsa65, pulsar65, or warp-pq"
            )));
        }
        let sig_hex = req_str(obj, &["signature", "signatureHex", "signature_hex"], PULSAR65_SIG_LEN * 2 + 4)?;
        let sig_bytes = hex_decode(&sig_hex)
            .map_err(|e| Error::BadRequest(format!("invalid signature hex: {e}")))?;
        if sig_bytes.is_empty() {
            return Err(Error::BadRequest("signature must not be empty".into()));
        }
        let pubkey_hex = opt_str(obj, &["publicKey", "public_key", "pubkey"], PULSAR65_PK_LEN * 2 + 4)?;
        let mint_tx_hash = match opt_str(obj, &["mintTxHash", "mint_tx_hash"], 130)? {
            Some(h) => Some(parse_hex32(&h, "mintTxHash")?),
            None => None,
        };

        let (qchain_height, qchain_tip_hash, qchain_epoch, _) = self.qchain.tip_snapshot();
        let mut st = self.state.lock().unwrap();
        let existing = st.transfers.get(&transfer_id).ok_or(Error::NotFound)?;
        if existing.attestations.iter().any(|a| a.attester == attester) {
            return Err(Error::Invalid(format!(
                "attester {attester:?} already attested transfer 0x{}",
                hex_encode(&transfer_id)
            )));
        }
        let digest =
            Self::mint_attestation_digest(&transfer_id, existing.dest_chain_id, &existing.amount);

        // Cryptographic FIPS 204 ML-DSA-65 / Pulsar-65 verification when public key
        // or pinned Q-Chain epoch group key is provided.
        let mut verified = false;
        if let Some(pk_hex) = pubkey_hex {
            let pk_bytes = hex_decode(&pk_hex)
                .map_err(|e| Error::BadRequest(format!("invalid publicKey hex: {e}")))?;
            verify_mldsa65(&pk_bytes, &digest, &sig_bytes).map_err(Error::Invalid)?;
            verified = true;
        } else if scheme == "pulsar65" {
            if let Some(ec) = self.qchain.latest_epoch_commitment() {
                verify_mldsa65(&ec.group_public_key, &digest, &sig_bytes)
                    .map_err(Error::Invalid)?;
                verified = true;
            }
        }

        let attestation = MintAttestation {
            attester,
            scheme,
            signature_hex: format!("0x{}", hex_encode(&sig_bytes)),
            qchain_height,
            verified,
            timestamp: unix_now(),
        };
        let op = BChainOp::MintAttestation { transfer_id, attestation, mint_tx_hash };
        let payload = serde_json::to_vec(&op).map_err(|e| Error::Unavailable(e.to_string()))?;
        let next_state_root = sha3_256_parts(&[
            b"LUX-BVM-STATE-V1",
            &st.core.state_root,
            &transfer_id,
            b"MINT_ATTEST",
        ]);
        let blk = st.core.commit_block(
            "mint_attestation",
            payload,
            next_state_root,
            qchain_height,
            qchain_tip_hash,
            qchain_epoch,
        )?;
        st.apply_op(op, blk.height);

        let updated = st.transfers.get(&transfer_id).expect("exists");
        Ok(json!({
            "accepted": true,
            "transferId": format!("0x{}", hex_encode(&transfer_id)),
            "status": updated.status.as_str(),
            "attestationCount": updated.attestations.len(),
            "verified": verified,
            "blockHeight": blk.height,
            "blockHash": format!("0x{}", hex_encode(&blk.hash())),
            "transfer": updated.to_json(),
        }))
    }
}

impl Vm for BChainVm {
    fn name(&self) -> &'static str {
        "B"
    }

    fn version(&self) -> String {
        "bchain/warp-v1".to_string()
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
        let op = serde_json::from_slice::<BChainOp>(&blk.payload).ok();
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
        if method.starts_with("bvm.submit") {
            self.state.lock().unwrap().core.require_writable()?;
        }
        match method {
            "bvm.getHeight" => {
                let (qh, qtip, _, _) = self.qchain.tip_snapshot();
                let st = self.state.lock().unwrap();
                Ok(json!({
                    "height": st.core.tip_height,
                    "tipHash": format!("0x{}", hex_encode(&st.core.tip_hash)),
                    "qchainHeight": qh,
                    "qchainTipHash": format!("0x{}", hex_encode(&qtip)),
                    "transferCount": st.transfers.len(),
                }))
            }
            "bvm.getBlock" => self.state.lock().unwrap().core.rpc_get_block(params),
            "bvm.getBlockByHeight" => {
                self.state.lock().unwrap().core.rpc_get_block_by_height(params)
            }
            "bvm.getTransfer" => {
                let id_hex = parse_string_param(params, &["transferId", "transfer_id", "id"])?;
                let id = parse_hex32(&id_hex, "transferId")?;
                let st = self.state.lock().unwrap();
                st.transfers
                    .get(&id)
                    .map(BridgeTransfer::to_json)
                    .ok_or(Error::NotFound)
            }
            "bvm.listTransfers" => {
                let filter_obj = match params {
                    Value::Object(m) => Some(m),
                    Value::Array(arr) => arr.first().and_then(Value::as_object),
                    _ => None,
                };
                let status_filter = filter_obj
                    .and_then(|o| opt_str(o, &["status"], 32).ok().flatten())
                    .map(|s| s.to_ascii_lowercase());
                let src_filter = filter_obj.and_then(|o| opt_u64(o, &["sourceChainId", "source_chain_id"]).ok().flatten());
                let dst_filter = filter_obj.and_then(|o| opt_u64(o, &["destChainId", "dest_chain_id"]).ok().flatten());
                let offset = filter_obj
                    .and_then(|o| opt_u64(o, &["offset"]).ok().flatten())
                    .unwrap_or(0) as usize;
                let limit = filter_obj
                    .and_then(|o| opt_u64(o, &["limit"]).ok().flatten())
                    .unwrap_or(DEFAULT_LIST_LIMIT as u64)
                    .min(MAX_LIST_LIMIT as u64) as usize;

                let st = self.state.lock().unwrap();
                let matching: Vec<&BridgeTransfer> = st
                    .transfer_order
                    .iter()
                    .rev()
                    .filter_map(|id| st.transfers.get(id))
                    .filter(|t| {
                        status_filter
                            .as_ref()
                            .map_or(true, |s| t.status.as_str() == s.as_str())
                            && src_filter.map_or(true, |c| t.source_chain_id == c)
                            && dst_filter.map_or(true, |c| t.dest_chain_id == c)
                    })
                    .collect();
                let total = matching.len();
                let page: Vec<Value> = matching
                    .into_iter()
                    .skip(offset)
                    .take(limit)
                    .map(BridgeTransfer::to_json)
                    .collect();
                Ok(json!({
                    "transfers": page,
                    "total": total,
                    "offset": offset,
                    "limit": limit,
                }))
            }
            "bvm.submitLockProof" => self.submit_lock_proof(params),
            "bvm.submitMintAttestation" => self.submit_mint_attestation(params),
            "bvm.getStatus" => Ok(rpc_bvm_get_status(self.info_snapshot("bchain/warp-v1"))),
            "bridge_getInfo" | "bridge.getInfo" => {
                Ok(rpc_bridge_get_info(self.info_snapshot("bchain/warp-v1")))
            }
            "bridge_estimateFee" | "bridge.estimateFee" => rpc_bridge_estimate_fee(params),
            other => Err(Error::NoMethod(other.to_string())),
        }
    }
}

impl BChainVm {
    fn info_snapshot<'a>(&'a self, vm_version: &'a str) -> BridgeInfoInput<'a> {
        let st = self.state.lock().unwrap();
        let (mut locked, mut attested, mut minted, mut bridged) = (0, 0, 0, 0u128);
        for t in st.transfers.values() {
            match t.status {
                TransferStatus::Locked => locked += 1,
                TransferStatus::Attested => attested += 1,
                TransferStatus::Minted => minted += 1,
            }
            if let Ok(amt) = t.amount.trim().parse::<u128>() {
                bridged = bridged.saturating_add(amt);
            }
        }
        BridgeInfoInput {
            vm_version,
            qchain: &self.qchain,
            height: st.core.tip_height,
            tip_hash: st.core.tip_hash,
            genesis_hash: st.core.genesis_tip,
            state_root: st.core.state_root,
            threshold: st.threshold,
            total_transfers: st.transfers.len(),
            locked_transfers: locked,
            attested_transfers: attested,
            minted_transfers: minted,
            total_bridged: bridged,
        }
    }
}

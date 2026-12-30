// Copyright (C) 2025-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native multi-chain VMs embedded alongside Q-Chain (`LP-4015`):
//!
//! - [`bchain::BChainVm`] — B-Chain (`/v1/chain/B/rpc`, `bvm.*`): permissionless cross-chain bridge
//! - [`mchain::MChainVm`] — M-Chain / T-Chain (`/v1/chain/M/rpc` & `/v1/chain/T/rpc`, `mvm.*` & `tvm.*`):
//!   permissionless threshold / MPC coordination (CGGMP21 / FROST / ML-DSA / Pulsar)
//! - [`fchain::FChainVm`] — F-Chain (`/v1/chain/F/rpc`, `fvm.*`): native FHE confidential compute
//! - [`zchain::ZChainVm`] — Z-Chain (`/v1/chain/Z/rpc`, `zvm.*`): native ZK privacy / shielded proofs
//! - [`achain::AChainVm`] — A-Chain (`/v1/chain/A/rpc`, `avm.*`): native AI / PoAI attestations & model registry
//!
//! Every native VM follows the exact `QChainVm` architecture:
//! - flat append-only journal files with 8-byte SHA3-256 record checks and torn-tail recovery (zero PebbleDB);
//! - cryptographic block headers bound to the latest Quasar / Q-Chain finality header (`qchain_height`,
//!   `qchain_tip_hash`, `qchain_epoch`);
//! - strict post-quantum validation (FIPS 204 ML-DSA-65 / Pulsar-65, NIST SHA-3, STARK-FRI-SHA3);
//! - pure [`crate::vm::Vm`] + [`crate::vm::Block`] seam plugged straight into [`crate::rpc::Rpc`].

pub mod achain;
pub mod bchain;
mod bchain_bridge_rpc;
pub mod fchain;
pub mod mchain;
pub mod zchain;

pub use achain::AChainVm;
pub use bchain::BChainVm;
pub use fchain::FChainVm;
pub use mchain::{MChainVm, MpcCommitteeMember, MpcCommitteeProvider, MpcCommitteeSnapshot};
pub use zchain::ZChainVm;

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};

use crate::qchain::QChainVm;
use crate::rpc::{ChainMeta, Rpc};
use crate::vm::{Block, Error, Id};

/// Trailing SHA3-256 record integrity check width in flat logs.
const CHECK_LEN: usize = 8;

/// Maximum serialized size of one flat-log record (2 MiB).
pub(crate) const MAX_RECORD_LEN: usize = 2 * 1024 * 1024;

/// Maximum serialized size of one native block on wire/disk.
pub(crate) const MAX_BLOCK_LEN: usize = 1024 * 1024;

/// Exact FIPS 204 ML-DSA-65 public key byte length.
pub const MLDSA65_PK_LEN: usize = 1952;

/// Exact FIPS 204 ML-DSA-65 signature byte length.
pub const MLDSA65_SIG_LEN: usize = 3309;

/// Current Unix timestamp in seconds.
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Compute SHA3-256 over a slice of byte slices.
pub(crate) fn sha3_256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    for p in parts {
        Digest::update(&mut h, p);
    }
    h.finalize().into()
}

/// Deterministic genesis tip hash for a native chain letter (`"B"`, `"M"`, `"F"`, `"Z"`, `"A"`).
pub fn native_genesis_tip(chain_name: &str) -> Id {
    sha3_256_parts(&[b"LUX-NATIVE-CHAIN-GENESIS-V1:", chain_name.as_bytes()])
}

/// Verify an unmodified FIPS 204 ML-DSA-65 signature (empty context `&[]`).
pub fn verify_mldsa65(pk_bytes: &[u8], message: &[u8], sig_bytes: &[u8]) -> Result<(), String> {
    if pk_bytes.len() != MLDSA65_PK_LEN {
        return Err(format!(
            "invalid ML-DSA-65 public key length: got {} bytes, expected {MLDSA65_PK_LEN}",
            pk_bytes.len()
        ));
    }
    if sig_bytes.len() != MLDSA65_SIG_LEN {
        return Err(format!(
            "invalid ML-DSA-65 signature length: got {} bytes, expected {MLDSA65_SIG_LEN}",
            sig_bytes.len()
        ));
    }
    let encoded_pk: &EncodedVerifyingKey<MlDsa65> = pk_bytes
        .try_into()
        .map_err(|_| "malformed ML-DSA-65 public key encoding".to_string())?;
    let encoded_sig: &EncodedSignature<MlDsa65> = sig_bytes
        .try_into()
        .map_err(|_| "malformed ML-DSA-65 signature encoding".to_string())?;
    let sig = Signature::<MlDsa65>::decode(encoded_sig)
        .ok_or_else(|| "malformed ML-DSA-65 signature".to_string())?;
    let vk = VerifyingKey::<MlDsa65>::decode(encoded_pk);
    if vk.verify_with_context(message, &[], &sig) {
        Ok(())
    } else {
        Err("FIPS 204 ML-DSA-65 signature verification failed".to_string())
    }
}

/// Lowercase hex encoding without `0x` prefix.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

/// Hex decoding accepting optional `0x` / `0X` prefix.
pub(crate) fn hex_decode(s: &str) -> Result<Vec<u8>, &'static str> {
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if s.len() % 2 != 0 {
        return Err("odd hex length");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let b = s.as_bytes();
    for i in (0..b.len()).step_by(2) {
        let hi = nib(b[i])?;
        let lo = nib(b[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nib(c: u8) -> Result<u8, &'static str> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(10 + c - b'a'),
        b'A'..=b'F' => Ok(10 + c - b'A'),
        _ => Err("invalid hex character"),
    }
}

/// Decode a fixed 32-byte hex string (`0x...` or bare 64 hex chars).
pub(crate) fn parse_hex32(s: &str, field: &str) -> Result<[u8; 32], Error> {
    let raw = hex_decode(s).map_err(|e| Error::BadRequest(format!("invalid hex for {field}: {e}")))?;
    raw.try_into()
        .map_err(|v: Vec<u8>| Error::BadRequest(format!("{field} must be 32 bytes, got {}", v.len())))
}

/// Extract a JSON parameter object (from either `{...}` or `[{...}]`).
pub(crate) fn param_object<'a>(params: &'a Value) -> Result<&'a serde_json::Map<String, Value>, Error> {
    match params {
        Value::Object(map) => Ok(map),
        Value::Array(arr) if !arr.is_empty() => arr[0]
            .as_object()
            .ok_or_else(|| Error::BadRequest("first parameter must be an object".into())),
        _ => Err(Error::BadRequest("expected parameter object".into())),
    }
}

/// Extract a required string parameter from positional or named params.
pub(crate) fn parse_string_param(params: &Value, keys: &[&str]) -> Result<String, Error> {
    parse_optional_string_param(params, keys)?
        .ok_or_else(|| Error::BadRequest(format!("missing required parameter {:?}", keys[0])))
}

/// Extract an optional string parameter from positional `[str]` or named `{key: str}` / `[{key: str}]`.
pub(crate) fn parse_optional_string_param(
    params: &Value,
    keys: &[&str],
) -> Result<Option<String>, Error> {
    match params {
        Value::Array(arr) if arr.is_empty() => Ok(None),
        Value::Array(arr) => {
            if let Some(s) = arr[0].as_str() {
                return Ok(Some(s.to_string()));
            }
            if let Some(obj) = arr[0].as_object() {
                for k in keys {
                    if let Some(v) = obj.get(*k) {
                        return v
                            .as_str()
                            .map(|s| Some(s.to_string()))
                            .ok_or_else(|| Error::BadRequest(format!("invalid string for {k:?}")));
                    }
                }
                return Ok(None);
            }
            Err(Error::BadRequest(format!("invalid parameter for {:?}", keys[0])))
        }
        Value::Object(obj) => {
            for k in keys {
                if let Some(v) = obj.get(*k) {
                    return v
                        .as_str()
                        .map(|s| Some(s.to_string()))
                        .ok_or_else(|| Error::BadRequest(format!("invalid string for {k:?}")));
                }
            }
            Ok(None)
        }
        _ => Err(Error::BadRequest("params must be an array or object".into())),
    }
}

/// Extract a required string field from a JSON map, trying alias keys in order.
pub(crate) fn req_str(
    obj: &serde_json::Map<String, Value>,
    keys: &[&str],
    max_len: usize,
) -> Result<String, Error> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            let s = v
                .as_str()
                .ok_or_else(|| Error::BadRequest(format!("{k:?} must be a string")))?
                .trim();
            if s.is_empty() {
                return Err(Error::BadRequest(format!("{k:?} must not be empty")));
            }
            if s.len() > max_len {
                return Err(Error::BadRequest(format!("{k:?} exceeds max length {max_len}")));
            }
            return Ok(s.to_string());
        }
    }
    Err(Error::BadRequest(format!("missing required field {:?}", keys[0])))
}

/// Extract an optional string field from a JSON map.
pub(crate) fn opt_str(
    obj: &serde_json::Map<String, Value>,
    keys: &[&str],
    max_len: usize,
) -> Result<Option<String>, Error> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if v.is_null() {
                return Ok(None);
            }
            let s = v
                .as_str()
                .ok_or_else(|| Error::BadRequest(format!("{k:?} must be a string")))?
                .trim();
            if s.is_empty() {
                return Ok(None);
            }
            if s.len() > max_len {
                return Err(Error::BadRequest(format!("{k:?} exceeds max length {max_len}")));
            }
            return Ok(Some(s.to_string()));
        }
    }
    Ok(None)
}

/// Extract a u64 (from integer or decimal/hex string) from a JSON value.
pub(crate) fn parse_u64_val(v: &Value, field: &str) -> Result<u64, Error> {
    if let Some(n) = v.as_u64() {
        return Ok(n);
    }
    if let Some(s) = v.as_str() {
        let s = s.trim();
        let parsed = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)
        } else {
            s.parse::<u64>()
        };
        return parsed.map_err(|_| Error::BadRequest(format!("invalid integer for {field:?}")));
    }
    Err(Error::BadRequest(format!("invalid integer type for {field:?}")))
}

/// Extract a required u64 field from a JSON map.
pub(crate) fn req_u64(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Result<u64, Error> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            return parse_u64_val(v, k);
        }
    }
    Err(Error::BadRequest(format!("missing required integer field {:?}", keys[0])))
}

/// Extract an optional u64 field from a JSON map.
pub(crate) fn opt_u64(
    obj: &serde_json::Map<String, Value>,
    keys: &[&str],
) -> Result<Option<u64>, Error> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if v.is_null() {
                return Ok(None);
            }
            return parse_u64_val(v, k).map(Some);
        }
    }
    Ok(None)
}

// ============================================================================
// Flat append-only journal (mirrors qchain.rs / ledger.rs — zero PebbleDB)
// ============================================================================

/// Append-only flat file journal with 8-byte SHA3-256 record integrity check
/// and automatic torn-tail crash recovery.
///
/// Replays and closes on open, and opens/syncs/closes per append so embedded
/// native chains hold zero idle file descriptors in multi-chain / multi-node
/// runtimes.
pub(crate) struct FlatLog {
    path: std::path::PathBuf,
}

impl FlatLog {
    pub(crate) fn open(path: &Path) -> Result<(Self, Vec<Vec<u8>>), String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        }
        let mut records = Vec::new();
        if path.exists() {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .map_err(|e| format!("open {}: {e}", path.display()))?;

            let mut buf = Vec::new();
            file.read_to_end(&mut buf).map_err(|e| format!("read {}: {e}", path.display()))?;

            let mut offset = 0usize;
            while offset < buf.len() {
                if buf.len() - offset < 4 {
                    file.set_len(offset as u64)
                        .map_err(|e| format!("truncate {}: {e}", path.display()))?;
                    break;
                }
                let payload_len =
                    u32::from_be_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
                let frame_len = 4usize.saturating_add(payload_len).saturating_add(CHECK_LEN);
                if payload_len == 0 || payload_len > MAX_RECORD_LEN || offset + frame_len > buf.len() {
                    file.set_len(offset as u64)
                        .map_err(|e| format!("truncate {}: {e}", path.display()))?;
                    break;
                }
                let payload = &buf[offset + 4..offset + 4 + payload_len];
                let check = &buf[offset + 4 + payload_len..offset + frame_len];
                if check != record_check(payload) {
                    if offset + frame_len == buf.len() {
                        file.set_len(offset as u64)
                            .map_err(|e| format!("truncate {}: {e}", path.display()))?;
                        break;
                    }
                    return Err(format!(
                        "corrupt flat-log record at offset {offset} in {}",
                        path.display()
                    ));
                }
                records.push(payload.to_vec());
                offset += frame_len;
            }
        }
        Ok((Self { path: path.to_path_buf() }, records))
    }

    pub(crate) fn append(&mut self, payload: &[u8]) -> Result<(), String> {
        if payload.is_empty() || payload.len() > MAX_RECORD_LEN {
            return Err(format!("flat-log payload size {} out of bounds", payload.len()));
        }
        let check = record_check(payload);
        let mut frame = Vec::with_capacity(4 + payload.len() + CHECK_LEN);
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&check);
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.path)
            .map_err(|e| format!("open {}: {e}", self.path.display()))?;
        file.write_all(&frame).map_err(|e| format!("write flat-log: {e}"))?;
        file.sync_data().map_err(|e| format!("sync flat-log: {e}"))?;
        Ok(())
    }
}

fn record_check(payload: &[u8]) -> [u8; CHECK_LEN] {
    let digest = sha3_256_parts(&[payload]);
    let mut out = [0u8; CHECK_LEN];
    out.copy_from_slice(&digest[..CHECK_LEN]);
    out
}

// ============================================================================
// Canonical Quasar-bound NativeBlock header & journaled chain core
// ============================================================================

/// Canonical native chain block anchored to Quasar / Q-Chain finality.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeBlock {
    pub version: u16,
    pub chain_code: u8,
    pub height: u64,
    pub timestamp: u64,
    pub parent_hash: Id,
    pub state_root: Id,
    pub payload_root: Id,
    pub qchain_height: u64,
    pub qchain_tip_hash: Id,
    pub qchain_epoch: u64,
    pub kind: String,
    pub payload: Vec<u8>,
}

impl NativeBlock {
    /// Deterministic big-endian binary encoding.
    pub fn marshal(&self) -> Vec<u8> {
        let kind_bytes = self.kind.as_bytes();
        let cap = 2 + 1 + 8 + 8 + 32 * 4 + 8 + 8 + 2 + kind_bytes.len() + 4 + self.payload.len();
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(self.chain_code);
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.parent_hash);
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&self.payload_root);
        out.extend_from_slice(&self.qchain_height.to_be_bytes());
        out.extend_from_slice(&self.qchain_tip_hash);
        out.extend_from_slice(&self.qchain_epoch.to_be_bytes());
        out.extend_from_slice(&(kind_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(kind_bytes);
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Strict inverse of [`Self::marshal`], refusing truncation and trailing bytes.
    pub fn unmarshal(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() > MAX_BLOCK_LEN {
            return Err(Error::Malformed("native block exceeds max size".into()));
        }
        let mut at = 0usize;
        let take = |at: &mut usize, n: usize| -> Result<&[u8], Error> {
            if raw.len().saturating_sub(*at) < n {
                return Err(Error::Malformed("native block truncated".into()));
            }
            let s = &raw[*at..*at + n];
            *at += n;
            Ok(s)
        };
        let version = u16::from_be_bytes(take(&mut at, 2)?.try_into().unwrap());
        let chain_code = take(&mut at, 1)?[0];
        let height = u64::from_be_bytes(take(&mut at, 8)?.try_into().unwrap());
        let timestamp = u64::from_be_bytes(take(&mut at, 8)?.try_into().unwrap());
        let parent_hash: Id = take(&mut at, 32)?.try_into().unwrap();
        let state_root: Id = take(&mut at, 32)?.try_into().unwrap();
        let payload_root: Id = take(&mut at, 32)?.try_into().unwrap();
        let qchain_height = u64::from_be_bytes(take(&mut at, 8)?.try_into().unwrap());
        let qchain_tip_hash: Id = take(&mut at, 32)?.try_into().unwrap();
        let qchain_epoch = u64::from_be_bytes(take(&mut at, 8)?.try_into().unwrap());
        let kind_len = u16::from_be_bytes(take(&mut at, 2)?.try_into().unwrap()) as usize;
        if kind_len > 64 {
            return Err(Error::Malformed("native block kind exceeds 64 bytes".into()));
        }
        let kind = std::str::from_utf8(take(&mut at, kind_len)?)
            .map_err(|_| Error::Malformed("native block kind is not UTF-8".into()))?
            .to_string();
        let payload_len = u32::from_be_bytes(take(&mut at, 4)?.try_into().unwrap()) as usize;
        let payload = take(&mut at, payload_len)?.to_vec();
        if at != raw.len() {
            return Err(Error::Malformed("native block has trailing bytes".into()));
        }
        let expected_payload_root = sha3_256_parts(&[&payload]);
        if expected_payload_root != payload_root {
            return Err(Error::Invalid("native block payload_root mismatch".into()));
        }
        Ok(Self {
            version,
            chain_code,
            height,
            timestamp,
            parent_hash,
            state_root,
            payload_root,
            qchain_height,
            qchain_tip_hash,
            qchain_epoch,
            kind,
            payload,
        })
    }

    /// Canonical 32-byte block identifier: `SHA3-256(marshal())`.
    pub fn hash(&self) -> Id {
        sha3_256_parts(&[&self.marshal()])
    }

    /// Canonical JSON representation returned by `*vm.getBlock` and `*vm.getBlockByHeight`.
    pub fn to_json(&self) -> Value {
        let hash = self.hash();
        let chain_letter = (self.chain_code as char).to_string();
        let payload_val: Value = serde_json::from_slice(&self.payload)
            .unwrap_or_else(|_| json!(format!("0x{}", hex_encode(&self.payload))));
        json!({
            "version": self.version,
            "chain": chain_letter,
            "height": self.height,
            "timestamp": self.timestamp,
            "hash": format!("0x{}", hex_encode(&hash)),
            "blockHash": format!("0x{}", hex_encode(&hash)),
            "parentHash": format!("0x{}", hex_encode(&self.parent_hash)),
            "stateRoot": format!("0x{}", hex_encode(&self.state_root)),
            "payloadRoot": format!("0x{}", hex_encode(&self.payload_root)),
            "qchainHeight": self.qchain_height,
            "qchainTipHash": format!("0x{}", hex_encode(&self.qchain_tip_hash)),
            "qchainEpoch": self.qchain_epoch,
            "kind": self.kind,
            "payload": payload_val,
        })
    }
}

/// Canonical genesis block JSON returned at height 0 for explorer browsing.
pub(crate) fn genesis_block_json(chain: &str, genesis_tip: Id, state_root: Id) -> Value {
    json!({
        "version": 1,
        "chain": chain,
        "height": 0,
        "timestamp": 0,
        "hash": format!("0x{}", hex_encode(&genesis_tip)),
        "blockHash": format!("0x{}", hex_encode(&genesis_tip)),
        "parentHash": format!("0x{}", hex_encode(&[0u8; 32])),
        "stateRoot": format!("0x{}", hex_encode(&state_root)),
        "payloadRoot": format!("0x{}", hex_encode(&sha3_256_parts(&[b""]))),
        "qchainHeight": 0,
        "qchainTipHash": format!("0x{}", hex_encode(&[0u8; 32])),
        "qchainEpoch": 0,
        "kind": "genesis",
        "payload": null,
    })
}

/// [`crate::vm::Block`] handle wrapping [`NativeBlock`].
#[derive(Clone, Debug)]
pub struct NativeBlockHandle {
    pub block: NativeBlock,
    id: Id,
    wire: Vec<u8>,
}

impl NativeBlockHandle {
    pub fn new(block: NativeBlock) -> Self {
        let wire = block.marshal();
        let id = sha3_256_parts(&[&wire]);
        Self { block, id, wire }
    }
}

impl Block for NativeBlockHandle {
    fn id(&self) -> Id {
        self.id
    }
    fn parent(&self) -> Id {
        self.block.parent_hash
    }
    fn height(&self) -> u64 {
        self.block.height
    }
    fn timestamp(&self) -> u64 {
        self.block.timestamp
    }
    fn bytes(&self) -> Vec<u8> {
        self.wire.clone()
    }
    fn state_root(&self) -> Id {
        self.block.state_root
    }
    fn payload_root(&self) -> Id {
        self.block.payload_root
    }
}

/// Shared block index + durable flat-file block journal used by every native chain VM.
pub(crate) struct NativeChainCore {
    pub(crate) chain_name: &'static str,
    pub(crate) chain_code: u8,
    pub(crate) genesis_tip: Id,
    pub(crate) tip_hash: Id,
    pub(crate) tip_height: u64,
    pub(crate) state_root: Id,
    pub(crate) preference: Id,
    pub(crate) blocks_by_height: BTreeMap<u64, NativeBlock>,
    pub(crate) blocks_by_id: BTreeMap<Id, NativeBlock>,
    pub(crate) pending: BTreeMap<Id, NativeBlock>,
    block_log: Option<FlatLog>,
    validator_hold: bool,
}

impl NativeChainCore {
    pub(crate) fn new_in_memory(chain_name: &'static str, chain_code: u8, genesis_tip: Id) -> Self {
        Self {
            chain_name,
            chain_code,
            genesis_tip,
            tip_hash: genesis_tip,
            tip_height: 0,
            state_root: genesis_tip,
            preference: genesis_tip,
            blocks_by_height: BTreeMap::new(),
            blocks_by_id: BTreeMap::new(),
            pending: BTreeMap::new(),
            block_log: None,
            validator_hold: false,
        }
    }

    pub(crate) fn open(
        dir: &Path,
        chain_name: &'static str,
        chain_code: u8,
        genesis_tip: Id,
    ) -> Result<(Self, Vec<NativeBlock>), String> {
        let (block_log, records) = FlatLog::open(&dir.join("blocks.log"))?;
        let mut core = Self::new_in_memory(chain_name, chain_code, genesis_tip);
        let mut replayed = Vec::with_capacity(records.len());
        for rec in records {
            let blk = NativeBlock::unmarshal(&rec)
                .map_err(|e| format!("{chain_name}-chain replay decode error: {e}"))?;
            if blk.chain_code != chain_code {
                return Err(format!("{chain_name}-chain replay: wrong chain_code"));
            }
            if blk.parent_hash != core.tip_hash {
                return Err(format!(
                    "{chain_name}-chain replay: parent mismatch at height {}",
                    blk.height
                ));
            }
            if blk.height != core.tip_height + 1 {
                return Err(format!(
                    "{chain_name}-chain replay: height discontinuity (expected {}, got {})",
                    core.tip_height + 1,
                    blk.height
                ));
            }
            let id = blk.hash();
            core.tip_hash = id;
            core.tip_height = blk.height;
            core.state_root = blk.state_root;
            core.preference = id;
            core.blocks_by_height.insert(blk.height, blk.clone());
            core.blocks_by_id.insert(id, blk.clone());
            replayed.push(blk);
        }
        core.block_log = Some(block_log);
        Ok((core, replayed))
    }

    /// Build, persist, and commit the next Quasar-bound block on this native chain.
    pub(crate) fn commit_block(
        &mut self,
        kind: &str,
        payload: Vec<u8>,
        next_state_root: Id,
        qchain_height: u64,
        qchain_tip_hash: Id,
        qchain_epoch: u64,
    ) -> Result<NativeBlock, Error> {
        let payload_root = sha3_256_parts(&[&payload]);
        let blk = NativeBlock {
            version: 1,
            chain_code: self.chain_code,
            height: self.tip_height + 1,
            timestamp: unix_now(),
            parent_hash: self.tip_hash,
            state_root: next_state_root,
            payload_root,
            qchain_height,
            qchain_tip_hash,
            qchain_epoch,
            kind: kind.to_string(),
            payload,
        };
        self.accept_block(blk.clone())?;
        Ok(blk)
    }

    // Unavailable is terminal in Rpc::answer. BadRequest/NoMethod/NotFound
    // may forward the original request to an archive.
    fn require_writable(&self) -> Result<(), Error> {
        if self.validator_hold {
            return Err(Error::Unavailable("native bridge writes held pending consensus".into()));
        }
        Ok(())
    }

    pub(crate) fn accept_block(&mut self, blk: NativeBlock) -> Result<Id, Error> {
        self.require_writable()?;
        if blk.chain_code != self.chain_code {
            return Err(Error::Invalid("wrong native chain_code".into()));
        }
        if blk.parent_hash != self.tip_hash {
            return Err(Error::Invalid("parent hash does not match chain tip".into()));
        }
        if blk.height != self.tip_height + 1 {
            return Err(Error::Invalid(format!(
                "height discontinuity: expected {}, got {}",
                self.tip_height + 1,
                blk.height
            )));
        }
        let wire = blk.marshal();
        let id = sha3_256_parts(&[&wire]);
        if let Some(log) = self.block_log.as_mut() {
            log.append(&wire).map_err(Error::Unavailable)?;
        }
        self.tip_hash = id;
        self.tip_height = blk.height;
        self.state_root = blk.state_root;
        self.preference = id;
        self.blocks_by_height.insert(blk.height, blk.clone());
        self.blocks_by_id.insert(id, blk);
        self.pending.remove(&id);
        Ok(id)
    }

    pub(crate) fn parse_into_pending(&mut self, raw: &[u8]) -> Result<Box<dyn Block>, Error> {
        self.require_writable()?;
        let blk = NativeBlock::unmarshal(raw)?;
        if blk.chain_code != self.chain_code {
            return Err(Error::Invalid("wrong native chain_code".into()));
        }
        let handle = NativeBlockHandle::new(blk.clone());
        self.pending.insert(handle.id(), blk);
        Ok(Box::new(handle))
    }

    pub(crate) fn get_handle(&self, id: &Id) -> Result<Box<dyn Block>, Error> {
        if let Some(blk) = self.blocks_by_id.get(id).or_else(|| self.pending.get(id)) {
            return Ok(Box::new(NativeBlockHandle::new(blk.clone())));
        }
        Err(Error::NotFound)
    }

    pub(crate) fn verify_id(&self, id: &Id) -> Result<(), Error> {
        let blk = self
            .pending
            .get(id)
            .or_else(|| self.blocks_by_id.get(id))
            .ok_or(Error::NotFound)?;
        if blk.chain_code != self.chain_code {
            return Err(Error::Invalid("wrong native chain_code".into()));
        }
        if !self.blocks_by_id.contains_key(id) {
            if blk.parent_hash != self.tip_hash {
                return Err(Error::Invalid("parent hash mismatch".into()));
            }
            if blk.height != self.tip_height + 1 {
                return Err(Error::Invalid("height discontinuity".into()));
            }
        }
        Ok(())
    }

    pub(crate) fn block_id_at(&self, height: u64) -> Result<Id, Error> {
        if height == 0 {
            return Ok(self.genesis_tip);
        }
        self.blocks_by_height
            .get(&height)
            .map(NativeBlock::hash)
            .ok_or(Error::NotFound)
    }

    /// Resolve `*vm.getBlockByHeight` (accepts integer, decimal/hex string, or `"latest"`).
    pub(crate) fn rpc_get_block_by_height(&self, params: &Value) -> Result<Value, Error> {
        let target = extract_height_or_latest(params, self.tip_height)?;
        if target == 0 {
            return Ok(genesis_block_json(self.chain_name, self.genesis_tip, self.genesis_tip));
        }
        self.blocks_by_height
            .get(&target)
            .map(NativeBlock::to_json)
            .ok_or(Error::NotFound)
    }

    /// Resolve `*vm.getBlock` (accepts block hash `0x...`, `"latest"`, height integer,
    /// or `{hash|blockHash|blockId|height}`).
    pub(crate) fn rpc_get_block(&self, params: &Value) -> Result<Value, Error> {
        let item = match params {
            Value::Array(arr) if arr.is_empty() => {
                return self.rpc_get_block_by_height(&json!(["latest"]));
            }
            Value::Array(arr) => &arr[0],
            Value::Object(_) => params,
            _ => return Err(Error::BadRequest("invalid getBlock params".into())),
        };
        if let Some(n) = item.as_u64() {
            return self.rpc_get_block_by_height(&json!([n]));
        }
        if let Some(s) = item.as_str() {
            return self.lookup_block_str(s);
        }
        if let Some(obj) = item.as_object() {
            for k in ["hash", "blockHash", "blockId", "id"] {
                if let Some(v) = obj.get(k) {
                    if let Some(s) = v.as_str() {
                        return self.lookup_block_str(s);
                    }
                }
            }
            if let Some(v) = obj.get("height") {
                if v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("latest")) {
                    return self.rpc_get_block_by_height(&json!(["latest"]));
                }
                let h = parse_u64_val(v, "height")?;
                return self.rpc_get_block_by_height(&json!([h]));
            }
            return self.rpc_get_block_by_height(&json!(["latest"]));
        }
        Err(Error::BadRequest("invalid getBlock selector".into()))
    }

    fn lookup_block_str(&self, s: &str) -> Result<Value, Error> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("latest") {
            return self.rpc_get_block_by_height(&json!(["latest"]));
        }
        let hex_body = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"));
        if hex_body.is_some_and(|h| h.len() == 64) || s.len() == 64 {
            let id = parse_hex32(s, "blockHash")?;
            if id == self.genesis_tip {
                return Ok(genesis_block_json(self.chain_name, self.genesis_tip, self.genesis_tip));
            }
            return self
                .blocks_by_id
                .get(&id)
                .map(NativeBlock::to_json)
                .ok_or(Error::NotFound);
        }
        let h = parse_u64_val(&Value::String(s.to_string()), "height")?;
        self.rpc_get_block_by_height(&json!([h]))
    }
}

fn extract_height_or_latest(params: &Value, tip_height: u64) -> Result<u64, Error> {
    let val = match params {
        Value::Array(arr) if arr.is_empty() => return Ok(tip_height),
        Value::Array(arr) => {
            if let Some(obj) = arr[0].as_object() {
                match obj.get("height") {
                    Some(v) => v,
                    None => return Ok(tip_height),
                }
            } else {
                &arr[0]
            }
        }
        Value::Object(obj) => match obj.get("height") {
            Some(v) => v,
            None => return Ok(tip_height),
        },
        _ => return Err(Error::BadRequest("params must be an array or object".into())),
    };
    if val.as_str().is_some_and(|s| s.trim().eq_ignore_ascii_case("latest")) {
        return Ok(tip_height);
    }
    parse_u64_val(val, "height")
}

// ============================================================================
// Suite coordinator — opens & registers all 6 native chains (Q, B, M/T, F, Z, A)
// ============================================================================

/// All six embedded native chain VMs (`Q`, `B`, `M`/`T`, `F`, `Z`, `A`) wired
/// together with shared Quasar / Q-Chain finality anchoring.
pub struct NativeChainSuite {
    pub qchain: Arc<QChainVm>,
    pub bchain: Arc<BChainVm>,
    pub mchain: Arc<MChainVm>,
    pub fchain: Arc<FChainVm>,
    pub zchain: Arc<ZChainVm>,
    pub achain: Arc<AChainVm>,
}

impl NativeChainSuite {
    /// MultiNode has validated committee membership before opening this suite.
    /// Its B and M/T journals currently advance locally, without an agreed block.
    /// Hold them after replay, before publishing any handles, independent of
    /// peer connectivity, Q height or reported committee quorum.
    pub fn open_validator(
        data: &Path,
        qchain: Arc<QChainVm>,
        committee_provider: MpcCommitteeProvider,
    ) -> Result<Self, String> {
        let suite = Self::open(data, qchain, committee_provider)?;
        suite.bchain.hold_validator_writes();
        suite.mchain.hold_validator_writes();
        Ok(suite)
    }

    /// Open standalone durable ledgers. Validators must use `open_validator`.
    pub fn open(
        data: &Path,
        qchain: Arc<QChainVm>,
        committee_provider: MpcCommitteeProvider,
    ) -> Result<Self, String> {
        let bchain = Arc::new(BChainVm::open(&data.join("bchain"), qchain.clone())?);
        let mchain = Arc::new(MChainVm::open(
            &data.join("mchain"),
            qchain.clone(),
            committee_provider,
        )?);
        let fchain = Arc::new(FChainVm::open(&data.join("fchain"), qchain.clone())?);
        let zchain = Arc::new(ZChainVm::open(&data.join("zchain"), qchain.clone())?);
        let achain = Arc::new(AChainVm::open(&data.join("achain"), qchain.clone())?);
        Ok(Self { qchain, bchain, mchain, fchain, zchain, achain })
    }

    /// Construct an in-memory suite of all 6 native chains (ideal for testing).
    pub fn new_in_memory(
        qchain: Arc<QChainVm>,
        committee_provider: MpcCommitteeProvider,
    ) -> Self {
        let bchain = Arc::new(BChainVm::new_in_memory(qchain.clone()));
        let mchain = Arc::new(MChainVm::new_in_memory(qchain.clone(), committee_provider));
        let fchain = Arc::new(FChainVm::new_in_memory(qchain.clone()));
        let zchain = Arc::new(ZChainVm::new_in_memory(qchain.clone()));
        let achain = Arc::new(AChainVm::new_in_memory(qchain.clone()));
        Self { qchain, bchain, mchain, fchain, zchain, achain }
    }

    /// Register all 6 native chains (`Q`, `B`, `M` + alias `T`, `F`, `Z`, `A`)
    /// on `rpc` with complete [`ChainMeta`] descriptors for `GET /v1/chains`.
    pub fn register_on_rpc(&self, mut rpc: Rpc) -> Rpc {
        rpc = rpc.with_meta(
            "q",
            self.qchain.clone(),
            ChainMeta::native("Q", "Q-Chain", "quasar", vec!["Q".into()]),
        );
        rpc = rpc.with_meta(
            "b",
            self.bchain.clone(),
            ChainMeta::native("B", "B-Chain", "bridge", vec!["B".into()]),
        );
        rpc = rpc.with_meta(
            "m",
            self.mchain.clone(),
            ChainMeta::native("M", "M-Chain", "mpc", vec!["M".into(), "T".into()]),
        );
        rpc = rpc.with_alias("t", "m", self.mchain.clone());
        rpc = rpc.with_meta(
            "f",
            self.fchain.clone(),
            ChainMeta::native("F", "F-Chain", "fhe", vec!["F".into()]),
        );
        rpc = rpc.with_meta(
            "z",
            self.zchain.clone(),
            ChainMeta::native("Z", "Z-Chain", "zk", vec!["Z".into()]),
        );
        rpc = rpc.with_meta(
            "a",
            self.achain.clone(),
            ChainMeta::native("A", "A-Chain", "ai", vec!["A".into()]),
        );
        rpc
    }
}

#[cfg(test)]
#[test]
fn validator_hold_rejects_local_commit_and_external_blocks() {
    for (name, code) in [("B", b'B'), ("M", b'M')] {
        let genesis = native_genesis_tip(name);
        let mut fixture = NativeChainCore::new_in_memory(name, code, genesis);
        let block = fixture.commit_block("fixture", vec![], [1; 32], 0, [0; 32], 0).unwrap();
        let mut held = NativeChainCore::new_in_memory(name, code, genesis);
        held.validator_hold = true;
        assert!(matches!(held.parse_into_pending(&block.marshal()), Err(Error::Unavailable(_))));
        assert!(held.pending.is_empty());
        assert!(matches!(held.accept_block(block), Err(Error::Unavailable(_))));
        assert!(matches!(
            held.commit_block("fixture", vec![], [1; 32], 0, [0; 32], 0),
            Err(Error::Unavailable(_))
        ));
        assert_eq!(held.tip_hash, genesis);
        assert_eq!(held.tip_height, 0);
        assert!(held.blocks_by_height.is_empty());
    }
}

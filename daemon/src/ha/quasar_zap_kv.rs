// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native Pure-PQ binary ZAP KV+Watch datastore RPCs (`0x46`–`0x4F`) for `hanzod` Quasar.
//!
//! Eliminates K3s's `:2379` gRPC/etcd-v3 dependency by exposing `StorageBackend`
//! directly over the existing fail-closed Pure-PQ mTLS 1.3 (`MLKEM1024` + `ML-DSA-65`)
//! ZAP stream (`:9999`) with pure little-endian binary framing (zero JSON/gRPC/protobuf).

use crate::ha::backend::{BackendError, Event as BackendEvent, KeyValue, StorageBackend};
use crate::ha::quasar_zap::{
    encode_correlated_zap_raw_with, encode_zap_raw_with, OutboundSender, ZAP_REQ_FLAG_RESP,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::{oneshot, Semaphore};

// ── Pure Binary ZAP KV+Watch Opcodes (`0x46`–`0x4F`) ─────────────────────────

pub const ZAP_OP_KV_GET: u16 = 0x46;
pub const ZAP_OP_KV_RANGE: u16 = 0x47;
pub const ZAP_OP_KV_CREATE: u16 = 0x48;
pub const ZAP_OP_KV_UPDATE_CAS: u16 = 0x49;
pub const ZAP_OP_KV_DELETE: u16 = 0x4A;
pub const ZAP_OP_KV_COMPACT: u16 = 0x4B;
/// Client->Server correlated start request; Server->Client uncorrelated event batch push.
pub const ZAP_OP_KV_WATCH: u16 = 0x4C;
/// Server->Client correlated unified binary response for `0x46`–`0x4C`, `0x4E`, `0x4F`.
pub const ZAP_OP_KV_TXN_RESPONSE: u16 = 0x4D;
pub const ZAP_OP_KV_WATCH_CANCEL: u16 = 0x4E;
pub const ZAP_OP_KV_STATUS: u16 = 0x4F;

// Range request flags.
pub const KV_RANGE_FLAG_KEYS_ONLY: u8 = 0x01;
pub const KV_RANGE_FLAG_COUNT_ONLY: u8 = 0x02;

// Watch push flags.
pub const KV_WATCH_FLAG_CLOSED: u8 = 0x01;
pub const KV_WATCH_FLAG_PROGRESS: u8 = 0x02;

// Event kinds.
pub const KV_EVENT_PUT: u8 = 0;
pub const KV_EVENT_CREATE: u8 = 1;
pub const KV_EVENT_DELETE: u8 = 2;

// Error codes.
pub const KV_ERR_OK: u8 = 0;
pub const KV_ERR_KEY_EXISTS: u8 = 1;
pub const KV_ERR_COMPACTED: u8 = 2;
pub const KV_ERR_FUTURE_REV: u8 = 3;
pub const KV_ERR_NO_LEADER: u8 = 4;
pub const KV_ERR_OUTCOME_UNKNOWN: u8 = 5;
pub const KV_ERR_UNSUPPORTED: u8 = 6;
pub const KV_ERR_MALFORMED: u8 = 7;
pub const KV_ERR_INTERNAL: u8 = 8;

const MAX_KV_INFLIGHT: usize = 512;
const MAX_KV_WATCHES_PER_CONN: usize = 4096;
const MAX_DECODE_ITEMS: usize = 1_000_000;

/// Per-connection state for concurrent KV RPCs and multiplexed watch streams.
pub struct KvConnState {
    watches: StdMutex<HashMap<u64, oneshot::Sender<()>>>,
    closed: AtomicBool,
    op_sem: Arc<Semaphore>,
}

impl KvConnState {
    pub fn new() -> Self {
        Self {
            watches: StdMutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
            op_sem: Arc::new(Semaphore::new(MAX_KV_INFLIGHT)),
        }
    }

    pub fn cancel_watch(&self, watch_id: u64) -> bool {
        let prev = self.watches.lock().unwrap().remove(&watch_id);
        if let Some(tx) = prev {
            let _ = tx.send(());
            true
        } else {
            false
        }
    }

    pub fn cancel_all(&self) {
        let mut map = self.watches.lock().unwrap();
        self.closed.store(true, Ordering::Release);
        for (_, tx) in map.drain() {
            let _ = tx.send(());
        }
    }

    fn insert_watch(&self, watch_id: u64, tx: oneshot::Sender<()>) -> Result<(), String> {
        let mut map = self.watches.lock().unwrap();
        if self.closed.load(Ordering::Acquire) {
            return Err("quasar-zap kv: connection closed".into());
        }
        if !map.contains_key(&watch_id) && map.len() >= MAX_KV_WATCHES_PER_CONN {
            return Err("quasar-zap kv: max concurrent watches per connection exceeded".into());
        }
        if let Some(old) = map.insert(watch_id, tx) {
            let _ = old.send(());
        }
        Ok(())
    }

    fn remove_watch_if_present(&self, watch_id: u64) {
        self.watches.lock().unwrap().remove(&watch_id);
    }
}

impl Default for KvConnState {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for KvConnState {
    fn drop(&mut self) {
        self.cancel_all();
    }
}

// ── Binary Wire Types ────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvGetReq {
    pub key: String,
    pub revision: i64,
    pub keys_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvRangeReq {
    pub key: String,
    pub end: String,
    pub limit: i64,
    pub revision: i64,
    pub keys_only: bool,
    pub count_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvCreateReq {
    pub key: String,
    pub value: Vec<u8>,
    pub lease: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvUpdateCasReq {
    pub key: String,
    pub value: Vec<u8>,
    pub expected_rev: i64,
    pub lease: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvDeleteReq {
    pub key: String,
    pub expected_rev: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvCompactReq {
    pub revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvWatchStartReq {
    pub watch_id: u64,
    pub key: String,
    pub end: String,
    pub start_revision: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvWatchCancelReq {
    pub watch_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvTxnResp {
    pub err_code: u8,
    pub succeeded: bool,
    pub revision: i64,
    pub compact_rev: i64,
    pub count: i64,
    pub kvs: Vec<KeyValue>,
    pub err_msg: String,
}

impl KvTxnResp {
    pub fn err(code: u8, msg: impl Into<String>) -> Self {
        Self {
            err_code: code,
            succeeded: false,
            revision: 0,
            compact_rev: 0,
            count: 0,
            kvs: Vec::new(),
            err_msg: msg.into(),
        }
    }

    pub fn from_backend_err(err: BackendError) -> Self {
        let msg = err.to_string();
        match err {
            BackendError::KeyExists => Self::err(KV_ERR_KEY_EXISTS, msg),
            BackendError::Compacted { compact_rev } => Self {
                err_code: KV_ERR_COMPACTED,
                succeeded: false,
                revision: 0,
                compact_rev,
                count: 0,
                kvs: Vec::new(),
                err_msg: msg,
            },
            BackendError::FutureRev => Self::err(KV_ERR_FUTURE_REV, msg),
            BackendError::NoLeader => Self::err(KV_ERR_NO_LEADER, msg),
            BackendError::OutcomeUnknown(_) => Self::err(KV_ERR_OUTCOME_UNKNOWN, msg),
            BackendError::Unsupported(_) => Self::err(KV_ERR_UNSUPPORTED, msg),
            BackendError::Internal(_) => Self::err(KV_ERR_INTERNAL, msg),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvWatchPush {
    pub watch_id: u64,
    pub current_rev: i64,
    pub compact_rev: i64,
    pub flags: u8,
    pub err_code: u8,
    pub err_msg: String,
    pub events: Vec<BackendEvent>,
}

// ── Little-Endian Binary Codec Helpers ───────────────────────────────────────

struct BinReaderLe<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReaderLe<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let v = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }

    fn read_u32(&mut self) -> Option<u32> {
        let s = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64(&mut self) -> Option<u64> {
        let s = self.buf.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(u64::from_le_bytes(s.try_into().ok()?))
    }

    fn read_i64(&mut self) -> Option<i64> {
        let s = self.buf.get(self.pos..self.pos + 8)?;
        self.pos += 8;
        Some(i64::from_le_bytes(s.try_into().ok()?))
    }

    fn read_bytes(&mut self) -> Option<Vec<u8>> {
        let len = self.read_u32()? as usize;
        let end = self.pos.checked_add(len)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s.to_vec())
    }

    fn read_str(&mut self) -> Option<String> {
        let raw = self.read_bytes()?;
        String::from_utf8(raw).ok()
    }

    fn read_kv(&mut self) -> Option<KeyValue> {
        let key = self.read_str()?;
        let value = self.read_bytes()?;
        let create_revision = self.read_i64()?;
        let mod_revision = self.read_i64()?;
        let version = self.read_i64()?;
        let lease = self.read_i64()?;
        Some(KeyValue {
            key,
            value,
            create_revision,
            mod_revision,
            version,
            lease,
        })
    }

    fn read_event(&mut self) -> Option<BackendEvent> {
        let kind = self.read_u8()?;
        let kv = self.read_kv()?;
        let has_prev = self.read_u8()? != 0;
        let prev_kv = if has_prev { Some(self.read_kv()?) } else { None };
        Some(BackendEvent {
            create: kind == KV_EVENT_CREATE,
            delete: kind == KV_EVENT_DELETE,
            kv,
            prev_kv,
        })
    }
}

fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_bytes(out, s.as_bytes());
}

fn push_kv(out: &mut Vec<u8>, kv: &KeyValue) {
    push_str(out, &kv.key);
    push_bytes(out, &kv.value);
    out.extend_from_slice(&kv.create_revision.to_le_bytes());
    out.extend_from_slice(&kv.mod_revision.to_le_bytes());
    out.extend_from_slice(&kv.version.to_le_bytes());
    out.extend_from_slice(&kv.lease.to_le_bytes());
}

fn push_event(out: &mut Vec<u8>, ev: &BackendEvent) {
    let kind = if ev.delete {
        KV_EVENT_DELETE
    } else if ev.create {
        KV_EVENT_CREATE
    } else {
        KV_EVENT_PUT
    };
    out.push(kind);
    push_kv(out, &ev.kv);
    if let Some(prev) = &ev.prev_kv {
        out.push(1);
        push_kv(out, prev);
    } else {
        out.push(0);
    }
}

// ── Encode / Decode Functions ────────────────────────────────────────────────

pub fn encode_kv_get_req(req: &KvGetReq) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + req.key.len() + 9);
    push_str(&mut out, &req.key);
    out.extend_from_slice(&req.revision.to_le_bytes());
    out.push(u8::from(req.keys_only));
    out
}

pub fn decode_kv_get_req(raw: &[u8]) -> Option<KvGetReq> {
    let mut r = BinReaderLe::new(raw);
    Some(KvGetReq {
        key: r.read_str()?,
        revision: r.read_i64()?,
        keys_only: r.read_u8()? != 0,
    })
}

pub fn encode_kv_range_req(req: &KvRangeReq) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + req.key.len() + req.end.len() + 17);
    push_str(&mut out, &req.key);
    push_str(&mut out, &req.end);
    out.extend_from_slice(&req.limit.to_le_bytes());
    out.extend_from_slice(&req.revision.to_le_bytes());
    let mut flags = 0u8;
    if req.keys_only {
        flags |= KV_RANGE_FLAG_KEYS_ONLY;
    }
    if req.count_only {
        flags |= KV_RANGE_FLAG_COUNT_ONLY;
    }
    out.push(flags);
    out
}

pub fn decode_kv_range_req(raw: &[u8]) -> Option<KvRangeReq> {
    let mut r = BinReaderLe::new(raw);
    let key = r.read_str()?;
    let end = r.read_str()?;
    let limit = r.read_i64()?;
    let revision = r.read_i64()?;
    let flags = r.read_u8()?;
    Some(KvRangeReq {
        key,
        end,
        limit,
        revision,
        keys_only: (flags & KV_RANGE_FLAG_KEYS_ONLY) != 0,
        count_only: (flags & KV_RANGE_FLAG_COUNT_ONLY) != 0,
    })
}

pub fn encode_kv_create_req(req: &KvCreateReq) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + req.key.len() + req.value.len() + 8);
    push_str(&mut out, &req.key);
    push_bytes(&mut out, &req.value);
    out.extend_from_slice(&req.lease.to_le_bytes());
    out
}

pub fn decode_kv_create_req(raw: &[u8]) -> Option<KvCreateReq> {
    let mut r = BinReaderLe::new(raw);
    Some(KvCreateReq {
        key: r.read_str()?,
        value: r.read_bytes()?,
        lease: r.read_i64()?,
    })
}

pub fn encode_kv_update_cas_req(req: &KvUpdateCasReq) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + req.key.len() + req.value.len() + 16);
    push_str(&mut out, &req.key);
    push_bytes(&mut out, &req.value);
    out.extend_from_slice(&req.expected_rev.to_le_bytes());
    out.extend_from_slice(&req.lease.to_le_bytes());
    out
}

pub fn decode_kv_update_cas_req(raw: &[u8]) -> Option<KvUpdateCasReq> {
    let mut r = BinReaderLe::new(raw);
    Some(KvUpdateCasReq {
        key: r.read_str()?,
        value: r.read_bytes()?,
        expected_rev: r.read_i64()?,
        lease: r.read_i64()?,
    })
}

pub fn encode_kv_delete_req(req: &KvDeleteReq) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + req.key.len() + 8);
    push_str(&mut out, &req.key);
    out.extend_from_slice(&req.expected_rev.to_le_bytes());
    out
}

pub fn decode_kv_delete_req(raw: &[u8]) -> Option<KvDeleteReq> {
    let mut r = BinReaderLe::new(raw);
    Some(KvDeleteReq {
        key: r.read_str()?,
        expected_rev: r.read_i64()?,
    })
}

pub fn encode_kv_compact_req(req: &KvCompactReq) -> Vec<u8> {
    req.revision.to_le_bytes().to_vec()
}

pub fn decode_kv_compact_req(raw: &[u8]) -> Option<KvCompactReq> {
    let mut r = BinReaderLe::new(raw);
    Some(KvCompactReq {
        revision: r.read_i64()?,
    })
}

pub fn encode_kv_watch_start_req(req: &KvWatchStartReq) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + req.key.len() + req.end.len() + 8);
    out.extend_from_slice(&req.watch_id.to_le_bytes());
    push_str(&mut out, &req.key);
    push_str(&mut out, &req.end);
    out.extend_from_slice(&req.start_revision.to_le_bytes());
    out
}

pub fn decode_kv_watch_start_req(raw: &[u8]) -> Option<KvWatchStartReq> {
    let mut r = BinReaderLe::new(raw);
    Some(KvWatchStartReq {
        watch_id: r.read_u64()?,
        key: r.read_str()?,
        end: r.read_str()?,
        start_revision: r.read_i64()?,
    })
}

pub fn encode_kv_watch_cancel_req(req: &KvWatchCancelReq) -> Vec<u8> {
    req.watch_id.to_le_bytes().to_vec()
}

pub fn decode_kv_watch_cancel_req(raw: &[u8]) -> Option<KvWatchCancelReq> {
    let mut r = BinReaderLe::new(raw);
    Some(KvWatchCancelReq {
        watch_id: r.read_u64()?,
    })
}

fn kv_txn_resp_est_len(resp: &KvTxnResp) -> usize {
    let mut cap = 34 + resp.err_msg.len();
    for kv in &resp.kvs {
        cap += 40 + kv.key.len() + kv.value.len();
    }
    cap
}

fn append_kv_txn_resp(out: &mut Vec<u8>, resp: &KvTxnResp) {
    out.push(resp.err_code);
    out.push(u8::from(resp.succeeded));
    out.extend_from_slice(&resp.revision.to_le_bytes());
    out.extend_from_slice(&resp.compact_rev.to_le_bytes());
    out.extend_from_slice(&resp.count.to_le_bytes());
    out.extend_from_slice(&(resp.kvs.len() as u32).to_le_bytes());
    for kv in &resp.kvs {
        push_kv(out, kv);
    }
    push_str(out, &resp.err_msg);
}

pub fn encode_kv_txn_resp(resp: &KvTxnResp) -> Vec<u8> {
    let mut out = Vec::with_capacity(kv_txn_resp_est_len(resp));
    append_kv_txn_resp(&mut out, resp);
    out
}

pub fn decode_kv_txn_resp(raw: &[u8]) -> Option<KvTxnResp> {
    let mut r = BinReaderLe::new(raw);
    let err_code = r.read_u8()?;
    let succeeded = r.read_u8()? != 0;
    let revision = r.read_i64()?;
    let compact_rev = r.read_i64()?;
    let count = r.read_i64()?;
    let kv_count = r.read_u32()? as usize;
    if kv_count > MAX_DECODE_ITEMS {
        return None;
    }
    let mut kvs = Vec::with_capacity(kv_count.min(4096));
    for _ in 0..kv_count {
        kvs.push(r.read_kv()?);
    }
    let err_msg = r.read_str()?;
    Some(KvTxnResp {
        err_code,
        succeeded,
        revision,
        compact_rev,
        count,
        kvs,
        err_msg,
    })
}

fn kv_watch_push_est_len(push: &KvWatchPush) -> usize {
    let mut cap = 34 + push.err_msg.len();
    for ev in &push.events {
        cap += 42 + ev.kv.key.len() + ev.kv.value.len();
        if let Some(prev) = &ev.prev_kv {
            cap += 40 + prev.key.len() + prev.value.len();
        }
    }
    cap
}

fn append_kv_watch_push(out: &mut Vec<u8>, push: &KvWatchPush) {
    out.extend_from_slice(&push.watch_id.to_le_bytes());
    out.extend_from_slice(&push.current_rev.to_le_bytes());
    out.extend_from_slice(&push.compact_rev.to_le_bytes());
    out.push(push.flags);
    out.push(push.err_code);
    push_str(out, &push.err_msg);
    out.extend_from_slice(&(push.events.len() as u32).to_le_bytes());
    for ev in &push.events {
        push_event(out, ev);
    }
}

pub fn encode_kv_watch_push(push: &KvWatchPush) -> Vec<u8> {
    let mut out = Vec::with_capacity(kv_watch_push_est_len(push));
    append_kv_watch_push(&mut out, push);
    out
}

pub fn decode_kv_watch_push(raw: &[u8]) -> Option<KvWatchPush> {
    let mut r = BinReaderLe::new(raw);
    let watch_id = r.read_u64()?;
    let current_rev = r.read_i64()?;
    let compact_rev = r.read_i64()?;
    let flags = r.read_u8()?;
    let err_code = r.read_u8()?;
    let err_msg = r.read_str()?;
    let ev_count = r.read_u32()? as usize;
    if ev_count > MAX_DECODE_ITEMS {
        return None;
    }
    let mut events = Vec::with_capacity(ev_count.min(4096));
    for _ in 0..ev_count {
        events.push(r.read_event()?);
    }
    Some(KvWatchPush {
        watch_id,
        current_rev,
        compact_rev,
        flags,
        err_code,
        err_msg,
        events,
    })
}

// ── Server-Side Execution & Dispatch ─────────────────────────────────────────

fn send_kv_resp(out_tx: &OutboundSender, corr_id: u32, resp: &KvTxnResp) -> bool {
    let frame = encode_correlated_zap_raw_with(
        corr_id,
        ZAP_REQ_FLAG_RESP,
        ZAP_OP_KV_TXN_RESPONSE,
        kv_txn_resp_est_len(resp),
        |out| append_kv_txn_resp(out, resp),
    );
    out_tx.send(frame)
}

pub async fn execute_kv_unary(
    backend: &Arc<dyn StorageBackend>,
    op: u16,
    payload: &[u8],
) -> KvTxnResp {
    match op {
        ZAP_OP_KV_GET => {
            let Some(req) = decode_kv_get_req(payload) else {
                return KvTxnResp::err(KV_ERR_MALFORMED, "malformed KV_GET request");
            };
            match backend.get(&req.key, req.revision, req.keys_only).await {
                Ok((rev, Some(kv))) => KvTxnResp {
                    err_code: KV_ERR_OK,
                    succeeded: true,
                    revision: rev,
                    compact_rev: 0,
                    count: 1,
                    kvs: vec![kv],
                    err_msg: String::new(),
                },
                Ok((rev, None)) => KvTxnResp {
                    err_code: KV_ERR_OK,
                    succeeded: false,
                    revision: rev,
                    compact_rev: 0,
                    count: 0,
                    kvs: Vec::new(),
                    err_msg: String::new(),
                },
                Err(e) => KvTxnResp::from_backend_err(e),
            }
        }
        ZAP_OP_KV_RANGE => {
            let Some(req) = decode_kv_range_req(payload) else {
                return KvTxnResp::err(KV_ERR_MALFORMED, "malformed KV_RANGE request");
            };
            if req.count_only {
                match backend.count(&req.key, &req.end, req.revision).await {
                    Ok((rev, count)) => KvTxnResp {
                        err_code: KV_ERR_OK,
                        succeeded: true,
                        revision: rev,
                        compact_rev: 0,
                        count,
                        kvs: Vec::new(),
                        err_msg: String::new(),
                    },
                    Err(e) => KvTxnResp::from_backend_err(e),
                }
            } else {
                match backend
                    .list(&req.key, &req.end, req.limit, req.revision, req.keys_only)
                    .await
                {
                    Ok((rev, kvs)) => KvTxnResp {
                        err_code: KV_ERR_OK,
                        succeeded: true,
                        revision: rev,
                        compact_rev: 0,
                        count: kvs.len() as i64,
                        kvs,
                        err_msg: String::new(),
                    },
                    Err(e) => KvTxnResp::from_backend_err(e),
                }
            }
        }
        ZAP_OP_KV_CREATE => {
            let Some(req) = decode_kv_create_req(payload) else {
                return KvTxnResp::err(KV_ERR_MALFORMED, "malformed KV_CREATE request");
            };
            match backend.create(&req.key, req.value, req.lease).await {
                Ok(rev) => KvTxnResp {
                    err_code: KV_ERR_OK,
                    succeeded: true,
                    revision: rev,
                    compact_rev: 0,
                    count: 1,
                    kvs: Vec::new(),
                    err_msg: String::new(),
                },
                Err(e) => KvTxnResp::from_backend_err(e),
            }
        }
        ZAP_OP_KV_UPDATE_CAS => {
            let Some(req) = decode_kv_update_cas_req(payload) else {
                return KvTxnResp::err(KV_ERR_MALFORMED, "malformed KV_UPDATE_CAS request");
            };
            match backend
                .update(&req.key, req.value, req.expected_rev, req.lease)
                .await
            {
                Ok((rev, kv, updated)) => KvTxnResp {
                    err_code: KV_ERR_OK,
                    succeeded: updated,
                    revision: rev,
                    compact_rev: 0,
                    count: i64::from(kv.is_some()),
                    kvs: kv.into_iter().collect(),
                    err_msg: String::new(),
                },
                Err(e) => KvTxnResp::from_backend_err(e),
            }
        }
        ZAP_OP_KV_DELETE => {
            let Some(req) = decode_kv_delete_req(payload) else {
                return KvTxnResp::err(KV_ERR_MALFORMED, "malformed KV_DELETE request");
            };
            match backend.delete(&req.key, req.expected_rev).await {
                Ok((rev, kv, deleted)) => KvTxnResp {
                    err_code: KV_ERR_OK,
                    succeeded: deleted,
                    revision: rev,
                    compact_rev: 0,
                    count: i64::from(kv.is_some()),
                    kvs: kv.into_iter().collect(),
                    err_msg: String::new(),
                },
                Err(e) => KvTxnResp::from_backend_err(e),
            }
        }
        ZAP_OP_KV_COMPACT => {
            let Some(req) = decode_kv_compact_req(payload) else {
                return KvTxnResp::err(KV_ERR_MALFORMED, "malformed KV_COMPACT request");
            };
            match backend.compact(req.revision).await {
                Ok(rev) => KvTxnResp {
                    err_code: KV_ERR_OK,
                    succeeded: true,
                    revision: rev,
                    compact_rev: rev,
                    count: 0,
                    kvs: Vec::new(),
                    err_msg: String::new(),
                },
                Err(e) => KvTxnResp::from_backend_err(e),
            }
        }
        ZAP_OP_KV_STATUS => {
            let rev = match backend.current_revision().await {
                Ok(r) => r,
                Err(e) => return KvTxnResp::from_backend_err(e),
            };
            let db_size = match backend.db_size().await {
                Ok(s) => s,
                Err(e) => return KvTxnResp::from_backend_err(e),
            };
            let status = backend.status();
            KvTxnResp {
                err_code: KV_ERR_OK,
                succeeded: true,
                revision: rev,
                compact_rev: status.compact_revision,
                count: db_size,
                kvs: Vec::new(),
                err_msg: String::new(),
            }
        }
        _ => KvTxnResp::err(KV_ERR_UNSUPPORTED, format!("unsupported KV opcode 0x{op:02x}")),
    }
}

/// Dispatches a correlated Pure-PQ ZAP KV+Watch request (`0x46`–`0x4F`) without
/// head-of-line blocking the connection read loop.
pub(crate) fn dispatch_kv_frame(
    op: u16,
    corr_id: u32,
    payload: Vec<u8>,
    backend: Arc<dyn StorageBackend>,
    out_tx: OutboundSender,
    state: Arc<KvConnState>,
) {
    if op == ZAP_OP_KV_WATCH_CANCEL {
        let resp = match decode_kv_watch_cancel_req(&payload) {
            Some(req) => KvTxnResp {
                err_code: KV_ERR_OK,
                succeeded: state.cancel_watch(req.watch_id),
                revision: 0,
                compact_rev: 0,
                count: 0,
                kvs: Vec::new(),
                err_msg: String::new(),
            },
            None => KvTxnResp::err(KV_ERR_MALFORMED, "malformed KV_WATCH_CANCEL request"),
        };
        send_kv_resp(&out_tx, corr_id, &resp);
        return;
    }

    if op == ZAP_OP_KV_WATCH {
        let Some(req) = decode_kv_watch_start_req(&payload) else {
            send_kv_resp(
                &out_tx,
                corr_id,
                &KvTxnResp::err(KV_ERR_MALFORMED, "malformed KV_WATCH request"),
            );
            return;
        };
        tokio::spawn(async move {
            let mut wr = backend.watch(req.start_revision).await;
            if wr.compact_revision != 0 {
                send_kv_resp(
                    &out_tx,
                    corr_id,
                    &KvTxnResp {
                        err_code: KV_ERR_COMPACTED,
                        succeeded: false,
                        revision: wr.current_revision,
                        compact_rev: wr.compact_revision,
                        count: 0,
                        kvs: Vec::new(),
                        err_msg: "quasar: required revision has been compacted".into(),
                    },
                );
                return;
            }
            if let Some(err) = wr.error {
                send_kv_resp(&out_tx, corr_id, &KvTxnResp::from_backend_err(err));
                return;
            }

            let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
            if let Err(msg) = state.insert_watch(req.watch_id, cancel_tx) {
                send_kv_resp(&out_tx, corr_id, &KvTxnResp::err(KV_ERR_INTERNAL, msg));
                return;
            }

            // Send Watch-Start ACK strictly before any async 0x4C push on the FIFO out_tx channel.
            if !send_kv_resp(
                &out_tx,
                corr_id,
                &KvTxnResp {
                    err_code: KV_ERR_OK,
                    succeeded: true,
                    revision: wr.current_revision,
                    compact_rev: 0,
                    count: 0,
                    kvs: Vec::new(),
                    err_msg: String::new(),
                },
            ) {
                state.remove_watch_if_present(req.watch_id);
                return;
            }

            loop {
                tokio::select! {
                    biased;
                    _ = &mut cancel_rx => {
                        break;
                    }
                    batch_opt = wr.events.recv() => {
                        let Some(batch) = batch_opt else {
                            let closed = KvWatchPush {
                                watch_id: req.watch_id,
                                current_rev: 0,
                                compact_rev: 0,
                                flags: KV_WATCH_FLAG_CLOSED,
                                err_code: KV_ERR_INTERNAL,
                                err_msg: "watch stream closed".into(),
                                events: Vec::new(),
                            };
                            let _ = out_tx.send(encode_zap_raw_with(
                                ZAP_OP_KV_WATCH,
                                kv_watch_push_est_len(&closed),
                                |out| append_kv_watch_push(out, &closed),
                            ));
                            break;
                        };
                        let filtered: Vec<BackendEvent> = batch
                            .events
                            .into_iter()
                            .filter(|ev| {
                                ev.in_range(&req.key, &req.end)
                                    && (req.start_revision <= 0
                                        || ev.kv.mod_revision >= req.start_revision)
                            })
                            .collect();
                        if filtered.is_empty() {
                            continue;
                        }
                        let rev = filtered
                            .last()
                            .map(|e| e.kv.mod_revision)
                            .unwrap_or(batch.current_rev);
                        let push = KvWatchPush {
                            watch_id: req.watch_id,
                            current_rev: rev,
                            compact_rev: 0,
                            flags: 0,
                            err_code: KV_ERR_OK,
                            err_msg: String::new(),
                            events: filtered,
                        };
                        if !out_tx.send(encode_zap_raw_with(
                            ZAP_OP_KV_WATCH,
                            kv_watch_push_est_len(&push),
                            |out| append_kv_watch_push(out, &push),
                        )) {
                            break;
                        }
                    }
                }
            }
            state.remove_watch_if_present(req.watch_id);
        });
        return;
    }

    let Ok(permit) = Arc::clone(&state.op_sem).try_acquire_owned() else {
        send_kv_resp(
            &out_tx,
            corr_id,
            &KvTxnResp::err(KV_ERR_NO_LEADER, "quasar-zap kv: connection work queue full"),
        );
        return;
    };

    tokio::spawn(async move {
        let _permit = permit;
        let resp = execute_kv_unary(&backend, op, &payload).await;
        send_kv_resp(&out_tx, corr_id, &resp);
    });
}

#[cfg(test)]
#[path = "quasar_zap_kv_tests.rs"]
mod tests;

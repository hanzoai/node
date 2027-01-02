// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Embedded unified ZapDB KV service directly inside `hanzod`, backed by
//! `hanzod`'s existing Quasar-replicated [`StorageBackend`] (`zapdb_store.rs`).
//!
//! Exposes two zero-copy native frontends over one shared [`EmbeddedKvEngine`]:
//! 1. **Pure Binary ZAP (`ZAP_MSG_KV_BIN = 302`)**: byte-for-byte wire-compatible with
//!    [`crate::ha::kv_zap`] (`encode_kv_request` / `decode_kv_response`, binary TLV
//!    [`ZapKvValue`], zero JSON) — always-on on `:9999` (`quasar_zap.rs`) and also
//!    available on an optional dedicated Pure-PQ TLS listener via [`EmbeddedKvZapHandle`].
//! 2. **Wire-compatible RESP2/RESP3 TCP listener (`HANZOD_EMBEDDED_KV_ADDR`)**: pure-Rust
//!    inline + bulk-array RESP parser/encoder so `git`, `cloud`, `cd`, `edge`, and `iam`
//!    connect directly to `hanzod`'s embedded Quasar-replicated ZapDB KV with zero
//!    Valkey/Redis StatefulSets.

use crate::ha::backend::{below, BackendError, StorageBackend};
use crate::ha::kv_zap::{
    append_kv_response_frame, decode_kv_request, encode_kv_response, read_kv_frame_into,
    ZapKvValue, ZAP_KV_HEADER_SIZE, ZAP_KV_MAGIC, ZAP_KV_MAX_FRAME, ZAP_KV_ROOT_SIZE,
    ZAP_KV_VERSION, ZAP_MSG_KV_BIN,
};
use crate::ha::quasar_zap::{
    build_pure_pq_server_acceptor, verify_negotiated_server_tls, OutboundSender,
    QuasarZapTlsConfig, ZAP_CORRELATED_HDR_SIZE, ZAP_REQ_FLAG_RESP,
};
use crate::ha::zap::configure_low_latency_tcp;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{broadcast, Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

/// Keyspace root prefix inside `StorageBackend`: `/hanzo/kv/{db}/{key}`.
pub const EMBEDDED_KV_PREFIX: &str = "/hanzo/kv/";

/// Compact binary record magic (`b"EKV1"`).
const REC_MAGIC: &[u8; 4] = b"EKV1";
/// Binary header size: 4B magic + 1B type tag + 8B `expires_at_ms` LE.
const REC_HDR_LEN: usize = 13;

/// Pure binary record type tags (zero JSON).
pub const TYPE_TAG_STRING: u8 = 0x01;
pub const TYPE_TAG_LIST: u8 = 0x02;
pub const TYPE_TAG_HASH: u8 = 0x03;
pub const TYPE_TAG_SET: u8 = 0x04;

const MAX_KEY_LEN: usize = 4096;
const MAX_VALUE_LEN: usize = 32 * 1024 * 1024;
const MAX_COLLECTION_ITEMS: usize = 1_000_000;
const MAX_CAS_RETRIES: usize = 8;
const LOCK_STRIPE_COUNT: usize = 256;
const MAX_RESP_ARGS: usize = 4096;
const MAX_RESP_BULK_LEN: usize = 32 * 1024 * 1024;
const MAX_RESP_LINE_LEN: usize = 64 * 1024;
const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);
const PUBSUB_CHANNEL_CAPACITY: usize = 256;
const PUBSUB_MAX_CHANNELS: usize = 4096;

const WRONGTYPE_ERR: &str = "WRONGTYPE Operation against a key holding the wrong kind of value";
const EVAL_UNSUPPORTED_ERR: &str =
    "ERR EVAL not supported on embedded ZapDB KV; use native CASDEL/CASEXTEND/RATELIMIT";

/// Canonical SHA-1 hex digests of built-in scripts from `commerce/infra/kv.go`
/// (`casDelScript`, `casExtendScript`) and `ingress/pkg/middlewares/ratelimiter/lua.go`
/// (`AllowTokenBucketScript`).
const CAS_DEL_SCRIPT_SHA1: &[u8] = b"cf0e94b2e9ffc7e04395cf88f7583fc309985910";
const CAS_EXTEND_SCRIPT_SHA1: &[u8] = b"a7aba3bc5d6e99b3003da8b9d80a63b9f4092ecf";
const ALLOW_TOKEN_BUCKET_SCRIPT_SHA1: &[u8] = b"a82138cfb0cc9aa6e05d666c1f912744aefbe711";

#[inline]
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u128::from(u64::MAX)) as u64)
}

#[inline]
fn uppercase_cmd_stack<'a>(cmd: &str, buf: &'a mut [u8; 64]) -> Option<&'a str> {
    let b = cmd.as_bytes();
    if b.len() > buf.len() {
        return None;
    }
    for (dst, &src) in buf.iter_mut().zip(b.iter()) {
        *dst = src.to_ascii_uppercase();
    }
    std::str::from_utf8(&buf[..b.len()]).ok()
}

// ── Pure Binary Value Storage Codec (Zero JSON) ──────────────────────────────

/// Typed KV value persisted in `StorageBackend` using pure little-endian binary encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredValue {
    String(Vec<u8>),
    List(VecDeque<Vec<u8>>),
    Hash(BTreeMap<Vec<u8>, Vec<u8>>),
    Set(BTreeSet<Vec<u8>>),
}

impl StoredValue {
    #[inline]
    pub fn type_tag(&self) -> u8 {
        match self {
            Self::String(_) => TYPE_TAG_STRING,
            Self::List(_) => TYPE_TAG_LIST,
            Self::Hash(_) => TYPE_TAG_HASH,
            Self::Set(_) => TYPE_TAG_SET,
        }
    }

    #[inline]
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::String(_) => "string",
            Self::List(_) => "list",
            Self::Hash(_) => "hash",
            Self::Set(_) => "set",
        }
    }
}

/// Persisted KV record with compact binary header (`magic + tag + expires_at_ms`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRecord {
    /// Absolute Unix epoch expiry in milliseconds (`0` = no expiration).
    pub expires_at_ms: u64,
    pub value: StoredValue,
}

impl StoredRecord {
    #[inline]
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_at_ms != 0 && now >= self.expires_at_ms
    }

    /// Encode this record into pure binary bytes (zero JSON).
    pub fn encode_binary(&self) -> Result<Vec<u8>, String> {
        let mut out = match &self.value {
            StoredValue::String(v) => Vec::with_capacity(REC_HDR_LEN + v.len()),
            StoredValue::List(items) => Vec::with_capacity(REC_HDR_LEN + 4 + items.len() * 16),
            StoredValue::Hash(map) => Vec::with_capacity(REC_HDR_LEN + 4 + map.len() * 32),
            StoredValue::Set(set) => Vec::with_capacity(REC_HDR_LEN + 4 + set.len() * 16),
        };
        out.extend_from_slice(REC_MAGIC);
        out.push(self.value.type_tag());
        out.extend_from_slice(&self.expires_at_ms.to_le_bytes());

        match &self.value {
            StoredValue::String(v) => {
                out.extend_from_slice(v);
            }
            StoredValue::List(items) => {
                if items.len() > MAX_COLLECTION_ITEMS {
                    return Err(format!(
                        "ERR list exceeds maximum item count ({} > {MAX_COLLECTION_ITEMS})",
                        items.len()
                    ));
                }
                let count = u32::try_from(items.len())
                    .map_err(|_| "ERR list too large to encode".to_string())?;
                out.extend_from_slice(&count.to_le_bytes());
                for item in items {
                    let len = u32::try_from(item.len())
                        .map_err(|_| "ERR list element too large".to_string())?;
                    out.extend_from_slice(&len.to_le_bytes());
                    out.extend_from_slice(item);
                }
            }
            StoredValue::Hash(map) => {
                if map.len() > MAX_COLLECTION_ITEMS {
                    return Err(format!(
                        "ERR hash exceeds maximum entry count ({} > {MAX_COLLECTION_ITEMS})",
                        map.len()
                    ));
                }
                let count = u32::try_from(map.len())
                    .map_err(|_| "ERR hash too large to encode".to_string())?;
                out.extend_from_slice(&count.to_le_bytes());
                for (k, v) in map {
                    let klen = u32::try_from(k.len())
                        .map_err(|_| "ERR hash field too large".to_string())?;
                    let vlen = u32::try_from(v.len())
                        .map_err(|_| "ERR hash value too large".to_string())?;
                    out.extend_from_slice(&klen.to_le_bytes());
                    out.extend_from_slice(k);
                    out.extend_from_slice(&vlen.to_le_bytes());
                    out.extend_from_slice(v);
                }
            }
            StoredValue::Set(set) => {
                if set.len() > MAX_COLLECTION_ITEMS {
                    return Err(format!(
                        "ERR set exceeds maximum member count ({} > {MAX_COLLECTION_ITEMS})",
                        set.len()
                    ));
                }
                let count = u32::try_from(set.len())
                    .map_err(|_| "ERR set too large to encode".to_string())?;
                out.extend_from_slice(&count.to_le_bytes());
                for member in set {
                    let len = u32::try_from(member.len())
                        .map_err(|_| "ERR set member too large".to_string())?;
                    out.extend_from_slice(&len.to_le_bytes());
                    out.extend_from_slice(member);
                }
            }
        }
        if out.len() > MAX_VALUE_LEN {
            return Err(format!(
                "ERR value exceeds maximum size ({} > {MAX_VALUE_LEN})",
                out.len()
            ));
        }
        Ok(out)
    }

    /// Decode a pure binary record payload back into [`StoredRecord`].
    pub fn decode_binary(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < REC_HDR_LEN || &raw[0..4] != REC_MAGIC {
            return Err("ERR corrupt embedded kv record header".into());
        }
        let tag = raw[4];
        let expires_at_ms = u64::from_le_bytes(raw[5..13].try_into().unwrap());
        let body = &raw[REC_HDR_LEN..];

        let value = match tag {
            TYPE_TAG_STRING => StoredValue::String(body.to_vec()),
            TYPE_TAG_LIST => {
                let (count, mut off) = read_u32_le(body, 0)?;
                let count = count as usize;
                if count > MAX_COLLECTION_ITEMS {
                    return Err("ERR corrupt list item count".into());
                }
                let mut items = VecDeque::with_capacity(count.min(4096));
                for _ in 0..count {
                    let (slice, next) = read_len_prefixed(body, off)?;
                    items.push_back(slice.to_vec());
                    off = next;
                }
                if off != body.len() {
                    return Err("ERR trailing bytes in list record".into());
                }
                StoredValue::List(items)
            }
            TYPE_TAG_HASH => {
                let (count, mut off) = read_u32_le(body, 0)?;
                let count = count as usize;
                if count > MAX_COLLECTION_ITEMS {
                    return Err("ERR corrupt hash entry count".into());
                }
                let mut map = BTreeMap::new();
                for _ in 0..count {
                    let (k, next_k) = read_len_prefixed(body, off)?;
                    let (v, next_v) = read_len_prefixed(body, next_k)?;
                    map.insert(k.to_vec(), v.to_vec());
                    off = next_v;
                }
                if off != body.len() {
                    return Err("ERR trailing bytes in hash record".into());
                }
                StoredValue::Hash(map)
            }
            TYPE_TAG_SET => {
                let (count, mut off) = read_u32_le(body, 0)?;
                let count = count as usize;
                if count > MAX_COLLECTION_ITEMS {
                    return Err("ERR corrupt set member count".into());
                }
                let mut set = BTreeSet::new();
                for _ in 0..count {
                    let (m, next) = read_len_prefixed(body, off)?;
                    set.insert(m.to_vec());
                    off = next;
                }
                if off != body.len() {
                    return Err("ERR trailing bytes in set record".into());
                }
                StoredValue::Set(set)
            }
            other => return Err(format!("ERR unknown record type tag 0x{other:02x}")),
        };

        Ok(Self {
            expires_at_ms,
            value,
        })
    }
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Result<(u32, usize), String> {
    let end = off
        .checked_add(4)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| "ERR truncated binary record length".to_string())?;
    let v = u32::from_le_bytes(buf[off..end].try_into().unwrap());
    Ok((v, end))
}

#[inline]
fn read_len_prefixed(buf: &[u8], off: usize) -> Result<(&[u8], usize), String> {
    let (len, start) = read_u32_le(buf, off)?;
    let end = start
        .checked_add(len as usize)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| "ERR truncated binary record slice".to_string())?;
    Ok((&buf[start..end], end))
}

// ── Keyspace & Glob Helpers ──────────────────────────────────────────────────

#[inline]
pub fn db_prefix(db: u32) -> String {
    format!("{EMBEDDED_KV_PREFIX}{db}/")
}

pub fn encode_full_key(db: u32, raw_key: &[u8]) -> Result<String, String> {
    if raw_key.len() > MAX_KEY_LEN {
        return Err(format!(
            "ERR key exceeds maximum length ({} > {MAX_KEY_LEN})",
            raw_key.len()
        ));
    }
    if raw_key.contains(&0) {
        return Err("ERR key must not contain NUL bytes".into());
    }
    let key_str =
        std::str::from_utf8(raw_key).map_err(|_| "ERR key must be valid UTF-8".to_string())?;
    Ok(format!("{EMBEDDED_KV_PREFIX}{db}/{key_str}"))
}

/// Redis-compatible glob pattern matcher (`*`, `?`, `[abc]`, `[^abc]`, `[a-z]`, `\x`).
/// Iterative `*` backtracking guarantees O(N * M) worst-case time with O(1) stack.
pub fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < text.len() {
        if pi < pattern.len() {
            match pattern[pi] {
                b'*' => {
                    while pi < pattern.len() && pattern[pi] == b'*' {
                        pi += 1;
                    }
                    if pi == pattern.len() {
                        return true;
                    }
                    star_pi = Some(pi);
                    star_ti = ti;
                    continue;
                }
                b'?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                b'\\' => {
                    let lit_idx = if pi + 1 < pattern.len() { pi + 1 } else { pi };
                    if pattern[lit_idx] == text[ti] {
                        pi = lit_idx + 1;
                        ti += 1;
                        continue;
                    }
                }
                b'[' => {
                    if let Some((matched, next_pi)) = match_char_class(pattern, pi + 1, text[ti]) {
                        if matched {
                            pi = next_pi;
                            ti += 1;
                            continue;
                        }
                    } else if text[ti] == b'[' {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                ch if ch == text[ti] => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }

    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
}

fn match_char_class(pat: &[u8], mut i: usize, ch: u8) -> Option<(bool, usize)> {
    let negated = if i < pat.len() && pat[i] == b'^' {
        i += 1;
        true
    } else {
        false
    };
    let mut matched = false;
    while i < pat.len() {
        if pat[i] == b']' {
            return Some((if negated { !matched } else { matched }, i + 1));
        }
        let start = if pat[i] == b'\\' && i + 1 < pat.len() {
            i += 1;
            pat[i]
        } else {
            pat[i]
        };
        if i + 2 < pat.len() && pat[i + 1] == b'-' && pat[i + 2] != b']' {
            i += 2;
            let end = if pat[i] == b'\\' && i + 1 < pat.len() {
                i += 1;
                pat[i]
            } else {
                pat[i]
            };
            let (lo, hi) = if start <= end {
                (start, end)
            } else {
                (end, start)
            };
            if ch >= lo && ch <= hi {
                matched = true;
            }
        } else if ch == start {
            matched = true;
        }
        i += 1;
    }
    None
}

// ── Per-Connection Session State & Unified EmbeddedKvEngine ──────────────────

/// Connection-scoped state for both RESP2/RESP3 and binary ZAP `302` sessions.
#[derive(Debug, Clone)]
pub struct KvSessionState {
    pub db: u32,
    pub authenticated: bool,
    pub quit: bool,
    pub resp3: bool,
    pub client_name: Option<String>,
}

impl KvSessionState {
    pub fn new(requires_auth: bool) -> Self {
        Self {
            db: 0,
            authenticated: !requires_auth,
            quit: false,
            resp3: false,
            client_name: None,
        }
    }
}

/// Unified ZapDB-backed KV engine sharing `hanzod`'s Quasar-replicated [`StorageBackend`].
pub struct EmbeddedKvEngine {
    backend: Arc<dyn StorageBackend>,
    password: Option<String>,
    stripes: Vec<AsyncMutex<()>>,
    pubsub: StdMutex<HashMap<Vec<u8>, broadcast::Sender<Vec<u8>>>>,
}

impl fmt::Debug for EmbeddedKvEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmbeddedKvEngine")
            .field("has_password", &self.password.is_some())
            .field("stripes", &self.stripes.len())
            .finish()
    }
}

impl EmbeddedKvEngine {
    pub fn new(backend: Arc<dyn StorageBackend>) -> Self {
        Self::with_password(backend, None)
    }

    pub fn with_password(backend: Arc<dyn StorageBackend>, password: Option<String>) -> Self {
        let password = password.filter(|p| !p.is_empty());
        let mut stripes = Vec::with_capacity(LOCK_STRIPE_COUNT);
        for _ in 0..LOCK_STRIPE_COUNT {
            stripes.push(AsyncMutex::new(()));
        }
        Self {
            backend,
            password,
            stripes,
            pubsub: StdMutex::new(HashMap::new()),
        }
    }

    /// Subscribe to a bounded `tokio::sync::broadcast` pub/sub channel (created lazily
    /// per channel and capped at `PUBSUB_MAX_CHANNELS`).
    pub fn subscribe(&self, channel: &[u8]) -> Result<broadcast::Receiver<Vec<u8>>, String> {
        if channel.len() > MAX_KEY_LEN {
            return Err(format!(
                "ERR channel exceeds maximum length ({} > {MAX_KEY_LEN})",
                channel.len()
            ));
        }
        let mut map = self.pubsub.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = map.get(channel) {
            return Ok(tx.subscribe());
        }
        if map.len() >= PUBSUB_MAX_CHANNELS {
            map.retain(|_, tx| tx.receiver_count() > 0);
            if map.len() >= PUBSUB_MAX_CHANNELS {
                return Err(format!(
                    "ERR pubsub channel limit reached ({PUBSUB_MAX_CHANNELS})"
                ));
            }
        }
        let (tx, rx) = broadcast::channel(PUBSUB_CHANNEL_CAPACITY);
        map.insert(channel.to_vec(), tx);
        Ok(rx)
    }

    #[inline]
    pub fn requires_auth(&self) -> bool {
        self.password.is_some()
    }

    #[inline]
    pub fn verify_password(&self, provided: &[u8]) -> bool {
        match &self.password {
            None => true,
            Some(expected) => bool::from(provided.ct_eq(expected.as_bytes())),
        }
    }

    #[inline]
    pub fn backend(&self) -> &Arc<dyn StorageBackend> {
        &self.backend
    }

    #[inline]
    fn stripe(&self, full_key: &str) -> &AsyncMutex<()> {
        let mut h = DefaultHasher::new();
        full_key.hash(&mut h);
        &self.stripes[(h.finish() as usize) % self.stripes.len()]
    }

    fn spawn_lazy_delete(&self, full_key: String, mod_rev: i64) {
        let backend = Arc::clone(&self.backend);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = backend.delete(&full_key, mod_rev).await;
            });
        }
    }

    /// Reads a key from `StorageBackend`, checking lazy TTL expiration.
    /// When `lazy_delete` is true, expired entries schedule an async CAS delete.
    /// Returns `(existing_mod_rev, live_record_if_unexpired)`.
    async fn load_record(
        &self,
        full_key: &str,
        now: u64,
        lazy_delete: bool,
    ) -> Result<(Option<i64>, Option<StoredRecord>), String> {
        let (_, kv_opt) = self
            .backend
            .get(full_key, 0, false)
            .await
            .map_err(|e| format!("ERR backend get failed: {e}"))?;
        let Some(kv) = kv_opt else {
            return Ok((None, None));
        };
        let rec = StoredRecord::decode_binary(&kv.value)?;
        if rec.is_expired(now) {
            if lazy_delete {
                self.spawn_lazy_delete(full_key.to_string(), kv.mod_revision);
            }
            return Ok((Some(kv.mod_revision), None));
        }
        Ok((Some(kv.mod_revision), Some(rec)))
    }

    async fn write_record(
        &self,
        full_key: &str,
        existing_rev: Option<i64>,
        rec: &StoredRecord,
    ) -> Result<bool, String> {
        let payload = rec.encode_binary()?;
        match existing_rev {
            None => match self.backend.create(full_key, payload, 0).await {
                Ok(_) => Ok(true),
                Err(BackendError::KeyExists) => Ok(false),
                Err(e) => Err(format!("ERR backend create failed: {e}")),
            },
            Some(rev) => match self.backend.update(full_key, payload, rev, 0).await {
                Ok((_, _, updated)) => Ok(updated),
                Err(e) => Err(format!("ERR backend update failed: {e}")),
            },
        }
    }

    async fn delete_at_rev(&self, full_key: &str, rev: i64) -> Result<bool, String> {
        match self.backend.delete(full_key, rev).await {
            Ok((_, _, deleted)) => Ok(deleted),
            Err(e) => Err(format!("ERR backend delete failed: {e}")),
        }
    }

    /// Execute one KV command in connection session context (enforcing `AUTH`, `SELECT`, `QUIT`).
    pub async fn execute_session(
        &self,
        session: &mut KvSessionState,
        cmd: &str,
        args: &[Vec<u8>],
    ) -> ZapKvValue {
        self.execute_session_with_db(session, session.db, cmd, args)
            .await
    }

    /// Execute one KV command with an explicit DB override (used by `ZAP_MSG_KV_BIN` frames
    /// that carry a non-zero `db` field alongside connection session state).
    pub async fn execute_session_with_db(
        &self,
        session: &mut KvSessionState,
        db: u32,
        cmd: &str,
        args: &[Vec<u8>],
    ) -> ZapKvValue {
        let mut up_buf = [0u8; 64];
        let owned;
        let up: &str = match uppercase_cmd_stack(cmd, &mut up_buf) {
            Some(s) => s,
            None => {
                owned = cmd.to_ascii_uppercase();
                &owned
            }
        };
        match up {
            "AUTH" => {
                let res = self.cmd_auth(args);
                if matches!(&res, ZapKvValue::String(b) if b == b"OK") {
                    session.authenticated = true;
                }
                return res;
            }
            "QUIT" => {
                session.quit = true;
                return ok_val();
            }
            "HELLO" => {
                return self.cmd_hello(session, args);
            }
            _ => {}
        }

        if !session.authenticated {
            return ZapKvValue::Error("NOAUTH Authentication required.".into());
        }

        match up {
            "SELECT" => {
                if args.len() != 1 {
                    return wrong_arity("select");
                }
                let Ok(new_db) = parse_u32(&args[0]) else {
                    return ZapKvValue::Error("ERR value is not an integer or out of range".into());
                };
                session.db = new_db;
                ok_val()
            }
            "CLIENT" => self.cmd_client(Some(session), args),
            _ => self.execute_upper(db, up, args).await,
        }
    }

    /// Execute one KV command directly against logical database `db`.
    pub async fn execute(&self, db: u32, cmd: &str, args: &[Vec<u8>]) -> ZapKvValue {
        let mut up_buf = [0u8; 64];
        let owned;
        let up: &str = match uppercase_cmd_stack(cmd, &mut up_buf) {
            Some(s) => s,
            None => {
                owned = cmd.to_ascii_uppercase();
                &owned
            }
        };
        self.execute_upper(db, up, args).await
    }

    async fn execute_upper(&self, db: u32, up: &str, args: &[Vec<u8>]) -> ZapKvValue {
        match up {
            // ── Connection / Admin ───────────────────────────────────────────
            "PING" => match args.len() {
                0 => ZapKvValue::String(b"PONG".to_vec()),
                1 => ZapKvValue::String(args[0].clone()),
                _ => wrong_arity("ping"),
            },
            "ECHO" => {
                if args.len() != 1 {
                    return wrong_arity("echo");
                }
                ZapKvValue::String(args[0].clone())
            }
            "SELECT" => {
                if args.len() != 1 {
                    return wrong_arity("select");
                }
                if parse_u32(&args[0]).is_err() {
                    return ZapKvValue::Error("ERR value is not an integer or out of range".into());
                }
                ok_val()
            }
            "AUTH" => self.cmd_auth(args),
            "QUIT" => ok_val(),
            "CLIENT" => self.cmd_client(None, args),
            "COMMAND" => {
                if args
                    .first()
                    .is_some_and(|a| a.eq_ignore_ascii_case(b"COUNT"))
                {
                    ZapKvValue::Int64(51)
                } else {
                    ZapKvValue::Array(Vec::new())
                }
            }
            "INFO" => self.cmd_info(args).await,
            "ROLE" => self.cmd_role().await,
            "DBSIZE" => {
                if !args.is_empty() {
                    return wrong_arity("dbsize");
                }
                self.cmd_dbsize(db).await
            }
            "FLUSHDB" => {
                if args.len() > 1 {
                    return wrong_arity("flushdb");
                }
                self.cmd_flushdb(db).await
            }
            "TYPE" => {
                if args.len() != 1 {
                    return wrong_arity("type");
                }
                self.cmd_type(db, &args[0]).await
            }

            // ── Strings / Counters / Expiry / Keyspace ───────────────────────
            "GET" => {
                if args.len() != 1 {
                    return wrong_arity("get");
                }
                self.cmd_get(db, &args[0]).await
            }
            "SET" => self.cmd_set(db, args).await,
            "SETEX" => {
                if args.len() != 3 {
                    return wrong_arity("setex");
                }
                let secs = match parse_i64(&args[1]) {
                    Ok(v) if v > 0 => v as u64,
                    _ => {
                        return ZapKvValue::Error(
                            "ERR invalid expire time in 'setex' command".into(),
                        )
                    }
                };
                let exp = now_ms().saturating_add(secs.saturating_mul(1000));
                self.set_string_with_opts(
                    db,
                    &args[0],
                    &args[2],
                    SetCond::Always,
                    SetTtl::AtMs(exp),
                    false,
                )
                .await
            }
            "PSETEX" => {
                if args.len() != 3 {
                    return wrong_arity("psetex");
                }
                let ms = match parse_i64(&args[1]) {
                    Ok(v) if v > 0 => v as u64,
                    _ => {
                        return ZapKvValue::Error(
                            "ERR invalid expire time in 'psetex' command".into(),
                        )
                    }
                };
                let exp = now_ms().saturating_add(ms);
                self.set_string_with_opts(
                    db,
                    &args[0],
                    &args[2],
                    SetCond::Always,
                    SetTtl::AtMs(exp),
                    false,
                )
                .await
            }
            "SETNX" => {
                if args.len() != 2 {
                    return wrong_arity("setnx");
                }
                match self
                    .set_string_with_opts(db, &args[0], &args[1], SetCond::Nx, SetTtl::None, false)
                    .await
                {
                    ZapKvValue::String(b) if b == b"OK" => ZapKvValue::Int64(1),
                    ZapKvValue::Null => ZapKvValue::Int64(0),
                    other => other,
                }
            }
            "MGET" => {
                if args.is_empty() {
                    return wrong_arity("mget");
                }
                self.cmd_mget(db, args).await
            }
            "MSET" => {
                if args.is_empty() || args.len() % 2 != 0 {
                    return wrong_arity("mset");
                }
                self.cmd_mset(db, args).await
            }
            "DEL" | "UNLINK" => {
                if args.is_empty() {
                    return wrong_arity(&up);
                }
                self.cmd_del(db, args).await
            }
            "EXISTS" => {
                if args.is_empty() {
                    return wrong_arity("exists");
                }
                self.cmd_exists(db, args).await
            }
            "INCR" => {
                if args.len() != 1 {
                    return wrong_arity("incr");
                }
                self.cmd_incr_decr(db, &args[0], 1, false).await
            }
            "INCRBY" => {
                if args.len() != 2 {
                    return wrong_arity("incrby");
                }
                match parse_i64(&args[1]) {
                    Ok(delta) => self.cmd_incr_decr(db, &args[0], delta, false).await,
                    Err(e) => e,
                }
            }
            "DECR" => {
                if args.len() != 1 {
                    return wrong_arity("decr");
                }
                self.cmd_incr_decr(db, &args[0], 1, true).await
            }
            "DECRBY" => {
                if args.len() != 2 {
                    return wrong_arity("decrby");
                }
                match parse_i64(&args[1]) {
                    Ok(delta) => self.cmd_incr_decr(db, &args[0], delta, true).await,
                    Err(e) => e,
                }
            }
            "EXPIRE" => {
                if args.len() != 2 {
                    return wrong_arity("expire");
                }
                match parse_i64(&args[1]) {
                    Ok(secs) => {
                        self.cmd_pexpire(db, &args[0], secs.saturating_mul(1000))
                            .await
                    }
                    Err(e) => e,
                }
            }
            "PEXPIRE" => {
                if args.len() != 2 {
                    return wrong_arity("pexpire");
                }
                match parse_i64(&args[1]) {
                    Ok(ms) => self.cmd_pexpire(db, &args[0], ms).await,
                    Err(e) => e,
                }
            }
            "TTL" => {
                if args.len() != 1 {
                    return wrong_arity("ttl");
                }
                self.cmd_ttl(db, &args[0], false).await
            }
            "PTTL" => {
                if args.len() != 1 {
                    return wrong_arity("pttl");
                }
                self.cmd_ttl(db, &args[0], true).await
            }
            "PERSIST" => {
                if args.len() != 1 {
                    return wrong_arity("persist");
                }
                self.cmd_persist(db, &args[0]).await
            }
            "KEYS" => {
                if args.len() != 1 {
                    return wrong_arity("keys");
                }
                self.cmd_keys(db, &args[0]).await
            }
            "SCAN" => self.cmd_scan(db, args).await,

            // ── Lists / Queues ───────────────────────────────────────────────
            "LPUSH" => {
                if args.len() < 2 {
                    return wrong_arity("lpush");
                }
                self.cmd_list_push(db, &args[0], &args[1..], true).await
            }
            "RPUSH" => {
                if args.len() < 2 {
                    return wrong_arity("rpush");
                }
                self.cmd_list_push(db, &args[0], &args[1..], false).await
            }
            "LPOP" => {
                if args.is_empty() || args.len() > 2 {
                    return wrong_arity("lpop");
                }
                self.cmd_list_pop(db, &args[0], args.get(1), true).await
            }
            "RPOP" => {
                if args.is_empty() || args.len() > 2 {
                    return wrong_arity("rpop");
                }
                self.cmd_list_pop(db, &args[0], args.get(1), false).await
            }
            "LRANGE" => {
                if args.len() != 3 {
                    return wrong_arity("lrange");
                }
                let start = match parse_i64(&args[1]) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let stop = match parse_i64(&args[2]) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                self.cmd_lrange(db, &args[0], start, stop).await
            }
            "LLEN" => {
                if args.len() != 1 {
                    return wrong_arity("llen");
                }
                self.cmd_llen(db, &args[0]).await
            }
            "LREM" => {
                if args.len() != 3 {
                    return wrong_arity("lrem");
                }
                let count = match parse_i64(&args[1]) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                self.cmd_lrem(db, &args[0], count, &args[2]).await
            }

            // ── Hashes ───────────────────────────────────────────────────────
            "HSET" => {
                if args.len() < 3 || (args.len() - 1) % 2 != 0 {
                    return wrong_arity("hset");
                }
                self.cmd_hset(db, &args[0], &args[1..]).await
            }
            "HGET" => {
                if args.len() != 2 {
                    return wrong_arity("hget");
                }
                self.cmd_hget(db, &args[0], &args[1]).await
            }
            "HDEL" => {
                if args.len() < 2 {
                    return wrong_arity("hdel");
                }
                self.cmd_hdel(db, &args[0], &args[1..]).await
            }
            "HGETALL" => {
                if args.len() != 1 {
                    return wrong_arity("hgetall");
                }
                self.cmd_hgetall(db, &args[0]).await
            }
            "HEXISTS" => {
                if args.len() != 2 {
                    return wrong_arity("hexists");
                }
                self.cmd_hexists(db, &args[0], &args[1]).await
            }
            "HLEN" => {
                if args.len() != 1 {
                    return wrong_arity("hlen");
                }
                self.cmd_hlen(db, &args[0]).await
            }
            "HINCRBY" => {
                if args.len() != 3 {
                    return wrong_arity("hincrby");
                }
                let delta = match parse_i64(&args[2]) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                self.cmd_hincrby(db, &args[0], &args[1], delta).await
            }

            // ── Sets ─────────────────────────────────────────────────────────
            "SADD" => {
                if args.len() < 2 {
                    return wrong_arity("sadd");
                }
                self.cmd_sadd(db, &args[0], &args[1..]).await
            }
            "SREM" => {
                if args.len() < 2 {
                    return wrong_arity("srem");
                }
                self.cmd_srem(db, &args[0], &args[1..]).await
            }
            "SMEMBERS" => {
                if args.len() != 1 {
                    return wrong_arity("smembers");
                }
                self.cmd_smembers(db, &args[0]).await
            }
            "SISMEMBER" => {
                if args.len() != 2 {
                    return wrong_arity("sismember");
                }
                self.cmd_sismember(db, &args[0], &args[1]).await
            }
            "SCARD" => {
                if args.len() != 1 {
                    return wrong_arity("scard");
                }
                self.cmd_scard(db, &args[0]).await
            }

            // ── Atomic CAS, Rate Limiting, Pub/Sub & Built-In Script Fast-Path ──
            "CASDEL" => {
                if args.len() != 2 {
                    return wrong_arity("casdel");
                }
                self.cmd_casdel(db, &args[0], &args[1]).await
            }
            "CASEXTEND" => {
                if args.len() != 3 {
                    return wrong_arity("casextend");
                }
                self.cmd_casextend(db, &args[0], &args[1], &args[2]).await
            }
            "RATELIMIT" => {
                if args.len() != 6 {
                    return wrong_arity("ratelimit");
                }
                self.cmd_ratelimit(
                    db, &args[0], &args[1], &args[2], &args[3], &args[4], &args[5],
                )
                .await
            }
            "PUBLISH" => {
                if args.len() != 2 {
                    return wrong_arity("publish");
                }
                self.cmd_publish(&args[0], &args[1])
            }
            "EVAL" | "EVAL_RO" => self.cmd_eval(db, &up, args, false).await,
            "EVALSHA" | "EVALSHA_RO" => self.cmd_eval(db, &up, args, true).await,

            other => ZapKvValue::Error(format!(
                "ERR unknown command '{}'",
                other.to_ascii_lowercase()
            )),
        }
    }

    // ── Admin Command Implementations ────────────────────────────────────────

    fn cmd_auth(&self, args: &[Vec<u8>]) -> ZapKvValue {
        let provided = match args.len() {
            1 => args[0].as_slice(),
            2 => args[1].as_slice(),
            _ => return wrong_arity("auth"),
        };
        if self.verify_password(provided) {
            ok_val()
        } else {
            ZapKvValue::Error(
                "WRONGPASS invalid username-password pair or user is disabled.".into(),
            )
        }
    }

    fn cmd_hello(&self, session: &mut KvSessionState, args: &[Vec<u8>]) -> ZapKvValue {
        let mut proto = 2i64;
        let mut i = 0usize;
        if let Some(first) = args.first() {
            match parse_i64(first) {
                Ok(2) => {
                    proto = 2;
                    i = 1;
                }
                Ok(3) => {
                    proto = 3;
                    i = 1;
                }
                _ => return ZapKvValue::Error("NOPROTO unsupported protocol version".into()),
            }
        }
        let mut authed = session.authenticated;
        let mut next_name: Option<String> = None;
        while i < args.len() {
            let opt = String::from_utf8_lossy(&args[i]).to_ascii_uppercase();
            match opt.as_str() {
                "AUTH" => {
                    if i + 2 >= args.len() {
                        return ZapKvValue::Error("ERR syntax error".into());
                    }
                    if !self.verify_password(&args[i + 2]) {
                        return ZapKvValue::Error(
                            "WRONGPASS invalid username-password pair or user is disabled.".into(),
                        );
                    }
                    authed = true;
                    i += 3;
                }
                "SETNAME" => {
                    if i + 1 >= args.len() {
                        return ZapKvValue::Error("ERR syntax error".into());
                    }
                    next_name = Some(String::from_utf8_lossy(&args[i + 1]).into_owned());
                    i += 2;
                }
                _ => return ZapKvValue::Error("ERR syntax error".into()),
            }
        }
        if !authed {
            return ZapKvValue::Error("NOAUTH Authentication required.".into());
        }
        session.authenticated = true;
        if let Some(name) = next_name {
            session.client_name = Some(name);
        }
        session.resp3 = proto == 3;
        ZapKvValue::Array(vec![
            ZapKvValue::String(b"server".to_vec()),
            ZapKvValue::String(b"hanzo-embedded-kv".to_vec()),
            ZapKvValue::String(b"version".to_vec()),
            ZapKvValue::String(crate::ha::NATIVE_RUST_VERSION.as_bytes().to_vec()),
            ZapKvValue::String(b"proto".to_vec()),
            ZapKvValue::Int64(proto),
            ZapKvValue::String(b"id".to_vec()),
            ZapKvValue::Int64(1),
            ZapKvValue::String(b"mode".to_vec()),
            ZapKvValue::String(b"standalone".to_vec()),
            ZapKvValue::String(b"role".to_vec()),
            ZapKvValue::String(b"master".to_vec()),
            ZapKvValue::String(b"modules".to_vec()),
            ZapKvValue::Array(Vec::new()),
        ])
    }

    fn cmd_client(&self, session: Option<&mut KvSessionState>, args: &[Vec<u8>]) -> ZapKvValue {
        let Some(sub_raw) = args.first() else {
            return wrong_arity("client");
        };
        let sub = String::from_utf8_lossy(sub_raw).to_ascii_uppercase();
        match sub.as_str() {
            "SETNAME" => {
                if args.len() != 2 {
                    return wrong_arity("client|setname");
                }
                if let Some(s) = session {
                    s.client_name = Some(String::from_utf8_lossy(&args[1]).into_owned());
                }
                ok_val()
            }
            "GETNAME" => match session.and_then(|s| s.client_name.as_ref()) {
                Some(name) if !name.is_empty() => ZapKvValue::String(name.as_bytes().to_vec()),
                _ => ZapKvValue::Null,
            },
            "ID" => ZapKvValue::Int64(1),
            "SETINFO" | "KILL" | "NO-EVICT" | "NO-TOUCH" => ok_val(),
            "LIST" => {
                let name = session.and_then(|s| s.client_name.as_deref()).unwrap_or("");
                ZapKvValue::String(format!("id=1 addr=127.0.0.1:0 name={name}\n").into_bytes())
            }
            _ => ZapKvValue::Error(format!(
                "ERR unknown subcommand '{}'",
                sub.to_ascii_lowercase()
            )),
        }
    }

    async fn cmd_role(&self) -> ZapKvValue {
        let rev = self
            .backend
            .current_revision()
            .await
            .unwrap_or_else(|_| self.backend.status().current_revision);
        ZapKvValue::Array(vec![
            ZapKvValue::String(b"master".to_vec()),
            ZapKvValue::Int64(rev),
            ZapKvValue::Array(Vec::new()),
        ])
    }

    async fn cmd_info(&self, _args: &[Vec<u8>]) -> ZapKvValue {
        let status = self.backend.status();
        let rev = self
            .backend
            .current_revision()
            .await
            .unwrap_or(status.current_revision);
        let replicas = status.alive_peers.len().saturating_sub(1);
        let body = format!(
            "# Server\r\n\
             redis_version:7.2.0\r\n\
             hanzo_version:{}\r\n\
             hanzo_engine:embedded-zapdb-quasar\r\n\
             node_id:{}\r\n\
             # Replication\r\n\
             role:master\r\n\
             connected_slaves:{replicas}\r\n\
             master_repl_offset:{rev}\r\n\
             quasar_term:{}\r\n\
             quasar_revision:{rev}\r\n\
             quasar_quorum:{}\r\n",
            crate::ha::NATIVE_RUST_VERSION,
            status.node_id,
            status.term,
            status.has_quorum,
        );
        ZapKvValue::String(body.into_bytes())
    }

    async fn cmd_dbsize(&self, db: u32) -> ZapKvValue {
        let prefix = db_prefix(db);
        let end = below(&prefix);
        let (_, kvs) = match self.backend.list(&prefix, &end, 0, 0, false).await {
            Ok(v) => v,
            Err(e) => return ZapKvValue::Error(format!("ERR backend list failed: {e}")),
        };
        let now = now_ms();
        let mut live = 0i64;
        for kv in kvs {
            match StoredRecord::decode_binary(&kv.value) {
                Ok(rec) if !rec.is_expired(now) => live += 1,
                Ok(_) => self.spawn_lazy_delete(kv.key, kv.mod_revision),
                Err(_) => {}
            }
        }
        ZapKvValue::Int64(live)
    }

    async fn cmd_flushdb(&self, db: u32) -> ZapKvValue {
        let prefix = db_prefix(db);
        let end = below(&prefix);
        let (_, kvs) = match self.backend.list(&prefix, &end, 0, 0, true).await {
            Ok(v) => v,
            Err(e) => return ZapKvValue::Error(format!("ERR backend list failed: {e}")),
        };
        for kv in kvs {
            let _ = self.backend.delete(&kv.key, kv.mod_revision).await;
        }
        ok_val()
    }

    async fn cmd_type(&self, db: u32, key: &[u8]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        match self.load_record(&full_key, now_ms(), true).await {
            Ok((_, Some(rec))) => ZapKvValue::String(rec.value.type_name().as_bytes().to_vec()),
            Ok((_, None)) => ZapKvValue::String(b"none".to_vec()),
            Err(e) => ZapKvValue::Error(e),
        }
    }

    // ── String / Counter / TTL / Keyspace Commands ───────────────────────────

    async fn cmd_get(&self, db: u32, key: &[u8]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        match self.load_record(&full_key, now_ms(), true).await {
            Ok((_, None)) => ZapKvValue::Null,
            Ok((_, Some(rec))) => match rec.value {
                StoredValue::String(v) => ZapKvValue::String(v),
                _ => ZapKvValue::Error(WRONGTYPE_ERR.into()),
            },
            Err(e) => ZapKvValue::Error(e),
        }
    }

    async fn cmd_set(&self, db: u32, args: &[Vec<u8>]) -> ZapKvValue {
        if args.len() < 2 {
            return wrong_arity("set");
        }
        let mut cond = SetCond::Always;
        let mut ttl = SetTtl::None;
        let mut return_old = false;
        let now = now_ms();

        let mut i = 2usize;
        while i < args.len() {
            let opt = String::from_utf8_lossy(&args[i]).to_ascii_uppercase();
            match opt.as_str() {
                "NX" => {
                    if cond == SetCond::Xx {
                        return ZapKvValue::Error("ERR syntax error".into());
                    }
                    cond = SetCond::Nx;
                    i += 1;
                }
                "XX" => {
                    if cond == SetCond::Nx {
                        return ZapKvValue::Error("ERR syntax error".into());
                    }
                    cond = SetCond::Xx;
                    i += 1;
                }
                "GET" => {
                    return_old = true;
                    i += 1;
                }
                "KEEPTTL" => {
                    if ttl != SetTtl::None {
                        return ZapKvValue::Error("ERR syntax error".into());
                    }
                    ttl = SetTtl::Keep;
                    i += 1;
                }
                "EX" => {
                    if ttl != SetTtl::None || i + 1 >= args.len() {
                        return ZapKvValue::Error("ERR syntax error".into());
                    }
                    let secs = match parse_i64(&args[i + 1]) {
                        Ok(v) if v > 0 => v as u64,
                        _ => {
                            return ZapKvValue::Error(
                                "ERR invalid expire time in 'set' command".into(),
                            )
                        }
                    };
                    ttl = SetTtl::AtMs(now.saturating_add(secs.saturating_mul(1000)));
                    i += 2;
                }
                "PX" => {
                    if ttl != SetTtl::None || i + 1 >= args.len() {
                        return ZapKvValue::Error("ERR syntax error".into());
                    }
                    let ms = match parse_i64(&args[i + 1]) {
                        Ok(v) if v > 0 => v as u64,
                        _ => {
                            return ZapKvValue::Error(
                                "ERR invalid expire time in 'set' command".into(),
                            )
                        }
                    };
                    ttl = SetTtl::AtMs(now.saturating_add(ms));
                    i += 2;
                }
                "EXAT" => {
                    if ttl != SetTtl::None || i + 1 >= args.len() {
                        return ZapKvValue::Error("ERR syntax error".into());
                    }
                    let ts = match parse_i64(&args[i + 1]) {
                        Ok(v) if v > 0 => v as u64,
                        _ => {
                            return ZapKvValue::Error(
                                "ERR invalid expire time in 'set' command".into(),
                            )
                        }
                    };
                    ttl = SetTtl::AtMs(ts.saturating_mul(1000));
                    i += 2;
                }
                "PXAT" => {
                    if ttl != SetTtl::None || i + 1 >= args.len() {
                        return ZapKvValue::Error("ERR syntax error".into());
                    }
                    let ts = match parse_i64(&args[i + 1]) {
                        Ok(v) if v > 0 => v as u64,
                        _ => {
                            return ZapKvValue::Error(
                                "ERR invalid expire time in 'set' command".into(),
                            )
                        }
                    };
                    ttl = SetTtl::AtMs(ts);
                    i += 2;
                }
                _ => return ZapKvValue::Error("ERR syntax error".into()),
            }
        }

        self.set_string_with_opts(db, &args[0], &args[1], cond, ttl, return_old)
            .await
    }

    async fn set_string_with_opts(
        &self,
        db: u32,
        key: &[u8],
        val: &[u8],
        cond: SetCond,
        ttl: SetTtl,
        return_old: bool,
    ) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let old_val = if return_old {
                match &live_opt {
                    None => Some(ZapKvValue::Null),
                    Some(rec) => match &rec.value {
                        StoredValue::String(b) => Some(ZapKvValue::String(b.clone())),
                        _ => return ZapKvValue::Error(WRONGTYPE_ERR.into()),
                    },
                }
            } else {
                None
            };

            match cond {
                SetCond::Nx if live_opt.is_some() => {
                    return old_val.unwrap_or(ZapKvValue::Null);
                }
                SetCond::Xx if live_opt.is_none() => {
                    return old_val.unwrap_or(ZapKvValue::Null);
                }
                _ => {}
            }

            let expires_at_ms = match ttl {
                SetTtl::None => 0,
                SetTtl::AtMs(ts) => ts,
                SetTtl::Keep => live_opt.as_ref().map_or(0, |r| r.expires_at_ms),
            };
            let next = StoredRecord {
                expires_at_ms,
                value: StoredValue::String(val.to_vec()),
            };
            match self.write_record(&full_key, existing_rev, &next).await {
                Ok(true) => return old_val.unwrap_or_else(ok_val),
                Ok(false) => continue,
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    async fn cmd_mget(&self, db: u32, keys: &[Vec<u8>]) -> ZapKvValue {
        let now = now_ms();
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            let full_key = match encode_full_key(db, key) {
                Ok(k) => k,
                Err(e) => return ZapKvValue::Error(e),
            };
            match self.load_record(&full_key, now, true).await {
                Ok((
                    _,
                    Some(StoredRecord {
                        value: StoredValue::String(v),
                        ..
                    }),
                )) => {
                    out.push(ZapKvValue::String(v));
                }
                Ok(_) => out.push(ZapKvValue::Null),
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Array(out)
    }

    async fn cmd_mset(&self, db: u32, pairs: &[Vec<u8>]) -> ZapKvValue {
        for chunk in pairs.chunks_exact(2) {
            let res = self
                .set_string_with_opts(
                    db,
                    &chunk[0],
                    &chunk[1],
                    SetCond::Always,
                    SetTtl::None,
                    false,
                )
                .await;
            if let ZapKvValue::Error(_) = res {
                return res;
            }
        }
        ok_val()
    }

    async fn cmd_del(&self, db: u32, keys: &[Vec<u8>]) -> ZapKvValue {
        let mut deleted = 0i64;
        for key in keys {
            let full_key = match encode_full_key(db, key) {
                Ok(k) => k,
                Err(e) => return ZapKvValue::Error(e),
            };
            let _guard = self.stripe(&full_key).lock().await;
            for _ in 0..MAX_CAS_RETRIES {
                let now = now_ms();
                let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                    Ok(v) => v,
                    Err(e) => return ZapKvValue::Error(e),
                };
                let Some(rev) = existing_rev else {
                    break;
                };
                match self.delete_at_rev(&full_key, rev).await {
                    Ok(true) => {
                        if live_opt.is_some() {
                            deleted += 1;
                        }
                        break;
                    }
                    Ok(false) => continue,
                    Err(e) => return ZapKvValue::Error(e),
                }
            }
        }
        ZapKvValue::Int64(deleted)
    }

    async fn cmd_exists(&self, db: u32, keys: &[Vec<u8>]) -> ZapKvValue {
        let now = now_ms();
        let mut count = 0i64;
        for key in keys {
            let full_key = match encode_full_key(db, key) {
                Ok(k) => k,
                Err(e) => return ZapKvValue::Error(e),
            };
            match self.load_record(&full_key, now, true).await {
                Ok((_, Some(_))) => count += 1,
                Ok((_, None)) => {}
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Int64(count)
    }

    async fn cmd_incr_decr(&self, db: u32, key: &[u8], delta: i64, subtract: bool) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let (cur, expires_at_ms) = match live_opt {
                None => (0i64, 0u64),
                Some(rec) => match rec.value {
                    StoredValue::String(ref b) => {
                        let Ok(parsed) = parse_i64(b) else {
                            return ZapKvValue::Error(
                                "ERR value is not an integer or out of range".into(),
                            );
                        };
                        (parsed, rec.expires_at_ms)
                    }
                    _ => return ZapKvValue::Error(WRONGTYPE_ERR.into()),
                },
            };
            let next_val = if subtract {
                cur.checked_sub(delta)
            } else {
                cur.checked_add(delta)
            };
            let Some(next_val) = next_val else {
                return ZapKvValue::Error("ERR increment or decrement would overflow".into());
            };
            let next_rec = StoredRecord {
                expires_at_ms,
                value: StoredValue::String(next_val.to_string().into_bytes()),
            };
            match self.write_record(&full_key, existing_rev, &next_rec).await {
                Ok(true) => return ZapKvValue::Int64(next_val),
                Ok(false) => continue,
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    async fn cmd_pexpire(&self, db: u32, key: &[u8], ttl_ms: i64) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let (Some(rev), Some(mut rec)) = (existing_rev, live_opt) else {
                return ZapKvValue::Int64(0);
            };
            if ttl_ms <= 0 {
                match self.delete_at_rev(&full_key, rev).await {
                    Ok(true) => return ZapKvValue::Int64(1),
                    Ok(false) => continue,
                    Err(e) => return ZapKvValue::Error(e),
                }
            }
            rec.expires_at_ms = now.saturating_add(ttl_ms as u64);
            match self.write_record(&full_key, Some(rev), &rec).await {
                Ok(true) => return ZapKvValue::Int64(1),
                Ok(false) => continue,
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    async fn cmd_ttl(&self, db: u32, key: &[u8], millis: bool) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let now = now_ms();
        match self.load_record(&full_key, now, true).await {
            Ok((_, None)) => ZapKvValue::Int64(-2),
            Ok((_, Some(rec))) => {
                if rec.expires_at_ms == 0 {
                    ZapKvValue::Int64(-1)
                } else {
                    let rem_ms = rec.expires_at_ms.saturating_sub(now);
                    if millis {
                        ZapKvValue::Int64(rem_ms.min(i64::MAX as u64) as i64)
                    } else {
                        ZapKvValue::Int64(((rem_ms.saturating_add(500)) / 1000) as i64)
                    }
                }
            }
            Err(e) => ZapKvValue::Error(e),
        }
    }

    async fn cmd_persist(&self, db: u32, key: &[u8]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let (Some(rev), Some(mut rec)) = (existing_rev, live_opt) else {
                return ZapKvValue::Int64(0);
            };
            if rec.expires_at_ms == 0 {
                return ZapKvValue::Int64(0);
            }
            rec.expires_at_ms = 0;
            match self.write_record(&full_key, Some(rev), &rec).await {
                Ok(true) => return ZapKvValue::Int64(1),
                Ok(false) => continue,
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    async fn list_live_keys(&self, db: u32) -> Result<Vec<String>, String> {
        let prefix = db_prefix(db);
        let end = below(&prefix);
        let (_, kvs) = self
            .backend
            .list(&prefix, &end, 0, 0, false)
            .await
            .map_err(|e| format!("ERR backend list failed: {e}"))?;
        let now = now_ms();
        let mut live = Vec::with_capacity(kvs.len());
        for kv in kvs {
            let Some(user_key) = kv.key.strip_prefix(&prefix) else {
                continue;
            };
            match StoredRecord::decode_binary(&kv.value) {
                Ok(rec) if !rec.is_expired(now) => live.push(user_key.to_string()),
                Ok(_) => self.spawn_lazy_delete(kv.key, kv.mod_revision),
                Err(_) => {}
            }
        }
        Ok(live)
    }

    async fn cmd_keys(&self, db: u32, pattern: &[u8]) -> ZapKvValue {
        let live = match self.list_live_keys(db).await {
            Ok(v) => v,
            Err(e) => return ZapKvValue::Error(e),
        };
        let items = live
            .into_iter()
            .filter(|k| glob_match(pattern, k.as_bytes()))
            .map(|k| ZapKvValue::String(k.into_bytes()))
            .collect();
        ZapKvValue::Array(items)
    }

    async fn cmd_scan(&self, db: u32, args: &[Vec<u8>]) -> ZapKvValue {
        if args.is_empty() {
            return wrong_arity("scan");
        }
        let Ok(cursor) = std::str::from_utf8(&args[0])
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .ok_or(())
        else {
            return ZapKvValue::Error("ERR invalid cursor".into());
        };
        let mut pattern: &[u8] = b"*";
        let mut count: usize = 10;
        let mut i = 1usize;
        while i < args.len() {
            let opt = String::from_utf8_lossy(&args[i]).to_ascii_uppercase();
            match opt.as_str() {
                "MATCH" => {
                    if i + 1 >= args.len() {
                        return ZapKvValue::Error("ERR syntax error".into());
                    }
                    pattern = &args[i + 1];
                    i += 2;
                }
                "COUNT" => {
                    if i + 1 >= args.len() {
                        return ZapKvValue::Error("ERR syntax error".into());
                    }
                    match parse_i64(&args[i + 1]) {
                        Ok(n) if n > 0 => count = (n as usize).min(10_000),
                        _ => return ZapKvValue::Error("ERR syntax error".into()),
                    }
                    i += 2;
                }
                _ => return ZapKvValue::Error("ERR syntax error".into()),
            }
        }

        let live = match self.list_live_keys(db).await {
            Ok(v) => v,
            Err(e) => return ZapKvValue::Error(e),
        };
        if cursor >= live.len() {
            return ZapKvValue::Array(vec![
                ZapKvValue::String(b"0".to_vec()),
                ZapKvValue::Array(Vec::new()),
            ]);
        }
        let end = cursor.saturating_add(count).min(live.len());
        let next_cursor = if end >= live.len() { 0 } else { end };
        let batch = live[cursor..end]
            .iter()
            .filter(|k| glob_match(pattern, k.as_bytes()))
            .map(|k| ZapKvValue::String(k.as_bytes().to_vec()))
            .collect();
        ZapKvValue::Array(vec![
            ZapKvValue::String(next_cursor.to_string().into_bytes()),
            ZapKvValue::Array(batch),
        ])
    }

    // ── List / Queue Commands ────────────────────────────────────────────────

    async fn cmd_list_push(
        &self,
        db: u32,
        key: &[u8],
        values: &[Vec<u8>],
        left: bool,
    ) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let (mut list, expires_at_ms) = match live_opt {
                None => (VecDeque::new(), 0u64),
                Some(rec) => match rec.value {
                    StoredValue::List(l) => (l, rec.expires_at_ms),
                    _ => return ZapKvValue::Error(WRONGTYPE_ERR.into()),
                },
            };
            for v in values {
                if left {
                    list.push_front(v.clone());
                } else {
                    list.push_back(v.clone());
                }
            }
            let new_len = list.len() as i64;
            let next = StoredRecord {
                expires_at_ms,
                value: StoredValue::List(list),
            };
            match self.write_record(&full_key, existing_rev, &next).await {
                Ok(true) => return ZapKvValue::Int64(new_len),
                Ok(false) => continue,
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    async fn cmd_list_pop(
        &self,
        db: u32,
        key: &[u8],
        count_arg: Option<&Vec<u8>>,
        left: bool,
    ) -> ZapKvValue {
        let count_opt = match count_arg {
            None => None,
            Some(raw) => match parse_i64(raw) {
                Ok(n) if n >= 0 => Some(n as usize),
                _ => {
                    return ZapKvValue::Error("ERR value is out of range, must be positive".into())
                }
            },
        };
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let (Some(rev), Some(rec)) = (existing_rev, live_opt) else {
                return ZapKvValue::Null;
            };
            let (mut list, expires_at_ms) = match rec.value {
                StoredValue::List(l) => (l, rec.expires_at_ms),
                _ => return ZapKvValue::Error(WRONGTYPE_ERR.into()),
            };
            if list.is_empty() {
                return ZapKvValue::Null;
            }

            let reply = match count_opt {
                None => {
                    let popped = if left {
                        list.pop_front()
                    } else {
                        list.pop_back()
                    };
                    match popped {
                        Some(v) => ZapKvValue::String(v),
                        None => return ZapKvValue::Null,
                    }
                }
                Some(0) => return ZapKvValue::Array(Vec::new()),
                Some(n) => {
                    let take = n.min(list.len());
                    let mut items = Vec::with_capacity(take);
                    for _ in 0..take {
                        if let Some(v) = if left {
                            list.pop_front()
                        } else {
                            list.pop_back()
                        } {
                            items.push(ZapKvValue::String(v));
                        }
                    }
                    ZapKvValue::Array(items)
                }
            };

            let committed = if list.is_empty() {
                self.delete_at_rev(&full_key, rev).await
            } else {
                let next = StoredRecord {
                    expires_at_ms,
                    value: StoredValue::List(list),
                };
                self.write_record(&full_key, Some(rev), &next).await
            };
            match committed {
                Ok(true) => return reply,
                Ok(false) => continue,
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    async fn cmd_lrange(&self, db: u32, key: &[u8], start: i64, stop: i64) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let list = match self.load_record(&full_key, now_ms(), true).await {
            Ok((_, None)) => return ZapKvValue::Array(Vec::new()),
            Ok((_, Some(rec))) => match rec.value {
                StoredValue::List(l) => l,
                _ => return ZapKvValue::Error(WRONGTYPE_ERR.into()),
            },
            Err(e) => return ZapKvValue::Error(e),
        };
        let len = list.len() as i64;
        if len == 0 {
            return ZapKvValue::Array(Vec::new());
        }
        let s = if start < 0 {
            (len + start).max(0)
        } else {
            start
        };
        let e = if stop < 0 { len + stop } else { stop };
        if s >= len || e < 0 || s > e {
            return ZapKvValue::Array(Vec::new());
        }
        let e = e.min(len - 1);
        let items = (s as usize..=e as usize)
            .map(|idx| ZapKvValue::String(list[idx].clone()))
            .collect();
        ZapKvValue::Array(items)
    }

    async fn cmd_llen(&self, db: u32, key: &[u8]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        match self.load_record(&full_key, now_ms(), true).await {
            Ok((_, None)) => ZapKvValue::Int64(0),
            Ok((_, Some(rec))) => match rec.value {
                StoredValue::List(l) => ZapKvValue::Int64(l.len() as i64),
                _ => ZapKvValue::Error(WRONGTYPE_ERR.into()),
            },
            Err(e) => ZapKvValue::Error(e),
        }
    }

    async fn cmd_lrem(&self, db: u32, key: &[u8], count: i64, element: &[u8]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let (Some(rev), Some(rec)) = (existing_rev, live_opt) else {
                return ZapKvValue::Int64(0);
            };
            let (mut list, expires_at_ms) = match rec.value {
                StoredValue::List(l) => (l, rec.expires_at_ms),
                _ => return ZapKvValue::Error(WRONGTYPE_ERR.into()),
            };
            let mut removed = 0i64;
            if count == 0 {
                let before = list.len();
                list.retain(|item| item.as_slice() != element);
                removed = (before - list.len()) as i64;
            } else if count > 0 {
                let mut rem = count as usize;
                let mut kept = VecDeque::with_capacity(list.len());
                for item in list.drain(..) {
                    if rem > 0 && item.as_slice() == element {
                        rem -= 1;
                        removed += 1;
                    } else {
                        kept.push_back(item);
                    }
                }
                list = kept;
            } else {
                let mut rem = count.unsigned_abs() as usize;
                let mut kept_rev = Vec::with_capacity(list.len());
                for item in list.drain(..).rev() {
                    if rem > 0 && item.as_slice() == element {
                        rem -= 1;
                        removed += 1;
                    } else {
                        kept_rev.push(item);
                    }
                }
                kept_rev.reverse();
                list = VecDeque::from(kept_rev);
            }
            if removed == 0 {
                return ZapKvValue::Int64(0);
            }
            let committed = if list.is_empty() {
                self.delete_at_rev(&full_key, rev).await
            } else {
                let next = StoredRecord {
                    expires_at_ms,
                    value: StoredValue::List(list),
                };
                self.write_record(&full_key, Some(rev), &next).await
            };
            match committed {
                Ok(true) => return ZapKvValue::Int64(removed),
                Ok(false) => continue,
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    // ── Hash Commands ────────────────────────────────────────────────────────

    async fn cmd_hset(&self, db: u32, key: &[u8], pairs: &[Vec<u8>]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let (mut map, expires_at_ms) = match live_opt {
                None => (BTreeMap::new(), 0u64),
                Some(rec) => match rec.value {
                    StoredValue::Hash(m) => (m, rec.expires_at_ms),
                    _ => return ZapKvValue::Error(WRONGTYPE_ERR.into()),
                },
            };
            let mut added = 0i64;
            for chunk in pairs.chunks_exact(2) {
                if map.insert(chunk[0].clone(), chunk[1].clone()).is_none() {
                    added += 1;
                }
            }
            let next = StoredRecord {
                expires_at_ms,
                value: StoredValue::Hash(map),
            };
            match self.write_record(&full_key, existing_rev, &next).await {
                Ok(true) => return ZapKvValue::Int64(added),
                Ok(false) => continue,
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    async fn cmd_hget(&self, db: u32, key: &[u8], field: &[u8]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        match self.load_record(&full_key, now_ms(), true).await {
            Ok((_, None)) => ZapKvValue::Null,
            Ok((_, Some(rec))) => match rec.value {
                StoredValue::Hash(map) => match map.get(field) {
                    Some(v) => ZapKvValue::String(v.clone()),
                    None => ZapKvValue::Null,
                },
                _ => ZapKvValue::Error(WRONGTYPE_ERR.into()),
            },
            Err(e) => ZapKvValue::Error(e),
        }
    }

    async fn cmd_hdel(&self, db: u32, key: &[u8], fields: &[Vec<u8>]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let (Some(rev), Some(rec)) = (existing_rev, live_opt) else {
                return ZapKvValue::Int64(0);
            };
            let (mut map, expires_at_ms) = match rec.value {
                StoredValue::Hash(m) => (m, rec.expires_at_ms),
                _ => return ZapKvValue::Error(WRONGTYPE_ERR.into()),
            };
            let mut removed = 0i64;
            for f in fields {
                if map.remove(f.as_slice()).is_some() {
                    removed += 1;
                }
            }
            if removed == 0 {
                return ZapKvValue::Int64(0);
            }
            let committed = if map.is_empty() {
                self.delete_at_rev(&full_key, rev).await
            } else {
                let next = StoredRecord {
                    expires_at_ms,
                    value: StoredValue::Hash(map),
                };
                self.write_record(&full_key, Some(rev), &next).await
            };
            match committed {
                Ok(true) => return ZapKvValue::Int64(removed),
                Ok(false) => continue,
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    async fn cmd_hgetall(&self, db: u32, key: &[u8]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        match self.load_record(&full_key, now_ms(), true).await {
            Ok((_, None)) => ZapKvValue::Array(Vec::new()),
            Ok((_, Some(rec))) => match rec.value {
                StoredValue::Hash(map) => {
                    let mut out = Vec::with_capacity(map.len() * 2);
                    for (k, v) in map {
                        out.push(ZapKvValue::String(k));
                        out.push(ZapKvValue::String(v));
                    }
                    ZapKvValue::Array(out)
                }
                _ => ZapKvValue::Error(WRONGTYPE_ERR.into()),
            },
            Err(e) => ZapKvValue::Error(e),
        }
    }

    async fn cmd_hexists(&self, db: u32, key: &[u8], field: &[u8]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        match self.load_record(&full_key, now_ms(), true).await {
            Ok((_, None)) => ZapKvValue::Int64(0),
            Ok((_, Some(rec))) => match rec.value {
                StoredValue::Hash(map) => ZapKvValue::Int64(i64::from(map.contains_key(field))),
                _ => ZapKvValue::Error(WRONGTYPE_ERR.into()),
            },
            Err(e) => ZapKvValue::Error(e),
        }
    }

    async fn cmd_hlen(&self, db: u32, key: &[u8]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        match self.load_record(&full_key, now_ms(), true).await {
            Ok((_, None)) => ZapKvValue::Int64(0),
            Ok((_, Some(rec))) => match rec.value {
                StoredValue::Hash(map) => ZapKvValue::Int64(map.len() as i64),
                _ => ZapKvValue::Error(WRONGTYPE_ERR.into()),
            },
            Err(e) => ZapKvValue::Error(e),
        }
    }

    async fn cmd_hincrby(&self, db: u32, key: &[u8], field: &[u8], delta: i64) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let (mut map, expires_at_ms) = match live_opt {
                None => (BTreeMap::new(), 0u64),
                Some(rec) => match rec.value {
                    StoredValue::Hash(m) => (m, rec.expires_at_ms),
                    _ => return ZapKvValue::Error(WRONGTYPE_ERR.into()),
                },
            };
            let cur = match map.get(field) {
                None => 0i64,
                Some(raw) => match parse_i64(raw) {
                    Ok(v) => v,
                    Err(_) => return ZapKvValue::Error("ERR hash value is not an integer".into()),
                },
            };
            let Some(next_val) = cur.checked_add(delta) else {
                return ZapKvValue::Error("ERR increment or decrement would overflow".into());
            };
            map.insert(field.to_vec(), next_val.to_string().into_bytes());
            let next = StoredRecord {
                expires_at_ms,
                value: StoredValue::Hash(map),
            };
            match self.write_record(&full_key, existing_rev, &next).await {
                Ok(true) => return ZapKvValue::Int64(next_val),
                Ok(false) => continue,
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    // ── Set Commands ─────────────────────────────────────────────────────────

    async fn cmd_sadd(&self, db: u32, key: &[u8], members: &[Vec<u8>]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let (mut set, expires_at_ms) = match live_opt {
                None => (BTreeSet::new(), 0u64),
                Some(rec) => match rec.value {
                    StoredValue::Set(s) => (s, rec.expires_at_ms),
                    _ => return ZapKvValue::Error(WRONGTYPE_ERR.into()),
                },
            };
            let mut added = 0i64;
            for m in members {
                if set.insert(m.clone()) {
                    added += 1;
                }
            }
            let next = StoredRecord {
                expires_at_ms,
                value: StoredValue::Set(set),
            };
            match self.write_record(&full_key, existing_rev, &next).await {
                Ok(true) => return ZapKvValue::Int64(added),
                Ok(false) => continue,
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    async fn cmd_srem(&self, db: u32, key: &[u8], members: &[Vec<u8>]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let (Some(rev), Some(rec)) = (existing_rev, live_opt) else {
                return ZapKvValue::Int64(0);
            };
            let (mut set, expires_at_ms) = match rec.value {
                StoredValue::Set(s) => (s, rec.expires_at_ms),
                _ => return ZapKvValue::Error(WRONGTYPE_ERR.into()),
            };
            let mut removed = 0i64;
            for m in members {
                if set.remove(m.as_slice()) {
                    removed += 1;
                }
            }
            if removed == 0 {
                return ZapKvValue::Int64(0);
            }
            let committed = if set.is_empty() {
                self.delete_at_rev(&full_key, rev).await
            } else {
                let next = StoredRecord {
                    expires_at_ms,
                    value: StoredValue::Set(set),
                };
                self.write_record(&full_key, Some(rev), &next).await
            };
            match committed {
                Ok(true) => return ZapKvValue::Int64(removed),
                Ok(false) => continue,
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    async fn cmd_smembers(&self, db: u32, key: &[u8]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        match self.load_record(&full_key, now_ms(), true).await {
            Ok((_, None)) => ZapKvValue::Array(Vec::new()),
            Ok((_, Some(rec))) => match rec.value {
                StoredValue::Set(set) => {
                    ZapKvValue::Array(set.into_iter().map(ZapKvValue::String).collect())
                }
                _ => ZapKvValue::Error(WRONGTYPE_ERR.into()),
            },
            Err(e) => ZapKvValue::Error(e),
        }
    }

    async fn cmd_sismember(&self, db: u32, key: &[u8], member: &[u8]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        match self.load_record(&full_key, now_ms(), true).await {
            Ok((_, None)) => ZapKvValue::Int64(0),
            Ok((_, Some(rec))) => match rec.value {
                StoredValue::Set(set) => ZapKvValue::Int64(i64::from(set.contains(member))),
                _ => ZapKvValue::Error(WRONGTYPE_ERR.into()),
            },
            Err(e) => ZapKvValue::Error(e),
        }
    }

    async fn cmd_scard(&self, db: u32, key: &[u8]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        match self.load_record(&full_key, now_ms(), true).await {
            Ok((_, None)) => ZapKvValue::Int64(0),
            Ok((_, Some(rec))) => match rec.value {
                StoredValue::Set(set) => ZapKvValue::Int64(set.len() as i64),
                _ => ZapKvValue::Error(WRONGTYPE_ERR.into()),
            },
            Err(e) => ZapKvValue::Error(e),
        }
    }

    // ── Atomic CAS, Rate Limiting, Pub/Sub & Built-In Script Fast-Path ───────

    async fn cmd_casdel(&self, db: u32, key: &[u8], expected: &[u8]) -> ZapKvValue {
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let (Some(rev), Some(rec)) = (existing_rev, live_opt) else {
                if let Some(rev) = existing_rev {
                    self.spawn_lazy_delete(full_key.clone(), rev);
                }
                return ZapKvValue::Int64(0);
            };
            match rec.value {
                StoredValue::String(ref cur) => {
                    if cur.as_slice() != expected {
                        return ZapKvValue::Int64(0);
                    }
                    match self.delete_at_rev(&full_key, rev).await {
                        Ok(true) => return ZapKvValue::Int64(1),
                        Ok(false) => continue,
                        Err(e) => return ZapKvValue::Error(e),
                    }
                }
                _ => return ZapKvValue::Error(WRONGTYPE_ERR.into()),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    async fn cmd_casextend(
        &self,
        db: u32,
        key: &[u8],
        expected: &[u8],
        ttl_ms_raw: &[u8],
    ) -> ZapKvValue {
        let ttl_ms = match parse_i64(ttl_ms_raw) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let (Some(rev), Some(mut rec)) = (existing_rev, live_opt) else {
                if let Some(rev) = existing_rev {
                    self.spawn_lazy_delete(full_key.clone(), rev);
                }
                return ZapKvValue::Int64(0);
            };
            match rec.value {
                StoredValue::String(ref cur) => {
                    if cur.as_slice() != expected {
                        return ZapKvValue::Int64(0);
                    }
                }
                _ => return ZapKvValue::Error(WRONGTYPE_ERR.into()),
            }
            if ttl_ms <= 0 {
                match self.delete_at_rev(&full_key, rev).await {
                    Ok(true) => return ZapKvValue::Int64(1),
                    Ok(false) => continue,
                    Err(e) => return ZapKvValue::Error(e),
                }
            }
            rec.expires_at_ms = now.saturating_add(ttl_ms as u64);
            match self.write_record(&full_key, Some(rev), &rec).await {
                Ok(true) => return ZapKvValue::Int64(1),
                Ok(false) => continue,
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    #[allow(clippy::too_many_arguments)]
    async fn cmd_ratelimit(
        &self,
        db: u32,
        key: &[u8],
        rate_raw: &[u8],
        burst_raw: &[u8],
        ttl_s_raw: &[u8],
        now_us_raw: &[u8],
        max_delay_us_raw: &[u8],
    ) -> ZapKvValue {
        let rate_per_us = match parse_f64(rate_raw) {
            Ok(v) if v >= 0.0 => v,
            Ok(_) => {
                return ZapKvValue::Error("ERR ratelimit rate_per_us must be non-negative".into())
            }
            Err(e) => return e,
        };
        let burst = match parse_i64(burst_raw) {
            Ok(v) if v >= 0 => v,
            Ok(_) => return ZapKvValue::Error("ERR ratelimit burst must be non-negative".into()),
            Err(e) => return e,
        };
        let ttl_s = match parse_i64(ttl_s_raw) {
            Ok(v) if v >= 0 => v,
            Ok(_) => {
                return ZapKvValue::Error("ERR invalid expire time in 'ratelimit' command".into())
            }
            Err(e) => return e,
        };
        let now_us = match parse_i64(now_us_raw) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let max_delay_us = match parse_i64(max_delay_us_raw) {
            Ok(v) if v >= 0 => v,
            Ok(_) => {
                return ZapKvValue::Error("ERR ratelimit max_delay_us must be non-negative".into())
            }
            Err(e) => return e,
        };

        let full_key = match encode_full_key(db, key) {
            Ok(k) => k,
            Err(e) => return ZapKvValue::Error(e),
        };
        let _guard = self.stripe(&full_key).lock().await;

        let burst_f = burst as f64;
        let max_delay_f = max_delay_us as f64;

        for _ in 0..MAX_CAS_RETRIES {
            let now = now_ms();
            let (existing_rev, live_opt) = match self.load_record(&full_key, now, false).await {
                Ok(v) => v,
                Err(e) => return ZapKvValue::Error(e),
            };
            let (mut map, bucket_last, bucket_tokens) = match live_opt {
                None => (BTreeMap::new(), now_us, burst_f),
                Some(rec) => match rec.value {
                    StoredValue::Hash(m) => {
                        let parsed_last = m
                            .get(b"last".as_slice())
                            .and_then(|v| std::str::from_utf8(v).ok())
                            .and_then(|s| s.parse::<i64>().ok());
                        let parsed_tokens = m
                            .get(b"tokens".as_slice())
                            .and_then(|v| std::str::from_utf8(v).ok())
                            .and_then(|s| s.parse::<f64>().ok())
                            .filter(|v| v.is_finite());
                        match (parsed_last, parsed_tokens) {
                            (Some(l), Some(t)) => (m, l, t),
                            _ => (m, now_us, burst_f),
                        }
                    }
                    _ => return ZapKvValue::Error(WRONGTYPE_ERR.into()),
                },
            };

            let last = bucket_last.min(now_us);
            let elapsed = now_us.saturating_sub(last) as f64;
            let delta = rate_per_us * elapsed;
            let mut tokens = (bucket_tokens + delta).min(burst_f) - 1.0;

            let (allowed, wait_duration) = if tokens < 0.0 {
                if rate_per_us == 0.0 {
                    tokens = (tokens + 1.0).min(burst_f);
                    (false, 0.0)
                } else {
                    let wait = (-tokens) / rate_per_us;
                    if wait > max_delay_f {
                        tokens = (tokens + 1.0).min(burst_f);
                        (false, wait)
                    } else {
                        (true, wait)
                    }
                }
            } else {
                (true, 0.0)
            };

            map.insert(b"last".to_vec(), now_us.to_string().into_bytes());
            map.insert(b"tokens".to_vec(), tokens.to_string().into_bytes());

            let expires_at_ms = if ttl_s > 0 {
                now.saturating_add((ttl_s as u64).saturating_mul(1000))
            } else {
                0
            };
            let next = StoredRecord {
                expires_at_ms,
                value: StoredValue::Hash(map),
            };
            match self.write_record(&full_key, existing_rev, &next).await {
                Ok(true) => {
                    return ZapKvValue::Array(vec![
                        ZapKvValue::String(if allowed {
                            b"true".to_vec()
                        } else {
                            b"false".to_vec()
                        }),
                        ZapKvValue::String(format_delay_us(wait_duration).into_bytes()),
                    ]);
                }
                Ok(false) => continue,
                Err(e) => return ZapKvValue::Error(e),
            }
        }
        ZapKvValue::Error("ERR concurrent modification retry budget exhausted".into())
    }

    fn cmd_publish(&self, channel: &[u8], message: &[u8]) -> ZapKvValue {
        if channel.len() > MAX_KEY_LEN {
            return ZapKvValue::Error(format!(
                "ERR channel exceeds maximum length ({} > {MAX_KEY_LEN})",
                channel.len()
            ));
        }
        if message.len() > MAX_VALUE_LEN {
            return ZapKvValue::Error(format!(
                "ERR message exceeds maximum size ({} > {MAX_VALUE_LEN})",
                message.len()
            ));
        }
        let mut map = self.pubsub.lock().unwrap_or_else(|e| e.into_inner());
        let send_res = {
            let Some(tx) = map.get(channel) else {
                return ZapKvValue::Int64(0);
            };
            if tx.receiver_count() == 0 {
                None
            } else {
                Some(tx.send(message.to_vec()))
            }
        };
        match send_res {
            Some(Ok(receivers)) => ZapKvValue::Int64(receivers as i64),
            None | Some(Err(_)) => {
                map.remove(channel);
                ZapKvValue::Int64(0)
            }
        }
    }

    async fn cmd_eval(
        &self,
        db: u32,
        cmd_name: &str,
        args: &[Vec<u8>],
        by_sha: bool,
    ) -> ZapKvValue {
        if args.len() < 2 {
            return wrong_arity(cmd_name);
        }
        let numkeys = match parse_i64(&args[1]) {
            Ok(n) if n >= 0 => n as usize,
            Ok(_) => return ZapKvValue::Error("ERR Number of keys can't be negative".into()),
            Err(e) => return e,
        };
        let rest = &args[2..];
        if numkeys > rest.len() {
            return ZapKvValue::Error(
                "ERR Number of keys can't be greater than number of args".into(),
            );
        }
        let keys = &rest[..numkeys];
        let argv = &rest[numkeys..];

        let builtin = if by_sha {
            classify_builtin_sha(&args[0])
        } else {
            classify_builtin_script(&args[0])
        };

        let Some(kind) = builtin else {
            return ZapKvValue::Error(EVAL_UNSUPPORTED_ERR.into());
        };

        match kind {
            BuiltinScript::CasDel => {
                if keys.len() != 1 || argv.len() != 1 {
                    return wrong_arity("casdel");
                }
                self.cmd_casdel(db, &keys[0], &argv[0]).await
            }
            BuiltinScript::CasExtend => {
                if keys.len() != 1 || argv.len() != 2 {
                    return wrong_arity("casextend");
                }
                self.cmd_casextend(db, &keys[0], &argv[0], &argv[1]).await
            }
            BuiltinScript::AllowTokenBucket => {
                if keys.len() != 1 || argv.len() != 5 {
                    return wrong_arity("ratelimit");
                }
                self.cmd_ratelimit(
                    db, &keys[0], &argv[0], &argv[1], &argv[2], &argv[3], &argv[4],
                )
                .await
            }
        }
    }

    // ── Frontend 1: Pure Binary ZAP (`ZAP_MSG_KV_BIN = 302`) Execution ───────

    /// Execute one raw binary ZAP v1 KV frame (`ZAP_MSG_KV_BIN = 302`) statelessly.
    pub async fn execute_zap_kv_frame(&self, frame: &[u8]) -> Vec<u8> {
        let (db, op, args) = match decode_kv_request(frame) {
            Ok(parsed) => parsed,
            Err(e) => return encode_kv_error_frame(400, &format!("ERR {e}")),
        };
        let reply = self.execute(db, &op, &args).await;
        encode_kv_reply_frame(&reply)
    }

    /// Execute one raw binary ZAP v1 KV frame (`ZAP_MSG_KV_BIN = 302`) with session state,
    /// appending the encoded response frame directly to `out`.
    pub async fn execute_zap_kv_frame_session_append(
        &self,
        session: &mut KvSessionState,
        frame: &[u8],
        out: &mut Vec<u8>,
    ) {
        let (req_db, op, args) = match decode_kv_request(frame) {
            Ok(parsed) => parsed,
            Err(e) => {
                append_kv_error_frame(out, 400, &format!("ERR {e}"));
                return;
            }
        };
        let effective_db = if req_db != 0 { req_db } else { session.db };
        let reply = self
            .execute_session_with_db(session, effective_db, &op, &args)
            .await;
        append_kv_reply_frame(out, &reply);
    }

    /// Execute one raw binary ZAP v1 KV frame (`ZAP_MSG_KV_BIN = 302`) with session state.
    pub async fn execute_zap_kv_frame_session(
        &self,
        session: &mut KvSessionState,
        frame: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        self.execute_zap_kv_frame_session_append(session, frame, &mut out)
            .await;
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SetCond {
    Always,
    Nx,
    Xx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SetTtl {
    None,
    Keep,
    AtMs(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuiltinScript {
    CasDel,
    CasExtend,
    AllowTokenBucket,
}

fn classify_builtin_sha(sha: &[u8]) -> Option<BuiltinScript> {
    if sha.eq_ignore_ascii_case(CAS_DEL_SCRIPT_SHA1) {
        Some(BuiltinScript::CasDel)
    } else if sha.eq_ignore_ascii_case(CAS_EXTEND_SCRIPT_SHA1) {
        Some(BuiltinScript::CasExtend)
    } else if sha.eq_ignore_ascii_case(ALLOW_TOKEN_BUCKET_SCRIPT_SHA1) {
        Some(BuiltinScript::AllowTokenBucket)
    } else {
        None
    }
}

fn normalize_lua_script(raw: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(raw).ok()?;
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = true;
    for ch in s.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(if ch == '\'' { '"' } else { ch });
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    Some(out)
}

fn classify_builtin_script(script: &[u8]) -> Option<BuiltinScript> {
    let norm = normalize_lua_script(script)?;
    if norm.eq_ignore_ascii_case(
        r#"if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) else return 0 end"#,
    ) {
        return Some(BuiltinScript::CasDel);
    }
    if norm.eq_ignore_ascii_case(
        r#"if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("pexpire", KEYS[1], ARGV[2]) else return 0 end"#,
    ) {
        return Some(BuiltinScript::CasExtend);
    }
    if norm.contains(r#"local rl_source = redis.call("hgetall", key)"#)
        && norm.contains(r#"redis.call("hset", key, "last", t, "tokens", tokens)"#)
        && norm.contains(r#"redis.call("expire", key, ttl)"#)
        && norm.contains("wait_duration > max_delay")
    {
        return Some(BuiltinScript::AllowTokenBucket);
    }
    None
}

#[inline]
fn parse_f64(raw: &[u8]) -> Result<f64, ZapKvValue> {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .ok_or_else(|| ZapKvValue::Error("ERR value is not a valid float".into()))
}

#[inline]
fn format_delay_us(wait_duration: f64) -> String {
    if wait_duration.is_nan() || wait_duration <= 0.0 {
        return "0".to_string();
    }
    if !wait_duration.is_finite() {
        return i64::MAX.to_string();
    }
    let clamped = wait_duration.min(i64::MAX as f64);
    let rounded = clamped.round();
    let us = if (clamped - rounded).abs() < 1e-9 {
        rounded as i64
    } else {
        clamped.ceil() as i64
    };
    us.to_string()
}

#[inline]
fn ok_val() -> ZapKvValue {
    ZapKvValue::String(b"OK".to_vec())
}

#[inline]
fn wrong_arity(cmd: &str) -> ZapKvValue {
    ZapKvValue::Error(format!(
        "ERR wrong number of arguments for '{}' command",
        cmd.to_ascii_lowercase()
    ))
}

#[inline]
fn parse_i64(raw: &[u8]) -> Result<i64, ZapKvValue> {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .ok_or_else(|| ZapKvValue::Error("ERR value is not an integer or out of range".into()))
}

#[inline]
fn parse_u32(raw: &[u8]) -> Result<u32, ()> {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .ok_or(())
}

fn append_kv_reply_frame(out: &mut Vec<u8>, val: &ZapKvValue) {
    let status = if matches!(val, ZapKvValue::Error(_)) {
        400
    } else {
        200
    };
    if let Err(e) = append_kv_response_frame(out, status, val) {
        append_kv_error_frame(out, 500, &format!("ERR {e}"));
    }
}

fn append_kv_error_frame(out: &mut Vec<u8>, status: u32, msg: &str) {
    let _ = append_kv_response_frame(out, status, &ZapKvValue::Error(msg.to_string()));
}

fn encode_kv_reply_frame(val: &ZapKvValue) -> Vec<u8> {
    let mut out = Vec::new();
    append_kv_reply_frame(&mut out, val);
    out
}

fn encode_kv_error_frame(status: u32, msg: &str) -> Vec<u8> {
    encode_kv_response(status, &ZapKvValue::Error(msg.to_string())).unwrap_or_default()
}

// ── Frontend 1 Transport: Binary ZAP (`ZAP_MSG_KV_BIN = 302`) on `:9999` & Dedicated TLS ──

/// Returns `true` when `raw` begins with a valid `ZAP_MSG_KV_BIN = 302` v1 frame header.
#[inline]
pub fn is_zap_kv_bin_frame(raw: &[u8]) -> bool {
    if raw.len() < ZAP_KV_HEADER_SIZE + ZAP_KV_ROOT_SIZE || &raw[0..4] != ZAP_KV_MAGIC {
        return false;
    }
    let ver = u16::from_le_bytes([raw[4], raw[5]]);
    let msg_type = u16::from_le_bytes([raw[6], raw[7]]);
    ver == ZAP_KV_VERSION && msg_type == ZAP_MSG_KV_BIN
}

/// Dispatches a correlated Quasar ZAP v2 multiplexed `ZAP_MSG_KV_BIN (302)` request
/// without blocking the connection read loop on `:9999`.
pub(crate) fn dispatch_correlated_zap_kv_frame(
    corr_id: u32,
    frame: Vec<u8>,
    engine: Arc<EmbeddedKvEngine>,
    session: Arc<AsyncMutex<KvSessionState>>,
    out_tx: OutboundSender,
) {
    tokio::spawn(async move {
        let mut sess = session.lock().await;
        let mut wrapped = Vec::with_capacity(ZAP_CORRELATED_HDR_SIZE + 64);
        wrapped.extend_from_slice(&corr_id.to_le_bytes());
        wrapped.extend_from_slice(&ZAP_REQ_FLAG_RESP.to_le_bytes());
        engine
            .execute_zap_kv_frame_session_append(&mut sess, &frame, &mut wrapped)
            .await;
        let _ = out_tx.send(wrapped);
    });
}

/// Serves a direct `kv_zap.rs` (`ZAP_MSG_KV_BIN = 302`) stream on `:9999` after
/// the first 4 magic bytes (`b"ZAP\0"`) were already consumed during framing auto-detection.
#[allow(dead_code)]
pub(crate) async fn serve_direct_zap_kv_from_magic<R, W>(
    mut reader: BufReader<R>,
    writer: W,
    engine: Arc<EmbeddedKvEngine>,
    write_timeout: Duration,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut hdr = [0u8; ZAP_KV_HEADER_SIZE];
    hdr[0..4].copy_from_slice(ZAP_KV_MAGIC);
    if !matches!(
        tokio::time::timeout(
            Duration::from_secs(10),
            reader.read_exact(&mut hdr[4..ZAP_KV_HEADER_SIZE]),
        )
        .await,
        Ok(Ok(_))
    ) {
        return;
    }
    serve_direct_zap_kv_from_header(
        hdr,
        reader,
        writer,
        engine,
        write_timeout,
        shutdown,
        shutdown_notify,
    )
    .await;
}

/// Serves a direct `kv_zap.rs` (`ZAP_MSG_KV_BIN = 302`) stream on `:9999` after
/// the 16-byte `ZAP\0` frame header has already been read during framing auto-detection.
pub(crate) async fn serve_direct_zap_kv_from_header<R, W>(
    hdr: [u8; ZAP_KV_HEADER_SIZE],
    mut reader: BufReader<R>,
    mut writer: W,
    engine: Arc<EmbeddedKvEngine>,
    write_timeout: Duration,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let ver = u16::from_le_bytes([hdr[4], hdr[5]]);
    let msg_type = u16::from_le_bytes([hdr[6], hdr[7]]);
    let total = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    if ver != ZAP_KV_VERSION
        || msg_type != ZAP_MSG_KV_BIN
        || !(ZAP_KV_HEADER_SIZE + ZAP_KV_ROOT_SIZE..=ZAP_KV_MAX_FRAME).contains(&total)
    {
        return;
    }
    let mut first_frame = vec![0u8; total];
    first_frame[..ZAP_KV_HEADER_SIZE].copy_from_slice(&hdr);
    if total > ZAP_KV_HEADER_SIZE
        && !matches!(
            tokio::time::timeout(
                Duration::from_secs(10),
                reader.read_exact(&mut first_frame[ZAP_KV_HEADER_SIZE..]),
            )
            .await,
            Ok(Ok(_))
        )
    {
        return;
    }

    let mut session = KvSessionState::new(engine.requires_auth());
    let first_resp = engine
        .execute_zap_kv_frame_session(&mut session, &first_frame)
        .await;
    if write_with_timeout(&mut writer, &first_resp, write_timeout)
        .await
        .is_err()
        || session.quit
    {
        let _ = writer.shutdown().await;
        return;
    }

    serve_direct_zap_kv_loop(
        reader,
        writer,
        engine,
        session,
        write_timeout,
        shutdown,
        shutdown_notify,
    )
    .await;
}

async fn serve_direct_zap_kv_loop<R, W>(
    mut reader: BufReader<R>,
    mut writer: W,
    engine: Arc<EmbeddedKvEngine>,
    mut session: KvSessionState,
    write_timeout: Duration,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut read_buf = Vec::<u8>::with_capacity(512);
    let mut resp_buf = Vec::<u8>::with_capacity(512);
    loop {
        if shutdown.load(Ordering::Acquire) || session.quit {
            break;
        }
        if read_buf.capacity() > 64 * 1024 {
            read_buf.clear();
            read_buf.shrink_to(16 * 1024);
        }
        if resp_buf.capacity() > 64 * 1024 {
            resp_buf.clear();
            resp_buf.shrink_to(16 * 1024);
        }
        let got_frame = tokio::select! {
            _ = shutdown_notify.notified() => break,
            res = read_kv_frame_into(&mut reader, &mut read_buf) => match res {
                Ok(true) => true,
                Ok(false) | Err(_) => false,
            }
        };
        if !got_frame {
            break;
        }
        resp_buf.clear();
        engine
            .execute_zap_kv_frame_session_append(&mut session, &read_buf, &mut resp_buf)
            .await;
        if write_with_timeout(&mut writer, &resp_buf, write_timeout)
            .await
            .is_err()
        {
            break;
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), writer.shutdown()).await;
}

/// Optional dedicated Pure-PQ TLS (or loopback plain TCP) listener for `ZAP_MSG_KV_BIN = 302`.
pub struct EmbeddedKvZapHandle {
    pub listen_addr: SocketAddr,
    pub tls_enabled: bool,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    accept_task: JoinHandle<()>,
}

impl EmbeddedKvZapHandle {
    pub async fn serve(
        engine: Arc<EmbeddedKvEngine>,
        listen_addr: &str,
        tls: Option<QuasarZapTlsConfig>,
    ) -> Result<Self, String> {
        let sock_addr: SocketAddr = listen_addr
            .parse()
            .map_err(|e| format!("embedded-kv-zap: invalid listen addr {listen_addr:?}: {e}"))?;
        let tls_cfg = tls.unwrap_or_default();
        let tls_enabled = tls_cfg.is_enabled();
        if !sock_addr.ip().is_loopback() && (!tls_enabled || !tls_cfg.require_client_cert) {
            return Err(format!(
                "embedded-kv-zap: refusing plaintext or unauthenticated listener on non-loopback {sock_addr}; \
                 Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65/87) is mandatory"
            ));
        }
        let acceptor: Option<TlsAcceptor> = if tls_enabled {
            Some(build_pure_pq_server_acceptor(&tls_cfg)?)
        } else {
            None
        };
        let listener = bind_reuse_tcp(listen_addr, "embedded-kv-zap")?;
        let bound_addr = listener
            .local_addr()
            .map_err(|e| format!("embedded-kv-zap: local_addr: {e}"))?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());
        let accept_shutdown = Arc::clone(&shutdown);
        let accept_notify = Arc::clone(&shutdown_notify);

        let accept_task = tokio::spawn(async move {
            loop {
                if accept_shutdown.load(Ordering::Acquire) {
                    return;
                }
                let accepted = tokio::select! {
                    _ = accept_notify.notified() => return,
                    res = listener.accept() => res,
                };
                let Ok((stream, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                configure_low_latency_tcp(&stream);
                let eng = Arc::clone(&engine);
                let acc = acceptor.clone();
                let tcfg = tls_cfg.clone();
                let shut = Arc::clone(&accept_shutdown);
                let notify = Arc::clone(&accept_notify);
                tokio::spawn(async move {
                    let session = KvSessionState::new(eng.requires_auth());
                    if let Some(acc) = acc {
                        let Ok(Ok(tls_stream)) =
                            tokio::time::timeout(Duration::from_secs(10), acc.accept(stream)).await
                        else {
                            return;
                        };
                        if verify_negotiated_server_tls(tls_stream.get_ref().1, &tcfg).is_err() {
                            return;
                        }
                        let (r, w) = tokio::io::split(tls_stream);
                        serve_direct_zap_kv_loop(
                            BufReader::with_capacity(16 * 1024, r),
                            w,
                            eng,
                            session,
                            DEFAULT_IO_TIMEOUT,
                            shut,
                            notify,
                        )
                        .await;
                    } else {
                        let (r, w) = stream.into_split();
                        serve_direct_zap_kv_loop(
                            BufReader::with_capacity(16 * 1024, r),
                            w,
                            eng,
                            session,
                            DEFAULT_IO_TIMEOUT,
                            shut,
                            notify,
                        )
                        .await;
                    }
                });
            }
        });

        Ok(Self {
            listen_addr: bound_addr,
            tls_enabled,
            shutdown,
            shutdown_notify,
            accept_task,
        })
    }

    pub async fn stop(self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        self.accept_task.abort();
        let _ = self.accept_task.await;
    }
}

// ── Frontend 2: Pure-Rust Wire-Compatible RESP2/RESP3 TCP Listener ───────────

/// Read one line terminated by `\n` while strictly bounding memory to `max_len`.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    r: &mut R,
    max_len: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::with_capacity(64);
    loop {
        let avail = r.fill_buf().await?;
        if avail.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            return Ok(Some(line));
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if line.len() + take > max_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "resp: line exceeds maximum length",
                ));
            }
            line.extend_from_slice(&avail[..take]);
            r.consume(take);
            return Ok(Some(line));
        }
        let n = avail.len();
        if line.len() + n > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "resp: line exceeds maximum length",
            ));
        }
        line.extend_from_slice(avail);
        r.consume(n);
    }
}

fn trim_crlf(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn parse_inline_command(line: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    let mut args = Vec::new();
    let mut i = 0usize;
    while i < line.len() {
        while i < line.len() && line[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= line.len() {
            break;
        }
        if args.len() >= MAX_RESP_ARGS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "resp: too many inline arguments",
            ));
        }
        if line[i] == b'"' || line[i] == b'\'' {
            let quote = line[i];
            i += 1;
            let mut tok = Vec::new();
            let mut closed = false;
            while i < line.len() {
                let b = line[i];
                if b == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                if b == b'\\' && quote == b'"' && i + 1 < line.len() {
                    i += 1;
                    let esc = match line[i] {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        other => other,
                    };
                    tok.push(esc);
                } else {
                    tok.push(b);
                }
                i += 1;
            }
            if !closed {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "resp: unbalanced quotes in inline command",
                ));
            }
            args.push(tok);
        } else {
            let start = i;
            while i < line.len() && !line[i].is_ascii_whitespace() {
                i += 1;
            }
            args.push(line[start..i].to_vec());
        }
    }
    Ok(args)
}

/// Parse one RESP2/RESP3 bulk array command or inline command from a buffered async reader.
pub async fn read_resp_command<R: AsyncBufRead + Unpin>(
    r: &mut R,
) -> io::Result<Option<Vec<Vec<u8>>>> {
    loop {
        let Some(raw_line) = read_bounded_line(r, MAX_RESP_LINE_LEN).await? else {
            return Ok(None);
        };
        let line = trim_crlf(&raw_line);
        if line.is_empty() {
            continue;
        }
        if line[0] == b'*' {
            let argc: i64 = std::str::from_utf8(&line[1..])
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "resp: invalid multibulk length")
                })?;
            if argc <= 0 {
                continue;
            }
            let argc = argc as usize;
            if argc > MAX_RESP_ARGS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "resp: argument count exceeds limit",
                ));
            }
            let mut args = Vec::with_capacity(argc.min(64));
            for _ in 0..argc {
                let Some(hdr_raw) = read_bounded_line(r, MAX_RESP_LINE_LEN).await? else {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "resp: eof before bulk length",
                    ));
                };
                let hdr = trim_crlf(&hdr_raw);
                if hdr.first() != Some(&b'$') {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "resp: expected '$' bulk string header",
                    ));
                }
                let blen: i64 = std::str::from_utf8(&hdr[1..])
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "resp: invalid bulk length")
                    })?;
                if blen < 0 || (blen as usize) > MAX_RESP_BULK_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "resp: bulk length out of bounds",
                    ));
                }
                let mut buf = vec![0u8; blen as usize];
                r.read_exact(&mut buf).await?;
                let mut crlf = [0u8; 2];
                r.read_exact(&mut crlf).await?;
                if crlf != *b"\r\n" {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "resp: missing CRLF after bulk payload",
                    ));
                }
                args.push(buf);
            }
            return Ok(Some(args));
        }

        let inline = parse_inline_command(line)?;
        if !inline.is_empty() {
            return Ok(Some(inline));
        }
    }
}

#[inline]
fn push_u64_ascii(out: &mut Vec<u8>, mut n: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&buf[i..]);
}

#[inline]
fn push_i64_ascii(out: &mut Vec<u8>, n: i64) {
    if n < 0 {
        out.push(b'-');
    }
    push_u64_ascii(out, n.unsigned_abs());
}

/// Encode a [`ZapKvValue`] into RESP2 (or RESP3 when `resp3 == true`) wire bytes.
pub fn encode_resp_value(out: &mut Vec<u8>, val: &ZapKvValue, simple_status: bool, resp3: bool) {
    match val {
        ZapKvValue::Null => {
            if resp3 {
                out.extend_from_slice(b"_\r\n");
            } else {
                out.extend_from_slice(b"$-1\r\n");
            }
        }
        ZapKvValue::String(bytes) => {
            if simple_status && !bytes.contains(&b'\r') && !bytes.contains(&b'\n') {
                out.push(b'+');
                out.extend_from_slice(bytes);
                out.extend_from_slice(b"\r\n");
            } else {
                out.push(b'$');
                push_u64_ascii(out, bytes.len() as u64);
                out.extend_from_slice(b"\r\n");
                out.extend_from_slice(bytes);
                out.extend_from_slice(b"\r\n");
            }
        }
        ZapKvValue::Int64(n) => {
            out.push(b':');
            push_i64_ascii(out, *n);
            out.extend_from_slice(b"\r\n");
        }
        ZapKvValue::Error(msg) => {
            out.push(b'-');
            for b in msg.bytes() {
                out.push(if b == b'\r' || b == b'\n' { b' ' } else { b });
            }
            out.extend_from_slice(b"\r\n");
        }
        ZapKvValue::Array(items) => {
            out.push(b'*');
            push_u64_ascii(out, items.len() as u64);
            out.extend_from_slice(b"\r\n");
            for item in items {
                encode_resp_value(out, item, false, resp3);
            }
        }
        ZapKvValue::Bool(b) => {
            if resp3 {
                out.extend_from_slice(if *b { b"#t\r\n" } else { b"#f\r\n" });
            } else {
                out.extend_from_slice(if *b { b":1\r\n" } else { b":0\r\n" });
            }
        }
        ZapKvValue::Double(d) => {
            let s = d.to_string();
            if resp3 {
                out.push(b',');
                out.extend_from_slice(s.as_bytes());
                out.extend_from_slice(b"\r\n");
            } else {
                out.push(b'$');
                push_u64_ascii(out, s.len() as u64);
                out.extend_from_slice(b"\r\n");
                out.extend_from_slice(s.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
        }
    }
}

fn resp_uses_simple_status(cmd_upper: &str, args: &[Vec<u8>]) -> bool {
    match cmd_upper {
        "PING" => args.is_empty(),
        "SET" => !args.iter().skip(2).any(|a| a.eq_ignore_ascii_case(b"GET")),
        "SETEX" | "PSETEX" | "MSET" | "SELECT" | "AUTH" | "QUIT" | "FLUSHDB" | "TYPE" => true,
        "CLIENT" => args.first().is_some_and(|sub| {
            sub.eq_ignore_ascii_case(b"SETNAME")
                || sub.eq_ignore_ascii_case(b"SETINFO")
                || sub.eq_ignore_ascii_case(b"KILL")
        }),
        _ => false,
    }
}

async fn serve_resp_connection<R, W>(
    raw_reader: R,
    mut writer: W,
    engine: Arc<EmbeddedKvEngine>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::with_capacity(16 * 1024, raw_reader);
    let mut session = KvSessionState::new(engine.requires_auth());
    let mut out_buf = Vec::with_capacity(1024);

    loop {
        if shutdown.load(Ordering::Acquire) || session.quit {
            break;
        }
        let argv = tokio::select! {
            _ = shutdown_notify.notified() => break,
            res = read_resp_command(&mut reader) => match res {
                Ok(Some(v)) => v,
                Ok(None) => break,
                Err(e) => {
                    encode_resp_value(
                        &mut out_buf,
                        &ZapKvValue::Error(format!("ERR Protocol error: {e}")),
                        false,
                        session.resp3,
                    );
                    let _ = write_with_timeout(&mut writer, &out_buf, DEFAULT_IO_TIMEOUT).await;
                    out_buf.clear();
                    break;
                }
            }
        };
        if argv.is_empty() {
            continue;
        }
        // Stack-uppercased ASCII fast-path eliminates 2 heap String allocs per command.
        let mut cmd_stack = [0u8; 32];
        let cmd_owned: String;
        let cmd: &str = if argv[0].len() <= cmd_stack.len() && argv[0].is_ascii() {
            for (dst, &src) in cmd_stack.iter_mut().zip(argv[0].iter()) {
                *dst = src.to_ascii_uppercase();
            }
            std::str::from_utf8(&cmd_stack[..argv[0].len()]).unwrap_or("")
        } else {
            cmd_owned = String::from_utf8_lossy(&argv[0]).to_ascii_uppercase();
            &cmd_owned
        };
        let args = &argv[1..];
        let reply = engine.execute_session(&mut session, cmd, args).await;
        let simple = resp_uses_simple_status(cmd, args);
        encode_resp_value(&mut out_buf, &reply, simple, session.resp3);
        // Coalesce pipelined replies already buffered in `reader`, flushing immediately when
        // no further pipelined command bytes are buffered (zero added latency for single ops).
        if reader.buffer().is_empty() || out_buf.len() >= 16 * 1024 || session.quit {
            if write_with_timeout(&mut writer, &out_buf, DEFAULT_IO_TIMEOUT)
                .await
                .is_err()
            {
                break;
            }
            out_buf.clear();
            if out_buf.capacity() > 64 * 1024 {
                out_buf = Vec::with_capacity(1024);
            }
        }
    }
    if !out_buf.is_empty() {
        let _ = write_with_timeout(&mut writer, &out_buf, DEFAULT_IO_TIMEOUT).await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), writer.shutdown()).await;
}

/// Wire-compatible RESP2/RESP3 TCP listener backed by [`EmbeddedKvEngine`].
pub struct EmbeddedKvRespHandle {
    pub listen_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    accept_task: JoinHandle<()>,
}

impl EmbeddedKvRespHandle {
    pub async fn serve(engine: Arc<EmbeddedKvEngine>, listen_addr: &str) -> Result<Self, String> {
        let sock_addr: SocketAddr = listen_addr
            .parse()
            .map_err(|e| format!("embedded-kv-resp: invalid listen addr {listen_addr:?}: {e}"))?;
        if !sock_addr.ip().is_loopback() {
            return Err(format!(
                "embedded-kv-resp: refusing plaintext RESP listener on non-loopback {sock_addr}; \
                 use Pure-PQ mTLS 1.3 ZAP :9999 for network access"
            ));
        }
        let listener = bind_reuse_tcp(listen_addr, "embedded-kv-resp")?;
        let bound_addr = listener
            .local_addr()
            .map_err(|e| format!("embedded-kv-resp: local_addr: {e}"))?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());
        let accept_shutdown = Arc::clone(&shutdown);
        let accept_notify = Arc::clone(&shutdown_notify);

        let accept_task = tokio::spawn(async move {
            loop {
                if accept_shutdown.load(Ordering::Acquire) {
                    return;
                }
                let accepted = tokio::select! {
                    _ = accept_notify.notified() => return,
                    res = listener.accept() => res,
                };
                let Ok((stream, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                configure_low_latency_tcp(&stream);
                let eng = Arc::clone(&engine);
                let shut = Arc::clone(&accept_shutdown);
                let notify = Arc::clone(&accept_notify);
                tokio::spawn(async move {
                    let (r, w) = stream.into_split();
                    serve_resp_connection(r, w, eng, shut, notify).await;
                });
            }
        });

        Ok(Self {
            listen_addr: bound_addr,
            shutdown,
            shutdown_notify,
            accept_task,
        })
    }

    pub async fn stop(self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        self.accept_task.abort();
        let _ = self.accept_task.await;
    }
}

fn bind_reuse_tcp(listen_addr: &str, label: &str) -> Result<TcpListener, String> {
    let sock_addr: SocketAddr = listen_addr
        .parse()
        .map_err(|e| format!("{label}: invalid listen addr {listen_addr:?}: {e}"))?;
    let socket = if sock_addr.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(|e| format!("{label}: socket: {e}"))?;
    let _ = socket.set_reuseaddr(true);
    socket
        .bind(sock_addr)
        .map_err(|e| format!("{label}: bind {sock_addr}: {e}"))?;
    socket
        .listen(256)
        .map_err(|e| format!("{label}: listen {sock_addr}: {e}"))
}

async fn write_with_timeout<W: AsyncWrite + Unpin>(
    w: &mut W,
    buf: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    tokio::time::timeout(timeout, async {
        w.write_all(buf).await?;
        w.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "embedded-kv: write timeout"))?
}

// ── Unit Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::backend::{BackendStatus, BatchOp, EventBatch, KeyValue, WatchResult};
    use crate::ha::kv_zap::{
        decode_kv_response, encode_kv_request, parse_role_response, send_and_recv,
    };
    use crate::ha::lease_coordinator::Verdict;
    use crate::ha::quasar_tree::QuasarTree;
    use crate::ha::quasar_zap::{
        decode_zap_node_id_handshake, encode_zap_node_id_handshake, unwrap_zap_correlated,
        wrap_zap_correlated, QuasarZapServer, QuasarZapServerConfig, ZAP_REQ_FLAG_REQ,
    };
    use tokio::net::TcpStream;
    use tokio::sync::mpsc;

    #[derive(Default)]
    struct MemState {
        rev: i64,
        data: BTreeMap<String, KeyValue>,
        watch_txs: Vec<mpsc::Sender<EventBatch>>,
    }

    struct MemStorageBackend {
        state: StdMutex<MemState>,
    }

    impl MemStorageBackend {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                state: StdMutex::new(MemState::default()),
            })
        }
    }

    #[async_trait::async_trait]
    impl StorageBackend for MemStorageBackend {
        async fn start(&self) -> Result<(), BackendError> {
            Ok(())
        }

        async fn stop(&self) {}

        async fn current_revision(&self) -> Result<i64, BackendError> {
            Ok(self.state.lock().unwrap().rev)
        }

        async fn get(
            &self,
            key: &str,
            _revision: i64,
            keys_only: bool,
        ) -> Result<(i64, Option<KeyValue>), BackendError> {
            let st = self.state.lock().unwrap();
            let kv = st.data.get(key).cloned().map(|mut v| {
                if keys_only {
                    v.value.clear();
                }
                v
            });
            Ok((st.rev, kv))
        }

        async fn list(
            &self,
            key: &str,
            end: &str,
            limit: i64,
            _revision: i64,
            keys_only: bool,
        ) -> Result<(i64, Vec<KeyValue>), BackendError> {
            let st = self.state.lock().unwrap();
            let mut out = Vec::new();
            for (k, v) in &st.data {
                let in_range = if key.is_empty() {
                    true
                } else if !end.is_empty() {
                    k.as_str() >= key && k.as_str() < end
                } else {
                    k.as_str() == key
                };
                if in_range {
                    let mut kv = v.clone();
                    if keys_only {
                        kv.value.clear();
                    }
                    out.push(kv);
                    if limit > 0 && out.len() >= limit as usize {
                        break;
                    }
                }
            }
            Ok((st.rev, out))
        }

        async fn count(
            &self,
            key: &str,
            end: &str,
            revision: i64,
        ) -> Result<(i64, i64), BackendError> {
            let (rev, kvs) = self.list(key, end, 0, revision, true).await?;
            Ok((rev, kvs.len() as i64))
        }

        async fn create(&self, key: &str, value: Vec<u8>, lease: i64) -> Result<i64, BackendError> {
            let mut st = self.state.lock().unwrap();
            if st.data.contains_key(key) {
                return Err(BackendError::KeyExists);
            }
            st.rev += 1;
            let rev = st.rev;
            st.data.insert(
                key.to_string(),
                KeyValue {
                    key: key.to_string(),
                    value,
                    create_revision: rev,
                    mod_revision: rev,
                    version: 1,
                    lease,
                },
            );
            Ok(rev)
        }

        async fn update(
            &self,
            key: &str,
            value: Vec<u8>,
            revision: i64,
            lease: i64,
        ) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
            let mut st = self.state.lock().unwrap();
            let Some(cur) = st.data.get(key).cloned() else {
                return Ok((st.rev, None, false));
            };
            if cur.mod_revision != revision {
                return Ok((st.rev, Some(cur), false));
            }
            st.rev += 1;
            let rev = st.rev;
            let next = KeyValue {
                key: key.to_string(),
                value,
                create_revision: cur.create_revision,
                mod_revision: rev,
                version: cur.version + 1,
                lease,
            };
            st.data.insert(key.to_string(), next.clone());
            Ok((rev, Some(next), true))
        }

        async fn delete(
            &self,
            key: &str,
            revision: i64,
        ) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
            let mut st = self.state.lock().unwrap();
            let Some(cur) = st.data.get(key).cloned() else {
                return Ok((st.rev, None, false));
            };
            if revision != 0 && cur.mod_revision != revision {
                return Ok((st.rev, Some(cur), false));
            }
            st.rev += 1;
            let rev = st.rev;
            st.data.remove(key);
            Ok((rev, Some(cur), true))
        }

        async fn compact(&self, revision: i64) -> Result<i64, BackendError> {
            Ok(revision)
        }

        async fn commit_batch(&self, ops: Vec<BatchOp>) -> Result<(i64, bool), BackendError> {
            let mut st = self.state.lock().unwrap();
            let mut staged = st.data.clone();
            let mut next_rev = st.rev;
            for op in ops {
                match op {
                    BatchOp::CheckRev { key, expected_rev } => {
                        let live_rev = staged.get(&key).map_or(0, |kv| kv.mod_revision);
                        if live_rev != expected_rev {
                            return Ok((st.rev, false));
                        }
                    }
                    BatchOp::Create { key, value, lease } => {
                        if staged.contains_key(&key) {
                            return Err(BackendError::KeyExists);
                        }
                        next_rev += 1;
                        staged.insert(
                            key.clone(),
                            KeyValue {
                                key,
                                value,
                                create_revision: next_rev,
                                mod_revision: next_rev,
                                version: 1,
                                lease,
                            },
                        );
                    }
                    BatchOp::PutOrUpdate {
                        key,
                        value,
                        expected_rev,
                        lease,
                    } => {
                        let cur = staged.get(&key).cloned();
                        if let Some(exp) = expected_rev {
                            let live_rev = cur.as_ref().map_or(0, |kv| kv.mod_revision);
                            if live_rev != exp {
                                return Ok((st.rev, false));
                            }
                        }
                        next_rev += 1;
                        let (create_revision, version) = match cur {
                            Some(prev) => (prev.create_revision, prev.version + 1),
                            None => (next_rev, 1),
                        };
                        staged.insert(
                            key.clone(),
                            KeyValue {
                                key,
                                value,
                                create_revision,
                                mod_revision: next_rev,
                                version,
                                lease,
                            },
                        );
                    }
                    BatchOp::Delete { key, expected_rev } => {
                        let cur = staged.get(&key).cloned();
                        if let Some(exp) = expected_rev {
                            let live_rev = cur.as_ref().map_or(0, |kv| kv.mod_revision);
                            if live_rev != exp {
                                return Ok((st.rev, false));
                            }
                        }
                        if cur.is_some() {
                            next_rev += 1;
                            staged.remove(&key);
                        }
                    }
                }
            }
            st.data = staged;
            st.rev = next_rev;
            Ok((next_rev, true))
        }

        async fn watch(&self, _revision: i64) -> WatchResult {
            let mut st = self.state.lock().unwrap();
            let (tx, rx) = mpsc::channel(16);
            st.watch_txs.push(tx);
            WatchResult {
                current_revision: st.rev,
                compact_revision: 0,
                events: rx,
                error: None,
            }
        }

        async fn db_size(&self) -> Result<i64, BackendError> {
            let st = self.state.lock().unwrap();
            let sz: usize = st.data.values().map(|v| v.key.len() + v.value.len()).sum();
            Ok(sz as i64)
        }

        fn status(&self) -> BackendStatus {
            let st = self.state.lock().unwrap();
            BackendStatus {
                backend: "quasar".into(),
                storage_engine: "zapdb-3".into(),
                node_id: "mem-node-0".into(),
                writer_id: "mem-node-0".into(),
                has_quorum: true,
                term: 1,
                current_revision: st.rev,
                compact_revision: 0,
                alive_peers: vec!["mem-node-0".into()],
                members: vec!["mem-node-0".into()],
                quorum: 1,
                db_size: 0,
                last_sync_error: String::new(),
                sync_failures: 0,
            }
        }
    }

    fn b(s: &str) -> Vec<u8> {
        s.as_bytes().to_vec()
    }

    #[test]
    fn binary_record_codec_round_trip_and_ttl() {
        let str_rec = StoredRecord {
            expires_at_ms: 0,
            value: StoredValue::String(b"\x00hello\xffworld".to_vec()),
        };
        let enc = str_rec.encode_binary().unwrap();
        assert_eq!(&enc[0..4], b"EKV1");
        assert_eq!(enc[4], TYPE_TAG_STRING);
        assert_eq!(StoredRecord::decode_binary(&enc).unwrap(), str_rec);
        assert!(!str_rec.is_expired(u64::MAX));

        let mut deque = VecDeque::new();
        deque.push_back(b("job-1"));
        deque.push_back(b("job-2"));
        let list_rec = StoredRecord {
            expires_at_ms: 1_700_000_000_500,
            value: StoredValue::List(deque),
        };
        let enc_l = list_rec.encode_binary().unwrap();
        assert_eq!(enc_l[4], TYPE_TAG_LIST);
        assert_eq!(StoredRecord::decode_binary(&enc_l).unwrap(), list_rec);
        assert!(!list_rec.is_expired(1_700_000_000_499));
        assert!(list_rec.is_expired(1_700_000_000_500));

        let mut map = BTreeMap::new();
        map.insert(b("user"), b("alice"));
        map.insert(b("role"), b("admin"));
        let hash_rec = StoredRecord {
            expires_at_ms: 42,
            value: StoredValue::Hash(map),
        };
        let enc_h = hash_rec.encode_binary().unwrap();
        assert_eq!(enc_h[4], TYPE_TAG_HASH);
        assert_eq!(StoredRecord::decode_binary(&enc_h).unwrap(), hash_rec);

        let mut set = BTreeSet::new();
        set.insert(b("alpha"));
        set.insert(b("beta"));
        let set_rec = StoredRecord {
            expires_at_ms: 99,
            value: StoredValue::Set(set),
        };
        let enc_s = set_rec.encode_binary().unwrap();
        assert_eq!(enc_s[4], TYPE_TAG_SET);
        assert_eq!(StoredRecord::decode_binary(&enc_s).unwrap(), set_rec);

        // Corrupt inputs must fail closed.
        assert!(StoredRecord::decode_binary(b"bad").is_err());
        assert!(StoredRecord::decode_binary(&enc_l[..enc_l.len() - 2]).is_err());
    }

    #[test]
    fn glob_matching_patterns() {
        assert!(glob_match(b"*", b"anything:123"));
        assert!(glob_match(b"git:queue:*", b"git:queue:webhooks"));
        assert!(!glob_match(b"git:queue:*", b"cloud:queue:webhooks"));
        assert!(glob_match(b"k?y", b"key"));
        assert!(!glob_match(b"k?y", b"keey"));
        assert!(glob_match(b"user:[a-z][0-9]", b"user:a7"));
        assert!(!glob_match(b"user:[^a-z]", b"user:z"));
        assert!(glob_match(b"a\\*b", b"a*b"));
        assert!(!glob_match(b"a\\*b", b"axxb"));
    }

    #[tokio::test]
    async fn strings_counters_and_ttl_commands() {
        let backend: Arc<dyn StorageBackend> = MemStorageBackend::new();
        let engine = EmbeddedKvEngine::new(Arc::clone(&backend));

        // SET / GET / NX / XX / KEEPTTL
        assert_eq!(
            engine.execute(0, "SET", &[b("k1"), b("v1")]).await,
            ok_val()
        );
        assert_eq!(
            engine.execute(0, "GET", &[b("k1")]).await,
            ZapKvValue::String(b("v1"))
        );
        assert_eq!(
            engine.execute(0, "SET", &[b("k1"), b("v2"), b("NX")]).await,
            ZapKvValue::Null
        );
        assert_eq!(
            engine
                .execute(0, "SET", &[b("missing"), b("v2"), b("XX")])
                .await,
            ZapKvValue::Null
        );
        assert_eq!(
            engine
                .execute(0, "SET", &[b("k1"), b("v2"), b("XX"), b("EX"), b("60")])
                .await,
            ok_val()
        );
        let ttl = match engine.execute(0, "TTL", &[b("k1")]).await {
            ZapKvValue::Int64(v) => v,
            other => panic!("expected ttl int, got {other:?}"),
        };
        assert!((55..=60).contains(&ttl));

        // KEEPTTL preserves expiry
        assert_eq!(
            engine
                .execute(0, "SET", &[b("k1"), b("v3"), b("KEEPTTL")])
                .await,
            ok_val()
        );
        assert_eq!(
            engine.execute(0, "GET", &[b("k1")]).await,
            ZapKvValue::String(b("v3"))
        );
        assert!(matches!(
            engine.execute(0, "PTTL", &[b("k1")]).await,
            ZapKvValue::Int64(v) if v > 50_000
        ));

        // PERSIST removes expiry
        assert_eq!(
            engine.execute(0, "PERSIST", &[b("k1")]).await,
            ZapKvValue::Int64(1)
        );
        assert_eq!(
            engine.execute(0, "TTL", &[b("k1")]).await,
            ZapKvValue::Int64(-1)
        );

        // SETNX / SETEX / PSETEX / MSET / MGET / EXISTS / DEL
        assert_eq!(
            engine.execute(0, "SETNX", &[b("k1"), b("no")]).await,
            ZapKvValue::Int64(0)
        );
        assert_eq!(
            engine.execute(0, "SETNX", &[b("k2"), b("yes")]).await,
            ZapKvValue::Int64(1)
        );
        assert_eq!(
            engine
                .execute(0, "MSET", &[b("m1"), b("a"), b("m2"), b("b")])
                .await,
            ok_val()
        );
        assert_eq!(
            engine
                .execute(0, "MGET", &[b("m1"), b("missing"), b("m2")])
                .await,
            ZapKvValue::Array(vec![
                ZapKvValue::String(b("a")),
                ZapKvValue::Null,
                ZapKvValue::String(b("b")),
            ])
        );
        assert_eq!(
            engine
                .execute(0, "EXISTS", &[b("m1"), b("m2"), b("missing")])
                .await,
            ZapKvValue::Int64(2)
        );
        assert_eq!(
            engine.execute(0, "DEL", &[b("m1"), b("missing")]).await,
            ZapKvValue::Int64(1)
        );

        // INCR / INCRBY / DECR / DECRBY
        assert_eq!(
            engine.execute(0, "INCR", &[b("cnt")]).await,
            ZapKvValue::Int64(1)
        );
        assert_eq!(
            engine.execute(0, "INCRBY", &[b("cnt"), b("9")]).await,
            ZapKvValue::Int64(10)
        );
        assert_eq!(
            engine.execute(0, "DECR", &[b("cnt")]).await,
            ZapKvValue::Int64(9)
        );
        assert_eq!(
            engine.execute(0, "DECRBY", &[b("cnt"), b("4")]).await,
            ZapKvValue::Int64(5)
        );

        // Real TTL expiration via PSETEX + lazy read expiry
        assert_eq!(
            engine
                .execute(0, "PSETEX", &[b("ephem"), b("40"), b("gone")])
                .await,
            ok_val()
        );
        assert_eq!(
            engine.execute(0, "GET", &[b("ephem")]).await,
            ZapKvValue::String(b("gone"))
        );
        tokio::time::sleep(Duration::from_millis(65)).await;
        assert_eq!(
            engine.execute(0, "GET", &[b("ephem")]).await,
            ZapKvValue::Null
        );
        assert_eq!(
            engine.execute(0, "TTL", &[b("ephem")]).await,
            ZapKvValue::Int64(-2)
        );
        assert_eq!(
            engine.execute(0, "EXISTS", &[b("ephem")]).await,
            ZapKvValue::Int64(0)
        );

        // DBSIZE / FLUSHDB
        assert!(matches!(
            engine.execute(0, "DBSIZE", &[]).await,
            ZapKvValue::Int64(n) if n >= 3
        ));
        assert_eq!(engine.execute(0, "FLUSHDB", &[]).await, ok_val());
        assert_eq!(engine.execute(0, "DBSIZE", &[]).await, ZapKvValue::Int64(0));
    }

    #[tokio::test]
    async fn lists_hashes_sets_scan_keys_and_admin() {
        let backend: Arc<dyn StorageBackend> = MemStorageBackend::new();
        let engine = EmbeddedKvEngine::with_password(Arc::clone(&backend), Some("s3cr3t".into()));

        // Lists / Queues
        assert_eq!(
            engine.execute(0, "LPUSH", &[b("q"), b("a"), b("b")]).await,
            ZapKvValue::Int64(2)
        );
        assert_eq!(
            engine.execute(0, "RPUSH", &[b("q"), b("c"), b("b")]).await,
            ZapKvValue::Int64(4)
        );
        assert_eq!(
            engine
                .execute(0, "LRANGE", &[b("q"), b("0"), b("-1")])
                .await,
            ZapKvValue::Array(vec![
                ZapKvValue::String(b("b")),
                ZapKvValue::String(b("a")),
                ZapKvValue::String(b("c")),
                ZapKvValue::String(b("b")),
            ])
        );
        assert_eq!(
            engine.execute(0, "LLEN", &[b("q")]).await,
            ZapKvValue::Int64(4)
        );
        assert_eq!(
            engine.execute(0, "LREM", &[b("q"), b("-1"), b("b")]).await,
            ZapKvValue::Int64(1)
        );
        assert_eq!(
            engine.execute(0, "LPOP", &[b("q")]).await,
            ZapKvValue::String(b("b"))
        );
        assert_eq!(
            engine.execute(0, "RPOP", &[b("q")]).await,
            ZapKvValue::String(b("c"))
        );
        assert_eq!(
            engine.execute(0, "LPOP", &[b("q")]).await,
            ZapKvValue::String(b("a"))
        );
        assert_eq!(engine.execute(0, "LPOP", &[b("q")]).await, ZapKvValue::Null);

        // Hashes
        assert_eq!(
            engine
                .execute(0, "HSET", &[b("h"), b("f1"), b("v1"), b("n"), b("10")])
                .await,
            ZapKvValue::Int64(2)
        );
        assert_eq!(
            engine.execute(0, "HGET", &[b("h"), b("f1")]).await,
            ZapKvValue::String(b("v1"))
        );
        assert_eq!(
            engine.execute(0, "HEXISTS", &[b("h"), b("f1")]).await,
            ZapKvValue::Int64(1)
        );
        assert_eq!(
            engine.execute(0, "HLEN", &[b("h")]).await,
            ZapKvValue::Int64(2)
        );
        assert_eq!(
            engine
                .execute(0, "HINCRBY", &[b("h"), b("n"), b("5")])
                .await,
            ZapKvValue::Int64(15)
        );
        assert_eq!(
            engine.execute(0, "HGETALL", &[b("h")]).await,
            ZapKvValue::Array(vec![
                ZapKvValue::String(b("f1")),
                ZapKvValue::String(b("v1")),
                ZapKvValue::String(b("n")),
                ZapKvValue::String(b("15")),
            ])
        );
        assert_eq!(
            engine.execute(0, "HDEL", &[b("h"), b("f1")]).await,
            ZapKvValue::Int64(1)
        );
        // WRONGTYPE guard
        assert!(matches!(
            engine.execute(0, "GET", &[b("h")]).await,
            ZapKvValue::Error(ref s) if s.starts_with("WRONGTYPE")
        ));

        // Sets
        assert_eq!(
            engine
                .execute(0, "SADD", &[b("s"), b("x"), b("y"), b("x")])
                .await,
            ZapKvValue::Int64(2)
        );
        assert_eq!(
            engine.execute(0, "SCARD", &[b("s")]).await,
            ZapKvValue::Int64(2)
        );
        assert_eq!(
            engine.execute(0, "SISMEMBER", &[b("s"), b("x")]).await,
            ZapKvValue::Int64(1)
        );
        assert_eq!(
            engine.execute(0, "SMEMBERS", &[b("s")]).await,
            ZapKvValue::Array(vec![ZapKvValue::String(b("x")), ZapKvValue::String(b("y")),])
        );
        assert_eq!(
            engine.execute(0, "SREM", &[b("s"), b("x")]).await,
            ZapKvValue::Int64(1)
        );

        // KEYS + SCAN pagination
        for i in 0..5 {
            assert_eq!(
                engine
                    .execute(1, "SET", &[b(&format!("job:{i}")), b("ok")])
                    .await,
                ok_val()
            );
        }
        let keys = engine.execute(1, "KEYS", &[b("job:*")]).await;
        assert_eq!(
            keys,
            ZapKvValue::Array(
                (0..5)
                    .map(|i| ZapKvValue::String(b(&format!("job:{i}"))))
                    .collect()
            )
        );
        let mut cursor = b("0");
        let mut scanned = Vec::new();
        loop {
            let res = engine
                .execute(
                    1,
                    "SCAN",
                    &[cursor.clone(), b("MATCH"), b("job:*"), b("COUNT"), b("2")],
                )
                .await;
            let ZapKvValue::Array(parts) = res else {
                panic!("unexpected SCAN reply: {res:?}");
            };
            let ZapKvValue::String(next_c) = &parts[0] else {
                panic!("missing cursor");
            };
            let ZapKvValue::Array(batch) = &parts[1] else {
                panic!("missing batch");
            };
            for item in batch {
                if let ZapKvValue::String(k) = item {
                    scanned.push(String::from_utf8(k.clone()).unwrap());
                }
            }
            cursor = next_c.clone();
            if cursor == b("0") {
                break;
            }
        }
        assert_eq!(scanned, vec!["job:0", "job:1", "job:2", "job:3", "job:4"]);

        // Admin: PING / ROLE / INFO / AUTH session enforcement
        assert_eq!(
            engine.execute(0, "PING", &[]).await,
            ZapKvValue::String(b("PONG"))
        );
        let role = engine.execute(0, "ROLE", &[]).await;
        assert_eq!(parse_role_response(200, &role), Verdict::Primary);

        let mut sess = KvSessionState::new(engine.requires_auth());
        assert!(matches!(
            engine.execute_session(&mut sess, "PING", &[]).await,
            ZapKvValue::Error(ref e) if e.starts_with("NOAUTH")
        ));
        assert!(matches!(
            engine.execute_session(&mut sess, "AUTH", &[b("wrong")]).await,
            ZapKvValue::Error(ref e) if e.starts_with("WRONGPASS")
        ));
        assert_eq!(
            engine
                .execute_session(&mut sess, "AUTH", &[b("s3cr3t")])
                .await,
            ok_val()
        );
        assert_eq!(
            engine.execute_session(&mut sess, "PING", &[]).await,
            ZapKvValue::String(b("PONG"))
        );
    }

    #[tokio::test]
    async fn zap_kv_bin_302_round_trip_direct_and_quasar_mux() {
        let backend: Arc<dyn StorageBackend> = MemStorageBackend::new();
        let engine = Arc::new(EmbeddedKvEngine::with_password(
            Arc::clone(&backend),
            Some("zap-pass".into()),
        ));

        // 1. Dedicated ZAP_MSG_KV_BIN = 302 listener round-trip using kv_zap.rs codec.
        let zap_srv = EmbeddedKvZapHandle::serve(Arc::clone(&engine), "127.0.0.1:0", None)
            .await
            .unwrap();
        let mut s = TcpStream::connect(zap_srv.listen_addr).await.unwrap();
        let (st, val) = send_and_recv(&mut s, 0, "AUTH", &[b"zap-pass"])
            .await
            .unwrap();
        assert_eq!(st, 200);
        assert_eq!(val, ok_val());
        let (st, role) = send_and_recv(&mut s, 0, "ROLE", &[]).await.unwrap();
        assert_eq!(parse_role_response(st, &role), Verdict::Primary);
        let (st, val) = send_and_recv(&mut s, 0, "SET", &[b"zk", b"zv"])
            .await
            .unwrap();
        assert_eq!((st, val), (200, ok_val()));
        let (st, val) = send_and_recv(&mut s, 0, "GET", &[b"zk"]).await.unwrap();
        assert_eq!((st, val), (200, ZapKvValue::String(b("zv"))));
        zap_srv.stop().await;

        // 2. Unified :9999 QuasarZapServer routing BOTH direct ZAP_MSG_KV_BIN=302 and
        //    correlated multiplexed ZAP_MSG_KV_BIN=302 to EmbeddedKvEngine.
        let tree = QuasarTree::start(Arc::clone(&backend)).await.unwrap();
        let qz = QuasarZapServer::serve(
            tree,
            "127.0.0.1:0",
            QuasarZapServerConfig {
                node_id: "test-qz-kv".into(),
                embedded_kv: Some(Arc::clone(&engine)),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        // 2a. Direct kv_zap.rs stream on :9999 (no length prefix, starts with "ZAP\0").
        let mut direct = TcpStream::connect(qz.listen_addr).await.unwrap();
        let (st, val) = send_and_recv(&mut direct, 0, "AUTH", &[b"zap-pass"])
            .await
            .unwrap();
        assert_eq!((st, val), (200, ok_val()));
        let (st, val) = send_and_recv(&mut direct, 0, "GET", &[b"zk"])
            .await
            .unwrap();
        assert_eq!((st, val), (200, ZapKvValue::String(b("zv"))));

        // 2b. Correlated multiplexed ZAP_MSG_KV_BIN=302 over Quasar ZAP v2 handshake.
        let mut mux = TcpStream::connect(qz.listen_addr).await.unwrap();
        let hs = encode_zap_node_id_handshake("kv-mux-client");
        mux.write_all(&(hs.len() as u32).to_le_bytes())
            .await
            .unwrap();
        mux.write_all(&hs).await.unwrap();
        mux.flush().await.unwrap();
        let mut rlen = [0u8; 4];
        mux.read_exact(&mut rlen).await.unwrap();
        let mut srv_hs = vec![0u8; u32::from_le_bytes(rlen) as usize];
        mux.read_exact(&mut srv_hs).await.unwrap();
        assert_eq!(
            decode_zap_node_id_handshake(&srv_hs).as_deref(),
            Some("test-qz-kv")
        );

        // Authenticate then INCR over correlated 302.
        for (cid, op, args) in [
            (1u32, "AUTH", vec![b"zap-pass".as_slice()]),
            (
                2u32,
                "INCRBY",
                vec![b"mux:counter".as_slice(), b"7".as_slice()],
            ),
        ] {
            let inner = encode_kv_request(0, op, &args).unwrap();
            let corr = wrap_zap_correlated(cid, ZAP_REQ_FLAG_REQ, &inner);
            mux.write_all(&(corr.len() as u32).to_le_bytes())
                .await
                .unwrap();
            mux.write_all(&corr).await.unwrap();
            mux.flush().await.unwrap();

            mux.read_exact(&mut rlen).await.unwrap();
            let mut resp_buf = vec![0u8; u32::from_le_bytes(rlen) as usize];
            mux.read_exact(&mut resp_buf).await.unwrap();
            let (rcid, rflag, rinner) = unwrap_zap_correlated(&resp_buf).unwrap();
            assert_eq!((rcid, rflag), (cid, ZAP_REQ_FLAG_RESP));
            let (rst, rval) = decode_kv_response(rinner).unwrap();
            assert_eq!(rst, 200);
            if cid == 2 {
                assert_eq!(rval, ZapKvValue::Int64(7));
            }
        }
        qz.stop().await;
    }

    #[tokio::test]
    async fn resp2_resp3_tcp_round_trip() {
        let backend: Arc<dyn StorageBackend> = MemStorageBackend::new();
        let engine = Arc::new(EmbeddedKvEngine::with_password(
            Arc::clone(&backend),
            Some("resp-pw".into()),
        ));
        let srv = EmbeddedKvRespHandle::serve(Arc::clone(&engine), "127.0.0.1:0")
            .await
            .unwrap();

        let stream = TcpStream::connect(srv.listen_addr).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut r = BufReader::new(r);

        async fn read_line(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
            let mut s = String::new();
            r.read_line(&mut s).await.unwrap();
            s
        }

        // Unauthenticated inline PING must fail closed with NOAUTH.
        w.write_all(b"PING\r\n").await.unwrap();
        w.flush().await.unwrap();
        assert!(read_line(&mut r).await.starts_with("-NOAUTH"));

        // Authenticate via RESP2 bulk array.
        w.write_all(b"*2\r\n$4\r\nAUTH\r\n$7\r\nresp-pw\r\n")
            .await
            .unwrap();
        w.flush().await.unwrap();
        assert_eq!(read_line(&mut r).await, "+OK\r\n");

        // Inline PING + quoted ECHO.
        w.write_all(b"PING\r\nECHO \"hello world\"\r\n")
            .await
            .unwrap();
        w.flush().await.unwrap();
        assert_eq!(read_line(&mut r).await, "+PONG\r\n");
        assert_eq!(read_line(&mut r).await, "$11\r\n");
        assert_eq!(read_line(&mut r).await, "hello world\r\n");

        // SET + GET + LPUSH + LRANGE + HSET + HGETALL.
        w.write_all(
            b"*3\r\n$3\r\nSET\r\n$4\r\ngit1\r\n$5\r\nvalue\r\n\
              *2\r\n$3\r\nGET\r\n$4\r\ngit1\r\n\
              *4\r\n$5\r\nRPUSH\r\n$1\r\nq\r\n$2\r\nj1\r\n$2\r\nj2\r\n\
              *4\r\n$6\r\nLRANGE\r\n$1\r\nq\r\n$1\r\n0\r\n$2\r\n-1\r\n",
        )
        .await
        .unwrap();
        w.flush().await.unwrap();

        assert_eq!(read_line(&mut r).await, "+OK\r\n");
        assert_eq!(read_line(&mut r).await, "$5\r\n");
        assert_eq!(read_line(&mut r).await, "value\r\n");
        assert_eq!(read_line(&mut r).await, ":2\r\n");
        assert_eq!(read_line(&mut r).await, "*2\r\n");
        assert_eq!(read_line(&mut r).await, "$2\r\n");
        assert_eq!(read_line(&mut r).await, "j1\r\n");
        assert_eq!(read_line(&mut r).await, "$2\r\n");
        assert_eq!(read_line(&mut r).await, "j2\r\n");

        // Missing key in RESP2 returns $-1\r\n.
        w.write_all(b"*2\r\n$3\r\nGET\r\n$4\r\nnope\r\n")
            .await
            .unwrap();
        w.flush().await.unwrap();
        assert_eq!(read_line(&mut r).await, "$-1\r\n");

        // Switch to RESP3 via HELLO 3, then missing key returns _\r\n.
        w.write_all(b"*2\r\n$5\r\nHELLO\r\n$1\r\n3\r\n")
            .await
            .unwrap();
        w.flush().await.unwrap();
        let hello_hdr = read_line(&mut r).await;
        assert_eq!(hello_hdr, "*14\r\n");
        // Drain the 14 elements (7 pairs: mostly bulk strings, 2 ints, 1 empty array).
        for _ in 0..14 {
            let l = read_line(&mut r).await;
            if l.starts_with('$') {
                let _body = read_line(&mut r).await;
            }
        }
        w.write_all(b"*2\r\n$3\r\nGET\r\n$4\r\nnope\r\n")
            .await
            .unwrap();
        w.flush().await.unwrap();
        assert_eq!(read_line(&mut r).await, "_\r\n");

        // QUIT cleanly closes.
        w.write_all(b"QUIT\r\n").await.unwrap();
        w.flush().await.unwrap();
        assert_eq!(read_line(&mut r).await, "+OK\r\n");

        srv.stop().await;
    }

    #[tokio::test]
    async fn casdel_and_casextend_atomic_semantics() {
        let backend: Arc<dyn StorageBackend> = MemStorageBackend::new();
        let engine = EmbeddedKvEngine::new(Arc::clone(&backend));

        // CASDEL on missing key returns 0.
        assert_eq!(
            engine
                .execute(0, "CASDEL", &[b("lock:missing"), b("tok-a")])
                .await,
            ZapKvValue::Int64(0)
        );

        // CASDEL mismatch leaves key untouched; match deletes atomically.
        assert_eq!(
            engine.execute(0, "SET", &[b("lock:1"), b("tok-a")]).await,
            ok_val()
        );
        assert_eq!(
            engine
                .execute(0, "CASDEL", &[b("lock:1"), b("tok-b")])
                .await,
            ZapKvValue::Int64(0)
        );
        assert_eq!(
            engine.execute(0, "GET", &[b("lock:1")]).await,
            ZapKvValue::String(b("tok-a"))
        );
        assert_eq!(
            engine
                .execute(0, "CASDEL", &[b("lock:1"), b("tok-a")])
                .await,
            ZapKvValue::Int64(1)
        );
        assert_eq!(
            engine.execute(0, "GET", &[b("lock:1")]).await,
            ZapKvValue::Null
        );
        assert_eq!(
            engine
                .execute(0, "CASDEL", &[b("lock:1"), b("tok-a")])
                .await,
            ZapKvValue::Int64(0)
        );

        // CASDEL on expired key returns 0.
        assert_eq!(
            engine
                .execute(0, "PSETEX", &[b("lock:exp"), b("30"), b("tok-a")])
                .await,
            ok_val()
        );
        tokio::time::sleep(Duration::from_millis(55)).await;
        assert_eq!(
            engine
                .execute(0, "CASDEL", &[b("lock:exp"), b("tok-a")])
                .await,
            ZapKvValue::Int64(0)
        );

        // CASEXTEND on missing key returns 0.
        assert_eq!(
            engine
                .execute(0, "CASEXTEND", &[b("lock:missing"), b("tok-a"), b("5000")])
                .await,
            ZapKvValue::Int64(0)
        );

        // CASEXTEND mismatch leaves TTL untouched; match refreshes TTL.
        assert_eq!(
            engine
                .execute(0, "PSETEX", &[b("lock:2"), b("200"), b("tok-a")])
                .await,
            ok_val()
        );
        assert_eq!(
            engine
                .execute(0, "CASEXTEND", &[b("lock:2"), b("tok-b"), b("15000")])
                .await,
            ZapKvValue::Int64(0)
        );
        assert!(matches!(
            engine.execute(0, "PTTL", &[b("lock:2")]).await,
            ZapKvValue::Int64(ms) if ms > 0 && ms <= 250
        ));
        assert_eq!(
            engine
                .execute(0, "CASEXTEND", &[b("lock:2"), b("tok-a"), b("15000")])
                .await,
            ZapKvValue::Int64(1)
        );
        assert!(matches!(
            engine.execute(0, "PTTL", &[b("lock:2")]).await,
            ZapKvValue::Int64(ms) if ms > 10_000
        ));
        assert_eq!(
            engine.execute(0, "GET", &[b("lock:2")]).await,
            ZapKvValue::String(b("tok-a"))
        );

        // CASEXTEND on expired key returns 0.
        assert_eq!(
            engine
                .execute(0, "PSETEX", &[b("lock:exp2"), b("30"), b("tok-a")])
                .await,
            ok_val()
        );
        tokio::time::sleep(Duration::from_millis(55)).await;
        assert_eq!(
            engine
                .execute(0, "CASEXTEND", &[b("lock:exp2"), b("tok-a"), b("15000")])
                .await,
            ZapKvValue::Int64(0)
        );

        // CASEXTEND with non-positive TTL deletes matching key.
        assert_eq!(
            engine
                .execute(0, "CASEXTEND", &[b("lock:2"), b("tok-a"), b("0")])
                .await,
            ZapKvValue::Int64(1)
        );
        assert_eq!(
            engine.execute(0, "GET", &[b("lock:2")]).await,
            ZapKvValue::Null
        );

        // WRONGTYPE guard on non-string key.
        assert_eq!(
            engine
                .execute(0, "HSET", &[b("hash:lock"), b("f"), b("v")])
                .await,
            ZapKvValue::Int64(1)
        );
        assert!(matches!(
            engine
                .execute(0, "CASDEL", &[b("hash:lock"), b("v")])
                .await,
            ZapKvValue::Error(ref e) if e.starts_with("WRONGTYPE")
        ));
        assert!(matches!(
            engine
                .execute(0, "CASEXTEND", &[b("hash:lock"), b("v"), b("1000")])
                .await,
            ZapKvValue::Error(ref e) if e.starts_with("WRONGTYPE")
        ));
    }

    #[tokio::test]
    async fn ratelimit_token_bucket_allow_burst_delay_reject() {
        let backend: Arc<dyn StorageBackend> = MemStorageBackend::new();
        let engine = EmbeddedKvEngine::new(Arc::clone(&backend));

        // 1000 req/s (0.001 req/us), burst=3, ttl=60s, max_delay=500us.
        let t0 = 1_000_000i64;
        for _ in 0..3 {
            assert_eq!(
                engine
                    .execute(
                        0,
                        "RATELIMIT",
                        &[
                            b("rate:ip1"),
                            b("0.001"),
                            b("3"),
                            b("60"),
                            b(&t0.to_string()),
                            b("500"),
                        ],
                    )
                    .await,
                ZapKvValue::Array(vec![
                    ZapKvValue::String(b("true")),
                    ZapKvValue::String(b("0")),
                ])
            );
        }

        // 600us later -> +0.6 tokens -> after consuming 1, tokens = -0.4 -> 400us delay (<= 500us).
        let t1 = t0 + 600;
        assert_eq!(
            engine
                .execute(
                    0,
                    "RATELIMIT",
                    &[
                        b("rate:ip1"),
                        b("0.001"),
                        b("3"),
                        b("60"),
                        b(&t1.to_string()),
                        b("500"),
                    ],
                )
                .await,
            ZapKvValue::Array(vec![
                ZapKvValue::String(b("true")),
                ZapKvValue::String(b("400")),
            ])
        );

        // Immediate retry at t1 -> tokens would be -1.4 -> 1400us > 500us -> rejected & rolled back.
        assert_eq!(
            engine
                .execute(
                    0,
                    "RATELIMIT",
                    &[
                        b("rate:ip1"),
                        b("0.001"),
                        b("3"),
                        b("60"),
                        b(&t1.to_string()),
                        b("500"),
                    ],
                )
                .await,
            ZapKvValue::Array(vec![
                ZapKvValue::String(b("false")),
                ZapKvValue::String(b("1400")),
            ])
        );

        // 1400us after t1 -> +1.4 tokens onto rolled-back -0.4 -> 1.0 token available -> allowed with 0 delay.
        let t2 = t1 + 1400;
        assert_eq!(
            engine
                .execute(
                    0,
                    "RATELIMIT",
                    &[
                        b("rate:ip1"),
                        b("0.001"),
                        b("3"),
                        b("60"),
                        b(&t2.to_string()),
                        b("500"),
                    ],
                )
                .await,
            ZapKvValue::Array(vec![
                ZapKvValue::String(b("true")),
                ZapKvValue::String(b("0")),
            ])
        );

        // Bucket key TTL was applied.
        assert!(matches!(
            engine.execute(0, "TTL", &[b("rate:ip1")]).await,
            ZapKvValue::Int64(s) if (55..=60).contains(&s)
        ));

        // Invalid parameters fail closed.
        assert!(matches!(
            engine
                .execute(
                    0,
                    "RATELIMIT",
                    &[b("rate:bad"), b("-1"), b("3"), b("60"), b("1000"), b("500")],
                )
                .await,
            ZapKvValue::Error(_)
        ));
    }

    #[tokio::test]
    async fn publish_broadcast_channels_and_receiver_count() {
        let backend: Arc<dyn StorageBackend> = MemStorageBackend::new();
        let engine = EmbeddedKvEngine::new(Arc::clone(&backend));

        // No subscribers -> returns 0 without allocating a channel.
        assert_eq!(
            engine
                .execute(0, "PUBLISH", &[b("events:deploy"), b("v1")])
                .await,
            ZapKvValue::Int64(0)
        );

        let mut rx1 = engine.subscribe(&b("events:deploy")).unwrap();
        let mut rx2 = engine.subscribe(&b("events:deploy")).unwrap();

        assert_eq!(
            engine
                .execute(0, "PUBLISH", &[b("events:deploy"), b("v2")])
                .await,
            ZapKvValue::Int64(2)
        );
        assert_eq!(rx1.recv().await.unwrap(), b("v2"));
        assert_eq!(rx2.recv().await.unwrap(), b("v2"));

        drop(rx2);
        assert_eq!(
            engine
                .execute(0, "PUBLISH", &[b("events:deploy"), b("v3")])
                .await,
            ZapKvValue::Int64(1)
        );
        assert_eq!(rx1.recv().await.unwrap(), b("v3"));

        drop(rx1);
        assert_eq!(
            engine
                .execute(0, "PUBLISH", &[b("events:deploy"), b("v4")])
                .await,
            ZapKvValue::Int64(0)
        );
    }

    #[tokio::test]
    async fn eval_and_evalsha_builtin_fast_path_and_zap_302() {
        let backend: Arc<dyn StorageBackend> = MemStorageBackend::new();
        let engine = Arc::new(EmbeddedKvEngine::new(Arc::clone(&backend)));

        let cas_del_src = r#"if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("del", KEYS[1]) else return 0 end"#;
        let cas_ext_src = r#"if redis.call("get", KEYS[1]) == ARGV[1] then return redis.call("pexpire", KEYS[1], ARGV[2]) else return 0 end"#;
        let rl_src = "\nlocal key = KEYS[1]\n\
            local limit, burst, ttl, t, max_delay = tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3]), tonumber(ARGV[4]),\n\
                tonumber(ARGV[5])\n\
            local rl_source = redis.call('hgetall', key)\n\
            if wait_duration > max_delay then tokens = tokens + 1 end\n\
            redis.call('hset', key, 'last', t, 'tokens', tokens)\n\
            redis.call('expire', key, ttl)\n\
            return {tostring(true), tostring(wait_duration),tostring(tokens)}";

        // EVAL / EVALSHA for casDelScript.
        assert_eq!(
            engine.execute(0, "SET", &[b("ev:lock"), b("owner1")]).await,
            ok_val()
        );
        assert_eq!(
            engine
                .execute(
                    0,
                    "EVAL",
                    &[b(cas_del_src), b("1"), b("ev:lock"), b("wrong")]
                )
                .await,
            ZapKvValue::Int64(0)
        );
        assert_eq!(
            engine
                .execute(
                    0,
                    "EVALSHA",
                    &[
                        CAS_DEL_SCRIPT_SHA1.to_vec(),
                        b("1"),
                        b("ev:lock"),
                        b("owner1"),
                    ],
                )
                .await,
            ZapKvValue::Int64(1)
        );
        assert_eq!(
            engine.execute(0, "GET", &[b("ev:lock")]).await,
            ZapKvValue::Null
        );

        // EVAL / EVALSHA for casExtendScript.
        assert_eq!(
            engine
                .execute(0, "PSETEX", &[b("ev:ext"), b("200"), b("owner2")])
                .await,
            ok_val()
        );
        assert_eq!(
            engine
                .execute(
                    0,
                    "EVAL",
                    &[b(cas_ext_src), b("1"), b("ev:ext"), b("owner2"), b("20000")],
                )
                .await,
            ZapKvValue::Int64(1)
        );
        assert!(matches!(
            engine.execute(0, "PTTL", &[b("ev:ext")]).await,
            ZapKvValue::Int64(ms) if ms > 15_000
        ));
        assert_eq!(
            engine
                .execute(
                    0,
                    "EVALSHA",
                    &[
                        CAS_EXTEND_SCRIPT_SHA1.to_vec(),
                        b("1"),
                        b("ev:ext"),
                        b("wrong"),
                        b("20000"),
                    ],
                )
                .await,
            ZapKvValue::Int64(0)
        );

        // EVAL / EVALSHA for AllowTokenBucketScript.
        assert_eq!(
            engine
                .execute(
                    0,
                    "EVAL",
                    &[
                        b(rl_src),
                        b("1"),
                        b("rate:eval"),
                        b("0.001"),
                        b("1"),
                        b("60"),
                        b("2000000"),
                        b("0"),
                    ],
                )
                .await,
            ZapKvValue::Array(vec![
                ZapKvValue::String(b("true")),
                ZapKvValue::String(b("0")),
            ])
        );
        assert_eq!(
            engine
                .execute(
                    0,
                    "EVALSHA",
                    &[
                        ALLOW_TOKEN_BUCKET_SCRIPT_SHA1.to_vec(),
                        b("1"),
                        b("rate:eval"),
                        b("0.001"),
                        b("1"),
                        b("60"),
                        b("2000000"),
                        b("0"),
                    ],
                )
                .await,
            ZapKvValue::Array(vec![
                ZapKvValue::String(b("false")),
                ZapKvValue::String(b("1000")),
            ])
        );

        // Unknown scripts return the canonical native guidance error.
        assert_eq!(
            engine.execute(0, "EVAL", &[b("return 42"), b("0")]).await,
            ZapKvValue::Error(EVAL_UNSUPPORTED_ERR.into())
        );
        assert_eq!(
            engine
                .execute(
                    0,
                    "EVALSHA",
                    &[b("0000000000000000000000000000000000000000"), b("0")],
                )
                .await,
            ZapKvValue::Error(EVAL_UNSUPPORTED_ERR.into())
        );

        // End-to-end binary ZAP_MSG_KV_BIN = 302 round-trip for native atomic ops & pub/sub.
        let zap_srv = EmbeddedKvZapHandle::serve(Arc::clone(&engine), "127.0.0.1:0", None)
            .await
            .unwrap();
        let mut s = TcpStream::connect(zap_srv.listen_addr).await.unwrap();
        let mut rx = engine.subscribe(b"zap:ch").unwrap();

        let (st, val) = send_and_recv(
            &mut s,
            0,
            "SET",
            &[b"zap:lock".as_slice(), b"tok-z".as_slice()],
        )
        .await
        .unwrap();
        assert_eq!((st, val), (200, ok_val()));
        let (st, val) = send_and_recv(
            &mut s,
            0,
            "CASEXTEND",
            &[
                b"zap:lock".as_slice(),
                b"tok-z".as_slice(),
                b"9000".as_slice(),
            ],
        )
        .await
        .unwrap();
        assert_eq!((st, val), (200, ZapKvValue::Int64(1)));
        let (st, val) = send_and_recv(
            &mut s,
            0,
            "CASDEL",
            &[b"zap:lock".as_slice(), b"tok-z".as_slice()],
        )
        .await
        .unwrap();
        assert_eq!((st, val), (200, ZapKvValue::Int64(1)));
        let (st, val) = send_and_recv(
            &mut s,
            0,
            "RATELIMIT",
            &[
                b"zap:rl".as_slice(),
                b"0.001".as_slice(),
                b"2".as_slice(),
                b"60".as_slice(),
                b"5000000".as_slice(),
                b"100".as_slice(),
            ],
        )
        .await
        .unwrap();
        assert_eq!(
            (st, val),
            (
                200,
                ZapKvValue::Array(vec![
                    ZapKvValue::String(b("true")),
                    ZapKvValue::String(b("0")),
                ])
            )
        );
        let (st, val) = send_and_recv(
            &mut s,
            0,
            "PUBLISH",
            &[b"zap:ch".as_slice(), b"ping".as_slice()],
        )
        .await
        .unwrap();
        assert_eq!((st, val), (200, ZapKvValue::Int64(1)));
        assert_eq!(rx.recv().await.unwrap(), b("ping"));

        let (st, val) = send_and_recv(
            &mut s,
            0,
            "EVALSHA",
            &[
                CAS_DEL_SCRIPT_SHA1,
                b"1".as_slice(),
                b"zap:lock".as_slice(),
                b"tok-z".as_slice(),
            ],
        )
        .await
        .unwrap();
        assert_eq!((st, val), (200, ZapKvValue::Int64(0)));

        zap_srv.stop().await;
    }

    #[tokio::test]
    async fn ratelimit_rejects_nan_inf_negative_and_saturates_subnormal_overflow() {
        let backend: Arc<dyn StorageBackend> = MemStorageBackend::new();
        let engine = EmbeddedKvEngine::new(Arc::clone(&backend));

        for bad_rate in ["NaN", "inf", "-inf", "-0.001"] {
            assert!(matches!(
                engine
                    .execute(
                        0,
                        "RATELIMIT",
                        &[
                            b("rate:invalid"),
                            b(bad_rate),
                            b("3"),
                            b("60"),
                            b("1000"),
                            b("500"),
                        ],
                    )
                    .await,
                ZapKvValue::Error(_)
            ));
        }

        // Negative TTL or burst or max_delay fails closed.
        assert!(matches!(
            engine
                .execute(
                    0,
                    "RATELIMIT",
                    &[
                        b("rate:neg"),
                        b("0.001"),
                        b("3"),
                        b("-1"),
                        b("1000"),
                        b("500")
                    ],
                )
                .await,
            ZapKvValue::Error(_)
        ));

        // Subnormal positive rate overflows (-tokens)/rate to +Inf; must deny and saturate delay to i64::MAX.
        assert_eq!(
            engine
                .execute(
                    0,
                    "RATELIMIT",
                    &[
                        b("rate:subnormal"),
                        b("1e-320"),
                        b("0"),
                        b("60"),
                        b("1000"),
                        b("500"),
                    ],
                )
                .await,
            ZapKvValue::Array(vec![
                ZapKvValue::String(b("false")),
                ZapKvValue::String(i64::MAX.to_string().into_bytes()),
            ])
        );
    }

    #[tokio::test]
    async fn hello_syntax_error_does_not_authenticate_session() {
        let backend: Arc<dyn StorageBackend> = MemStorageBackend::new();
        let engine = EmbeddedKvEngine::with_password(Arc::clone(&backend), Some("s3cr3t".into()));
        let mut sess = KvSessionState::new(engine.requires_auth());

        let res = engine
            .execute_session(
                &mut sess,
                "HELLO",
                &[b("3"), b("AUTH"), b("default"), b("s3cr3t"), b("BOGUS")],
            )
            .await;
        assert!(matches!(res, ZapKvValue::Error(_)));
        assert!(!sess.authenticated);
        assert!(matches!(
            engine.execute_session(&mut sess, "PING", &[]).await,
            ZapKvValue::Error(ref e) if e.starts_with("NOAUTH")
        ));
    }

    #[test]
    fn encode_binary_enforces_max_collection_items() {
        let mut list = VecDeque::with_capacity(MAX_COLLECTION_ITEMS + 1);
        for _ in 0..=MAX_COLLECTION_ITEMS {
            list.push_back(Vec::new());
        }
        let rec = StoredRecord {
            expires_at_ms: 0,
            value: StoredValue::List(list),
        };
        assert!(rec.encode_binary().is_err());
    }
}

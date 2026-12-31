// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! LP-0400 Quasar Tree Coordination State Machine over Quasar Finalized Log.
//!
//! Terminates hierarchical coordination semantics (`create`, `set`, `delete`,
//! `get`, `exists`, `get_children`, atomic `multi` transactions, sessions,
//! sequential & ephemeral nodes, watches, and read-after-write barriers)
//! directly in the shared Quasar finalized log (`StorageBackend`).
//!
//! Every mutation is ordered and finalized through Quasar (4-voter BLS
//! `QuorumCert` when BFT mode is active) and watches fire strictly from
//! finalized log revisions.

use crate::ha::backend::{
    BackendError, BackendStatus, BatchOp, EventBatch, KeyValue, StorageBackend,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use lux_consensus::sha256;
use ring::digest::{digest as ring_digest, SHA1_FOR_LEGACY_USE_ONLY, SHA256 as RING_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use subtle::ConstantTimeEq;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc, oneshot, Notify};
use tokio::task::JoinHandle;

const ZNODE_PREFIX: &str = "/lp0400/znodes";
const SESSION_PREFIX: &str = "/lp0400/sessions";

pub const SESSION_PASSWORD_LEN: usize = 16;

// LP-0400 hierarchical node ACL permission bitmask.
pub const ACL_PERM_READ: i32 = 1;
pub const ACL_PERM_WRITE: i32 = 2;
pub const ACL_PERM_CREATE: i32 = 4;
pub const ACL_PERM_DELETE: i32 = 8;
pub const ACL_PERM_ADMIN: i32 = 16;
pub const ACL_PERM_ALL: i32 =
    ACL_PERM_READ | ACL_PERM_WRITE | ACL_PERM_CREATE | ACL_PERM_DELETE | ACL_PERM_ADMIN;

/// Persisted ACL entry stored durably with each tree node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acl {
    pub perms: i32,
    pub scheme: String,
    pub id: String,
}

impl Acl {
    pub fn new(perms: i32, scheme: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            perms,
            scheme: scheme.into(),
            id: id.into(),
        }
    }

    pub fn world_anyone_all() -> Self {
        Self::new(ACL_PERM_ALL, "world", "anyone")
    }
}

/// Verified authentication identity bound to a durable QuasarTree session.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AuthIdentity {
    pub scheme: String,
    pub id: String,
}

/// Computes the legacy SHA-1 base64 digest of `"user:password"` for wire digest auth.
#[allow(dead_code)]
pub fn compute_digest_sha1(user: &str, password: &str) -> String {
    let raw = format!("{user}:{password}");
    B64.encode(ring_digest(&SHA1_FOR_LEGACY_USE_ONLY, raw.as_bytes()).as_ref())
}

/// Computes the SHA-256 base64 digest of `"user:password"`.
#[allow(dead_code)]
pub fn compute_digest_sha256(user: &str, password: &str) -> String {
    let raw = format!("{user}:{password}");
    B64.encode(ring_digest(&RING_SHA256, raw.as_bytes()).as_ref())
}

/// Parses `HANZO_QUASAR_DIGEST_USERS` (`user:digest,user2:sha256:digest2`).
/// Rejects malformed entries fail-closed.
pub fn parse_digest_users(raw: &str) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((user, expected)) = entry.split_once(':') else {
            return Err("invalid HANZO_QUASAR_DIGEST_USERS entry: expected 'user:digest'".into());
        };
        let user = user.trim();
        let expected = expected.trim();
        if user.is_empty() || expected.is_empty() {
            return Err("invalid HANZO_QUASAR_DIGEST_USERS entry: empty user or digest".into());
        }
        validate_configured_digest(expected)?;
        out.insert(user.to_string(), expected.to_string());
    }
    Ok(out)
}

fn validate_configured_digest(expected: &str) -> Result<(), String> {
    if let Some(b64) = expected.strip_prefix("sha256:") {
        let decoded = B64
            .decode(b64)
            .map_err(|_| "invalid sha256 base64 digest in quasar_tree auth config".to_string())?;
        if decoded.len() != 32 {
            return Err("sha256 digest must decode to 32 bytes".into());
        }
        return Ok(());
    }
    if let Some(b64) = expected.strip_prefix("sha1:") {
        let decoded = B64
            .decode(b64)
            .map_err(|_| "invalid sha1 base64 digest in quasar_tree auth config".to_string())?;
        if decoded.len() != 20 {
            return Err("sha1 digest must decode to 20 bytes".into());
        }
        return Ok(());
    }
    let decoded = B64
        .decode(expected)
        .map_err(|_| "invalid base64 digest in quasar_tree auth config".to_string())?;
    if decoded.len() != 20 && decoded.len() != 32 {
        return Err("quasar_tree digest must decode to 20 bytes (sha1) or 32 bytes (sha256)".into());
    }
    Ok(())
}

/// Authentication and authorization configuration for [`QuasarTree`].
#[derive(Clone, Default)]
pub struct QuasarTreeAuthConfig {
    /// Configured `digest` users (`username -> expected base64 sha1/sha256 digest`).
    pub digest_users: HashMap<String, String>,
    /// Optional native Hanzo IAM JWT/OIDC verifier (`daemon/src/auth.rs`) for `iam`/`bearer`.
    pub iam_verifier: Option<Arc<crate::auth::Verifier>>,
    /// Strict default-deny mode for unauthenticated sessions (`HANZO_QUASAR_REQUIRE_AUTH`).
    /// Defaults to `true` whenever `digest_users` or `iam_verifier` is configured.
    pub require_auth: bool,
}

impl fmt::Debug for QuasarTreeAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuasarTreeAuthConfig")
            .field("digest_users_count", &self.digest_users.len())
            .field("iam_enabled", &self.iam_verifier.is_some())
            .field("require_auth", &self.require_auth)
            .finish()
    }
}

impl QuasarTreeAuthConfig {
    #[allow(dead_code)]
    pub fn with_digest_users(digest_users: HashMap<String, String>) -> Self {
        let require_auth = !digest_users.is_empty();
        Self {
            digest_users,
            iam_verifier: None,
            require_auth,
        }
    }

    pub fn verify_digest(
        &self,
        user: &str,
        password: &str,
    ) -> Result<Vec<AuthIdentity>, QuasarTreeError> {
        if user.is_empty() || password.is_empty() {
            return Err(QuasarTreeError::AuthFailed(
                "empty digest username or password".into(),
            ));
        }
        let Some(expected) = self.digest_users.get(user) else {
            return Err(QuasarTreeError::AuthFailed("unknown digest user".into()));
        };
        let raw = format!("{user}:{password}");
        if let Some(b64) = expected.strip_prefix("sha256:") {
            let expected_bytes = B64
                .decode(b64)
                .map_err(|_| QuasarTreeError::AuthFailed("malformed configured sha256 digest".into()))?;
            if expected_bytes.len() != 32 {
                return Err(QuasarTreeError::AuthFailed(
                    "malformed configured sha256 digest length".into(),
                ));
            }
            let actual = ring_digest(&RING_SHA256, raw.as_bytes());
            if !bool::from(expected_bytes.as_slice().ct_eq(actual.as_ref())) {
                return Err(QuasarTreeError::AuthFailed("digest credential mismatch".into()));
            }
            return Ok(vec![
                AuthIdentity {
                    scheme: "digest".to_string(),
                    id: format!("{user}:{b64}"),
                },
                AuthIdentity {
                    scheme: "digest".to_string(),
                    id: format!("{user}:{expected}"),
                },
            ]);
        }
        if let Some(b64) = expected.strip_prefix("sha1:") {
            let expected_bytes = B64
                .decode(b64)
                .map_err(|_| QuasarTreeError::AuthFailed("malformed configured sha1 digest".into()))?;
            if expected_bytes.len() != 20 {
                return Err(QuasarTreeError::AuthFailed(
                    "malformed configured sha1 digest length".into(),
                ));
            }
            let actual = ring_digest(&SHA1_FOR_LEGACY_USE_ONLY, raw.as_bytes());
            if !bool::from(expected_bytes.as_slice().ct_eq(actual.as_ref())) {
                return Err(QuasarTreeError::AuthFailed("digest credential mismatch".into()));
            }
            return Ok(vec![
                AuthIdentity {
                    scheme: "digest".to_string(),
                    id: format!("{user}:{b64}"),
                },
                AuthIdentity {
                    scheme: "digest".to_string(),
                    id: format!("{user}:{expected}"),
                },
            ]);
        }
        let expected_bytes = B64
            .decode(expected)
            .map_err(|_| QuasarTreeError::AuthFailed("malformed configured digest".into()))?;
        match expected_bytes.len() {
            20 => {
                let actual = ring_digest(&SHA1_FOR_LEGACY_USE_ONLY, raw.as_bytes());
                if !bool::from(expected_bytes.as_slice().ct_eq(actual.as_ref())) {
                    return Err(QuasarTreeError::AuthFailed("digest credential mismatch".into()));
                }
            }
            32 => {
                let actual = ring_digest(&RING_SHA256, raw.as_bytes());
                if !bool::from(expected_bytes.as_slice().ct_eq(actual.as_ref())) {
                    return Err(QuasarTreeError::AuthFailed("digest credential mismatch".into()));
                }
            }
            _ => {
                return Err(QuasarTreeError::AuthFailed(
                    "unsupported configured digest length".into(),
                ));
            }
        }
        Ok(vec![AuthIdentity {
            scheme: "digest".to_string(),
            id: format!("{user}:{expected}"),
        }])
    }
}

/// Validates wire/API ACL lists and resolves `auth` pseudo-scheme entries.
pub fn validate_and_resolve_acls(
    acls: &[Acl],
    session_identities: &[AuthIdentity],
) -> Result<Vec<Acl>, QuasarTreeError> {
    if acls.is_empty() {
        return Err(QuasarTreeError::InvalidAcl("ACL list must not be empty".into()));
    }
    let mut resolved = Vec::with_capacity(acls.len());
    for acl in acls {
        if acl.perms <= 0 || (acl.perms & !ACL_PERM_ALL) != 0 {
            return Err(QuasarTreeError::InvalidAcl(format!(
                "invalid ACL permission mask: {}",
                acl.perms
            )));
        }
        let scheme = acl.scheme.trim();
        let id = acl.id.trim();
        if scheme.is_empty() {
            return Err(QuasarTreeError::InvalidAcl(
                "ACL scheme must not be empty".into(),
            ));
        }
        match scheme {
            "world" => {
                if id != "anyone" {
                    return Err(QuasarTreeError::InvalidAcl(format!(
                        "world ACL scheme requires id 'anyone', got {id:?}"
                    )));
                }
                resolved.push(Acl::new(acl.perms, "world", "anyone"));
            }
            "auth" => {
                if session_identities.is_empty() {
                    return Err(QuasarTreeError::InvalidAcl(
                        "auth ACL scheme requires an authenticated session".into(),
                    ));
                }
                for ident in session_identities {
                    resolved.push(Acl::new(acl.perms, &ident.scheme, &ident.id));
                }
            }
            "digest" => {
                let Some((u, d)) = id.split_once(':') else {
                    return Err(QuasarTreeError::InvalidAcl(
                        "digest ACL id must be 'user:digest'".into(),
                    ));
                };
                if u.is_empty() || d.is_empty() {
                    return Err(QuasarTreeError::InvalidAcl(
                        "digest ACL id must have non-empty user and digest".into(),
                    ));
                }
                resolved.push(Acl::new(acl.perms, "digest", id));
            }
            "iam" | "bearer" => {
                if id.is_empty() {
                    return Err(QuasarTreeError::InvalidAcl(
                        "iam ACL id must not be empty".into(),
                    ));
                }
                resolved.push(Acl::new(acl.perms, "iam", id));
            }
            _ => {
                return Err(QuasarTreeError::InvalidAcl(format!(
                    "unsupported ACL scheme: {scheme:?}"
                )));
            }
        }
    }
    if resolved.is_empty() {
        return Err(QuasarTreeError::InvalidAcl(
            "resolved ACL list must not be empty".into(),
        ));
    }
    Ok(resolved)
}

fn generate_session_password() -> Result<[u8; SESSION_PASSWORD_LEN], QuasarTreeError> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; SESSION_PASSWORD_LEN];
    for _ in 0..4 {
        rng.fill(&mut buf).map_err(|_| {
            QuasarTreeError::Backend(BackendError::Internal(
                "CSPRNG failure generating session password".into(),
            ))
        })?;
        if buf.iter().any(|&b| b != 0) {
            return Ok(buf);
        }
    }
    Err(QuasarTreeError::Backend(BackendError::Internal(
        "CSPRNG produced degenerate zero session password".into(),
    )))
}

/// What the keys of a znode's children begin with.
fn children_prefix(path: &str) -> String {
    let mut prefix = znode_key(path);
    if !prefix.ends_with('/') {
        prefix.push('/');
    }
    prefix
}

fn znode_key(path: &str) -> String {
    if path == "/" {
        format!("{ZNODE_PREFIX}/")
    } else {
        format!("{ZNODE_PREFIX}{path}")
    }
}

fn session_key(session_id: i64) -> String {
    format!("{SESSION_PREFIX}/{session_id:020}")
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn validate_znode_path(path: &str) -> Result<String, QuasarTreeError> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(QuasarTreeError::BadArguments(format!(
            "znode path must start with '/': {path:?}"
        )));
    }
    if path == "/" {
        return Ok("/".to_string());
    }
    if path.ends_with('/') {
        return Err(QuasarTreeError::BadArguments(format!(
            "znode path must not have trailing '/': {path:?}"
        )));
    }
    for seg in path[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(QuasarTreeError::BadArguments(format!(
                "invalid znode path segment {seg:?} in {path:?}"
            )));
        }
    }
    Ok(path.to_string())
}

fn parent_and_name(path: &str) -> Result<(String, String), QuasarTreeError> {
    let norm = validate_znode_path(path)?;
    if norm == "/" {
        return Err(QuasarTreeError::BadArguments("root '/' has no parent".into()));
    }
    let idx = norm.rfind('/').unwrap();
    let parent = if idx == 0 {
        "/".to_string()
    } else {
        norm[..idx].to_string()
    };
    let name = norm[idx + 1..].to_string();
    Ok((parent, name))
}

fn parent_and_name_for_create(path: &str, sequential: bool) -> Result<(String, String), QuasarTreeError> {
    if sequential {
        if path == "/" {
            return Ok(("/".to_string(), String::new()));
        }
        if let Some(stripped) = path.strip_suffix('/') {
            let parent = validate_znode_path(stripped)?;
            return Ok((parent, String::new()));
        }
    }
    parent_and_name(path)
}

fn format_sequential_path(parent: &str, base_name: &str, seq: u64) -> String {
    if parent == "/" {
        format!("/{base_name}{seq:010}")
    } else {
        format!("{parent}/{base_name}{seq:010}")
    }
}

fn prefix_range_end(prefix: &str) -> String {
    let mut end = prefix.to_string();
    while let Some(ch) = end.pop() {
        let mut next = ch as u32 + 1;
        // Skip UTF-16 surrogate code point range if ever reached.
        if (0xD800..=0xDFFF).contains(&next) {
            next = 0xE000;
        }
        if let Some(next_ch) = char::from_u32(next) {
            end.push(next_ch);
            return end;
        }
    }
    String::new()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CreateMode {
    Persistent,
    Ephemeral,
    PersistentSequential,
    EphemeralSequential,
}

impl CreateMode {
    pub fn is_ephemeral(self) -> bool {
        matches!(self, Self::Ephemeral | Self::EphemeralSequential)
    }

    pub fn is_sequential(self) -> bool {
        matches!(self, Self::PersistentSequential | Self::EphemeralSequential)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuasarTreeStat {
    pub czxid: i64,
    pub mzxid: i64,
    #[serde(default)]
    pub ctime: i64,
    #[serde(default)]
    pub mtime: i64,
    pub pzxid: i64,
    pub version: i32,
    pub cversion: i32,
    pub aversion: i32,
    pub ephemeral_owner: i64,
    pub data_length: i32,
    pub num_children: i32,
}

fn stat_matches(actual: &QuasarTreeStat, want: &QuasarTreeStat) -> bool {
    (want.czxid == -1 || want.czxid == actual.czxid)
        && (want.mzxid == -1 || want.mzxid == actual.mzxid)
        && (want.ctime == -1 || want.ctime == actual.ctime)
        && (want.mtime == -1 || want.mtime == actual.mtime)
        && (want.version == -1 || want.version == actual.version)
        && (want.cversion == -1 || want.cversion == actual.cversion)
        && (want.aversion == -1 || want.aversion == actual.aversion)
        && (want.ephemeral_owner == -1 || want.ephemeral_owner == actual.ephemeral_owner)
        && (want.data_length == -1 || want.data_length == actual.data_length)
        && (want.num_children == -1 || want.num_children == actual.num_children)
        && (want.pzxid == -1 || want.pzxid == actual.pzxid)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredZNode {
    data: Vec<u8>,
    stat: QuasarTreeStat,
    #[serde(default)]
    next_seq: u64,
    #[serde(default)]
    acls: Vec<Acl>,
}

impl StoredZNode {
    fn encode(&self) -> Result<Vec<u8>, QuasarTreeError> {
        serde_json::to_vec(self)
            .map_err(|e| QuasarTreeError::Backend(BackendError::Internal(format!("encode znode: {e}"))))
    }

    fn decode(bytes: &[u8]) -> Result<Self, QuasarTreeError> {
        serde_json::from_slice(bytes)
            .map_err(|e| QuasarTreeError::Backend(BackendError::Internal(format!("decode znode: {e}"))))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSession {
    session_id: i64,
    /// SHA-256 hash of the CSPRNG 16-byte session password (never store raw password on disk).
    #[serde(default)]
    password_hash: Vec<u8>,
    ttl_ms: u64,
    expires_at_ms: u64,
    /// Verified identities bound to this session via `OP_AUTH`.
    #[serde(default)]
    auth_ids: Vec<AuthIdentity>,
}

impl StoredSession {
    fn encode(&self) -> Result<Vec<u8>, QuasarTreeError> {
        serde_json::to_vec(self).map_err(|e| {
            QuasarTreeError::Backend(BackendError::Internal(format!("encode session: {e}")))
        })
    }

    fn decode(bytes: &[u8]) -> Result<Self, QuasarTreeError> {
        serde_json::from_slice(bytes).map_err(|e| {
            QuasarTreeError::Backend(BackendError::Internal(format!("decode session: {e}")))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuasarTreeError {
    NoNode(String),
    NoAuth(String),
    NodeExists(String),
    NotEmpty(String),
    BadVersion {
        path: String,
        expected: i32,
        actual: i32,
    },
    NoChildrenForEphemerals(String),
    SessionExpired(i64),
    InvalidAcl(String),
    AuthFailed(String),
    BadArguments(String),
    Backend(BackendError),
}

impl fmt::Display for QuasarTreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoNode(p) => write!(f, "quasar_tree: no node at {p}"),
            Self::NoAuth(m) => write!(f, "quasar_tree: not authenticated/authorized: {m}"),
            Self::NodeExists(p) => write!(f, "quasar_tree: node already exists at {p}"),
            Self::NotEmpty(p) => write!(f, "quasar_tree: node not empty at {p}"),
            Self::BadVersion {
                path,
                expected,
                actual,
            } => write!(
                f,
                "quasar_tree: bad version at {path}: expected {expected}, actual {actual}"
            ),
            Self::NoChildrenForEphemerals(p) => {
                write!(f, "quasar_tree: ephemeral parent {p} cannot have children")
            }
            Self::SessionExpired(id) => write!(f, "quasar_tree: session {id} expired or missing"),
            Self::InvalidAcl(m) => write!(f, "quasar_tree: invalid ACL: {m}"),
            Self::AuthFailed(m) => write!(f, "quasar_tree: authentication failed: {m}"),
            Self::BadArguments(m) => write!(f, "quasar_tree: bad arguments: {m}"),
            Self::Backend(e) => write!(f, "quasar_tree backend: {e}"),
        }
    }
}

impl std::error::Error for QuasarTreeError {}

impl From<BackendError> for QuasarTreeError {
    fn from(e: BackendError) -> Self {
        Self::Backend(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchKind {
    Data,
    Children,
    Exists,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchEventType {
    NodeCreated,
    NodeDeleted,
    NodeDataChanged,
    NodeChildrenChanged,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuasarTreeWatchEvent {
    pub event_type: WatchEventType,
    pub path: String,
    pub zxid: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuasarTreeOp {
    Create {
        path: String,
        data: Vec<u8>,
        mode: CreateMode,
        acls: Vec<Acl>,
    },
    CreateIfNotExists {
        path: String,
        data: Vec<u8>,
        mode: CreateMode,
        acls: Vec<Acl>,
    },
    Set {
        path: String,
        data: Vec<u8>,
        version: i32,
    },
    SetAcl {
        path: String,
        acls: Vec<Acl>,
        version: i32,
    },
    Delete {
        path: String,
        version: i32,
    },
    TryDelete {
        path: String,
        version: i32,
    },
    RemoveRecursive {
        path: String,
        limit: u32,
    },
    CheckVersion {
        path: String,
        version: i32,
    },
    CheckNotExists {
        path: String,
    },
    CheckStat {
        path: String,
        stat: QuasarTreeStat,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuasarTreeOpResult {
    Create { path: String, stat: QuasarTreeStat },
    Set { stat: QuasarTreeStat },
    Delete,
    Check,
}

#[derive(Debug, Clone)]
pub struct SessionHandle {
    pub session_id: i64,
    pub password: [u8; SESSION_PASSWORD_LEN],
    pub ttl: Duration,
    pub created_zxid: i64,
}

/// LP-0400 §5 MergeTree part manifest commitment pinned by cryptographic SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestPartCommitment {
    pub part_name: String,
    pub object_key: String,
    pub sha256_hex: String,
    pub row_count: u64,
}

impl ManifestPartCommitment {
    pub fn new(part_name: &str, object_key: &str, object_bytes: &[u8], row_count: u64) -> Self {
        Self {
            part_name: part_name.to_string(),
            object_key: object_key.to_string(),
            sha256_hex: hex::encode(sha256(object_bytes)),
            row_count,
        }
    }

    pub fn verify_object_bytes(&self, object_bytes: &[u8]) -> bool {
        hex::encode(sha256(object_bytes)) == self.sha256_hex
    }
}

enum WatchSink {
    Oneshot(oneshot::Sender<QuasarTreeWatchEvent>),
    Session {
        session_id: i64,
        tx: mpsc::UnboundedSender<QuasarTreeWatchEvent>,
    },
}

struct WatchEntry {
    kind: WatchKind,
    sink: WatchSink,
}

struct WatchRegistry {
    by_path: HashMap<String, Vec<WatchEntry>>,
}

impl WatchRegistry {
    fn new() -> Self {
        Self {
            by_path: HashMap::new(),
        }
    }

    fn register(&mut self, path: &str, kind: WatchKind) -> oneshot::Receiver<QuasarTreeWatchEvent> {
        let (tx, rx) = oneshot::channel();
        self.by_path
            .entry(path.to_string())
            .or_default()
            .push(WatchEntry {
                kind,
                sink: WatchSink::Oneshot(tx),
            });
        rx
    }

    fn register_session(
        &mut self,
        session_id: i64,
        path: &str,
        kind: WatchKind,
        tx: mpsc::UnboundedSender<QuasarTreeWatchEvent>,
    ) {
        let entries = self.by_path.entry(path.to_string()).or_default();
        // Deduplicate per (session_id, path, kind).
        for e in entries.iter_mut() {
            if e.kind == kind {
                if let WatchSink::Session {
                    session_id: sid,
                    tx: existing_tx,
                } = &mut e.sink
                {
                    if *sid == session_id {
                        *existing_tx = tx;
                        return;
                    }
                }
            }
        }
        entries.push(WatchEntry {
            kind,
            sink: WatchSink::Session { session_id, tx },
        });
    }

    fn has_session_watch(&self, session_id: i64, path: &str, kind: Option<WatchKind>) -> bool {
        let Some(entries) = self.by_path.get(path) else {
            return false;
        };
        entries.iter().any(|e| {
            let kind_ok = kind.is_none_or(|k| e.kind == k);
            kind_ok
                && matches!(
                    &e.sink,
                    WatchSink::Session { session_id: sid, tx } if *sid == session_id && !tx.is_closed()
                )
        })
    }

    fn remove_session_watch(
        &mut self,
        session_id: i64,
        path: &str,
        kind: Option<WatchKind>,
    ) -> bool {
        let Some(entries) = self.by_path.get_mut(path) else {
            return false;
        };
        let before = entries.len();
        entries.retain(|e| {
            let kind_matches = kind.is_none_or(|k| e.kind == k);
            let sid_matches =
                matches!(&e.sink, WatchSink::Session { session_id: sid, .. } if *sid == session_id);
            !(kind_matches && sid_matches)
        });
        let removed = entries.len() != before;
        if entries.is_empty() {
            self.by_path.remove(path);
        }
        removed
    }

    fn unregister_session(&mut self, session_id: i64) {
        self.by_path.retain(|_, entries| {
            entries.retain(|e| {
                !matches!(&e.sink, WatchSink::Session { session_id: sid, .. } if *sid == session_id)
            });
            !entries.is_empty()
        });
    }

    fn total_watches(&self) -> usize {
        self.by_path.values().map(Vec::len).sum()
    }

    fn fire(&mut self, path: &str, event_type: WatchEventType, zxid: i64) {
        let Some(entries) = self.by_path.get_mut(path) else {
            return;
        };
        let mut remaining = Vec::new();
        for entry in entries.drain(..) {
            let matches = match entry.kind {
                WatchKind::Exists => matches!(
                    event_type,
                    WatchEventType::NodeCreated
                        | WatchEventType::NodeDeleted
                        | WatchEventType::NodeDataChanged
                ),
                WatchKind::Data => matches!(
                    event_type,
                    WatchEventType::NodeDeleted | WatchEventType::NodeDataChanged
                ),
                WatchKind::Children => matches!(
                    event_type,
                    WatchEventType::NodeDeleted | WatchEventType::NodeChildrenChanged
                ),
            };
            if matches {
                let ev = QuasarTreeWatchEvent {
                    event_type,
                    path: path.to_string(),
                    zxid,
                };
                match entry.sink {
                    WatchSink::Oneshot(tx) => {
                        let _ = tx.send(ev);
                    }
                    WatchSink::Session { tx, .. } => {
                        let _ = tx.send(ev);
                    }
                }
            } else {
                // Drop stale closed sinks proactively.
                let alive = match &entry.sink {
                    WatchSink::Oneshot(tx) => !tx.is_closed(),
                    WatchSink::Session { tx, .. } => !tx.is_closed(),
                };
                if alive {
                    remaining.push(entry);
                }
            }
        }
        if !remaining.is_empty() {
            self.by_path.insert(path.to_string(), remaining);
        } else {
            self.by_path.remove(path);
        }
    }
}

/// LP-0400 hierarchical coordination tree backed directly by Quasar's finalized log.
pub struct QuasarTree {
    backend: Arc<dyn StorageBackend>,
    auth_config: QuasarTreeAuthConfig,
    watches: Arc<Mutex<WatchRegistry>>,
    finalized_events_tx: broadcast::Sender<QuasarTreeWatchEvent>,
    last_committed_zxid: Arc<AtomicI64>,
    barrier_notify: Arc<Notify>,
    watch_task: Mutex<Option<JoinHandle<()>>>,
    /// Tracks `(parent, base_name)` sequential prefixes whose persisted `next_seq`
    /// has been verified >= max existing direct child since process startup.
    /// Prevents a lagging non-zero `next_seq` (whose old sequential children were
    /// already GC'd, so `!collided && seq > 0`) from allocating invisible entries
    /// behind existing higher-numbered children (e.g. ClickHouse `/log` or
    /// `/block_numbers/<partition>`).
    verified_seq_parents: Mutex<HashSet<String>>,
    /// What the last pass of the session reaper saw.
    reaped: tokio::sync::Mutex<Reaped>,
    /// Wakes the idle session reaper immediately when a new session is created.
    session_notify: Arc<Notify>,
    /// How often the ephemeral znodes were read.
    #[cfg(test)]
    pub(crate) sweeps: std::sync::atomic::AtomicU64,
}

/// How long an ephemeral znode may outlive a session whose end no pass of the reaper saw.
const ORPHAN_SWEEP: Duration = Duration::from_secs(60);

/// How long the reaper waits after a pass that could not remove a session.
const REAP_RETRY: Duration = Duration::from_secs(1);

#[derive(Default)]
struct Reaped {
    active: HashSet<i64>,
    swept: Option<std::time::Instant>,
    /// Whether that sweep left a session behind.
    failed: bool,
}

struct Ephemeral {
    path: String,
    revision: i64,
}

impl QuasarTree {
    /// Opens an LP-0400 QuasarTree over `backend` with default (permissive local) auth config.
    pub async fn start(backend: Arc<dyn StorageBackend>) -> Result<Arc<Self>, QuasarTreeError> {
        Self::start_with_auth(backend, QuasarTreeAuthConfig::default()).await
    }

    /// Opens an LP-0400 QuasarTree over `backend` with explicit authentication & ACL policy.
    pub async fn start_with_auth(
        backend: Arc<dyn StorageBackend>,
        auth_config: QuasarTreeAuthConfig,
    ) -> Result<Arc<Self>, QuasarTreeError> {
        const BOOT_READ_TIMEOUT: Duration = Duration::from_secs(2);
        let cur_rev = match tokio::time::timeout(BOOT_READ_TIMEOUT, backend.current_revision()).await
        {
            Ok(Ok(rev)) => rev,
            Ok(Err(e)) => {
                let local_rev = backend.status().current_revision;
                eprintln!(
                    "hanzod ha quasar_tree: initial linearizable revision read deferred on follower boot (using local rev={local_rev}): {e}"
                );
                local_rev
            }
            Err(_) => {
                let local_rev = backend.status().current_revision;
                eprintln!(
                    "hanzod ha quasar_tree: initial linearizable revision read timed out after 2s (using local rev={local_rev}); continuing boot so :9182 binds promptly"
                );
                local_rev
            }
        };
        let watches = Arc::new(Mutex::new(WatchRegistry::new()));
        let (finalized_events_tx, _) = broadcast::channel(4096);
        let last_committed_zxid = Arc::new(AtomicI64::new(cur_rev));
        let barrier_notify = Arc::new(Notify::new());

        let adapter = Arc::new(Self {
            backend: Arc::clone(&backend),
            auth_config,
            watches: Arc::clone(&watches),
            finalized_events_tx: finalized_events_tx.clone(),
            last_committed_zxid: Arc::clone(&last_committed_zxid),
            barrier_notify: Arc::clone(&barrier_notify),
            watch_task: Mutex::new(None),
            verified_seq_parents: Mutex::new(HashSet::new()),
            reaped: tokio::sync::Mutex::default(),
            session_notify: Arc::new(Notify::new()),
            #[cfg(test)]
            sweeps: Default::default(),
        });

        let mut root_err = None;
        for attempt in 0..2 {
            match tokio::time::timeout(BOOT_READ_TIMEOUT, adapter.ensure_root_initialized()).await {
                Ok(Ok(())) => {
                    root_err = None;
                    break;
                }
                Ok(Err(e)) => {
                    root_err = Some(e.to_string());
                }
                Err(_) => {
                    root_err = Some("timed out after 2s".to_string());
                }
            }
            if attempt == 0 {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
        if let Some(e) = root_err {
            eprintln!(
                "hanzod ha quasar_tree: deferring root znode init after transient boot error (keeping :9182 live): {e}"
            );
            let adapter_bg = Arc::clone(&adapter);
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    if adapter_bg.ensure_root_initialized().await.is_ok() {
                        break;
                    }
                }
            });
        }

        let start_from = cur_rev.saturating_add(1);
        let mut wr = adapter.backend.watch(start_from).await;
        if let Some(err) = wr.error {
            return Err(QuasarTreeError::Backend(err));
        }

        let w_reg = Arc::clone(&watches);
        let zxid_ref = Arc::clone(&last_committed_zxid);
        let b_notify = Arc::clone(&barrier_notify);
        let ev_tx = finalized_events_tx;
        let task = tokio::spawn(async move {
            while let Some(batch) = wr.events.recv().await {
                Self::dispatch_finalized_batch(&w_reg, &ev_tx, &zxid_ref, &b_notify, batch);
            }
        });
        *adapter.watch_task.lock().unwrap() = Some(task);
        Ok(adapter)
    }

    pub fn subscribe_finalized_events(&self) -> broadcast::Receiver<QuasarTreeWatchEvent> {
        self.finalized_events_tx.subscribe()
    }

    pub fn session_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.session_notify)
    }

    /// True while active sessions exist, a prior reap failed, or no initial sweep has run yet.
    pub async fn has_tracked_sessions(&self) -> bool {
        let last = self.reaped.lock().await;
        !last.active.is_empty() || last.failed || last.swept.is_none()
    }

    /// Seeds `/keeper`, `/keeper/api_version`, and `/keeper/feature_flags` (`[0xFF, 0xE0]`)
    /// idempotently for Hanzo Datastore `QuasarClient` wire feature negotiation.
    pub async fn ensure_system_nodes(&self) -> Result<(), QuasarTreeError> {
        let system_nodes: [(&str, &[u8]); 3] = [
            ("/keeper", &[]),
            ("/keeper/api_version", b"1"),
            ("/keeper/feature_flags", &[0xFF, 0xE0]),
        ];
        for (path, data) in system_nodes {
            match self
                .create_with_acl(
                    path,
                    data.to_vec(),
                    CreateMode::Persistent,
                    vec![Acl::world_anyone_all()],
                    None,
                )
                .await
            {
                Ok(_) | Err(QuasarTreeError::NodeExists(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn auth_config(&self) -> &QuasarTreeAuthConfig {
        &self.auth_config
    }

    pub fn stop(&self) {
        if let Some(h) = self.watch_task.lock().unwrap().take() {
            h.abort();
        }
    }

    pub fn last_committed_index(&self) -> i64 {
        self.last_committed_zxid.load(Ordering::Acquire)
    }

    pub fn backend_status(&self) -> BackendStatus {
        self.backend.status()
    }

    pub fn backend(&self) -> &Arc<dyn StorageBackend> {
        &self.backend
    }

    pub fn watch_count(&self) -> usize {
        self.watches.lock().unwrap().total_watches()
    }

    pub fn register_session_watch(
        &self,
        session_id: i64,
        path: &str,
        kind: WatchKind,
        tx: mpsc::UnboundedSender<QuasarTreeWatchEvent>,
    ) {
        if let Ok(norm) = validate_znode_path(path) {
            self.watches
                .lock()
                .unwrap()
                .register_session(session_id, &norm, kind, tx);
        }
    }

    pub fn has_session_watch(&self, session_id: i64, path: &str, kind: Option<WatchKind>) -> bool {
        validate_znode_path(path).is_ok_and(|norm| {
            self.watches
                .lock()
                .unwrap()
                .has_session_watch(session_id, &norm, kind)
        })
    }

    pub fn remove_session_watch(
        &self,
        session_id: i64,
        path: &str,
        kind: Option<WatchKind>,
    ) -> bool {
        validate_znode_path(path).is_ok_and(|norm| {
            self.watches
                .lock()
                .unwrap()
                .remove_session_watch(session_id, &norm, kind)
        })
    }

    pub fn unregister_session_watches(&self, session_id: i64) {
        self.watches.lock().unwrap().unregister_session(session_id);
    }

    pub async fn is_session_alive(&self, session_id: i64) -> Result<bool, QuasarTreeError> {
        Ok(match self.load_session(session_id).await? {
            Some((sess, _)) => sess.expires_at_ms > now_millis(),
            None => false,
        })
    }

    #[cfg(test)]
    pub(crate) async fn session_expires_at_ms(
        &self,
        session_id: i64,
    ) -> Result<Option<u64>, QuasarTreeError> {
        Ok(self.load_session(session_id).await?.map(|(s, _)| s.expires_at_ms))
    }

    pub async fn znode_stats_summary(&self) -> Result<(usize, usize), QuasarTreeError> {
        let (_, znode_kvs) = self
            .backend
            .list(
                &format!("{ZNODE_PREFIX}/"),
                &format!("{ZNODE_PREFIX}0"),
                0,
                0,
                false,
            )
            .await?;
        let mut total = 0usize;
        let mut ephemerals = 0usize;
        for kv in znode_kvs {
            if kv.key.starts_with(ZNODE_PREFIX) {
                total += 1;
                if let Ok(zn) = StoredZNode::decode(&kv.value) {
                    if zn.stat.ephemeral_owner != 0 {
                        ephemerals += 1;
                    }
                }
            }
        }
        Ok((total, ephemerals))
    }

    /// LP-0400 §3 / §Security 9 read-after-write barrier: waits until Quasar
    /// linearizable read confirms cluster finality and local committed zxid >= `min_zxid`.
    pub async fn read_barrier(&self, min_zxid: Option<i64>) -> Result<i64, QuasarTreeError> {
        let rev = self.backend.current_revision().await?;
        let mut cur = self.last_committed_zxid.fetch_max(rev, Ordering::AcqRel).max(rev);
        if let Some(target) = min_zxid {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while cur < target {
                let latest = self.backend.current_revision().await?;
                cur = self
                    .last_committed_zxid
                    .fetch_max(latest, Ordering::AcqRel)
                    .max(latest);
                if cur >= target {
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(QuasarTreeError::Backend(BackendError::Internal(format!(
                        "quasar_tree read barrier timed out waiting for zxid {target} (at {cur})"
                    ))));
                }
                let _ = tokio::time::timeout(
                    Duration::from_millis(50),
                    self.barrier_notify.notified(),
                )
                .await;
            }
        }
        Ok(cur)
    }

    fn dispatch_finalized_batch(
        watches: &Arc<Mutex<WatchRegistry>>,
        finalized_events_tx: &broadcast::Sender<QuasarTreeWatchEvent>,
        zxid_atomic: &Arc<AtomicI64>,
        barrier_notify: &Arc<Notify>,
        batch: EventBatch,
    ) {
        let mut reg = watches.lock().unwrap();
        let mut max_zxid = batch.current_rev;
        let mut child_notified_parents = Vec::<String>::new();
        for ev in &batch.events {
            let Some(path) = ev.kv.key.strip_prefix(ZNODE_PREFIX) else {
                continue;
            };
            let zpath = if path.is_empty() { "/" } else { path };
            let zxid = ev.kv.mod_revision;
            if zxid > max_zxid {
                max_zxid = zxid;
            }
            if ev.create {
                reg.fire(zpath, WatchEventType::NodeCreated, zxid);
                let _ = finalized_events_tx.send(QuasarTreeWatchEvent {
                    event_type: WatchEventType::NodeCreated,
                    path: zpath.to_string(),
                    zxid,
                });
                if let Ok((parent, _)) = parent_and_name(zpath) {
                    if !child_notified_parents.contains(&parent) {
                        child_notified_parents.push(parent);
                    }
                }
            } else if ev.delete {
                reg.fire(zpath, WatchEventType::NodeDeleted, zxid);
                let _ = finalized_events_tx.send(QuasarTreeWatchEvent {
                    event_type: WatchEventType::NodeDeleted,
                    path: zpath.to_string(),
                    zxid,
                });
                if let Ok((parent, _)) = parent_and_name(zpath) {
                    if !child_notified_parents.contains(&parent) {
                        child_notified_parents.push(parent);
                    }
                }
            } else {
                // Only fire NodeDataChanged when the znode's data version actually changed;
                // parent metadata updates (cversion/num_children from child create/delete)
                // must NOT spuriously trigger Data watches.
                let data_changed = match &ev.prev_kv {
                    Some(prev) => match (
                        StoredZNode::decode(&prev.value),
                        StoredZNode::decode(&ev.kv.value),
                    ) {
                        (Ok(old_n), Ok(new_n)) => old_n.stat.version != new_n.stat.version,
                        _ => true,
                    },
                    None => true,
                };
                if data_changed {
                    reg.fire(zpath, WatchEventType::NodeDataChanged, zxid);
                    let _ = finalized_events_tx.send(QuasarTreeWatchEvent {
                        event_type: WatchEventType::NodeDataChanged,
                        path: zpath.to_string(),
                        zxid,
                    });
                }
            }
        }
        for parent in child_notified_parents {
            reg.fire(&parent, WatchEventType::NodeChildrenChanged, max_zxid);
        }
        drop(reg);

        zxid_atomic.fetch_max(max_zxid, Ordering::AcqRel);
        barrier_notify.notify_waiters();
    }

    async fn ensure_root_initialized(&self) -> Result<(), QuasarTreeError> {
        let (_, existing) = self.backend.get(&znode_key("/"), 0, false).await?;
        if existing.is_some() {
            return Ok(());
        }
        let root = StoredZNode {
            data: Vec::new(),
            stat: QuasarTreeStat {
                czxid: 1,
                mzxid: 1,
                pzxid: 1,
                ..Default::default()
            },
            next_seq: 0,
            acls: vec![Acl::world_anyone_all()],
        };
        match self
            .backend
            .create(&znode_key("/"), root.encode()?, 0)
            .await
        {
            Ok(rev) => {
                self.last_committed_zxid.fetch_max(rev, Ordering::AcqRel);
                Ok(())
            }
            Err(BackendError::KeyExists) => Ok(()),
            Err(e) => Err(QuasarTreeError::Backend(e)),
        }
    }

    async fn load_znode_with_rev(
        &self,
        path: &str,
    ) -> Result<(i64, Option<(StoredZNode, KeyValue)>), QuasarTreeError> {
        let (rev, kv_opt) = self.backend.get(&znode_key(path), 0, false).await?;
        let zxid = self
            .last_committed_zxid
            .fetch_max(rev, Ordering::AcqRel)
            .max(rev);
        let Some(kv) = kv_opt else {
            return Ok((zxid, None));
        };
        let mut node = StoredZNode::decode(&kv.value)?;
        node.stat.czxid = kv.create_revision;
        node.stat.mzxid = if node.stat.version == 0 {
            kv.create_revision
        } else {
            kv.mod_revision
        };
        node.stat.pzxid = if node.stat.cversion == 0 {
            kv.create_revision
        } else {
            kv.mod_revision
        };
        Ok((zxid, Some((node, kv))))
    }

    async fn load_znode(&self, path: &str) -> Result<Option<(StoredZNode, KeyValue)>, QuasarTreeError> {
        Ok(self.load_znode_with_rev(path).await?.1)
    }

    async fn load_session(&self, session_id: i64) -> Result<Option<(StoredSession, KeyValue)>, QuasarTreeError> {
        let (_, kv_opt) = self.backend.get(&session_key(session_id), 0, false).await?;
        let Some(kv) = kv_opt else {
            return Ok(None);
        };
        let sess = StoredSession::decode(&kv.value)?;
        Ok(Some((sess, kv)))
    }

    // ── Session Management & Authentication ──────────────────────────────────

    pub async fn create_session(&self, ttl: Duration) -> Result<SessionHandle, QuasarTreeError> {
        let ttl_ms = ttl.as_millis().max(1000) as u64;
        let lease_secs = ttl.as_secs().max(1) as i64;
        let password = generate_session_password()?;
        let password_hash = sha256(&password).to_vec();
        let rev = self.backend.current_revision().await?;
        // Deterministic candidate id derived from log revision; loop on collision.
        let mut candidate = rev.saturating_add(1).max(1);
        loop {
            let sess = StoredSession {
                session_id: candidate,
                password_hash: password_hash.clone(),
                ttl_ms,
                expires_at_ms: now_millis().saturating_add(ttl_ms),
                auth_ids: Vec::new(),
            };
            match self
                .backend
                .create(&session_key(candidate), sess.encode()?, lease_secs)
                .await
            {
                Ok(created_rev) => {
                    self.session_notify.notify_one();
                    let zxid = self.read_barrier(Some(created_rev)).await?;
                    return Ok(SessionHandle {
                        session_id: candidate,
                        password,
                        ttl,
                        created_zxid: zxid,
                    });
                }
                Err(BackendError::KeyExists) => candidate += 1,
                Err(e) => return Err(QuasarTreeError::Backend(e)),
            }
        }
    }

    /// Creates or idempotently refreshes a session with an explicit client-selected
    /// `session_id` (used by native Quasar ZAP `MutSessionCreate`).
    pub async fn create_session_with_id(
        &self,
        session_id: i64,
        password: [u8; SESSION_PASSWORD_LEN],
        ttl: Duration,
    ) -> Result<i64, QuasarTreeError> {
        if session_id <= 0 {
            return Err(QuasarTreeError::BadArguments(
                "session_id must be positive".into(),
            ));
        }
        let ttl_ms = ttl.as_millis().max(100) as u64;
        let lease_secs = ttl.as_secs().max(1) as i64;
        let password_hash = sha256(&password).to_vec();
        let sess = StoredSession {
            session_id,
            password_hash,
            ttl_ms,
            expires_at_ms: now_millis().saturating_add(ttl_ms),
            auth_ids: Vec::new(),
        };
        match self
            .backend
            .create(&session_key(session_id), sess.encode()?, lease_secs)
            .await
        {
            Ok(created_rev) => {
                self.session_notify.notify_one();
                self.read_barrier(Some(created_rev)).await
            }
            Err(BackendError::KeyExists) => {
                // Idempotent refresh if already created.
                if let Some((mut existing, kv)) = self.load_session(session_id).await? {
                    existing.ttl_ms = ttl_ms;
                    existing.expires_at_ms = now_millis().saturating_add(ttl_ms);
                    let (rev, _, ok) = self
                        .backend
                        .update(
                            &session_key(session_id),
                            existing.encode()?,
                            kv.mod_revision,
                            lease_secs,
                        )
                        .await?;
                    if ok {
                        self.session_notify.notify_one();
                        return self.read_barrier(Some(rev)).await;
                    }
                }
                self.read_barrier(None).await
            }
            Err(e) => Err(QuasarTreeError::Backend(e)),
        }
    }

    /// Validates an existing session's 16-byte password in constant time before
    /// allowing reconnect. Fails closed on missing, expired, empty, all-zero, or
    /// mismatched passwords — never resumes or hijacks an unverified session.
    pub async fn resume_session(
        &self,
        session_id: i64,
        password: &[u8],
        ttl: Duration,
    ) -> Result<SessionHandle, QuasarTreeError> {
        if session_id <= 0
            || password.len() != SESSION_PASSWORD_LEN
            || password.iter().all(|&b| b == 0)
        {
            return Err(QuasarTreeError::SessionExpired(session_id));
        }
        let presented_hash = sha256(password);
        let ttl_ms = ttl.as_millis().max(1000) as u64;
        let lease_secs = ttl.as_secs().max(1) as i64;

        for attempt in 0..4u32 {
            let Some((mut sess, kv)) = self.load_session(session_id).await? else {
                return Err(QuasarTreeError::SessionExpired(session_id));
            };
            if sess.expires_at_ms <= now_millis() || sess.password_hash.len() != 32 {
                return Err(QuasarTreeError::SessionExpired(session_id));
            }
            if !bool::from(sess.password_hash.as_slice().ct_eq(&presented_hash)) {
                return Err(QuasarTreeError::SessionExpired(session_id));
            }
            sess.ttl_ms = ttl_ms;
            sess.expires_at_ms = now_millis().saturating_add(ttl_ms);
            let (rev, _, ok) = self
                .backend
                .update(
                    &session_key(session_id),
                    sess.encode()?,
                    kv.mod_revision,
                    lease_secs,
                )
                .await?;
            if ok {
                self.last_committed_zxid.fetch_max(rev, Ordering::AcqRel);
                let mut pw_arr = [0u8; SESSION_PASSWORD_LEN];
                pw_arr.copy_from_slice(password);
                return Ok(SessionHandle {
                    session_id,
                    password: pw_arr,
                    ttl,
                    created_zxid: rev,
                });
            }
            tokio::time::sleep(Duration::from_millis(2 + attempt as u64 * 2)).await;
        }
        Err(QuasarTreeError::SessionExpired(session_id))
    }

    /// Verifies client credentials (`digest`, `iam`, `bearer`) and durably binds
    /// the verified identity(ies) onto the session in Quasar. Fails closed with
    /// `QuasarTreeError::AuthFailed` on empty, malformed, unknown, or invalid credentials.
    pub async fn authenticate_session(
        &self,
        session_id: i64,
        scheme: &str,
        credentials: &[u8],
    ) -> Result<i64, QuasarTreeError> {
        let scheme = scheme.trim();
        if scheme.is_empty() || credentials.is_empty() {
            return Err(QuasarTreeError::AuthFailed(
                "empty auth scheme or credentials".into(),
            ));
        }

        let verified_ids = match scheme {
            "digest" => {
                let cred_str = std::str::from_utf8(credentials)
                    .map_err(|_| QuasarTreeError::AuthFailed("non-UTF8 digest credentials".into()))?;
                let Some((user, pass)) = cred_str.split_once(':') else {
                    return Err(QuasarTreeError::AuthFailed(
                        "digest credentials must be 'user:password'".into(),
                    ));
                };
                self.auth_config.verify_digest(user, pass)?
            }
            "iam" | "bearer" => {
                let Some(verifier) = &self.auth_config.iam_verifier else {
                    return Err(QuasarTreeError::AuthFailed(
                        "IAM verifier is not configured".into(),
                    ));
                };
                let raw = std::str::from_utf8(credentials)
                    .map_err(|_| QuasarTreeError::AuthFailed("non-UTF8 bearer token".into()))?
                    .trim();
                let token = raw
                    .strip_prefix("Bearer ")
                    .or_else(|| raw.strip_prefix("bearer "))
                    .unwrap_or(raw)
                    .trim()
                    .to_string();
                if token.is_empty() {
                    return Err(QuasarTreeError::AuthFailed("empty bearer token".into()));
                }
                let verifier = Arc::clone(verifier);
                let principal = tokio::task::spawn_blocking(move || verifier.verify(&token))
                    .await
                    .map_err(|e| {
                        QuasarTreeError::AuthFailed(format!("IAM verifier task failed: {e}"))
                    })?
                    .map_err(|e| QuasarTreeError::AuthFailed(format!("IAM token rejected: {e}")))?;

                let mut ids = vec![AuthIdentity {
                    scheme: "iam".to_string(),
                    id: principal.label(),
                }];
                if !principal.sub.is_empty() {
                    ids.push(AuthIdentity {
                        scheme: "iam".to_string(),
                        id: principal.sub,
                    });
                }
                ids
            }
            _ => {
                return Err(QuasarTreeError::AuthFailed(format!(
                    "unsupported auth scheme: {scheme:?}"
                )));
            }
        };

        for attempt in 0..8u32 {
            let Some((mut sess, kv)) = self.load_session(session_id).await? else {
                return Err(QuasarTreeError::SessionExpired(session_id));
            };
            if sess.expires_at_ms <= now_millis() {
                return Err(QuasarTreeError::SessionExpired(session_id));
            }
            for ident in &verified_ids {
                if !sess.auth_ids.contains(ident) {
                    sess.auth_ids.push(ident.clone());
                }
            }
            let lease_secs = (sess.ttl_ms / 1000).max(1) as i64;
            let (rev, _, ok) = self
                .backend
                .update(
                    &session_key(session_id),
                    sess.encode()?,
                    kv.mod_revision,
                    lease_secs,
                )
                .await?;
            if ok {
                let zxid = self.read_barrier(Some(rev)).await?;
                return Ok(zxid);
            }
            tokio::time::sleep(Duration::from_millis(2 + attempt as u64 * 2)).await;
        }
        Err(QuasarTreeError::Backend(BackendError::Internal(
            "concurrent modification persisting session auth identity".into(),
        )))
    }

    pub async fn session_identities(
        &self,
        session_id: i64,
    ) -> Result<Vec<AuthIdentity>, QuasarTreeError> {
        let Some((sess, _)) = self.load_session(session_id).await? else {
            return Err(QuasarTreeError::SessionExpired(session_id));
        };
        if sess.expires_at_ms <= now_millis() {
            return Err(QuasarTreeError::SessionExpired(session_id));
        }
        Ok(sess.auth_ids)
    }

    async fn load_session_identities(
        &self,
        session_id: Option<i64>,
    ) -> Result<Vec<AuthIdentity>, QuasarTreeError> {
        match session_id {
            Some(sid) => self.session_identities(sid).await,
            None => Ok(Vec::new()),
        }
    }

    fn check_acl_perm(
        &self,
        path: &str,
        acls: &[Acl],
        identities: &[AuthIdentity],
        required_any_of: i32,
    ) -> Result<(), QuasarTreeError> {
        if self.auth_config.require_auth && identities.is_empty() {
            return Err(QuasarTreeError::NoAuth(format!(
                "authentication required for {path}"
            )));
        }
        for acl in acls {
            if (acl.perms & required_any_of) == 0 {
                continue;
            }
            if acl.scheme == "world" && acl.id == "anyone" {
                return Ok(());
            }
            for ident in identities {
                let scheme_match = ident.scheme == acl.scheme
                    || (ident.scheme == "iam" && acl.scheme == "bearer")
                    || (ident.scheme == "bearer" && acl.scheme == "iam");
                if scheme_match && ident.id == acl.id {
                    return Ok(());
                }
            }
        }
        Err(QuasarTreeError::NoAuth(format!(
            "insufficient ACL permissions ({required_any_of:#x}) for {path}"
        )))
    }

    pub async fn heartbeat_session(
        &self,
        session_id: i64,
        ttl: Duration,
    ) -> Result<(), QuasarTreeError> {
        let ttl_ms = ttl.as_millis().max(1000) as u64;
        let lease_secs = ttl.as_secs().max(1) as i64;
        for attempt in 0..4u32 {
            let Some((mut sess, kv)) = self.load_session(session_id).await? else {
                return Err(QuasarTreeError::SessionExpired(session_id));
            };
            if sess.expires_at_ms <= now_millis() {
                return Err(QuasarTreeError::SessionExpired(session_id));
            }
            sess.ttl_ms = ttl_ms;
            sess.expires_at_ms = now_millis().saturating_add(ttl_ms);
            let (rev, _, ok) = self
                .backend
                .update(
                    &session_key(session_id),
                    sess.encode()?,
                    kv.mod_revision,
                    lease_secs,
                )
                .await?;
            if ok {
                self.last_committed_zxid.fetch_max(rev, Ordering::AcqRel);
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(2 + attempt as u64 * 2)).await;
        }
        Err(QuasarTreeError::SessionExpired(session_id))
    }

    /// Closes a session and atomically deletes all ephemeral znodes it owns in a single
    /// Quasar finalized batch.
    pub async fn close_session(&self, session_id: i64) -> Result<i64, QuasarTreeError> {
        let (rev, _) = self.close_session_with_paths(session_id).await?;
        Ok(rev)
    }

    /// Closes a session and returns `(committed_zxid, deleted_ephemeral_paths)`.
    pub async fn close_session_with_paths(
        &self,
        session_id: i64,
    ) -> Result<(i64, Vec<String>), QuasarTreeError> {
        self.destroy_session(session_id, None)
            .await?
            .ok_or(QuasarTreeError::SessionExpired(session_id))
    }

    /// Reaps any expired sessions whose `expires_at_ms <= now` (or whose backing lease
    /// expired), deleting all owned ephemeral znodes atomically through Quasar.
    pub async fn reap_expired_sessions(&self) -> Result<Vec<i64>, QuasarTreeError> {
        let reaped = self.reap_expired_sessions_with_paths().await?;
        Ok(reaped.into_iter().map(|(sid, _)| sid).collect())
    }

    /// Reaps any expired sessions and returns `(session_id, deleted_ephemeral_paths)` for each.
    ///
    /// Every pass reads the sessions. The znodes are read, once for all sessions of the pass, only
    /// when a session has ended since the last one, and every [`ORPHAN_SWEEP`] for what no pass saw.
    /// After a pass that left a session behind the next one waits [`REAP_RETRY`].
    pub async fn reap_expired_sessions_with_paths(
        &self,
    ) -> Result<Vec<(i64, Vec<String>)>, QuasarTreeError> {
        let mut last = self.reaped.lock().await;
        let now = now_millis();
        let (_, sess_kvs) = self
            .backend
            .list(&format!("{SESSION_PREFIX}/"), &format!("{SESSION_PREFIX}0"), 0, 0, false)
            .await?;
        let mut active = HashSet::new();
        let mut ended = BTreeMap::new();
        for kv in sess_kvs {
            if let Ok(sess) = StoredSession::decode(&kv.value) {
                if sess.expires_at_ms <= now {
                    ended.insert(sess.session_id, kv.mod_revision);
                } else {
                    active.insert(sess.session_id);
                }
            }
        }
        let vanished = last.active.iter().any(|sid| !active.contains(sid) && !ended.contains_key(sid));
        let wait = if last.failed { REAP_RETRY } else { ORPHAN_SWEEP };
        let due = last.swept.is_none_or(|at| at.elapsed() >= wait);
        if !due && (last.failed || (ended.is_empty() && !vanished)) {
            last.active = active;
            return Ok(Vec::new());
        }

        let mut owned = self.ephemerals().await?;
        for sid in owned.keys() {
            // Revision zero means the session must still be absent at commit.
            if !active.contains(sid) {
                ended.entry(*sid).or_insert(0);
            }
        }
        let mut out = Vec::with_capacity(ended.len());
        let mut failed = false;
        for (sid, revision) in ended {
            let found = owned.remove(&sid).unwrap_or_default();
            match self.destroy_session(sid, Some((revision, found))).await {
                Ok(Some((_, paths))) => out.push((sid, paths)),
                Ok(None) => {
                    active.insert(sid);
                }
                Err(_) => failed = true,
            }
        }
        *last = Reaped { active, swept: Some(std::time::Instant::now()), failed };
        Ok(out)
    }

    /// The ephemeral znodes by the session that owns them.
    async fn ephemerals(&self) -> Result<HashMap<i64, Vec<Ephemeral>>, QuasarTreeError> {
        #[cfg(test)]
        self.sweeps.fetch_add(1, Ordering::Relaxed);
        let (_, kvs) = self
            .backend
            .list(&format!("{ZNODE_PREFIX}/"), &format!("{ZNODE_PREFIX}0"), 0, 0, false)
            .await?;
        let mut owned: HashMap<i64, Vec<Ephemeral>> = HashMap::new();
        for kv in kvs {
            let Some(path) = kv.key.strip_prefix(ZNODE_PREFIX).filter(|path| *path != "/") else {
                continue;
            };
            let Ok(zn) = StoredZNode::decode(&kv.value) else {
                continue;
            };
            if zn.stat.ephemeral_owner != 0 {
                owned.entry(zn.stat.ephemeral_owner).or_default().push(Ephemeral {
                    path: path.to_string(),
                    revision: kv.mod_revision,
                });
            }
        }
        Ok(owned)
    }

    // Keep the session check and every znode change in the same transaction.
    async fn session_guard(
        &self,
        session_id: i64,
        observed: Option<i64>,
    ) -> Result<Option<BatchOp>, QuasarTreeError> {
        let Some((sess, kv)) = self.load_session(session_id).await? else {
            // The session might reopen before the orphan cleanup commits.
            return Ok(Some(BatchOp::CheckRev {
                key: session_key(session_id),
                expected_rev: 0,
            }));
        };
        if let Some(revision) = observed {
            if kv.mod_revision != revision || sess.expires_at_ms > now_millis() {
                return Ok(None);
            }
        }
        Ok(Some(BatchOp::Delete {
            key: kv.key,
            expected_rev: Some(kv.mod_revision),
        }))
    }

    /// An explicit close targets the live session. The reaper may only delete the
    /// expired revision it observed, even when a concurrent znode update forces a retry.
    /// A renewed or replaced session returns None and emits no deletion events.
    async fn destroy_session(
        &self,
        session_id: i64,
        expired: Option<(i64, Vec<Ephemeral>)>,
    ) -> Result<Option<(i64, Vec<String>)>, QuasarTreeError> {
        const MAX_CAS_RETRIES: u32 = 8;
        let (observed, mut found) = expired.unzip();
        for attempt in 0..MAX_CAS_RETRIES {
            let Some(guard) = self.session_guard(session_id, observed).await? else {
                return Ok(None);
            };
            let owned = match found.take() {
                Some(owned) => owned,
                None => self.ephemerals().await?.remove(&session_id).unwrap_or_default(),
            };

            if owned.is_empty() && matches!(guard, BatchOp::CheckRev { .. }) {
                return Ok(Some((self.backend.current_revision().await?, Vec::new())));
            }
            let mut ops = vec![guard];
            let mut parent_decrements: BTreeMap<String, i32> = BTreeMap::new();
            for node in &owned {
                if let Ok((parent, _)) = parent_and_name(&node.path) {
                    *parent_decrements.entry(parent).or_insert(0) += 1;
                }
            }
            for (parent, dec) in parent_decrements {
                if let Some((mut pnode, pkv)) = self.load_znode(&parent).await? {
                    pnode.stat.num_children = (pnode.stat.num_children - dec).max(0);
                    pnode.stat.cversion += dec;
                    ops.push(BatchOp::PutOrUpdate {
                        key: pkv.key,
                        value: pnode.encode()?,
                        expected_rev: Some(pkv.mod_revision),
                        lease: 0,
                    });
                }
            }
            let mut deleted_paths = Vec::with_capacity(owned.len());
            for node in owned {
                ops.push(BatchOp::Delete {
                    key: format!("{ZNODE_PREFIX}{}", node.path),
                    expected_rev: Some(node.revision),
                });
                deleted_paths.push(node.path);
            }

            let (rev, ok) = self.backend.commit_batch(ops).await?;
            if ok {
                self.last_committed_zxid.fetch_max(rev, Ordering::AcqRel);
                deleted_paths.sort();
                return Ok(Some((rev, deleted_paths)));
            }
            tokio::time::sleep(Duration::from_millis(2 + (attempt as u64 * 3))).await;
        }
        Err(QuasarTreeError::Backend(BackendError::Internal(
            "concurrent modification during session cleanup".into(),
        )))
    }

    // ── ZNode Operations ─────────────────────────────────────────────────────

    pub async fn create(
        &self,
        path: &str,
        data: Vec<u8>,
        mode: CreateMode,
        session_id: Option<i64>,
    ) -> Result<(String, QuasarTreeStat, i64), QuasarTreeError> {
        self.create_with_acl(path, data, mode, vec![Acl::world_anyone_all()], session_id)
            .await
    }

    pub async fn create_with_acl(
        &self,
        path: &str,
        data: Vec<u8>,
        mode: CreateMode,
        acls: Vec<Acl>,
        session_id: Option<i64>,
    ) -> Result<(String, QuasarTreeStat, i64), QuasarTreeError> {
        let (results, zxid) = self
            .multi(
                vec![QuasarTreeOp::Create {
                    path: path.to_string(),
                    data,
                    mode,
                    acls,
                }],
                session_id,
            )
            .await?;
        match results.into_iter().next() {
            Some(QuasarTreeOpResult::Create { path, stat }) => Ok((path, stat, zxid)),
            _ => unreachable!("single create must yield single Create result"),
        }
    }

    pub async fn set(
        &self,
        path: &str,
        data: Vec<u8>,
        expected_version: i32,
    ) -> Result<(QuasarTreeStat, i64), QuasarTreeError> {
        self.set_for_session(path, data, expected_version, None)
            .await
    }

    pub async fn set_for_session(
        &self,
        path: &str,
        data: Vec<u8>,
        expected_version: i32,
        session_id: Option<i64>,
    ) -> Result<(QuasarTreeStat, i64), QuasarTreeError> {
        let (results, zxid) = self
            .multi(
                vec![QuasarTreeOp::Set {
                    path: path.to_string(),
                    data,
                    version: expected_version,
                }],
                session_id,
            )
            .await?;
        match results.into_iter().next() {
            Some(QuasarTreeOpResult::Set { stat }) => Ok((stat, zxid)),
            _ => unreachable!("single set must yield single Set result"),
        }
    }

    pub async fn delete(&self, path: &str, expected_version: i32) -> Result<i64, QuasarTreeError> {
        self.delete_for_session(path, expected_version, None).await
    }

    pub async fn delete_for_session(
        &self,
        path: &str,
        expected_version: i32,
        session_id: Option<i64>,
    ) -> Result<i64, QuasarTreeError> {
        let (_, zxid) = self
            .multi(
                vec![QuasarTreeOp::Delete {
                    path: path.to_string(),
                    version: expected_version,
                }],
                session_id,
            )
            .await?;
        Ok(zxid)
    }

    /// Returns the real persisted ACLs for `path` (requires `READ` or `ADMIN` on `path`).
    pub async fn get_acl(
        &self,
        path: &str,
        session_id: Option<i64>,
    ) -> Result<(Vec<Acl>, QuasarTreeStat, i64), QuasarTreeError> {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(session_id).await?;
        let zxid = self.read_barrier(None).await?;
        let Some((node, _)) = self.load_znode(&norm).await? else {
            if self.auth_config.require_auth && identities.is_empty() {
                return Err(QuasarTreeError::NoAuth(format!(
                    "authentication required for {norm}"
                )));
            }
            return Err(QuasarTreeError::NoNode(norm));
        };
        self.check_acl_perm(&norm, &node.acls, &identities, ACL_PERM_READ | ACL_PERM_ADMIN)?;
        Ok((node.acls, node.stat, zxid))
    }

    /// Validates and durably persists `acls` for `path` (requires `ADMIN` on `path`).
    pub async fn set_acl(
        &self,
        path: &str,
        acls: Vec<Acl>,
        expected_aversion: i32,
        session_id: Option<i64>,
    ) -> Result<(QuasarTreeStat, i64), QuasarTreeError> {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(session_id).await?;
        let resolved = validate_and_resolve_acls(&acls, &identities)?;

        const MAX_CAS_RETRIES: u32 = 16;
        for attempt in 0..MAX_CAS_RETRIES {
            let Some((mut node, kv)) = self.load_znode(&norm).await? else {
                if self.auth_config.require_auth && identities.is_empty() {
                    return Err(QuasarTreeError::NoAuth(format!(
                        "authentication required for {norm}"
                    )));
                }
                return Err(QuasarTreeError::NoNode(norm));
            };
            self.check_acl_perm(&norm, &node.acls, &identities, ACL_PERM_ADMIN)?;
            if expected_aversion != -1 && node.stat.aversion != expected_aversion {
                return Err(QuasarTreeError::BadVersion {
                    path: norm,
                    expected: expected_aversion,
                    actual: node.stat.aversion,
                });
            }
            node.stat.aversion += 1;
            node.acls = resolved.clone();
            let (rev, _, ok) = self
                .backend
                .update(&znode_key(&norm), node.encode()?, kv.mod_revision, 0)
                .await?;
            if ok {
                let zxid = self.read_barrier(Some(rev)).await?;
                return Ok((node.stat, zxid));
            }
            tokio::time::sleep(Duration::from_millis(1 + ((attempt as u64) % 5))).await;
        }
        Err(QuasarTreeError::Backend(BackendError::Internal(
            "concurrent modification updating ACL".into(),
        )))
    }

    /// Linearizable `Sync` barrier enforcing `READ` permission on `path`.
    pub async fn sync_for_session(
        &self,
        path: &str,
        session_id: Option<i64>,
    ) -> Result<i64, QuasarTreeError> {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(session_id).await?;
        let zxid = self.read_barrier(None).await?;
        if let Some((node, _)) = self.load_znode(&norm).await? {
            self.check_acl_perm(&norm, &node.acls, &identities, ACL_PERM_READ)?;
        } else if let Some((root, _)) = self.load_znode("/").await? {
            self.check_acl_perm(&norm, &root.acls, &identities, ACL_PERM_READ)?;
        } else if self.auth_config.require_auth && identities.is_empty() {
            return Err(QuasarTreeError::NoAuth(format!(
                "authentication required for {norm}"
            )));
        }
        Ok(zxid)
    }

    /// Verifies that `session_id` has `READ` permission to watch `path`.
    pub async fn authorize_watch_path(
        &self,
        path: &str,
        session_id: Option<i64>,
    ) -> Result<(), QuasarTreeError> {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(session_id).await?;
        if let Some((node, _)) = self.load_znode(&norm).await? {
            return self.check_acl_perm(&norm, &node.acls, &identities, ACL_PERM_READ);
        }
        if self.auth_config.require_auth && identities.is_empty() {
            return Err(QuasarTreeError::NoAuth(format!(
                "authentication required for {norm}"
            )));
        }
        if norm != "/" {
            if let Ok((parent, _)) = parent_and_name(&norm) {
                if let Some((pnode, _)) = self.load_znode(&parent).await? {
                    return self.check_acl_perm(&parent, &pnode.acls, &identities, ACL_PERM_READ);
                }
            }
        }
        Ok(())
    }

    pub async fn get(
        &self,
        path: &str,
        watch: bool,
    ) -> Result<(Vec<u8>, QuasarTreeStat, i64, Option<oneshot::Receiver<QuasarTreeWatchEvent>>), QuasarTreeError>
    {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(None).await?;
        let (zxid, loaded) = self.load_znode_with_rev(&norm).await?;
        let Some((node, _)) = loaded else {
            if self.auth_config.require_auth && identities.is_empty() {
                return Err(QuasarTreeError::NoAuth(format!(
                    "authentication required for {norm}"
                )));
            }
            return Err(QuasarTreeError::NoNode(norm));
        };
        self.check_acl_perm(&norm, &node.acls, &identities, ACL_PERM_READ)?;
        let rx = if watch {
            Some(self.watches.lock().unwrap().register(&norm, WatchKind::Data))
        } else {
            None
        };
        Ok((node.data, node.stat, zxid, rx))
    }

    #[allow(dead_code)]
    pub async fn get_with_watch_tx(
        &self,
        path: &str,
        watch: Option<(i64, mpsc::UnboundedSender<QuasarTreeWatchEvent>)>,
    ) -> Result<(Vec<u8>, QuasarTreeStat, i64), QuasarTreeError> {
        let sid = watch.as_ref().map(|(s, _)| *s);
        self.get_with_watch_tx_for_session(path, sid, watch).await
    }

    pub async fn get_with_watch_tx_for_session(
        &self,
        path: &str,
        session_id: Option<i64>,
        watch: Option<(i64, mpsc::UnboundedSender<QuasarTreeWatchEvent>)>,
    ) -> Result<(Vec<u8>, QuasarTreeStat, i64), QuasarTreeError> {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(session_id).await?;
        let (zxid, loaded) = self.load_znode_with_rev(&norm).await?;
        let Some((node, _)) = loaded else {
            if self.auth_config.require_auth && identities.is_empty() {
                return Err(QuasarTreeError::NoAuth(format!(
                    "authentication required for {norm}"
                )));
            }
            return Err(QuasarTreeError::NoNode(norm));
        };
        self.check_acl_perm(&norm, &node.acls, &identities, ACL_PERM_READ)?;
        if let Some((sid, tx)) = watch {
            self.watches
                .lock()
                .unwrap()
                .register_session(sid, &norm, WatchKind::Data, tx);
        }
        Ok((node.data, node.stat, zxid))
    }

    pub async fn exists(
        &self,
        path: &str,
        watch: bool,
    ) -> Result<(Option<QuasarTreeStat>, i64, Option<oneshot::Receiver<QuasarTreeWatchEvent>>), QuasarTreeError>
    {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(None).await?;
        let (zxid, loaded) = self.load_znode_with_rev(&norm).await?;
        let stat = match loaded {
            Some((node, _)) => {
                self.check_acl_perm(&norm, &node.acls, &identities, ACL_PERM_READ)?;
                Some(node.stat)
            }
            None => {
                if self.auth_config.require_auth && identities.is_empty() {
                    return Err(QuasarTreeError::NoAuth(format!(
                        "authentication required for {norm}"
                    )));
                }
                if norm != "/" {
                    if let Ok((parent, _)) = parent_and_name(&norm) {
                        if let Some((pnode, _)) = self.load_znode(&parent).await? {
                            self.check_acl_perm(&parent, &pnode.acls, &identities, ACL_PERM_READ)?;
                        }
                    }
                }
                None
            }
        };
        let rx = if watch {
            Some(self.watches.lock().unwrap().register(&norm, WatchKind::Exists))
        } else {
            None
        };
        Ok((stat, zxid, rx))
    }

    #[allow(dead_code)]
    pub async fn exists_with_watch_tx(
        &self,
        path: &str,
        watch: Option<(i64, mpsc::UnboundedSender<QuasarTreeWatchEvent>)>,
    ) -> Result<(Option<QuasarTreeStat>, i64), QuasarTreeError> {
        let sid = watch.as_ref().map(|(s, _)| *s);
        self.exists_with_watch_tx_for_session(path, sid, watch)
            .await
    }

    pub async fn exists_with_watch_tx_for_session(
        &self,
        path: &str,
        session_id: Option<i64>,
        watch: Option<(i64, mpsc::UnboundedSender<QuasarTreeWatchEvent>)>,
    ) -> Result<(Option<QuasarTreeStat>, i64), QuasarTreeError> {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(session_id).await?;
        let (zxid, loaded) = self.load_znode_with_rev(&norm).await?;
        let stat = match loaded {
            Some((node, _)) => {
                self.check_acl_perm(&norm, &node.acls, &identities, ACL_PERM_READ)?;
                Some(node.stat)
            }
            None => {
                if self.auth_config.require_auth && identities.is_empty() {
                    return Err(QuasarTreeError::NoAuth(format!(
                        "authentication required for {norm}"
                    )));
                }
                if norm != "/" {
                    if let Ok((parent, _)) = parent_and_name(&norm) {
                        if let Some((pnode, _)) = self.load_znode(&parent).await? {
                            self.check_acl_perm(&parent, &pnode.acls, &identities, ACL_PERM_READ)?;
                        }
                    }
                }
                None
            }
        };
        if let Some((sid, tx)) = watch {
            self.watches
                .lock()
                .unwrap()
                .register_session(sid, &norm, WatchKind::Exists, tx);
        }
        Ok((stat, zxid))
    }

    pub async fn get_children(
        &self,
        path: &str,
        watch: bool,
    ) -> Result<(Vec<String>, QuasarTreeStat, i64, Option<oneshot::Receiver<QuasarTreeWatchEvent>>), QuasarTreeError>
    {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(None).await?;
        let zxid = self.read_barrier(None).await?;
        let Some((node, _)) = self.load_znode(&norm).await? else {
            if self.auth_config.require_auth && identities.is_empty() {
                return Err(QuasarTreeError::NoAuth(format!(
                    "authentication required for {norm}"
                )));
            }
            return Err(QuasarTreeError::NoNode(norm));
        };
        self.check_acl_perm(&norm, &node.acls, &identities, ACL_PERM_READ)?;
        let rx = if watch {
            Some(
                self.watches
                    .lock()
                    .unwrap()
                    .register(&norm, WatchKind::Children),
            )
        } else {
            None
        };
        let children = self.list_direct_children(&norm).await?;
        Ok((children, node.stat, zxid, rx))
    }

    #[allow(dead_code)]
    pub async fn get_children_with_watch_tx(
        &self,
        path: &str,
        watch: Option<(i64, mpsc::UnboundedSender<QuasarTreeWatchEvent>)>,
    ) -> Result<(Vec<String>, QuasarTreeStat, i64), QuasarTreeError> {
        let sid = watch.as_ref().map(|(s, _)| *s);
        self.get_children_with_watch_tx_for_session(path, sid, watch)
            .await
    }

    pub async fn get_children_with_watch_tx_for_session(
        &self,
        path: &str,
        session_id: Option<i64>,
        watch: Option<(i64, mpsc::UnboundedSender<QuasarTreeWatchEvent>)>,
    ) -> Result<(Vec<String>, QuasarTreeStat, i64), QuasarTreeError> {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(session_id).await?;
        let zxid = self.read_barrier(None).await?;
        let Some((node, _)) = self.load_znode(&norm).await? else {
            if self.auth_config.require_auth && identities.is_empty() {
                return Err(QuasarTreeError::NoAuth(format!(
                    "authentication required for {norm}"
                )));
            }
            return Err(QuasarTreeError::NoNode(norm));
        };
        self.check_acl_perm(&norm, &node.acls, &identities, ACL_PERM_READ)?;
        if let Some((sid, tx)) = watch {
            self.watches
                .lock()
                .unwrap()
                .register_session(sid, &norm, WatchKind::Children, tx);
        }
        let children = self.list_direct_children(&norm).await?;
        Ok((children, node.stat, zxid))
    }

    async fn list_direct_children(&self, norm: &str) -> Result<Vec<String>, QuasarTreeError> {
        let prefix = children_prefix(norm);
        let (_, kvs) = self.backend.children(&prefix, 0, true).await?;
        Ok(kvs.iter().map(|kv| kv.key[prefix.len()..].to_string()).collect())
    }

    /// Lists direct children with LP-0400 list filtering (`0` = all, `1` = persistent,
    /// `2` = ephemeral) and optional inline child `Stat`s and `Data`.
    pub async fn list_children_detailed(
        &self,
        path: &str,
        list_filter: u8,
        with_stat: bool,
        with_data: bool,
        session_id: Option<i64>,
    ) -> Result<(Vec<String>, Vec<QuasarTreeStat>, Vec<Vec<u8>>, QuasarTreeStat, i64), QuasarTreeError> {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(session_id).await?;
        let zxid = self.read_barrier(None).await?;
        let Some((node, _)) = self.load_znode(&norm).await? else {
            if self.auth_config.require_auth && identities.is_empty() {
                return Err(QuasarTreeError::NoAuth(format!(
                    "authentication required for {norm}"
                )));
            }
            return Err(QuasarTreeError::NoNode(norm));
        };
        self.check_acl_perm(&norm, &node.acls, &identities, ACL_PERM_READ)?;

        let prefix = children_prefix(&norm);
        let need_values = list_filter != 0 || with_stat || with_data;
        let (_, kvs) = self.backend.children(&prefix, 0, !need_values).await?;

        let mut rows: Vec<(String, Option<QuasarTreeStat>, Option<Vec<u8>>)> = Vec::new();
        for kv in kvs {
            let rest = &kv.key[prefix.len()..];
            if !need_values {
                rows.push((rest.to_string(), None, None));
                continue;
            }
            let Ok(mut zn) = StoredZNode::decode(&kv.value) else {
                continue;
            };
            zn.stat.czxid = kv.create_revision;
            zn.stat.mzxid = if zn.stat.version == 0 {
                kv.create_revision
            } else {
                kv.mod_revision
            };
            zn.stat.pzxid = if zn.stat.cversion == 0 {
                kv.create_revision
            } else {
                kv.mod_revision
            };
            let is_ephem = zn.stat.ephemeral_owner != 0;
            if (list_filter == 1 && is_ephem) || (list_filter == 2 && !is_ephem) {
                continue;
            }
            rows.push((
                rest.to_string(),
                if with_stat { Some(zn.stat) } else { None },
                if with_data { Some(zn.data) } else { None },
            ));
        }

        let mut names = Vec::with_capacity(rows.len());
        let mut stats = if with_stat {
            Vec::with_capacity(rows.len())
        } else {
            Vec::new()
        };
        let mut datas = if with_data {
            Vec::with_capacity(rows.len())
        } else {
            Vec::new()
        };
        for (name, st, dat) in rows {
            names.push(name);
            if let Some(s) = st {
                stats.push(s);
            }
            if let Some(d) = dat {
                datas.push(d);
            }
        }
        Ok((names, stats, datas, node.stat, zxid))
    }

    /// Recursively lists all descendant znode paths under `path` (sorted, up to `limit` when > 0).
    pub async fn list_recursive(
        &self,
        path: &str,
        limit: u32,
        session_id: Option<i64>,
    ) -> Result<(Vec<String>, i64), QuasarTreeError> {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(session_id).await?;
        let zxid = self.read_barrier(None).await?;
        let Some((node, _)) = self.load_znode(&norm).await? else {
            if self.auth_config.require_auth && identities.is_empty() {
                return Err(QuasarTreeError::NoAuth(format!(
                    "authentication required for {norm}"
                )));
            }
            return Err(QuasarTreeError::NoNode(norm));
        };
        self.check_acl_perm(&norm, &node.acls, &identities, ACL_PERM_READ)?;

        let prefix = if norm == "/" {
            format!("{ZNODE_PREFIX}/")
        } else {
            format!("{ZNODE_PREFIX}{norm}/")
        };
        let mut end = prefix.clone();
        let last = end.pop().unwrap();
        end.push(char::from_u32(last as u32 + 1).unwrap());
        let (_, kvs) = self.backend.list(&prefix, &end, 0, 0, true).await?;
        let mut paths = Vec::new();
        for kv in kvs {
            if let Some(zpath) = kv.key.strip_prefix(ZNODE_PREFIX) {
                if !zpath.is_empty() && zpath != norm {
                    paths.push(zpath.to_string());
                }
            }
        }
        paths.sort();
        if limit > 0 && paths.len() > limit as usize {
            paths.truncate(limit as usize);
        }
        Ok((paths, zxid))
    }

    pub async fn check_version(
        &self,
        path: &str,
        version: i32,
        session_id: Option<i64>,
    ) -> Result<i64, QuasarTreeError> {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(session_id).await?;
        let zxid = self.read_barrier(None).await?;
        let Some((node, _)) = self.load_znode(&norm).await? else {
            if self.auth_config.require_auth && identities.is_empty() {
                return Err(QuasarTreeError::NoAuth(format!(
                    "authentication required for {norm}"
                )));
            }
            return Err(QuasarTreeError::NoNode(norm));
        };
        self.check_acl_perm(&norm, &node.acls, &identities, ACL_PERM_READ)?;
        if version != -1 && node.stat.version != version {
            return Err(QuasarTreeError::BadVersion {
                path: norm,
                expected: version,
                actual: node.stat.version,
            });
        }
        Ok(zxid)
    }

    pub async fn check_not_exists(
        &self,
        path: &str,
        session_id: Option<i64>,
    ) -> Result<i64, QuasarTreeError> {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(session_id).await?;
        let zxid = self.read_barrier(None).await?;
        if self.load_znode(&norm).await?.is_some() {
            return Err(QuasarTreeError::NodeExists(norm));
        }
        if self.auth_config.require_auth && identities.is_empty() {
            return Err(QuasarTreeError::NoAuth(format!(
                "authentication required for {norm}"
            )));
        }
        Ok(zxid)
    }

    pub async fn check_stat(
        &self,
        path: &str,
        expected: &QuasarTreeStat,
        session_id: Option<i64>,
    ) -> Result<i64, QuasarTreeError> {
        let norm = validate_znode_path(path)?;
        let identities = self.load_session_identities(session_id).await?;
        let zxid = self.read_barrier(None).await?;
        let Some((node, _)) = self.load_znode(&norm).await? else {
            if self.auth_config.require_auth && identities.is_empty() {
                return Err(QuasarTreeError::NoAuth(format!(
                    "authentication required for {norm}"
                )));
            }
            return Err(QuasarTreeError::NoNode(norm));
        };
        self.check_acl_perm(&norm, &node.acls, &identities, ACL_PERM_READ)?;
        if !stat_matches(&node.stat, expected) {
            return Err(QuasarTreeError::BadVersion {
                path: norm,
                expected: expected.version,
                actual: node.stat.version,
            });
        }
        Ok(zxid)
    }

    /// Executes an atomic multi-op transaction in a single Quasar finalized batch.
    /// All operations see prior operations within the transaction; if any fails (including
    /// ACL authorization checks), zero mutations are submitted to consensus.
    pub async fn multi(
        &self,
        ops: Vec<QuasarTreeOp>,
        session_id: Option<i64>,
    ) -> Result<(Vec<QuasarTreeOpResult>, i64), QuasarTreeError> {
        self.multi_indexed(ops, session_id).await.map_err(|(_, e)| e)
    }

    /// Like [`Self::multi`], but returns `(failed_op_index, error)` when a sub-operation fails,
    /// matching LP-0400 wire semantics for `Multi` error replies.
    /// Enforces ACLs on every sub-operation atomically before committing.
    pub async fn multi_indexed(
        &self,
        ops: Vec<QuasarTreeOp>,
        session_id: Option<i64>,
    ) -> Result<(Vec<QuasarTreeOpResult>, i64), (usize, QuasarTreeError)> {
        let identities = self
            .load_session_identities(session_id)
            .await
            .map_err(|e| (0, e))?;

        if ops.is_empty() {
            let zxid = self.read_barrier(None).await.map_err(|e| (0, e))?;
            return Ok((Vec::new(), zxid));
        }

        // Verify active session id if any op creates an ephemeral node.
        let mut verified_session: Option<i64> = session_id;
        for (idx, op) in ops.iter().enumerate() {
            if let QuasarTreeOp::Create { mode, .. } | QuasarTreeOp::CreateIfNotExists { mode, .. } = op {
                if mode.is_ephemeral() && verified_session.is_none() {
                    return Err((
                        idx,
                        QuasarTreeError::BadArguments(
                            "ephemeral znode requires active session_id".into(),
                        ),
                    ));
                }
            }
        }
        let _ = &mut verified_session;

        #[derive(Clone)]
        struct OverlayNode {
            node: StoredZNode,
            orig_mod_rev: Option<i64>,
            deleted: bool,
            dirty: bool,
        }

        async fn fetch<'a>(
            adapter: &QuasarTree,
            overlay: &'a mut BTreeMap<String, Option<OverlayNode>>,
            path: &str,
        ) -> Result<Option<OverlayNode>, QuasarTreeError> {
            if let Some(entry) = overlay.get(path) {
                return Ok(entry.clone());
            }
            let loaded = adapter.load_znode(path).await?.map(|(node, kv)| OverlayNode {
                node,
                orig_mod_rev: Some(kv.mod_revision),
                deleted: false,
                dirty: false,
            });
            overlay.insert(path.to_string(), loaded.clone());
            Ok(loaded)
        }

        async fn has_children(
            adapter: &QuasarTree,
            overlay: &BTreeMap<String, Option<OverlayNode>>,
            path: &str,
        ) -> Result<bool, QuasarTreeError> {
            let prefix = if path == "/" {
                "/".to_string()
            } else {
                format!("{path}/")
            };
            for (k, v) in overlay {
                if let Some(rest) = k.strip_prefix(&prefix) {
                    if !rest.is_empty() && !rest.contains('/') {
                        if v.as_ref().is_some_and(|o| !o.deleted) {
                            return Ok(true);
                        }
                    }
                }
            }
            let kv_prefix = children_prefix(path);
            let (_, kvs) = adapter.backend.children(&kv_prefix, 0, true).await?;
            for kv in kvs {
                let zpath = kv.key.strip_prefix(ZNODE_PREFIX).unwrap_or("");
                if overlay
                    .get(zpath)
                    .is_some_and(|o| o.as_ref().is_none_or(|x| x.deleted))
                {
                    continue;
                }
                return Ok(true);
            }
            Ok(false)
        }

        async fn allocate_sequential_path(
            adapter: &QuasarTree,
            overlay: &mut BTreeMap<String, Option<OverlayNode>>,
            newly_verified_seq_parents: &mut HashSet<String>,
            parent: &str,
            base_name: &str,
            parent_ov: &mut OverlayNode,
        ) -> Result<(String, Option<OverlayNode>, u64), QuasarTreeError> {
            let mut seq = parent_ov.node.next_seq;
            let initial_candidate = format_sequential_path(parent, base_name, seq);
            let initial_entry = fetch(adapter, overlay, &initial_candidate).await?;
            let collided = initial_entry.as_ref().is_some_and(|o| !o.deleted);

            let verify_key = format!("{parent}\0{base_name}");
            let already_verified = newly_verified_seq_parents.contains(&verify_key)
                || adapter
                    .verified_seq_parents
                    .lock()
                    .unwrap()
                    .contains(&verify_key);

            // Fast path: non-zero monotonic counter already verified against existing
            // children in this process needs zero prefix scans.
            // On collision, seq == 0, or the first sequential create on this (parent, base_name)
            // after startup (covering lagging non-zero next_seq where lower children were
            // already GC'd, e.g. log-0000142524 when log-0000642038 exists), scan direct
            // children once and jump strictly past max_existing.
            if !collided && seq > 0 && already_verified {
                parent_ov.node.next_seq = seq.saturating_add(1);
                return Ok((initial_candidate, initial_entry, seq));
            }

            let parent_prefix = if parent == "/" {
                "/".to_string()
            } else {
                format!("{parent}/")
            };
            let full_parent_kv_prefix = format!("{ZNODE_PREFIX}{parent_prefix}");
            let kv_prefix = format!("{full_parent_kv_prefix}{base_name}");
            let kv_end = prefix_range_end(&kv_prefix);
            let (_, kvs) = adapter.backend.list(&kv_prefix, &kv_end, 0, 0, true).await?;

            let mut max_existing: Option<u64> = None;
            for kv in kvs {
                if let Some(rest) = kv.key.strip_prefix(&full_parent_kv_prefix) {
                    if !rest.contains('/') {
                        if let Some(suffix) = rest.strip_prefix(base_name) {
                            if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
                                if let Ok(n) = suffix.parse::<u64>() {
                                    max_existing = Some(max_existing.map_or(n, |cur| cur.max(n)));
                                }
                            }
                        }
                    }
                }
            }
            for (k, v) in overlay.iter() {
                if v.is_none() {
                    continue;
                }
                if let Some(rest) = k.strip_prefix(&parent_prefix) {
                    if !rest.contains('/') {
                        if let Some(suffix) = rest.strip_prefix(base_name) {
                            if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
                                if let Ok(n) = suffix.parse::<u64>() {
                                    max_existing = Some(max_existing.map_or(n, |cur| cur.max(n)));
                                }
                            }
                        }
                    }
                }
            }
            if let Some(m) = max_existing {
                seq = seq.max(m.saturating_add(1));
            }

            // Guarantee zero NodeExists collision even if an unexpected child exists at `seq`.
            loop {
                let candidate = format_sequential_path(parent, base_name, seq);
                let entry = if candidate == initial_candidate {
                    initial_entry.clone()
                } else {
                    fetch(adapter, overlay, &candidate).await?
                };
                if !entry.as_ref().is_some_and(|o| !o.deleted) {
                    parent_ov.node.next_seq = seq.saturating_add(1);
                    newly_verified_seq_parents.insert(verify_key);
                    return Ok((candidate, entry, seq));
                }
                seq = seq.saturating_add(1);
            }
        }

        const MAX_CAS_RETRIES: u32 = 16;
        for attempt in 0..MAX_CAS_RETRIES {
            let mut overlay: BTreeMap<String, Option<OverlayNode>> = BTreeMap::new();
            let mut newly_verified_seq_parents: HashSet<String> = HashSet::new();
            let mut batch_checks = Vec::<BatchOp>::new();
            let mut results = Vec::with_capacity(ops.len());
            let ts_ms = now_millis() as i64;

            for (idx, op) in ops.iter().enumerate() {
                match op {
                    QuasarTreeOp::CheckVersion { path, version } => {
                        let norm = validate_znode_path(path).map_err(|e| (idx, e))?;
                        let Some(ov) = fetch(self, &mut overlay, &norm)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted)
                        else {
                            if self.auth_config.require_auth && identities.is_empty() {
                                return Err((
                                    idx,
                                    QuasarTreeError::NoAuth(format!(
                                        "authentication required for {norm}"
                                    )),
                                ));
                            }
                            return Err((idx, QuasarTreeError::NoNode(norm)));
                        };
                        self.check_acl_perm(&norm, &ov.node.acls, &identities, ACL_PERM_READ)
                            .map_err(|e| (idx, e))?;
                        if *version != -1 && ov.node.stat.version != *version {
                            return Err((
                                idx,
                                QuasarTreeError::BadVersion {
                                    path: norm,
                                    expected: *version,
                                    actual: ov.node.stat.version,
                                },
                            ));
                        }
                        if let Some(mr) = ov.orig_mod_rev {
                            batch_checks.push(BatchOp::CheckRev {
                                key: znode_key(&norm),
                                expected_rev: mr,
                            });
                        }
                        results.push(QuasarTreeOpResult::Check);
                    }
                    QuasarTreeOp::Create {
                        path,
                        data,
                        mode,
                        acls,
                    } => {
                        let (parent, base_name) =
                            parent_and_name_for_create(path, mode.is_sequential())
                                .map_err(|e| (idx, e))?;
                        let Some(mut parent_ov) = fetch(self, &mut overlay, &parent)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted)
                        else {
                            if self.auth_config.require_auth && identities.is_empty() {
                                return Err((
                                    idx,
                                    QuasarTreeError::NoAuth(format!(
                                        "authentication required for {parent}"
                                    )),
                                ));
                            }
                            return Err((idx, QuasarTreeError::NoNode(parent)));
                        };
                        self.check_acl_perm(
                            &parent,
                            &parent_ov.node.acls,
                            &identities,
                            ACL_PERM_CREATE,
                        )
                        .map_err(|e| (idx, e))?;
                        let resolved_acls = validate_and_resolve_acls(acls, &identities)
                            .map_err(|e| (idx, e))?;
                        if parent_ov.node.stat.ephemeral_owner != 0 {
                            return Err((idx, QuasarTreeError::NoChildrenForEphemerals(parent)));
                        }

                        let (actual_path, prev_entry, allocated_seq) = if mode.is_sequential() {
                            let (p, prev, seq) = allocate_sequential_path(
                                self,
                                &mut overlay,
                                &mut newly_verified_seq_parents,
                                &parent,
                                &base_name,
                                &mut parent_ov,
                            )
                            .await
                            .map_err(|e| (idx, e))?;
                            (p, prev, Some(seq))
                        } else {
                            let p = validate_znode_path(path).map_err(|e| (idx, e))?;
                            let prev = fetch(self, &mut overlay, &p)
                                .await
                                .map_err(|e| (idx, e))?;
                            if prev.as_ref().is_some_and(|o| !o.deleted) {
                                return Err((idx, QuasarTreeError::NodeExists(p)));
                            }
                            (p, prev, None)
                        };
                        // Preserve orig_mod_rev if this path was deleted earlier in the same multi tx!
                        let preserved_orig_mod_rev =
                            prev_entry.and_then(|o| o.orig_mod_rev);

                        parent_ov.node.stat.cversion = parent_ov
                            .node
                            .stat
                            .cversion
                            .saturating_add(1);
                        if let Some(seq) = allocated_seq {
                            let floor = seq.saturating_add(1).min(i32::MAX as u64) as i32;
                            parent_ov.node.stat.cversion = parent_ov.node.stat.cversion.max(floor);
                        }
                        parent_ov.node.stat.num_children += 1;
                        parent_ov.dirty = true;
                        overlay.insert(parent.clone(), Some(parent_ov));

                        let stat = QuasarTreeStat {
                            czxid: 0,
                            mzxid: 0,
                            ctime: ts_ms,
                            mtime: ts_ms,
                            pzxid: 0,
                            version: 0,
                            cversion: 0,
                            aversion: 0,
                            ephemeral_owner: if mode.is_ephemeral() {
                                verified_session.unwrap()
                            } else {
                                0
                            },
                            data_length: data.len() as i32,
                            num_children: 0,
                        };
                        let new_node = StoredZNode {
                            data: data.clone(),
                            stat: stat.clone(),
                            next_seq: 0,
                            acls: resolved_acls,
                        };
                        overlay.insert(
                            actual_path.clone(),
                            Some(OverlayNode {
                                node: new_node,
                                orig_mod_rev: preserved_orig_mod_rev,
                                deleted: false,
                                dirty: true,
                            }),
                        );
                        results.push(QuasarTreeOpResult::Create {
                            path: actual_path,
                            stat,
                        });
                    }
                    QuasarTreeOp::Set {
                        path,
                        data,
                        version,
                    } => {
                        let norm = validate_znode_path(path).map_err(|e| (idx, e))?;
                        let Some(mut ov) = fetch(self, &mut overlay, &norm)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted)
                        else {
                            if self.auth_config.require_auth && identities.is_empty() {
                                return Err((
                                    idx,
                                    QuasarTreeError::NoAuth(format!(
                                        "authentication required for {norm}"
                                    )),
                                ));
                            }
                            return Err((idx, QuasarTreeError::NoNode(norm)));
                        };
                        self.check_acl_perm(&norm, &ov.node.acls, &identities, ACL_PERM_WRITE)
                            .map_err(|e| (idx, e))?;
                        if *version != -1 && ov.node.stat.version != *version {
                            return Err((
                                idx,
                                QuasarTreeError::BadVersion {
                                    path: norm,
                                    expected: *version,
                                    actual: ov.node.stat.version,
                                },
                            ));
                        }
                        ov.node.stat.version += 1;
                        ov.node.stat.mtime = ts_ms;
                        ov.node.stat.data_length = data.len() as i32;
                        ov.node.data = data.clone();
                        ov.dirty = true;
                        let stat = ov.node.stat.clone();
                        overlay.insert(norm, Some(ov));
                        results.push(QuasarTreeOpResult::Set { stat });
                    }
                    QuasarTreeOp::Delete { path, version } => {
                        let (parent, _) = parent_and_name(path).map_err(|e| (idx, e))?;
                        let norm = validate_znode_path(path).map_err(|e| (idx, e))?;
                        // Enforce DELETE permission on parent BEFORE probing target existence.
                        let parent_ov_opt = fetch(self, &mut overlay, &parent)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted);
                        if let Some(ref parent_ov) = parent_ov_opt {
                            self.check_acl_perm(
                                &parent,
                                &parent_ov.node.acls,
                                &identities,
                                ACL_PERM_DELETE,
                            )
                            .map_err(|e| (idx, e))?;
                        } else if self.auth_config.require_auth && identities.is_empty() {
                            return Err((
                                idx,
                                QuasarTreeError::NoAuth(format!(
                                    "authentication required for {parent}"
                                )),
                            ));
                        }
                        let Some(mut ov) = fetch(self, &mut overlay, &norm)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted)
                        else {
                            return Err((idx, QuasarTreeError::NoNode(norm)));
                        };
                        if *version != -1 && ov.node.stat.version != *version {
                            return Err((
                                idx,
                                QuasarTreeError::BadVersion {
                                    path: norm,
                                    expected: *version,
                                    actual: ov.node.stat.version,
                                },
                            ));
                        }
                        if has_children(self, &overlay, &norm)
                            .await
                            .map_err(|e| (idx, e))?
                        {
                            return Err((idx, QuasarTreeError::NotEmpty(norm)));
                        }
                        if let Some(mut parent_ov) = parent_ov_opt {
                            parent_ov.node.stat.cversion += 1;
                            parent_ov.node.stat.num_children =
                                (parent_ov.node.stat.num_children - 1).max(0);
                            parent_ov.dirty = true;
                            overlay.insert(parent, Some(parent_ov));
                        }
                        ov.deleted = true;
                        ov.dirty = true;
                        overlay.insert(norm, Some(ov));
                        results.push(QuasarTreeOpResult::Delete);
                    }
                    QuasarTreeOp::CreateIfNotExists {
                        path,
                        data,
                        mode,
                        acls,
                    } => {
                        let (parent, base_name) =
                            parent_and_name_for_create(path, mode.is_sequential())
                                .map_err(|e| (idx, e))?;
                        let Some(mut parent_ov) = fetch(self, &mut overlay, &parent)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted)
                        else {
                            if self.auth_config.require_auth && identities.is_empty() {
                                return Err((
                                    idx,
                                    QuasarTreeError::NoAuth(format!(
                                        "authentication required for {parent}"
                                    )),
                                ));
                            }
                            return Err((idx, QuasarTreeError::NoNode(parent)));
                        };
                        self.check_acl_perm(
                            &parent,
                            &parent_ov.node.acls,
                            &identities,
                            ACL_PERM_CREATE,
                        )
                        .map_err(|e| (idx, e))?;
                        let resolved_acls = validate_and_resolve_acls(acls, &identities)
                            .map_err(|e| (idx, e))?;
                        if parent_ov.node.stat.ephemeral_owner != 0 {
                            return Err((idx, QuasarTreeError::NoChildrenForEphemerals(parent)));
                        }

                        if !mode.is_sequential() {
                            let norm = validate_znode_path(path).map_err(|e| (idx, e))?;
                            if let Some(existing) = fetch(self, &mut overlay, &norm)
                                .await
                                .map_err(|e| (idx, e))?
                                .filter(|o| !o.deleted)
                            {
                                if let Some(mr) = existing.orig_mod_rev {
                                    batch_checks.push(BatchOp::CheckRev {
                                        key: znode_key(&norm),
                                        expected_rev: mr,
                                    });
                                }
                                results.push(QuasarTreeOpResult::Create {
                                    path: norm,
                                    stat: existing.node.stat.clone(),
                                });
                                continue;
                            }
                        }

                        let (actual_path, prev_entry, allocated_seq) = if mode.is_sequential() {
                            let (p, prev, seq) = allocate_sequential_path(
                                self,
                                &mut overlay,
                                &mut newly_verified_seq_parents,
                                &parent,
                                &base_name,
                                &mut parent_ov,
                            )
                            .await
                            .map_err(|e| (idx, e))?;
                            (p, prev, Some(seq))
                        } else {
                            let p = validate_znode_path(path).map_err(|e| (idx, e))?;
                            let prev = fetch(self, &mut overlay, &p)
                                .await
                                .map_err(|e| (idx, e))?;
                            (p, prev, None)
                        };
                        let preserved_orig_mod_rev = prev_entry.and_then(|o| o.orig_mod_rev);

                        parent_ov.node.stat.cversion = parent_ov
                            .node
                            .stat
                            .cversion
                            .saturating_add(1);
                        if let Some(seq) = allocated_seq {
                            let floor = seq.saturating_add(1).min(i32::MAX as u64) as i32;
                            parent_ov.node.stat.cversion = parent_ov.node.stat.cversion.max(floor);
                        }
                        parent_ov.node.stat.num_children += 1;
                        parent_ov.dirty = true;
                        overlay.insert(parent.clone(), Some(parent_ov));

                        let stat = QuasarTreeStat {
                            czxid: 0,
                            mzxid: 0,
                            ctime: ts_ms,
                            mtime: ts_ms,
                            pzxid: 0,
                            version: 0,
                            cversion: 0,
                            aversion: 0,
                            ephemeral_owner: if mode.is_ephemeral() {
                                verified_session.unwrap()
                            } else {
                                0
                            },
                            data_length: data.len() as i32,
                            num_children: 0,
                        };
                        let new_node = StoredZNode {
                            data: data.clone(),
                            stat: stat.clone(),
                            next_seq: 0,
                            acls: resolved_acls,
                        };
                        overlay.insert(
                            actual_path.clone(),
                            Some(OverlayNode {
                                node: new_node,
                                orig_mod_rev: preserved_orig_mod_rev,
                                deleted: false,
                                dirty: true,
                            }),
                        );
                        results.push(QuasarTreeOpResult::Create {
                            path: actual_path,
                            stat,
                        });
                    }
                    QuasarTreeOp::TryDelete { path, version } => {
                        let (parent, _) = parent_and_name(path).map_err(|e| (idx, e))?;
                        let norm = validate_znode_path(path).map_err(|e| (idx, e))?;
                        let parent_ov_opt = fetch(self, &mut overlay, &parent)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted);
                        if let Some(ref parent_ov) = parent_ov_opt {
                            self.check_acl_perm(
                                &parent,
                                &parent_ov.node.acls,
                                &identities,
                                ACL_PERM_DELETE,
                            )
                            .map_err(|e| (idx, e))?;
                        }
                        let Some(mut ov) = fetch(self, &mut overlay, &norm)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted)
                        else {
                            // TryRemove succeeds idempotently when node does not exist.
                            results.push(QuasarTreeOpResult::Delete);
                            continue;
                        };
                        if *version != -1 && ov.node.stat.version != *version {
                            return Err((
                                idx,
                                QuasarTreeError::BadVersion {
                                    path: norm,
                                    expected: *version,
                                    actual: ov.node.stat.version,
                                },
                            ));
                        }
                        if has_children(self, &overlay, &norm)
                            .await
                            .map_err(|e| (idx, e))?
                        {
                            return Err((idx, QuasarTreeError::NotEmpty(norm)));
                        }
                        if let Some(mut parent_ov) = parent_ov_opt {
                            parent_ov.node.stat.cversion += 1;
                            parent_ov.node.stat.num_children =
                                (parent_ov.node.stat.num_children - 1).max(0);
                            parent_ov.dirty = true;
                            overlay.insert(parent, Some(parent_ov));
                        }
                        ov.deleted = true;
                        ov.dirty = true;
                        overlay.insert(norm, Some(ov));
                        results.push(QuasarTreeOpResult::Delete);
                    }
                    QuasarTreeOp::RemoveRecursive { path, limit } => {
                        let norm = validate_znode_path(path).map_err(|e| (idx, e))?;
                        if norm == "/" {
                            return Err((
                                idx,
                                QuasarTreeError::BadArguments("cannot remove root '/'".into()),
                            ));
                        }
                        let (parent, _) = parent_and_name(&norm).map_err(|e| (idx, e))?;
                        let parent_ov_opt = fetch(self, &mut overlay, &parent)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted);
                        if let Some(ref parent_ov) = parent_ov_opt {
                            self.check_acl_perm(
                                &parent,
                                &parent_ov.node.acls,
                                &identities,
                                ACL_PERM_DELETE,
                            )
                            .map_err(|e| (idx, e))?;
                        }
                        let Some(root_ov) = fetch(self, &mut overlay, &norm)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted)
                        else {
                            results.push(QuasarTreeOpResult::Delete);
                            continue;
                        };
                        let _ = root_ov;

                        // Gather all live descendants from backend + overlay.
                        let sub_prefix = format!("{norm}/");
                        let kv_prefix = format!("{ZNODE_PREFIX}{sub_prefix}");
                        let mut kv_end = kv_prefix.clone();
                        let last = kv_end.pop().unwrap();
                        kv_end.push(char::from_u32(last as u32 + 1).unwrap());
                        let (_, kvs) = self
                            .backend
                            .list(&kv_prefix, &kv_end, 0, 0, true)
                            .await
                            .map_err(|e| (idx, QuasarTreeError::Backend(e)))?;

                        let mut to_delete: Vec<String> = vec![norm.clone()];
                        for kv in kvs {
                            if let Some(zpath) = kv.key.strip_prefix(ZNODE_PREFIX) {
                                if !overlay
                                    .get(zpath)
                                    .is_some_and(|o| o.as_ref().is_none_or(|x| x.deleted))
                                {
                                    to_delete.push(zpath.to_string());
                                }
                            }
                        }
                        for (k, v) in &overlay {
                            if k.starts_with(&sub_prefix)
                                && v.as_ref().is_some_and(|o| !o.deleted)
                                && !to_delete.contains(k)
                            {
                                to_delete.push(k.clone());
                            }
                        }
                        if *limit > 0 && to_delete.len() > (*limit as usize) {
                            return Err((
                                idx,
                                QuasarTreeError::BadArguments(format!(
                                    "remove_recursive subtree size {} exceeds limit {}",
                                    to_delete.len(),
                                    limit
                                )),
                            ));
                        }
                        for dp in to_delete {
                            if let Some(mut ov) = fetch(self, &mut overlay, &dp)
                                .await
                                .map_err(|e| (idx, e))?
                                .filter(|o| !o.deleted)
                            {
                                ov.deleted = true;
                                ov.dirty = true;
                                overlay.insert(dp, Some(ov));
                            }
                        }
                        if let Some(mut parent_ov) = parent_ov_opt {
                            parent_ov.node.stat.cversion += 1;
                            parent_ov.node.stat.num_children =
                                (parent_ov.node.stat.num_children - 1).max(0);
                            parent_ov.dirty = true;
                            overlay.insert(parent, Some(parent_ov));
                        }
                        results.push(QuasarTreeOpResult::Delete);
                    }
                    QuasarTreeOp::CheckNotExists { path } => {
                        let norm = validate_znode_path(path).map_err(|e| (idx, e))?;
                        if fetch(self, &mut overlay, &norm)
                            .await
                            .map_err(|e| (idx, e))?
                            .is_some_and(|o| !o.deleted)
                        {
                            return Err((idx, QuasarTreeError::NodeExists(norm)));
                        }
                        results.push(QuasarTreeOpResult::Check);
                    }
                    QuasarTreeOp::CheckStat { path, stat } => {
                        let norm = validate_znode_path(path).map_err(|e| (idx, e))?;
                        let Some(ov) = fetch(self, &mut overlay, &norm)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted)
                        else {
                            return Err((idx, QuasarTreeError::NoNode(norm)));
                        };
                        self.check_acl_perm(&norm, &ov.node.acls, &identities, ACL_PERM_READ)
                            .map_err(|e| (idx, e))?;
                        if !stat_matches(&ov.node.stat, stat) {
                            return Err((
                                idx,
                                QuasarTreeError::BadVersion {
                                    path: norm,
                                    expected: stat.version,
                                    actual: ov.node.stat.version,
                                },
                            ));
                        }
                        if let Some(mr) = ov.orig_mod_rev {
                            batch_checks.push(BatchOp::CheckRev {
                                key: znode_key(&norm),
                                expected_rev: mr,
                            });
                        }
                        results.push(QuasarTreeOpResult::Check);
                    }
                    QuasarTreeOp::SetAcl {
                        path,
                        acls,
                        version,
                    } => {
                        let norm = validate_znode_path(path).map_err(|e| (idx, e))?;
                        let resolved = validate_and_resolve_acls(acls, &identities)
                            .map_err(|e| (idx, e))?;
                        let Some(mut ov) = fetch(self, &mut overlay, &norm)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted)
                        else {
                            return Err((idx, QuasarTreeError::NoNode(norm)));
                        };
                        self.check_acl_perm(&norm, &ov.node.acls, &identities, ACL_PERM_ADMIN)
                            .map_err(|e| (idx, e))?;
                        if *version != -1 && ov.node.stat.aversion != *version {
                            return Err((
                                idx,
                                QuasarTreeError::BadVersion {
                                    path: norm,
                                    expected: *version,
                                    actual: ov.node.stat.aversion,
                                },
                            ));
                        }
                        ov.node.stat.aversion += 1;
                        ov.node.acls = resolved;
                        ov.dirty = true;
                        let stat = ov.node.stat.clone();
                        overlay.insert(norm, Some(ov));
                        results.push(QuasarTreeOpResult::Set { stat });
                    }
                }
            }

            let mut batch_ops = batch_checks;
            for (path, ov_opt) in &overlay {
                let Some(ov) = ov_opt else { continue };
                if !ov.dirty {
                    continue;
                }
                let key = znode_key(path);
                if ov.deleted {
                    if let Some(mr) = ov.orig_mod_rev {
                        batch_ops.push(BatchOp::Delete {
                            key,
                            expected_rev: Some(mr),
                        });
                    }
                } else if let Some(mr) = ov.orig_mod_rev {
                    batch_ops.push(BatchOp::PutOrUpdate {
                        key,
                        value: ov.node.encode().map_err(|e| (0, e))?,
                        expected_rev: Some(mr),
                        lease: 0,
                    });
                } else {
                    batch_ops.push(BatchOp::Create {
                        key,
                        value: ov.node.encode().map_err(|e| (0, e))?,
                        lease: 0,
                    });
                }
            }

            if batch_ops.is_empty() {
                let zxid = self.read_barrier(None).await.map_err(|e| (0, e))?;
                return Ok((results, zxid));
            }

            let (rev, ok) = self
                .backend
                .commit_batch(batch_ops)
                .await
                .map_err(|e| (0, QuasarTreeError::Backend(e)))?;
            if ok {
                if !newly_verified_seq_parents.is_empty() {
                    self.verified_seq_parents
                        .lock()
                        .unwrap()
                        .extend(newly_verified_seq_parents);
                }
                let zxid = self.read_barrier(Some(rev)).await.map_err(|e| (0, e))?;
                for res in &mut results {
                    match res {
                        QuasarTreeOpResult::Create { stat, .. } => {
                            stat.czxid = rev;
                            stat.mzxid = rev;
                            stat.pzxid = rev;
                        }
                        QuasarTreeOpResult::Set { stat } => {
                            stat.mzxid = rev;
                        }
                        QuasarTreeOpResult::Delete | QuasarTreeOpResult::Check => {}
                    }
                }
                return Ok((results, zxid));
            }
            tokio::time::sleep(Duration::from_millis(1 + ((attempt as u64) % 5))).await;
        }

        Err((
            0,
            QuasarTreeError::Backend(BackendError::Internal(
                "quasar_tree transaction aborted due to concurrent modification".into(),
            )),
        ))
    }
}

#[cfg(test)]
mod reaper_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::cluster::{QuasarBackend, QuasarConfig};
    use tempfile::TempDir;

    pub(super) async fn open_test_tree() -> (TempDir, Arc<dyn StorageBackend>, Arc<QuasarTree>) {
        let dir = TempDir::new().unwrap();
        let cfg = QuasarConfig {
            data_dir: dir.path().to_path_buf(),
            node_id: "quasar-tree-seq-test".into(),
            listen_addr: String::new(),
            advertise_addr: String::new(),
            peers: Vec::new(),
            quorum: 1,
            heartbeat_interval: Duration::from_millis(200),
            lease_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: false,
            bft: None,
            peer_tls: None,
        };
        let qb = QuasarBackend::open(cfg).await.unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(qb);
        backend.start().await.unwrap();
        let adapter = QuasarTree::start(Arc::clone(&backend)).await.unwrap();
        (dir, backend, adapter)
    }

    /// Overwrites a parent znode directly in the KV backend to simulate `quasarmigrate`
    /// importing children while leaving `next_seq` and/or `cversion` behind existing children.
    async fn overwrite_parent_counters(
        backend: &Arc<dyn StorageBackend>,
        path: &str,
        cversion: i32,
        next_seq: u64,
    ) {
        let (_, kv_opt) = backend.get(&znode_key(path), 0, false).await.unwrap();
        let kv = kv_opt.expect("parent znode must exist");
        let mut zn = StoredZNode::decode(&kv.value).unwrap();
        zn.stat.cversion = cversion;
        zn.next_seq = next_seq;
        let (_, ok) = backend
            .commit_batch(vec![BatchOp::PutOrUpdate {
                key: kv.key,
                value: zn.encode().unwrap(),
                expected_rev: Some(kv.mod_revision),
                lease: 0,
            }])
            .await
            .unwrap();
        assert!(ok, "overwrite_parent_counters CAS failed");
    }

    #[tokio::test]
    async fn sequential_create_advances_past_migrated_children_zero_cversion_and_lagging_seq() {
        let (_dir, backend, adapter) = open_test_tree().await;

        // Case 1: Migrated parent with pre-existing log-0000000000..log-0000000005 and cversion=0, next_seq=0.
        adapter
            .create("/log", Vec::new(), CreateMode::Persistent, None)
            .await
            .unwrap();
        for i in 0..=5 {
            adapter
                .create(
                    &format!("/log/log-{i:010}"),
                    format!("migrated-{i}").into_bytes(),
                    CreateMode::Persistent,
                    None,
                )
                .await
                .unwrap();
        }
        overwrite_parent_counters(&backend, "/log", 0, 0).await;

        // Single sequential create MUST jump to log-0000000006 (zero NodeExists!) and persist counters.
        let (created_single, _, _) = adapter
            .create("/log/log-", b"entry-6".to_vec(), CreateMode::PersistentSequential, None)
            .await
            .expect("single sequential create must not collide with migrated children");
        assert_eq!(created_single, "/log/log-0000000006");

        let (parent_node, _) = adapter.load_znode("/log").await.unwrap().unwrap();
        assert_eq!(parent_node.next_seq, 7);
        assert!(parent_node.stat.cversion >= 7);

        // Multi transaction sequential create MUST continue strictly monotonically (log-0000000007, 0000000008).
        let (res, _) = adapter
            .multi(
                vec![
                    QuasarTreeOp::Create {
                        path: "/log/log-".into(),
                        data: b"entry-7".to_vec(),
                        mode: CreateMode::PersistentSequential,
                        acls: vec![Acl::world_anyone_all()],
                    },
                    QuasarTreeOp::Create {
                        path: "/log/log-".into(),
                        data: b"entry-8".to_vec(),
                        mode: CreateMode::PersistentSequential,
                        acls: vec![Acl::world_anyone_all()],
                    },
                ],
                None,
            )
            .await
            .expect("multi sequential create must advance monotonically");
        match &res[0] {
            QuasarTreeOpResult::Create { path, .. } => assert_eq!(path, "/log/log-0000000007"),
            other => panic!("unexpected op 0 result: {other:?}"),
        }
        match &res[1] {
            QuasarTreeOpResult::Create { path, .. } => assert_eq!(path, "/log/log-0000000008"),
            other => panic!("unexpected op 1 result: {other:?}"),
        }

        // Case 2: Migrated parent where old log entries 0..4888 were pruned and only
        // log-0000004889..log-0000004898 exist, with next_seq=0, cversion=0.
        adapter
            .create("/log_gap", Vec::new(), CreateMode::Persistent, None)
            .await
            .unwrap();
        for i in 4889..=4898 {
            adapter
                .create(
                    &format!("/log_gap/log-{i:010}"),
                    format!("migrated-{i}").into_bytes(),
                    CreateMode::Persistent,
                    None,
                )
                .await
                .unwrap();
        }
        overwrite_parent_counters(&backend, "/log_gap", 0, 0).await;

        let (res_gap, _) = adapter
            .multi(
                vec![
                    QuasarTreeOp::Create {
                        path: "/log_gap/log-".into(),
                        data: b"entry-4899".to_vec(),
                        mode: CreateMode::PersistentSequential,
                        acls: vec![Acl::world_anyone_all()],
                    },
                    QuasarTreeOp::CreateIfNotExists {
                        path: "/log_gap/log-".into(),
                        data: b"entry-4900".to_vec(),
                        mode: CreateMode::PersistentSequential,
                        acls: vec![Acl::world_anyone_all()],
                    },
                ],
                None,
            )
            .await
            .expect("multi sequential create on gapped migrated parent must jump past max");
        match &res_gap[0] {
            QuasarTreeOpResult::Create { path, .. } => assert_eq!(path, "/log_gap/log-0000004899"),
            other => panic!("unexpected op 0 result: {other:?}"),
        }
        match &res_gap[1] {
            QuasarTreeOpResult::Create { path, .. } => assert_eq!(path, "/log_gap/log-0000004900"),
            other => panic!("unexpected op 1 result: {other:?}"),
        }

        // Case 3: Lagging next_seq that collides directly mid-stream (live wedged state:
        // next_seq == 4889 while log-0000004889..log-0000004900 already exist).
        overwrite_parent_counters(&backend, "/log_gap", 9798, 4889).await;
        let (res_wedge, _) = adapter
            .multi(
                vec![QuasarTreeOp::Create {
                    path: "/log_gap/log-".into(),
                    data: b"entry-4901".to_vec(),
                    mode: CreateMode::PersistentSequential,
                    acls: vec![Acl::world_anyone_all()],
                }],
                None,
            )
            .await
            .expect("lagging next_seq collision must self-heal past max existing child");
        match &res_wedge[0] {
            QuasarTreeOpResult::Create { path, .. } => assert_eq!(path, "/log_gap/log-0000004901"),
            other => panic!("unexpected op 0 result: {other:?}"),
        }
        // Verify pre-existing log-0000004889 data was NOT overwritten.
        let (orig_data, _, _, _) = adapter.get("/log_gap/log-0000004889", false).await.unwrap();
        assert_eq!(orig_data, b"migrated-4889");

        backend.stop().await;
    }

    #[tokio::test]
    async fn concurrent_sequential_creates_in_multi_never_collide() {
        let (_dir, backend, adapter) = open_test_tree().await;
        adapter
            .create("/concurrent", Vec::new(), CreateMode::Persistent, None)
            .await
            .unwrap();
        for i in 0..3 {
            adapter
                .create(
                    &format!("/concurrent/log-{i:010}"),
                    b"pre".to_vec(),
                    CreateMode::Persistent,
                    None,
                )
                .await
                .unwrap();
        }
        overwrite_parent_counters(&backend, "/concurrent", 0, 0).await;

        let mut handles = Vec::new();
        for worker in 0..8usize {
            let ad = Arc::clone(&adapter);
            handles.push(tokio::spawn(async move {
                let (res, _) = ad
                    .multi(
                        vec![
                            QuasarTreeOp::Create {
                                path: "/concurrent/log-".into(),
                                data: format!("w{worker}-a").into_bytes(),
                                mode: CreateMode::PersistentSequential,
                                acls: vec![Acl::world_anyone_all()],
                            },
                            QuasarTreeOp::Create {
                                path: "/concurrent/log-".into(),
                                data: format!("w{worker}-b").into_bytes(),
                                mode: CreateMode::PersistentSequential,
                                acls: vec![Acl::world_anyone_all()],
                            },
                        ],
                        None,
                    )
                    .await
                    .expect("concurrent multi sequential create must succeed");
                let mut paths = Vec::new();
                for r in res {
                    if let QuasarTreeOpResult::Create { path, .. } = r {
                        paths.push(path);
                    }
                }
                paths
            }));
        }

        let mut all_created = std::collections::BTreeSet::new();
        for h in handles {
            for p in h.await.unwrap() {
                assert!(
                    p.as_str() >= "/concurrent/log-0000000003",
                    "created path {p} must be strictly past migrated log-0000000002"
                );
                assert!(all_created.insert(p.clone()), "duplicate sequential path {p}");
            }
        }
        assert_eq!(all_created.len(), 16);

        backend.stop().await;
    }

    #[tokio::test]
    async fn post_startup_lagging_nonzero_next_seq_self_heals_past_max_existing() {
        let (_dir, backend, adapter) = open_test_tree().await;

        // Simulate ClickHouse /log where entries 0..642037 were already GC'd and only
        // log-0000642038..log-0000642039 remain, plus a second distinct prefix `block-`
        // under a partition parent.
        adapter
            .create("/ch_log", Vec::new(), CreateMode::Persistent, None)
            .await
            .unwrap();
        for i in 642_038..=642_039u64 {
            adapter
                .create(
                    &format!("/ch_log/log-{i:010}"),
                    format!("live-{i}").into_bytes(),
                    CreateMode::Persistent,
                    None,
                )
                .await
                .unwrap();
        }
        adapter
            .create("/block_numbers", Vec::new(), CreateMode::Persistent, None)
            .await
            .unwrap();
        adapter
            .create("/block_numbers/202612", Vec::new(), CreateMode::Persistent, None)
            .await
            .unwrap();
        adapter
            .create(
                "/block_numbers/202612/block-0000009000",
                b"blk-9000".to_vec(),
                CreateMode::Persistent,
                None,
            )
            .await
            .unwrap();

        // Corrupt persisted counters to lagging non-zero values whose candidate paths
        // (log-0000142524 and block-0000001234) were already GC'd (so !collided && seq > 0).
        overwrite_parent_counters(&backend, "/ch_log", 142_524, 142_524).await;
        overwrite_parent_counters(&backend, "/block_numbers/202612", 1_234, 1_234).await;

        // Drop the old adapter and start a fresh one to simulate process restart with
        // an empty `verified_seq_parents` cache.
        drop(adapter);
        let restarted = QuasarTree::start(Arc::clone(&backend)).await.unwrap();

        // First, an aborted multi() containing a sequential create MUST NOT mark the
        // prefix verified before the healed next_seq is actually committed.
        let abort_err = restarted
            .multi(
                vec![
                    QuasarTreeOp::Create {
                        path: "/ch_log/log-".into(),
                        data: b"aborted".to_vec(),
                        mode: CreateMode::PersistentSequential,
                        acls: vec![Acl::world_anyone_all()],
                    },
                    QuasarTreeOp::CheckVersion {
                        path: "/ch_log".into(),
                        version: 999_999,
                    },
                ],
                None,
            )
            .await
            .expect_err("multi with bad CheckVersion must abort");
        assert!(matches!(abort_err, QuasarTreeError::BadVersion { .. }));

        // Persisted counter is still lagging after the aborted tx.
        let (lagging_parent, _) = restarted.load_znode("/ch_log").await.unwrap().unwrap();
        assert_eq!(lagging_parent.next_seq, 142_524);

        // First committed post-startup sequential create MUST still scan max_existing
        // (642039) and allocate log-0000642040 instead of regressing to log-0000142524.
        let (created_log, _, _) = restarted
            .create(
                "/ch_log/log-",
                b"entry-642040".to_vec(),
                CreateMode::PersistentSequential,
                None,
            )
            .await
            .expect("post-startup lagging non-zero next_seq must self-heal");
        assert_eq!(created_log, "/ch_log/log-0000642040");

        let (healed_parent, _) = restarted.load_znode("/ch_log").await.unwrap().unwrap();
        assert_eq!(healed_parent.next_seq, 642_041);
        assert!(healed_parent.stat.cversion >= 642_041);
        assert!(
            restarted.load_znode("/ch_log/log-0000142524").await.unwrap().is_none(),
            "must never allocate invisible regressed entry behind max_existing"
        );

        // Independent (parent, base_name) watermark on /block_numbers/202612 must also
        // self-heal past block-0000009000 on its first post-startup allocation.
        let (created_blk, _, _) = restarted
            .create(
                "/block_numbers/202612/block-",
                b"blk-9001".to_vec(),
                CreateMode::PersistentSequential,
                None,
            )
            .await
            .expect("block_numbers lagging non-zero next_seq must self-heal");
        assert_eq!(created_blk, "/block_numbers/202612/block-0000009001");

        // Subsequent allocations take the fast path and remain strictly monotonic.
        let (res, _) = restarted
            .multi(
                vec![
                    QuasarTreeOp::Create {
                        path: "/ch_log/log-".into(),
                        data: b"entry-642041".to_vec(),
                        mode: CreateMode::PersistentSequential,
                        acls: vec![Acl::world_anyone_all()],
                    },
                    QuasarTreeOp::Create {
                        path: "/ch_log/log-".into(),
                        data: b"entry-642042".to_vec(),
                        mode: CreateMode::PersistentSequential,
                        acls: vec![Acl::world_anyone_all()],
                    },
                ],
                None,
            )
            .await
            .expect("subsequent fast-path allocations must stay monotonic");
        match &res[0] {
            QuasarTreeOpResult::Create { path, .. } => assert_eq!(path, "/ch_log/log-0000642041"),
            other => panic!("unexpected op 0 result: {other:?}"),
        }
        match &res[1] {
            QuasarTreeOpResult::Create { path, .. } => assert_eq!(path, "/ch_log/log-0000642042"),
            other => panic!("unexpected op 1 result: {other:?}"),
        }

        backend.stop().await;
    }
}

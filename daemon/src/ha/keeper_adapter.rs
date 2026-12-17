// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! LP-0400 Keeper-Compatible Protocol Adapter over Quasar Finalized Log.
//!
//! Terminates Datastore `KeeperStorage` coordination semantics (`create`, `set`,
//! `delete`, `get`, `exists`, `get_children`, atomic `multi` transactions,
//! sessions, sequential & ephemeral znodes, watches, and read-after-write
//! barriers) directly in the shared Quasar finalized log (`StorageBackend`).
//!
//! There is **zero Keeper/NuRaft consensus engine underneath**: every mutation
//! is ordered and finalized through Quasar (4-voter BLS `QuorumCert` when BFT
//! mode is active) and watches fire strictly from finalized log revisions.

use crate::ha::backend::{
    BackendError, BackendStatus, BatchOp, EventBatch, KeyValue, StorageBackend,
};
use lux_consensus::sha256;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinHandle;

const ZNODE_PREFIX: &str = "/lp0400/znodes";
const SESSION_PREFIX: &str = "/lp0400/sessions";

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

pub fn validate_znode_path(path: &str) -> Result<String, KeeperError> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(KeeperError::BadArguments(format!(
            "znode path must start with '/': {path:?}"
        )));
    }
    if path == "/" {
        return Ok("/".to_string());
    }
    if path.ends_with('/') {
        return Err(KeeperError::BadArguments(format!(
            "znode path must not have trailing '/': {path:?}"
        )));
    }
    for seg in path[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(KeeperError::BadArguments(format!(
                "invalid znode path segment {seg:?} in {path:?}"
            )));
        }
    }
    Ok(path.to_string())
}

fn parent_and_name(path: &str) -> Result<(String, String), KeeperError> {
    let norm = validate_znode_path(path)?;
    if norm == "/" {
        return Err(KeeperError::BadArguments("root '/' has no parent".into()));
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

fn parent_and_name_for_create(path: &str, sequential: bool) -> Result<(String, String), KeeperError> {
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
pub struct ZNodeStat {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredZNode {
    data: Vec<u8>,
    stat: ZNodeStat,
    next_seq: u64,
}

impl StoredZNode {
    fn encode(&self) -> Result<Vec<u8>, KeeperError> {
        serde_json::to_vec(self)
            .map_err(|e| KeeperError::Backend(BackendError::Internal(format!("encode znode: {e}"))))
    }

    fn decode(bytes: &[u8]) -> Result<Self, KeeperError> {
        serde_json::from_slice(bytes)
            .map_err(|e| KeeperError::Backend(BackendError::Internal(format!("decode znode: {e}"))))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSession {
    session_id: i64,
    ttl_ms: u64,
    expires_at_ms: u64,
}

impl StoredSession {
    fn encode(&self) -> Result<Vec<u8>, KeeperError> {
        serde_json::to_vec(self).map_err(|e| {
            KeeperError::Backend(BackendError::Internal(format!("encode session: {e}")))
        })
    }

    fn decode(bytes: &[u8]) -> Result<Self, KeeperError> {
        serde_json::from_slice(bytes).map_err(|e| {
            KeeperError::Backend(BackendError::Internal(format!("decode session: {e}")))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeeperError {
    NoNode(String),
    NodeExists(String),
    NotEmpty(String),
    BadVersion {
        path: String,
        expected: i32,
        actual: i32,
    },
    NoChildrenForEphemerals(String),
    SessionExpired(i64),
    BadArguments(String),
    Backend(BackendError),
}

impl fmt::Display for KeeperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoNode(p) => write!(f, "keeper: no node at {p}"),
            Self::NodeExists(p) => write!(f, "keeper: node already exists at {p}"),
            Self::NotEmpty(p) => write!(f, "keeper: node not empty at {p}"),
            Self::BadVersion {
                path,
                expected,
                actual,
            } => write!(
                f,
                "keeper: bad version at {path}: expected {expected}, actual {actual}"
            ),
            Self::NoChildrenForEphemerals(p) => {
                write!(f, "keeper: ephemeral parent {p} cannot have children")
            }
            Self::SessionExpired(id) => write!(f, "keeper: session {id} expired or missing"),
            Self::BadArguments(m) => write!(f, "keeper: bad arguments: {m}"),
            Self::Backend(e) => write!(f, "keeper backend: {e}"),
        }
    }
}

impl std::error::Error for KeeperError {}

impl From<BackendError> for KeeperError {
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
pub struct KeeperWatchEvent {
    pub event_type: WatchEventType,
    pub path: String,
    pub zxid: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeeperOp {
    Create {
        path: String,
        data: Vec<u8>,
        mode: CreateMode,
    },
    Set {
        path: String,
        data: Vec<u8>,
        version: i32,
    },
    Delete {
        path: String,
        version: i32,
    },
    CheckVersion {
        path: String,
        version: i32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeeperOpResult {
    Create { path: String, stat: ZNodeStat },
    Set { stat: ZNodeStat },
    Delete,
    Check,
}

#[derive(Debug, Clone)]
pub struct SessionHandle {
    pub session_id: i64,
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
    Oneshot(oneshot::Sender<KeeperWatchEvent>),
    Session {
        session_id: i64,
        tx: mpsc::UnboundedSender<KeeperWatchEvent>,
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

    fn register(&mut self, path: &str, kind: WatchKind) -> oneshot::Receiver<KeeperWatchEvent> {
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
        tx: mpsc::UnboundedSender<KeeperWatchEvent>,
    ) {
        let entries = self.by_path.entry(path.to_string()).or_default();
        // Deduplicate per (session_id, path, kind) like ZooKeeper/ClickHouse Keeper.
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
                let ev = KeeperWatchEvent {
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

/// LP-0400 Keeper-compatible protocol adapter backed directly by Quasar's finalized log.
pub struct KeeperAdapter {
    backend: Arc<dyn StorageBackend>,
    watches: Arc<Mutex<WatchRegistry>>,
    last_committed_zxid: Arc<AtomicI64>,
    barrier_notify: Arc<Notify>,
    watch_task: Mutex<Option<JoinHandle<()>>>,
}

impl KeeperAdapter {
    /// Opens an LP-0400 Keeper adapter over `backend` and starts the finalized watch pump.
    pub async fn start(backend: Arc<dyn StorageBackend>) -> Result<Arc<Self>, KeeperError> {
        let cur_rev = backend.current_revision().await?;
        let watches = Arc::new(Mutex::new(WatchRegistry::new()));
        let last_committed_zxid = Arc::new(AtomicI64::new(cur_rev));
        let barrier_notify = Arc::new(Notify::new());

        let adapter = Arc::new(Self {
            backend: Arc::clone(&backend),
            watches: Arc::clone(&watches),
            last_committed_zxid: Arc::clone(&last_committed_zxid),
            barrier_notify: Arc::clone(&barrier_notify),
            watch_task: Mutex::new(None),
        });

        adapter.ensure_root_initialized().await?;

        let start_from = adapter.backend.current_revision().await?.saturating_add(1);
        let mut wr = adapter.backend.watch(start_from).await;
        if let Some(err) = wr.error {
            return Err(KeeperError::Backend(err));
        }

        let w_reg = Arc::clone(&watches);
        let zxid_ref = Arc::clone(&last_committed_zxid);
        let b_notify = Arc::clone(&barrier_notify);
        let task = tokio::spawn(async move {
            while let Some(batch) = wr.events.recv().await {
                Self::dispatch_finalized_batch(&w_reg, &zxid_ref, &b_notify, batch);
            }
        });
        *adapter.watch_task.lock().unwrap() = Some(task);
        Ok(adapter)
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

    pub fn watch_count(&self) -> usize {
        self.watches.lock().unwrap().total_watches()
    }

    pub fn register_session_watch(
        &self,
        session_id: i64,
        path: &str,
        kind: WatchKind,
        tx: mpsc::UnboundedSender<KeeperWatchEvent>,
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

    pub async fn is_session_alive(&self, session_id: i64) -> Result<bool, KeeperError> {
        Ok(match self.load_session(session_id).await? {
            Some((sess, _)) => sess.expires_at_ms > now_millis(),
            None => false,
        })
    }

    pub async fn znode_stats_summary(&self) -> Result<(usize, usize), KeeperError> {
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
    pub async fn read_barrier(&self, min_zxid: Option<i64>) -> Result<i64, KeeperError> {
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
                    return Err(KeeperError::Backend(BackendError::Internal(format!(
                        "keeper read barrier timed out waiting for zxid {target} (at {cur})"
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
                if let Ok((parent, _)) = parent_and_name(zpath) {
                    if !child_notified_parents.contains(&parent) {
                        child_notified_parents.push(parent);
                    }
                }
            } else if ev.delete {
                reg.fire(zpath, WatchEventType::NodeDeleted, zxid);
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

    async fn ensure_root_initialized(&self) -> Result<(), KeeperError> {
        let (_, existing) = self.backend.get(&znode_key("/"), 0, false).await?;
        if existing.is_some() {
            return Ok(());
        }
        let root = StoredZNode {
            data: Vec::new(),
            stat: ZNodeStat {
                czxid: 1,
                mzxid: 1,
                pzxid: 1,
                ..Default::default()
            },
            next_seq: 0,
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
            Err(e) => Err(KeeperError::Backend(e)),
        }
    }

    async fn load_znode(&self, path: &str) -> Result<Option<(StoredZNode, KeyValue)>, KeeperError> {
        let (_, kv_opt) = self.backend.get(&znode_key(path), 0, false).await?;
        let Some(kv) = kv_opt else {
            return Ok(None);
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
        Ok(Some((node, kv)))
    }

    async fn load_session(&self, session_id: i64) -> Result<Option<(StoredSession, KeyValue)>, KeeperError> {
        let (_, kv_opt) = self.backend.get(&session_key(session_id), 0, false).await?;
        let Some(kv) = kv_opt else {
            return Ok(None);
        };
        let sess = StoredSession::decode(&kv.value)?;
        Ok(Some((sess, kv)))
    }

    // ── Session Management ───────────────────────────────────────────────────

    pub async fn create_session(&self, ttl: Duration) -> Result<SessionHandle, KeeperError> {
        let ttl_ms = ttl.as_millis().max(1000) as u64;
        let lease_secs = ttl.as_secs().max(1) as i64;
        let rev = self.backend.current_revision().await?;
        // Deterministic candidate id derived from log revision + local atomic salt; loop on collision.
        let mut candidate = rev.saturating_add(1).max(1);
        loop {
            let sess = StoredSession {
                session_id: candidate,
                ttl_ms,
                expires_at_ms: now_millis().saturating_add(ttl_ms),
            };
            match self
                .backend
                .create(&session_key(candidate), sess.encode()?, lease_secs)
                .await
            {
                Ok(created_rev) => {
                    self.last_committed_zxid
                        .fetch_max(created_rev, Ordering::AcqRel);
                    return Ok(SessionHandle {
                        session_id: candidate,
                        ttl,
                        created_zxid: created_rev,
                    });
                }
                Err(BackendError::KeyExists) => candidate += 1,
                Err(e) => return Err(KeeperError::Backend(e)),
            }
        }
    }

    pub async fn heartbeat_session(
        &self,
        session_id: i64,
        ttl: Duration,
    ) -> Result<(), KeeperError> {
        let Some((mut sess, kv)) = self.load_session(session_id).await? else {
            return Err(KeeperError::SessionExpired(session_id));
        };
        if sess.expires_at_ms <= now_millis() {
            return Err(KeeperError::SessionExpired(session_id));
        }
        let ttl_ms = ttl.as_millis().max(1000) as u64;
        let lease_secs = ttl.as_secs().max(1) as i64;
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
        if !ok {
            return Err(KeeperError::SessionExpired(session_id));
        }
        self.last_committed_zxid.fetch_max(rev, Ordering::AcqRel);
        Ok(())
    }

    /// Closes a session and atomically deletes all ephemeral znodes it owns in a single
    /// Quasar finalized batch.
    pub async fn close_session(&self, session_id: i64) -> Result<i64, KeeperError> {
        self.destroy_session_and_ephemerals(session_id).await
    }

    /// Reaps any expired sessions whose `expires_at_ms <= now` (or whose backing lease
    /// expired), deleting all owned ephemeral znodes atomically through Quasar.
    pub async fn reap_expired_sessions(&self) -> Result<Vec<i64>, KeeperError> {
        let now = now_millis();
        let (_, sess_kvs) = self
            .backend
            .list(&format!("{SESSION_PREFIX}/"), &format!("{SESSION_PREFIX}0"), 0, 0, false)
            .await?;
        let mut active_sessions = HashMap::new();
        let mut expired_ids = Vec::new();
        for kv in sess_kvs {
            if let Ok(sess) = StoredSession::decode(&kv.value) {
                if sess.expires_at_ms <= now {
                    expired_ids.push(sess.session_id);
                } else {
                    active_sessions.insert(sess.session_id, ());
                }
            }
        }
        for sid in &expired_ids {
            let _ = self.destroy_session_and_ephemerals(*sid).await;
        }

        // Also sweep any orphaned ephemeral znodes whose session key already expired via TTL.
        let (_, znode_kvs) = self
            .backend
            .list(&format!("{ZNODE_PREFIX}/"), &format!("{ZNODE_PREFIX}0"), 0, 0, false)
            .await?;
        let mut orphaned_sids = Vec::new();
        for kv in znode_kvs {
            if let Ok(zn) = StoredZNode::decode(&kv.value) {
                let owner = zn.stat.ephemeral_owner;
                if owner != 0 && !active_sessions.contains_key(&owner) && !orphaned_sids.contains(&owner) {
                    if self.load_session(owner).await?.is_none() {
                        orphaned_sids.push(owner);
                    }
                }
            }
        }
        for sid in &orphaned_sids {
            let _ = self.destroy_session_and_ephemerals(*sid).await;
            if !expired_ids.contains(sid) {
                expired_ids.push(*sid);
            }
        }
        Ok(expired_ids)
    }

    async fn destroy_session_and_ephemerals(&self, session_id: i64) -> Result<i64, KeeperError> {
        const MAX_CAS_RETRIES: u32 = 8;
        for attempt in 0..MAX_CAS_RETRIES {
            let mut ops = Vec::new();
            if let Some((_, sess_kv)) = self.load_session(session_id).await? {
                ops.push(BatchOp::Delete {
                    key: sess_kv.key,
                    expected_rev: Some(sess_kv.mod_revision),
                });
            }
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

            let mut parent_decrements: BTreeMap<String, i32> = BTreeMap::new();
            let mut ephem_deletes = Vec::new();
            for kv in znode_kvs {
                let Some(zpath) = kv.key.strip_prefix(ZNODE_PREFIX) else {
                    continue;
                };
                if zpath == "/" {
                    continue;
                }
                if let Ok(zn) = StoredZNode::decode(&kv.value) {
                    if zn.stat.ephemeral_owner == session_id {
                        let zpath_owned = zpath.to_string();
                        if let Ok((parent, _)) = parent_and_name(&zpath_owned) {
                            *parent_decrements.entry(parent).or_insert(0) += 1;
                        }
                        ephem_deletes.push((zpath_owned, kv.key, kv.mod_revision));
                    }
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
            for (_, key, mod_rev) in ephem_deletes {
                ops.push(BatchOp::Delete {
                    key,
                    expected_rev: Some(mod_rev),
                });
            }

            if ops.is_empty() {
                return Ok(self.backend.current_revision().await?);
            }
            let (rev, ok) = self.backend.commit_batch(ops).await?;
            if ok {
                self.last_committed_zxid.fetch_max(rev, Ordering::AcqRel);
                return Ok(rev);
            }
            tokio::time::sleep(Duration::from_millis(2 + (attempt as u64 * 3))).await;
        }
        Err(KeeperError::Backend(BackendError::Internal(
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
    ) -> Result<(String, ZNodeStat, i64), KeeperError> {
        let (results, zxid) = self
            .multi(
                vec![KeeperOp::Create {
                    path: path.to_string(),
                    data,
                    mode,
                }],
                session_id,
            )
            .await?;
        match results.into_iter().next() {
            Some(KeeperOpResult::Create { path, stat }) => Ok((path, stat, zxid)),
            _ => unreachable!("single create must yield single Create result"),
        }
    }

    pub async fn set(
        &self,
        path: &str,
        data: Vec<u8>,
        expected_version: i32,
    ) -> Result<(ZNodeStat, i64), KeeperError> {
        let (results, zxid) = self
            .multi(
                vec![KeeperOp::Set {
                    path: path.to_string(),
                    data,
                    version: expected_version,
                }],
                None,
            )
            .await?;
        match results.into_iter().next() {
            Some(KeeperOpResult::Set { stat }) => Ok((stat, zxid)),
            _ => unreachable!("single set must yield single Set result"),
        }
    }

    pub async fn delete(&self, path: &str, expected_version: i32) -> Result<i64, KeeperError> {
        let (_, zxid) = self
            .multi(
                vec![KeeperOp::Delete {
                    path: path.to_string(),
                    version: expected_version,
                }],
                None,
            )
            .await?;
        Ok(zxid)
    }

    pub async fn get(
        &self,
        path: &str,
        watch: bool,
    ) -> Result<(Vec<u8>, ZNodeStat, i64, Option<oneshot::Receiver<KeeperWatchEvent>>), KeeperError>
    {
        let norm = validate_znode_path(path)?;
        let zxid = self.read_barrier(None).await?;
        let rx = if watch {
            Some(self.watches.lock().unwrap().register(&norm, WatchKind::Data))
        } else {
            None
        };
        let Some((node, _)) = self.load_znode(&norm).await? else {
            return Err(KeeperError::NoNode(norm));
        };
        Ok((node.data, node.stat, zxid, rx))
    }

    pub async fn get_with_watch_tx(
        &self,
        path: &str,
        watch: Option<(i64, mpsc::UnboundedSender<KeeperWatchEvent>)>,
    ) -> Result<(Vec<u8>, ZNodeStat, i64), KeeperError> {
        let norm = validate_znode_path(path)?;
        let zxid = self.read_barrier(None).await?;
        if let Some((sid, tx)) = &watch {
            self.watches
                .lock()
                .unwrap()
                .register_session(*sid, &norm, WatchKind::Data, tx.clone());
        }
        let Some((node, _)) = self.load_znode(&norm).await? else {
            if let Some((sid, _)) = watch {
                self.watches
                    .lock()
                    .unwrap()
                    .remove_session_watch(sid, &norm, Some(WatchKind::Data));
            }
            return Err(KeeperError::NoNode(norm));
        };
        Ok((node.data, node.stat, zxid))
    }

    pub async fn exists(
        &self,
        path: &str,
        watch: bool,
    ) -> Result<(Option<ZNodeStat>, i64, Option<oneshot::Receiver<KeeperWatchEvent>>), KeeperError>
    {
        let norm = validate_znode_path(path)?;
        let zxid = self.read_barrier(None).await?;
        let rx = if watch {
            Some(self.watches.lock().unwrap().register(&norm, WatchKind::Exists))
        } else {
            None
        };
        let stat = self.load_znode(&norm).await?.map(|(n, _)| n.stat);
        Ok((stat, zxid, rx))
    }

    pub async fn exists_with_watch_tx(
        &self,
        path: &str,
        watch: Option<(i64, mpsc::UnboundedSender<KeeperWatchEvent>)>,
    ) -> Result<(Option<ZNodeStat>, i64), KeeperError> {
        let norm = validate_znode_path(path)?;
        let zxid = self.read_barrier(None).await?;
        if let Some((sid, tx)) = watch {
            self.watches
                .lock()
                .unwrap()
                .register_session(sid, &norm, WatchKind::Exists, tx);
        }
        let stat = self.load_znode(&norm).await?.map(|(n, _)| n.stat);
        Ok((stat, zxid))
    }

    pub async fn get_children(
        &self,
        path: &str,
        watch: bool,
    ) -> Result<(Vec<String>, ZNodeStat, i64, Option<oneshot::Receiver<KeeperWatchEvent>>), KeeperError>
    {
        let norm = validate_znode_path(path)?;
        let zxid = self.read_barrier(None).await?;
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
        let Some((node, _)) = self.load_znode(&norm).await? else {
            return Err(KeeperError::NoNode(norm));
        };
        let children = self.list_direct_children(&norm).await?;
        Ok((children, node.stat, zxid, rx))
    }

    pub async fn get_children_with_watch_tx(
        &self,
        path: &str,
        watch: Option<(i64, mpsc::UnboundedSender<KeeperWatchEvent>)>,
    ) -> Result<(Vec<String>, ZNodeStat, i64), KeeperError> {
        let norm = validate_znode_path(path)?;
        let zxid = self.read_barrier(None).await?;
        if let Some((sid, tx)) = &watch {
            self.watches.lock().unwrap().register_session(
                *sid,
                &norm,
                WatchKind::Children,
                tx.clone(),
            );
        }
        let Some((node, _)) = self.load_znode(&norm).await? else {
            if let Some((sid, _)) = watch {
                self.watches
                    .lock()
                    .unwrap()
                    .remove_session_watch(sid, &norm, Some(WatchKind::Children));
            }
            return Err(KeeperError::NoNode(norm));
        };
        let children = self.list_direct_children(&norm).await?;
        Ok((children, node.stat, zxid))
    }

    async fn list_direct_children(&self, norm: &str) -> Result<Vec<String>, KeeperError> {
        let prefix = if norm == "/" {
            format!("{ZNODE_PREFIX}/")
        } else {
            format!("{ZNODE_PREFIX}{norm}/")
        };
        let mut end = prefix.clone();
        let last = end.pop().unwrap();
        end.push(char::from_u32(last as u32 + 1).unwrap());
        let (_, kvs) = self.backend.list(&prefix, &end, 0, 0, true).await?;
        let mut children = Vec::new();
        for kv in kvs {
            if let Some(rest) = kv.key.strip_prefix(&prefix) {
                if !rest.is_empty() && !rest.contains('/') {
                    children.push(rest.to_string());
                }
            }
        }
        children.sort();
        Ok(children)
    }

    /// Executes an atomic multi-op Keeper transaction in a single Quasar finalized batch.
    /// All operations see prior operations within the transaction; if any fails, zero
    /// mutations are submitted to consensus.
    pub async fn multi(
        &self,
        ops: Vec<KeeperOp>,
        session_id: Option<i64>,
    ) -> Result<(Vec<KeeperOpResult>, i64), KeeperError> {
        self.multi_indexed(ops, session_id).await.map_err(|(_, e)| e)
    }

    /// Like [`Self::multi`], but returns `(failed_op_index, error)` when a sub-operation fails,
    /// matching Apache ZooKeeper / ClickHouse Keeper wire semantics for `Multi` error replies.
    /// Automatically retries optimistic CAS conflicts caused by concurrent writers on shared
    /// parents (e.g. concurrent sequential creates under `/log/`).
    pub async fn multi_indexed(
        &self,
        ops: Vec<KeeperOp>,
        session_id: Option<i64>,
    ) -> Result<(Vec<KeeperOpResult>, i64), (usize, KeeperError)> {
        if ops.is_empty() {
            let zxid = self.read_barrier(None).await.map_err(|e| (0, e))?;
            return Ok((Vec::new(), zxid));
        }

        // Verify active session if any op creates an ephemeral node.
        let mut verified_session: Option<i64> = None;
        for (idx, op) in ops.iter().enumerate() {
            if let KeeperOp::Create { mode, .. } = op {
                if mode.is_ephemeral() {
                    let sid = session_id.ok_or_else(|| {
                        (
                            idx,
                            KeeperError::BadArguments(
                                "ephemeral znode requires active session_id".into(),
                            ),
                        )
                    })?;
                    if verified_session != Some(sid) {
                        let Some((sess, _)) =
                            self.load_session(sid).await.map_err(|e| (idx, e))?
                        else {
                            return Err((idx, KeeperError::SessionExpired(sid)));
                        };
                        if sess.expires_at_ms <= now_millis() {
                            return Err((idx, KeeperError::SessionExpired(sid)));
                        }
                        verified_session = Some(sid);
                    }
                }
            }
        }

        #[derive(Clone)]
        struct OverlayNode {
            node: StoredZNode,
            orig_mod_rev: Option<i64>,
            deleted: bool,
            dirty: bool,
        }

        async fn fetch<'a>(
            adapter: &KeeperAdapter,
            overlay: &'a mut BTreeMap<String, Option<OverlayNode>>,
            path: &str,
        ) -> Result<Option<OverlayNode>, KeeperError> {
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
            adapter: &KeeperAdapter,
            overlay: &BTreeMap<String, Option<OverlayNode>>,
            path: &str,
        ) -> Result<bool, KeeperError> {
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
            let kv_prefix = format!("{ZNODE_PREFIX}{prefix}");
            let mut kv_end = kv_prefix.clone();
            let last = kv_end.pop().unwrap();
            kv_end.push(char::from_u32(last as u32 + 1).unwrap());
            let (_, kvs) = adapter.backend.list(&kv_prefix, &kv_end, 0, 0, true).await?;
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

        const MAX_CAS_RETRIES: u32 = 16;
        for attempt in 0..MAX_CAS_RETRIES {
            let mut overlay: BTreeMap<String, Option<OverlayNode>> = BTreeMap::new();
            let mut batch_checks = Vec::<BatchOp>::new();
            let mut results = Vec::with_capacity(ops.len());
            let ts_ms = now_millis() as i64;

            for (idx, op) in ops.iter().enumerate() {
                match op {
                    KeeperOp::CheckVersion { path, version } => {
                        let norm = validate_znode_path(path).map_err(|e| (idx, e))?;
                        let Some(ov) = fetch(self, &mut overlay, &norm)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted)
                        else {
                            return Err((idx, KeeperError::NoNode(norm)));
                        };
                        if *version != -1 && ov.node.stat.version != *version {
                            return Err((
                                idx,
                                KeeperError::BadVersion {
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
                        results.push(KeeperOpResult::Check);
                    }
                    KeeperOp::Create { path, data, mode } => {
                        let (parent, base_name) =
                            parent_and_name_for_create(path, mode.is_sequential())
                                .map_err(|e| (idx, e))?;
                        let Some(mut parent_ov) = fetch(self, &mut overlay, &parent)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted)
                        else {
                            return Err((idx, KeeperError::NoNode(parent)));
                        };
                        if parent_ov.node.stat.ephemeral_owner != 0 {
                            return Err((idx, KeeperError::NoChildrenForEphemerals(parent)));
                        }

                        let actual_path = if mode.is_sequential() {
                            let seq = parent_ov.node.next_seq;
                            parent_ov.node.next_seq += 1;
                            if parent == "/" {
                                format!("/{base_name}{seq:010}")
                            } else {
                                format!("{parent}/{base_name}{seq:010}")
                            }
                        } else {
                            validate_znode_path(path).map_err(|e| (idx, e))?
                        };

                        let prev_entry = fetch(self, &mut overlay, &actual_path)
                            .await
                            .map_err(|e| (idx, e))?;
                        if prev_entry.as_ref().is_some_and(|o| !o.deleted) {
                            return Err((idx, KeeperError::NodeExists(actual_path)));
                        }
                        // Preserve orig_mod_rev if this path was deleted earlier in the same multi tx!
                        let preserved_orig_mod_rev =
                            prev_entry.and_then(|o| o.orig_mod_rev);

                        parent_ov.node.stat.cversion += 1;
                        parent_ov.node.stat.num_children += 1;
                        parent_ov.dirty = true;
                        overlay.insert(parent.clone(), Some(parent_ov));

                        let stat = ZNodeStat {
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
                        results.push(KeeperOpResult::Create {
                            path: actual_path,
                            stat,
                        });
                    }
                    KeeperOp::Set {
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
                            return Err((idx, KeeperError::NoNode(norm)));
                        };
                        if *version != -1 && ov.node.stat.version != *version {
                            return Err((
                                idx,
                                KeeperError::BadVersion {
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
                        results.push(KeeperOpResult::Set { stat });
                    }
                    KeeperOp::Delete { path, version } => {
                        let (parent, _) = parent_and_name(path).map_err(|e| (idx, e))?;
                        let norm = validate_znode_path(path).map_err(|e| (idx, e))?;
                        let Some(mut ov) = fetch(self, &mut overlay, &norm)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted)
                        else {
                            return Err((idx, KeeperError::NoNode(norm)));
                        };
                        if *version != -1 && ov.node.stat.version != *version {
                            return Err((
                                idx,
                                KeeperError::BadVersion {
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
                            return Err((idx, KeeperError::NotEmpty(norm)));
                        }
                        if let Some(mut parent_ov) = fetch(self, &mut overlay, &parent)
                            .await
                            .map_err(|e| (idx, e))?
                            .filter(|o| !o.deleted)
                        {
                            parent_ov.node.stat.cversion += 1;
                            parent_ov.node.stat.num_children =
                                (parent_ov.node.stat.num_children - 1).max(0);
                            parent_ov.dirty = true;
                            overlay.insert(parent, Some(parent_ov));
                        }
                        ov.deleted = true;
                        ov.dirty = true;
                        overlay.insert(norm, Some(ov));
                        results.push(KeeperOpResult::Delete);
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

            let (rev, ok) = self
                .backend
                .commit_batch(batch_ops)
                .await
                .map_err(|e| (0, KeeperError::Backend(e)))?;
            if ok {
                let zxid = self.read_barrier(Some(rev)).await.map_err(|e| (0, e))?;
                for res in &mut results {
                    match res {
                        KeeperOpResult::Create { stat, .. } => {
                            stat.czxid = rev;
                            stat.mzxid = rev;
                            stat.pzxid = rev;
                        }
                        KeeperOpResult::Set { stat } => {
                            stat.mzxid = rev;
                        }
                        KeeperOpResult::Delete | KeeperOpResult::Check => {}
                    }
                }
                return Ok((results, zxid));
            }
            tokio::time::sleep(Duration::from_millis(1 + ((attempt as u64) % 5))).await;
        }

        Err((
            0,
            KeeperError::Backend(BackendError::Internal(
                "keeper transaction aborted due to concurrent modification".into(),
            )),
        ))
    }
}

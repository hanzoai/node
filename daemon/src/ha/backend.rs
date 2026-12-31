// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! StorageBackend trait, backend selection, and shared conformance suite.

use std::fmt;
use tokio::sync::mpsc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendKind {
    Zapdb,
    Quasar,
    Base,
}

impl BackendKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "quasar" => Ok(Self::Quasar),
            "zapdb" | "zapdb-3" | "fjall" | "fjall-3" => Ok(Self::Zapdb),
            "base" | "hanzo-base" => Ok(Self::Base),
            other => Err(format!("unsupported HA storage backend: {other}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Zapdb => "zapdb",
            Self::Quasar => "quasar",
            Self::Base => "base",
        }
    }

    pub fn storage_engine(&self) -> &'static str {
        match self {
            Self::Zapdb | Self::Quasar => "zapdb-3",
            Self::Base => "base",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyValue {
    pub key: String,
    pub value: Vec<u8>,
    pub create_revision: i64,
    pub mod_revision: i64,
    pub version: i64,
    pub lease: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub create: bool,
    pub delete: bool,
    pub kv: KeyValue,
    pub prev_kv: Option<KeyValue>,
}

impl Event {
    pub fn in_range(&self, key: &str, end: &str) -> bool {
        key_in_range(&self.kv.key, key, end)
    }
}

pub fn key_in_range(k: &str, key: &str, end: &str) -> bool {
    key.is_empty() || (!end.is_empty() && k >= key && k < end) || k == key
}

/// The first key after all that begin with `prefix`, which ends in '/'.
pub fn below(prefix: &str) -> String {
    debug_assert!(prefix.ends_with('/'));
    format!("{}0", prefix.strip_suffix('/').unwrap_or(prefix))
}

/// Whether `key` is one level below `prefix`.
pub fn is_child(key: &str, prefix: &str) -> bool {
    key.strip_prefix(prefix).is_some_and(|rest| !rest.is_empty() && !rest.contains('/'))
}

#[derive(Debug, Clone, Default)]
pub struct EventBatch {
    pub events: Vec<Event>,
    pub current_rev: i64,
}

impl EventBatch {
    pub fn after(&self, rev: i64) -> Self {
        let mut idx = 0;
        while idx < self.events.len() && self.events[idx].kv.mod_revision <= rev {
            idx += 1;
        }
        Self {
            events: self.events[idx..].to_vec(),
            current_rev: self.current_rev,
        }
    }
}

pub struct WatchResult {
    pub current_revision: i64,
    pub compact_revision: i64,
    pub events: mpsc::Receiver<EventBatch>,
    pub error: Option<BackendError>,
}

#[derive(Debug, Clone, Default)]
pub struct BackendStatus {
    pub backend: String,
    pub storage_engine: String,
    pub node_id: String,
    pub writer_id: String,
    pub has_quorum: bool,
    pub term: u64,
    pub current_revision: i64,
    pub compact_revision: i64,
    pub alive_peers: Vec<String>,
    /// Configured quorum members (live membership when dynamically scaled).
    pub members: Vec<String>,
    /// Active strict-majority quorum threshold (`floor(n/2) + 1` by default).
    pub quorum: usize,
    pub db_size: i64,
    /// Why this node last could not take the writer role (empty when it could).
    pub last_sync_error: String,
    /// How many times it failed since start.
    pub sync_failures: u64,
}

impl BackendStatus {
    /// A follower can use its current writer despite a failed local election.
    pub(super) fn ready(&self) -> bool {
        self.has_quorum
            && !self.node_id.is_empty()
            && !self.writer_id.is_empty()
            && (self.writer_id != self.node_id || self.last_sync_error.is_empty())
    }
}

#[test]
fn readiness_tracks_quorum_and_the_current_writer() {
    let mut status = BackendStatus {
        node_id: "a".into(),
        ..BackendStatus::default()
    };
    assert!(!status.ready());
    status.has_quorum = true;
    assert!(!status.ready());
    status.writer_id = "a".into();
    assert!(status.ready(), "a new database can be at revision zero");
    status.last_sync_error = "term not persisted".into();
    assert!(!status.ready());
    status.writer_id = "b".into();
    assert!(status.ready(), "the last local failure belongs to an old election");
    status.has_quorum = false;
    assert!(!status.ready());
    status.has_quorum = true;
    status.writer_id = "a".into();
    status.last_sync_error.clear();
    status.sync_failures = 1;
    assert!(status.ready(), "a historical failure does not block recovery");
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError {
    KeyExists,
    Compacted { compact_rev: i64 },
    FutureRev,
    /// Nothing was applied anywhere; the caller may retry.
    NoLeader,
    /// The write was sent to replicas and no quorum answer arrived: it may still
    /// commit. The caller must treat it as neither applied nor rejected and must
    /// not retry it as a new write.
    OutcomeUnknown(String),
    Unsupported(String),
    Internal(String),
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyExists => write!(f, "etcdserver: duplicate key given in txn request"),
            Self::Compacted { .. } => {
                write!(f, "etcdserver: mvcc: required revision has been compacted")
            }
            Self::FutureRev => {
                write!(f, "etcdserver: mvcc: required revision is a future revision")
            }
            Self::NoLeader => write!(f, "etcdserver: no leader"),
            Self::OutcomeUnknown(m) => write!(f, "quasar: commit outcome unknown: {m}"),
            Self::Unsupported(m) => write!(f, "etcdserver: unsupported: {m}"),
            Self::Internal(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for BackendError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchOp {
    Create {
        key: String,
        value: Vec<u8>,
        lease: i64,
    },
    PutOrUpdate {
        key: String,
        value: Vec<u8>,
        expected_rev: Option<i64>,
        lease: i64,
    },
    Delete {
        key: String,
        expected_rev: Option<i64>,
    },
    CheckRev {
        key: String,
        expected_rev: i64,
    },
}

#[async_trait::async_trait]
pub trait StorageBackend: Send + Sync {
    async fn start(&self) -> Result<(), BackendError>;
    async fn stop(&self);
    async fn current_revision(&self) -> Result<i64, BackendError>;
    async fn get(
        &self,
        key: &str,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Option<KeyValue>), BackendError>;
    async fn list(
        &self,
        key: &str,
        end: &str,
        limit: i64,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Vec<KeyValue>), BackendError>;
    /// The keys one level below `prefix`, which ends in '/'. A store that keeps its keys in order
    /// steps over what lies below them instead of reading it.
    async fn children(
        &self,
        prefix: &str,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Vec<KeyValue>), BackendError> {
        let end = below(prefix);
        let (rev, mut kvs) = self.list(prefix, &end, 0, revision, keys_only).await?;
        kvs.retain(|kv| is_child(&kv.key, prefix));
        Ok((rev, kvs))
    }
    async fn count(&self, key: &str, end: &str, revision: i64) -> Result<(i64, i64), BackendError>;
    async fn create(&self, key: &str, value: Vec<u8>, lease: i64) -> Result<i64, BackendError>;
    async fn update(
        &self,
        key: &str,
        value: Vec<u8>,
        revision: i64,
        lease: i64,
    ) -> Result<(i64, Option<KeyValue>, bool), BackendError>;
    /// Reject a stale conditional write before admission. Once admitted, wait
    /// for its actual result. Backends with a queue also check at dequeue.
    async fn compare_before(
        &self,
        key: &str,
        value: Vec<u8>,
        revision: Option<i64>,
        deadline: tokio::time::Instant,
    ) -> Result<Option<i64>, BackendError> {
        if tokio::time::Instant::now() >= deadline {
            return Err(BackendError::NoLeader);
        }
        match revision {
            None => match self.create(key, value, 0).await {
                Ok(rev) => Ok(Some(rev)),
                Err(BackendError::KeyExists) => Ok(None),
                Err(e) => Err(e),
            },
            Some(rev) => self
                .update(key, value, rev, 0)
                .await
                .map(|(n, _, ok)| ok.then_some(n)),
        }
    }
    async fn delete(
        &self,
        key: &str,
        revision: i64,
    ) -> Result<(i64, Option<KeyValue>, bool), BackendError>;
    async fn compact(&self, revision: i64) -> Result<i64, BackendError>;
    async fn commit_batch(&self, ops: Vec<BatchOp>) -> Result<(i64, bool), BackendError> {
        let _ = ops;
        Err(BackendError::Unsupported("commit_batch not supported".into()))
    }
    async fn watch(&self, revision: i64) -> WatchResult;
    /// A hint for backends that can skip unrelated payloads before hydration.
    /// The adapter still filters deliveries so unfiltered backends work too.
    async fn watch_with_range(&self, revision: i64, _key: &str, _end: &str) -> WatchResult {
        self.watch(revision).await
    }
    async fn db_size(&self) -> Result<i64, BackendError>;
    /// Voluntarily step down from the Quasar leader/writer role before a planned
    /// rolling restart so a healthy peer can take leadership cleanly.
    /// Returns `Ok(true)` when leadership was yielded, `Ok(false)` when not applicable.
    async fn step_down(&self) -> Result<bool, BackendError> {
        Ok(false)
    }
    /// Live configured quorum member ids (used by HA promotion and elastic scaling).
    fn members(&self) -> Vec<String> {
        self.status().members
    }
    /// Live membership reconfiguration (`3 <-> 4 <-> 5`, etc.) committed through
    /// consensus. Recalculates strict >50% majority quorum (`n/2 + 1`) automatically.
    async fn reconfigure_members(
        &self,
        _peers: Vec<(String, String)>,
    ) -> Result<(Vec<String>, usize), BackendError> {
        Err(BackendError::Unsupported(
            "dynamic membership reconfiguration not supported by this backend".into(),
        ))
    }
    /// Probe the same quorum as status() without requiring database size accounting.
    fn has_quorum(&self) -> bool {
        self.status().has_quorum
    }
    /// Term and current revision for the transition ledger. As in status(),
    /// these local observations do not establish quorum or grant a lease.
    fn ledger_position(&self) -> (u64, i64) {
        let status = self.status();
        (status.term, status.current_revision)
    }
    /// Writer and quorum information for lease operations. Disk size is omitted.
    fn role_status(&self) -> BackendStatus {
        self.status()
    }
    fn status(&self) -> BackendStatus;
}

/// Shared StorageBackend conformance suite covering all 8 guarantees required
/// before any backend (Quasar, Hanzo Base, etc.) may serve Kubernetes state.
#[cfg(test)]
pub async fn run_conformance_suite<B, F, Fut>(open_backend: F)
where
    B: StorageBackend + 'static,
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = std::sync::Arc<B>>,
{
    use std::time::Duration;

    let b = open_backend().await;
    b.start().await.expect("start backend");

    // 1. Consistent reads & monotonic revisions
    let r0 = b.current_revision().await.expect("rev0");
    let r1 = b
        .create("/conf/k1", b"v1".to_vec(), 0)
        .await
        .expect("create k1");
    assert!(r1 > r0, "revision must increase monotonically");
    let (gr1, kv1) = b.get("/conf/k1", 0, false).await.expect("get k1");
    assert_eq!(gr1, r1);
    let kv1 = kv1.expect("k1 exists");
    assert_eq!(kv1.value, b"v1");
    assert_eq!(kv1.create_revision, r1);
    assert_eq!(kv1.mod_revision, r1);
    assert_eq!(kv1.version, 1);

    // 2. Atomic CAS create & concurrent update
    let dup = b.create("/conf/k1", b"dup".to_vec(), 0).await;
    assert_eq!(dup, Err(BackendError::KeyExists));
    let (_, cur_kv, ok) = b
        .update("/conf/k1", b"bad".to_vec(), r1 + 99, 0)
        .await
        .expect("stale cas");
    assert!(!ok);
    assert_eq!(cur_kv.unwrap().mod_revision, r1);

    let (r2, new_kv, ok) = b
        .update("/conf/k1", b"v2".to_vec(), r1, 0)
        .await
        .expect("cas update");
    assert!(ok);
    assert_eq!(r2, r1 + 1);
    let new_kv = new_kv.expect("updated kv");
    assert_eq!(new_kv.version, 2);
    assert_eq!(new_kv.create_revision, r1);
    assert_eq!(new_kv.mod_revision, r2);

    // Historical point-in-time read at r1 still returns v1
    let (_, hist_kv) = b.get("/conf/k1", r1, false).await.expect("hist get");
    assert_eq!(hist_kv.unwrap().value, b"v1");

    // 3. CAS delete + recreate
    let (_, _, del_stale) = b.delete("/conf/k1", r1).await.expect("stale delete");
    assert!(!del_stale);
    let (r3, prev_kv, del_ok) = b.delete("/conf/k1", r2).await.expect("cas delete");
    assert!(del_ok);
    assert_eq!(r3, r2 + 1);
    assert_eq!(prev_kv.unwrap().value, b"v2");
    let (_, after_del) = b.get("/conf/k1", 0, false).await.expect("get after del");
    assert!(after_del.is_none());

    let r4 = b
        .create("/conf/k1", b"v3".to_vec(), 0)
        .await
        .expect("recreate");
    assert_eq!(r4, r3 + 1);
    let (_, rec_kv) = b.get("/conf/k1", 0, false).await.expect("get recreated");
    let rec_kv = rec_kv.unwrap();
    assert_eq!(rec_kv.create_revision, r4);
    assert_eq!(rec_kv.version, 1);

    // 4. Prefix pagination & count
    for i in 0..5 {
        b.create(&format!("/page/item-{i:02}"), format!("val-{i}").into_bytes(), 0)
            .await
            .expect("create page item");
    }
    let (_, cnt) = b.count("/page/", "/page0", 0).await.expect("count");
    assert_eq!(cnt, 5);
    let (_, page1) = b
        .list("/page/", "/page0", 2, 0, false)
        .await
        .expect("list page 1");
    assert_eq!(page1.len(), 2);
    assert_eq!(page1[0].key, "/page/item-00");
    assert_eq!(page1[1].key, "/page/item-01");
    let (_, keys_only) = b
        .list("/page/", "/page0", 0, 0, true)
        .await
        .expect("keys only");
    assert_eq!(keys_only.len(), 5);
    assert!(keys_only.iter().all(|k| k.value.is_empty()));

    // 5. Historical + live watch
    let mut wr = b.watch(r4).await;
    assert_eq!(wr.compact_revision, 0);
    let init = tokio::time::timeout(Duration::from_secs(2), wr.events.recv())
        .await
        .expect("init watch timeout")
        .expect("init batch");
    assert!(init.events.iter().any(|e| e.kv.key == "/conf/k1" && e.kv.mod_revision == r4));

    let live_rev = b
        .create("/watch/live", b"hello".to_vec(), 0)
        .await
        .expect("live create");
    let live_batch = tokio::time::timeout(Duration::from_secs(2), wr.events.recv())
        .await
        .expect("live watch timeout")
        .expect("live batch");
    assert!(live_batch
        .events
        .iter()
        .any(|e| e.kv.key == "/watch/live" && e.kv.mod_revision == live_rev));
    drop(wr);

    // 6. Lease TTL expiration (1s lease)
    let _ = b
        .create("/ttl/ephemeral", b"bye".to_vec(), 1)
        .await
        .expect("create with 1s lease");
    let mut expired = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (_, kv) = b.get("/ttl/ephemeral", 0, false).await.expect("poll ttl");
        if kv.is_none() {
            expired = true;
            break;
        }
    }
    assert!(expired, "key with 1s lease must expire");

    // 7. Compaction floor
    let pre_compact = b.current_revision().await.expect("pre_compact");
    let _ = b.compact(pre_compact).await.expect("compact");
    let compacted_err = b.get("/conf/k1", r1, false).await;
    assert!(matches!(compacted_err, Err(BackendError::Compacted { .. })));
    let future_err = b.get("/conf/k1", pre_compact + 100, false).await;
    assert_eq!(future_err, Err(BackendError::FutureRev));
    let (_, still_present) = b
        .get("/conf/k1", 0, false)
        .await
        .expect("latest still present after compact");
    assert_eq!(still_present.unwrap().value, b"v3");

    let rev_before_restart = b.current_revision().await.expect("rev before restart");
    assert!(b.db_size().await.expect("db_size") > 0);
    b.stop().await;
    drop(b);

    // 8. Crash/restart WAL durability
    let b2 = open_backend().await;
    b2.start().await.expect("restart backend");
    let rev_after_restart = b2.current_revision().await.expect("rev after restart");
    assert_eq!(rev_after_restart, rev_before_restart);
    let (_, persisted) = b2
        .get("/conf/k1", 0, false)
        .await
        .expect("get after restart");
    assert_eq!(persisted.unwrap().value, b"v3");
    let (_, persisted_cnt) = b2
        .count("/page/", "/page0", 0)
        .await
        .expect("count after restart");
    assert_eq!(persisted_cnt, 5);
    b2.stop().await;
}

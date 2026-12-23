// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Raise the sequential counter (`next_seq`) of keeper parents.
//!
//! A sequential create takes its number from the parent's counter, and a counter that sits behind the children
//! already stored hands out numbers a reader has seen before. This raises counters and does nothing else: it never
//! lowers one, creates a znode, or deletes one, and a parent that does not exist refuses the whole call. Every raise
//! of one call is one atomic commit through the replicated log, compared against the revision each parent was read
//! at, so a parent that changed in between is read again and nothing is overwritten.

use super::{validate_znode_path, znode_key};
use crate::ha::backend::{BackendError, BatchOp, StorageBackend};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

/// The most parents one call names: they commit together as one log entry.
pub const MAX_FLOORS: usize = 8192;
/// The largest counter: a sequential name carries ten digits, and the counter is a signed 32-bit integer on the wire.
/// A counter cannot be lowered, so one set past it could not be taken back.
pub const MAX_SEQ: u64 = i32::MAX as u64;
const ATTEMPTS: u64 = 8;

/// A parent and the least its counter may be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Floor {
    pub parent: String,
    pub min_next_seq: u64,
}

/// What a parent's counter was and is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Raised {
    pub parent: String,
    pub before: u64,
    pub after: u64,
    pub raised: bool,
}

#[derive(Debug)]
pub enum RaiseError {
    /// The call names something it may not, or a stored parent is not a znode. Nothing was written.
    Refused(String),
    /// These parents do not exist. Nothing was written.
    Missing(Vec<String>),
    Backend(BackendError),
}

fn check(floors: &[Floor]) -> Result<(), RaiseError> {
    let refused = |m: String| Err(RaiseError::Refused(m));
    if floors.is_empty() {
        return refused("no parent is named".into());
    }
    if floors.len() > MAX_FLOORS {
        return refused(format!("{} parents named; the most is {MAX_FLOORS}", floors.len()));
    }
    let mut seen = BTreeSet::new();
    for f in floors {
        if let Err(e) = validate_znode_path(&f.parent) {
            return refused(e.to_string());
        }
        if f.min_next_seq == 0 || f.min_next_seq > MAX_SEQ {
            return refused(format!("{}: min_next_seq {} is outside 1..={MAX_SEQ}", f.parent, f.min_next_seq));
        }
        if !seen.insert(f.parent.as_str()) {
            return refused(format!("{} is named twice", f.parent));
        }
    }
    Ok(())
}

/// Raises each parent's counter to at least its floor. With `apply` false nothing is written and the result says
/// what would be. Raising a counter that is already at or past its floor changes nothing and writes nothing.
pub async fn raise(
    backend: &Arc<dyn StorageBackend>,
    floors: &[Floor],
    apply: bool,
) -> Result<Vec<Raised>, RaiseError> {
    check(floors)?;
    for attempt in 0..ATTEMPTS {
        let mut found = Vec::with_capacity(floors.len());
        let mut missing = Vec::new();
        for f in floors {
            match backend.get(&znode_key(&f.parent), 0, false).await.map_err(RaiseError::Backend)? {
                (_, Some(kv)) => found.push((f, kv)),
                (_, None) => missing.push(f.parent.clone()),
            }
        }
        if !missing.is_empty() {
            return Err(RaiseError::Missing(missing));
        }
        let mut ops = Vec::new();
        let mut out = Vec::with_capacity(floors.len());
        for (f, kv) in found {
            let not_znode = |why: &str| RaiseError::Refused(format!("{}: {why}", f.parent));
            let mut node: Value = serde_json::from_slice(&kv.value).map_err(|_| not_znode("the stored value is not a znode"))?;
            let Some(fields) = node.as_object_mut().filter(|o| o.contains_key("data") && o.contains_key("stat")) else {
                return Err(not_znode("the stored value is not a znode"));
            };
            // The rest of the stored value is written back as it was read: only the counter changes.
            let before = match fields.get("next_seq") {
                None => 0,
                Some(v) => v.as_u64().ok_or_else(|| not_znode("next_seq is not a counter"))?,
            };
            let after = before.max(f.min_next_seq);
            out.push(Raised { parent: f.parent.clone(), before, after, raised: after > before });
            if after > before {
                fields.insert("next_seq".into(), Value::from(after));
                let value = serde_json::to_vec(&node).map_err(|_| not_znode("the znode cannot be encoded"))?;
                ops.push(BatchOp::PutOrUpdate { key: kv.key, value, expected_rev: Some(kv.mod_revision), lease: kv.lease });
            }
        }
        if !apply || ops.is_empty() {
            return Ok(out);
        }
        let (_, ok) = backend.commit_batch(ops).await.map_err(RaiseError::Backend)?;
        if ok {
            return Ok(out);
        }
        // A parent changed since it was read: read them all again.
        tokio::time::sleep(Duration::from_millis(2 + attempt * 3)).await;
    }
    Err(RaiseError::Backend(BackendError::Internal("the parents kept changing while their counters were raised".into())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::backend::{BackendStatus, KeyValue, WatchResult};
    use crate::ha::cluster::{QuasarBackend, QuasarConfig};
    use crate::ha::keeper_adapter::{CreateMode, KeeperAdapter};
    use std::sync::atomic::{AtomicBool, Ordering};

    fn config(dir: &std::path::Path) -> QuasarConfig {
        QuasarConfig {
            data_dir: dir.to_path_buf(),
            node_id: "seq-test".into(),
            listen_addr: String::new(),
            advertise_addr: String::new(),
            peers: Vec::new(),
            quorum: 1,
            heartbeat_interval: Duration::from_millis(200),
            lease_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: false,
            bft: None,
        }
    }

    async fn open(dir: &std::path::Path) -> Arc<dyn StorageBackend> {
        let backend: Arc<dyn StorageBackend> = Arc::new(QuasarBackend::open(config(dir)).await.unwrap());
        backend.start().await.unwrap();
        backend
    }

    async fn parent(backend: &Arc<dyn StorageBackend>, path: &str) -> Arc<KeeperAdapter> {
        let adapter = KeeperAdapter::start(Arc::clone(backend)).await.unwrap();
        adapter.create(path, Vec::new(), CreateMode::Persistent, None).await.unwrap();
        adapter
    }

    fn floor(parent: &str, min_next_seq: u64) -> Floor {
        Floor { parent: parent.into(), min_next_seq }
    }

    async fn stored(backend: &Arc<dyn StorageBackend>, path: &str) -> (Value, i64) {
        let (_, kv) = backend.get(&znode_key(path), 0, false).await.unwrap();
        let kv = kv.unwrap();
        (serde_json::from_slice(&kv.value).unwrap(), kv.mod_revision)
    }

    #[tokio::test]
    async fn a_counter_is_raised_to_its_floor_and_the_next_create_takes_it() {
        let dir = tempfile::tempdir().unwrap();
        let backend = open(dir.path()).await;
        let adapter = parent(&backend, "/log").await;
        let out = raise(&backend, &[floor("/log", 4890)], true).await.unwrap();
        assert_eq!(out, vec![Raised { parent: "/log".into(), before: 0, after: 4890, raised: true }]);
        let (made, _, _) =
            adapter.create("/log/log-", b"x".to_vec(), CreateMode::PersistentSequential, None).await.unwrap();
        assert_eq!(made, "/log/log-0000004890");
        backend.stop().await;
    }

    #[tokio::test]
    async fn a_counter_is_never_lowered_and_a_second_call_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let backend = open(dir.path()).await;
        parent(&backend, "/log").await;
        raise(&backend, &[floor("/log", 4890)], true).await.unwrap();
        let (before, rev) = stored(&backend, "/log").await;
        for lower_or_equal in [4890, 100, 1] {
            let out = raise(&backend, &[floor("/log", lower_or_equal)], true).await.unwrap();
            assert_eq!(out, vec![Raised { parent: "/log".into(), before: 4890, after: 4890, raised: false }]);
        }
        let (after, rev_after) = stored(&backend, "/log").await;
        assert_eq!((after, rev_after), (before, rev), "nothing was written");
        backend.stop().await;
    }

    #[tokio::test]
    async fn a_dry_run_says_what_would_change_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let backend = open(dir.path()).await;
        parent(&backend, "/log").await;
        let (before, rev) = stored(&backend, "/log").await;
        let out = raise(&backend, &[floor("/log", 77)], false).await.unwrap();
        assert_eq!(out, vec![Raised { parent: "/log".into(), before: 0, after: 77, raised: true }]);
        assert_eq!(stored(&backend, "/log").await, (before, rev));
        backend.stop().await;
    }

    #[tokio::test]
    async fn a_missing_parent_refuses_the_whole_call() {
        let dir = tempfile::tempdir().unwrap();
        let backend = open(dir.path()).await;
        parent(&backend, "/log").await;
        let (before, rev) = stored(&backend, "/log").await;
        for apply in [true, false] {
            let err = raise(&backend, &[floor("/log", 9), floor("/nope", 9), floor("/also/nope", 9)], apply)
                .await
                .unwrap_err();
            assert!(matches!(&err, RaiseError::Missing(m) if m == &["/nope", "/also/nope"]), "{err:?}");
        }
        assert_eq!(stored(&backend, "/log").await, (before, rev), "the parent that exists was not raised");
        let (_, none) = backend.get(&znode_key("/nope"), 0, false).await.unwrap();
        assert!(none.is_none(), "nothing was created");
        backend.stop().await;
    }

    #[tokio::test]
    async fn what_a_call_may_not_name_is_refused_before_anything_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let backend = open(dir.path()).await;
        parent(&backend, "/log").await;
        let (before, rev) = stored(&backend, "/log").await;
        let many: Vec<Floor> = (0..=MAX_FLOORS).map(|i| floor(&format!("/p{i}"), 1)).collect();
        let cases: Vec<(&str, Vec<Floor>)> = vec![
            ("empty", vec![]),
            ("zero", vec![floor("/log", 0)]),
            ("past 32 bits", vec![floor("/log", MAX_SEQ + 1)]),
            ("relative", vec![floor("log", 5)]),
            ("trailing slash", vec![floor("/log/", 5)]),
            ("dot segment", vec![floor("/a/../log", 5)]),
            ("twice", vec![floor("/log", 5), floor("/log", 6)]),
            ("too many", many),
        ];
        for (name, floors) in cases {
            let err = raise(&backend, &floors, true).await.unwrap_err();
            assert!(matches!(err, RaiseError::Refused(_)), "{name}: {err:?}");
        }
        assert_eq!(stored(&backend, "/log").await, (before, rev));
        let ok = raise(&backend, &[floor("/log", MAX_SEQ)], false).await.unwrap();
        assert_eq!(ok[0].after, MAX_SEQ, "the largest counter is allowed");
        backend.stop().await;
    }

    #[tokio::test]
    async fn only_the_counter_changes() {
        let dir = tempfile::tempdir().unwrap();
        let backend = open(dir.path()).await;
        parent(&backend, "/log").await;
        // A field this build does not know, as a later build may write.
        let (mut node, rev) = stored(&backend, "/log").await;
        node.as_object_mut().unwrap().insert("later".into(), serde_json::json!({"k": [1, 2]}));
        let (_, ok) = backend
            .commit_batch(vec![BatchOp::PutOrUpdate {
                key: znode_key("/log"),
                value: serde_json::to_vec(&node).unwrap(),
                expected_rev: Some(rev),
                lease: 0,
            }])
            .await
            .unwrap();
        assert!(ok);
        let (before, _) = stored(&backend, "/log").await;
        raise(&backend, &[floor("/log", 12)], true).await.unwrap();
        let (mut after, _) = stored(&backend, "/log").await;
        assert_eq!(after["next_seq"], 12);
        assert_eq!(after["later"], serde_json::json!({"k": [1, 2]}));
        after.as_object_mut().unwrap().remove("next_seq");
        let mut was = before;
        was.as_object_mut().unwrap().remove("next_seq");
        assert_eq!(after, was, "data, stat and acls are as they were");
        backend.stop().await;
    }

    /// The first batch commit finds one parent changed under it, as a writer that got in between would leave it.
    struct Races {
        inner: Arc<dyn StorageBackend>,
        key: String,
        fired: AtomicBool,
        batches: std::sync::atomic::AtomicUsize,
    }

    #[tonic::async_trait]
    impl StorageBackend for Races {
        async fn start(&self) -> Result<(), BackendError> {
            self.inner.start().await
        }
        async fn stop(&self) {
            self.inner.stop().await
        }
        async fn current_revision(&self) -> Result<i64, BackendError> {
            self.inner.current_revision().await
        }
        async fn get(&self, key: &str, revision: i64, keys_only: bool) -> Result<(i64, Option<KeyValue>), BackendError> {
            self.inner.get(key, revision, keys_only).await
        }
        async fn list(
            &self,
            key: &str,
            end: &str,
            limit: i64,
            revision: i64,
            keys_only: bool,
        ) -> Result<(i64, Vec<KeyValue>), BackendError> {
            self.inner.list(key, end, limit, revision, keys_only).await
        }
        async fn count(&self, key: &str, end: &str, revision: i64) -> Result<(i64, i64), BackendError> {
            self.inner.count(key, end, revision).await
        }
        async fn create(&self, key: &str, value: Vec<u8>, lease: i64) -> Result<i64, BackendError> {
            self.inner.create(key, value, lease).await
        }
        async fn update(
            &self,
            key: &str,
            value: Vec<u8>,
            revision: i64,
            lease: i64,
        ) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
            self.inner.update(key, value, revision, lease).await
        }
        async fn delete(&self, key: &str, revision: i64) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
            self.inner.delete(key, revision).await
        }
        async fn compact(&self, revision: i64) -> Result<i64, BackendError> {
            self.inner.compact(revision).await
        }
        async fn commit_batch(&self, ops: Vec<BatchOp>) -> Result<(i64, bool), BackendError> {
            self.batches.fetch_add(1, Ordering::SeqCst);
            if !self.fired.swap(true, Ordering::SeqCst) {
                // Another raise, to a higher counter than this call asks for, lands first.
                let (_, kv) = self.inner.get(&self.key, 0, false).await?;
                let kv = kv.unwrap();
                let mut node: Value = serde_json::from_slice(&kv.value).unwrap();
                node["next_seq"] = Value::from(500u64);
                self.inner.update(&self.key, serde_json::to_vec(&node).unwrap(), kv.mod_revision, kv.lease).await?;
            }
            self.inner.commit_batch(ops).await
        }
        async fn watch(&self, revision: i64) -> WatchResult {
            self.inner.watch(revision).await
        }
        async fn db_size(&self) -> Result<i64, BackendError> {
            self.inner.db_size().await
        }
        fn status(&self) -> BackendStatus {
            self.inner.status()
        }
    }

    #[tokio::test]
    async fn a_parent_that_changed_between_the_read_and_the_commit_is_read_again() {
        let dir = tempfile::tempdir().unwrap();
        let backend = open(dir.path()).await;
        parent(&backend, "/log").await;
        parent(&backend, "/other").await;
        let races = Arc::new(Races {
            inner: Arc::clone(&backend),
            key: znode_key("/log"),
            fired: AtomicBool::new(false),
            batches: std::sync::atomic::AtomicUsize::new(0),
        });
        let racing: Arc<dyn StorageBackend> = races.clone();
        let out = raise(&racing, &[floor("/log", 300), floor("/other", 40)], true).await.unwrap();
        assert_eq!(races.batches.load(Ordering::SeqCst), 2, "the first commit lost, the second won");
        // The writer that got in first had set 500; this call asked for 300, so it left that alone.
        assert_eq!(out[0], Raised { parent: "/log".into(), before: 500, after: 500, raised: false });
        assert_eq!(out[1], Raised { parent: "/other".into(), before: 0, after: 40, raised: true });
        assert_eq!(stored(&backend, "/log").await.0["next_seq"], 500);
        assert_eq!(stored(&backend, "/other").await.0["next_seq"], 40);
        backend.stop().await;
    }

    #[tokio::test]
    async fn a_raised_counter_survives_a_snapshot_installed_on_another_member_and_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let qb = Arc::new(QuasarBackend::open(config(dir.path())).await.unwrap());
        let backend: Arc<dyn StorageBackend> = qb.clone();
        backend.start().await.unwrap();
        parent(&backend, "/log").await;
        raise(&backend, &[floor("/log", 4890)], true).await.unwrap();

        // Another member restores from a snapshot of this one.
        let snap = qb.store().sync_payload(0, true).snapshot.unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let qb2 = Arc::new(QuasarBackend::open(config(dir2.path())).await.unwrap());
        qb2.store().install_snapshot_async(snap).await.unwrap();
        let restored: Arc<dyn StorageBackend> = qb2.clone();
        restored.start().await.unwrap();
        assert_eq!(stored(&restored, "/log").await.0["next_seq"], 4890);
        let adapter = KeeperAdapter::start(Arc::clone(&restored)).await.unwrap();
        let (made, _, _) =
            adapter.create("/log/log-", b"x".to_vec(), CreateMode::PersistentSequential, None).await.unwrap();
        assert_eq!(made, "/log/log-0000004890");
        restored.stop().await;

        // This member restarts from its own disk.
        backend.stop().await;
        drop(qb);
        drop(backend);
        let reopened = open(dir.path()).await;
        assert_eq!(stored(&reopened, "/log").await.0["next_seq"], 4890);
        reopened.stop().await;
    }
}

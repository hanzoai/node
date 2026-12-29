// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What happens when one server fails or stops, and when two steps meet.

use super::promotion_tests::{lease_of, s, trio};
use super::*;
use crate::ha::backend::{BatchOp, KeyValue};
use crate::ha::promoter::unfenced_prefix;

/// A store that lets one thing happen at the moment the writer lease is
/// written, or shows one node a stale position of another.
#[derive(Default)]
struct Meddled {
    inner: Option<Arc<dyn StorageBackend>>,
    /// Both writers of the lease wait here, so each has decided before either writes.
    together: Option<Arc<tokio::sync::Barrier>>,
    /// Created just before the lease is written.
    record: Option<String>,
    /// A member whose position is listed as this much, and not what it is.
    stale: Option<(&'static str, u64)>,
}

impl Meddled {
    fn over(inner: &Arc<dyn StorageBackend>) -> Self {
        Meddled { inner: Some(Arc::clone(inner)), ..Default::default() }
    }
    fn inner(&self) -> &Arc<dyn StorageBackend> {
        self.inner.as_ref().expect("a store")
    }
}

#[async_trait::async_trait]
impl StorageBackend for Meddled {
    async fn start(&self) -> Result<(), BackendError> {
        self.inner().start().await
    }
    async fn stop(&self) {
        self.inner().stop().await
    }
    async fn current_revision(&self) -> Result<i64, BackendError> {
        self.inner().current_revision().await
    }
    async fn get(&self, key: &str, revision: i64, keys_only: bool) -> Result<(i64, Option<KeyValue>), BackendError> {
        self.inner().get(key, revision, keys_only).await
    }
    async fn list(&self, key: &str, end: &str, limit: i64, revision: i64, keys_only: bool) -> Result<(i64, Vec<KeyValue>), BackendError> {
        let (rev, mut kvs) = self.inner().list(key, end, limit, revision, keys_only).await?;
        if let Some((member, position)) = self.stale {
            for kv in kvs.iter_mut().filter(|kv| kv.key.ends_with(&format!("/position/{member}"))) {
                let mut r: PositionRecord = serde_json::from_slice(&kv.value).expect("a position");
                r.position = position;
                kv.value = serde_json::to_vec(&r).expect("a position");
            }
        }
        Ok((rev, kvs))
    }
    async fn count(&self, key: &str, end: &str, revision: i64) -> Result<(i64, i64), BackendError> {
        self.inner().count(key, end, revision).await
    }
    async fn create(&self, key: &str, value: Vec<u8>, lease: i64) -> Result<i64, BackendError> {
        self.inner().create(key, value, lease).await
    }
    async fn update(&self, key: &str, value: Vec<u8>, revision: i64, lease: i64) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
        if key == CANONICAL_PG_WRITER_KEY {
            if let Some(together) = &self.together {
                together.wait().await;
            }
            if let Some(record) = &self.record {
                let _ = self.inner().create(record, b"{}".to_vec(), 0).await;
            }
        }
        self.inner().update(key, value, revision, lease).await
    }
    async fn delete(&self, key: &str, revision: i64) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
        self.inner().delete(key, revision).await
    }
    async fn compact(&self, revision: i64) -> Result<i64, BackendError> {
        self.inner().compact(revision).await
    }
    async fn commit_batch(&self, ops: Vec<BatchOp>) -> Result<(i64, bool), BackendError> {
        self.inner().commit_batch(ops).await
    }
    async fn watch(&self, revision: i64) -> crate::ha::backend::WatchResult {
        self.inner().watch(revision).await
    }
    async fn db_size(&self) -> Result<i64, BackendError> {
        self.inner().db_size().await
    }
    fn status(&self) -> crate::ha::backend::BackendStatus {
        self.inner().status()
    }
}

fn marker(member: &str) -> String {
    format!("{}{member}", unfenced_prefix(CANONICAL_PG_WRITER_KEY))
}

#[tokio::test]
async fn a_record_written_between_the_check_and_the_swap_ends_the_lease_just_won() {
    let (t, t0) = trio((100, 100, 100)).await;
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    let store: Arc<dyn StorageBackend> = Arc::new(Meddled { record: Some(marker("a")), ..Meddled::over(&t.store) });
    let d = t.b.elector.reconcile(&store, late).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{d:?}");
    assert!(d.detail.contains("not confirmed fenced"), "{d:?}");
    assert!(t.b.eng.lock().unwrap().promotes.is_empty());
    assert!(lease_of(&t.store).await.is_expired(late), "nothing is left to renew");
    let d = t.b.elector.reconcile(&t.store, late + s(5)).await;
    assert!(!d.authorized && t.b.eng.lock().unwrap().promotes.is_empty(), "{d:?}");
}

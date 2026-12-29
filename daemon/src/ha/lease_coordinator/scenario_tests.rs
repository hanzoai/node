// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What happens when one server fails or stops, and when two steps meet.

use super::promotion_tests::{kv_node, lease_of, s, trio, Node, Trio};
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

/// The lease (30 s), its grace and two steps.
const BOUND: u64 = 45;

/// Every engine's durability floor is on, as a promotion leaves it.
async fn floored() -> (Trio, SystemTime) {
    let (t, t0) = trio((100, 100, 100)).await;
    for n in [&t.a, &t.b, &t.c] {
        n.eng.lock().unwrap().floor = true;
    }
    // The first step promotes a at the lease epoch; the next one reads its floor.
    for at in [1, 2] {
        assert!(t.a.elector.reconcile(&t.store, t0 + s(at)).await.authorized);
    }
    (t, t0)
}

/// Steps `live` every five seconds until one of `writers` is writable.
async fn writes_within(t: &Trio, live: &[&Node], writers: &[&Node], t0: SystemTime, from: u64) -> Option<u64> {
    for at in (from..from + BOUND).step_by(5) {
        for n in live {
            n.elector.reconcile(&t.store, t0 + s(at)).await;
        }
        if writers.iter().any(|n| n.eng.lock().unwrap().writable()) {
            return Some(at);
        }
    }
    None
}

async fn recorded(t: &Trio, member: &str) -> bool {
    t.store.get(&marker(member), 0, false).await.unwrap().1.is_some()
}

async fn ledger(store: &Arc<dyn StorageBackend>) -> String {
    serde_json::to_string(&StateLedger::list(store, 1, 0).await.unwrap()).unwrap()
}

#[tokio::test]
async fn a_primary_server_that_is_gone_fails_over_within_the_bound() {
    let (t, t0) = floored().await;
    let at = writes_within(&t, &[&t.b, &t.c], &[&t.b], t0, 6).await;
    assert!(at.is_some_and(|at| at <= BOUND), "{at:?}");
    assert!(!recorded(&t, "a").await);
}

#[tokio::test]
async fn a_record_left_by_a_server_that_is_gone_is_passed_once_the_others_detach() {
    let (t, t0) = floored().await;
    // a's last step could not renew its engine, and then its server was lost.
    t.a.eng.lock().unwrap().hook_down = true;
    t.a.elector.reconcile(&t.store, t0 + s(6)).await;
    assert!(recorded(&t, "a").await);
    let at = writes_within(&t, &[&t.b, &t.c], &[&t.b], t0, 11).await;
    assert!(at.is_some_and(|at| at <= 6 + BOUND), "{at:?}");
    assert!(t.c.eng.lock().unwrap().detached || t.c.eng.lock().unwrap().demote_follows.last() == Some(&Some("192.0.2.2:5432".into())));
    assert!(ledger(&t.store).await.contains("passed the unfenced record of a"), "the loss is on record");
}

#[tokio::test]
async fn a_crashed_engine_fails_over_once_the_others_have_detached() {
    let (t, t0) = floored().await;
    t.a.eng.lock().unwrap().unreachable = true;
    let at = writes_within(&t, &[&t.a, &t.b, &t.c], &[&t.b], t0, 6).await;
    assert!(at.is_some_and(|at| at <= BOUND), "{at:?}");
    assert_eq!(lease_of(&t.store).await.node, "b");
}

#[tokio::test]
async fn a_crashed_engine_halts_while_the_proof_cannot_be_had() {
    // The floor was off.
    let (t, t0) = floored().await;
    t.a.eng.lock().unwrap().floor = false;
    t.a.elector.reconcile(&t.store, t0 + s(2)).await;
    t.a.eng.lock().unwrap().unreachable = true;
    assert_eq!(writes_within(&t, &[&t.a, &t.b, &t.c], &[&t.b, &t.c], t0, 6).await, None);
    assert!(!t.b.eng.lock().unwrap().detached, "nothing to detach for");

    // The floor was on, and a member will not detach.
    let (t, t0) = floored().await;
    t.c.eng.lock().unwrap().cannot_detach = true;
    t.a.eng.lock().unwrap().unreachable = true;
    assert_eq!(writes_within(&t, &[&t.a, &t.b, &t.c], &[&t.b, &t.c], t0, 6).await, None);
    let d = t.b.elector.reconcile(&t.store, t0 + s(55)).await;
    assert!(d.detail.contains("c not shown to have detached"), "{d:?}");

    // The floor was on, and a member is not there to say.
    let (t, t0) = floored().await;
    t.a.eng.lock().unwrap().unreachable = true;
    assert_eq!(writes_within(&t, &[&t.a, &t.b], &[&t.b], t0, 6).await, None);
}

#[tokio::test]
async fn a_demote_that_answers_502_holds_elections_until_the_proof_or_a_confirmed_fence() {
    for fence_took in [true, false] {
        let (t, t0) = floored().await;
        {
            let mut a = t.a.eng.lock().unwrap();
            a.demote_502_fenced = fence_took;
            a.demote_502_unfenced = !fence_took;
            a.misconfigured = false;
            a.ready = true;
        }
        // Its probe fails, so it withholds and demotes.
        t.a.eng.lock().unwrap().unreachable = false;
        t.a.eng.lock().unwrap().primary = false;
        t.a.elector.reconcile(&t.store, t0 + s(6)).await;
        assert!(recorded(&t, "a").await, "not confirmed, so recorded: took={fence_took}");
        // Confirmed on a later step: the record goes, and is not written again.
        {
            let mut a = t.a.eng.lock().unwrap();
            (a.demote_502_fenced, a.demote_502_unfenced) = (false, false);
        }
        t.a.elector.reconcile(&t.store, t0 + s(11)).await;
        assert!(!recorded(&t, "a").await);
        t.a.eng.lock().unwrap().unreachable = true;
        t.a.elector.reconcile(&t.store, t0 + s(16)).await;
        assert!(!recorded(&t, "a").await, "a confirmed fence is not recorded as unconfirmed again");
    }
}

#[tokio::test]
async fn copies_that_all_restarted_as_replicas_wait_for_an_operator_who_is_told_what_to_do() {
    let dir = tempfile::tempdir().unwrap();
    let qdir = tempfile::tempdir().unwrap();
    let store = super::tests::single(qdir.path()).await;
    let t0 = SystemTime::now();
    let mut nodes = Vec::new();
    // b and c restarted and have linked to no writer since: they report no offset.
    for (id, offset) in [("a", 120), ("b", 0), ("c", 0)] {
        let n = kv_node(id, dir.path(), offset).await;
        n.eng.lock().unwrap().no_position = offset == 0;
        nodes.push(n);
    }
    let lease = HaWriterLease {
        key: CANONICAL_KV_MASTER_KEY.into(),
        node: "a".into(),
        addr: "192.0.2.1:6380".into(),
        ip: String::new(),
        epoch: 5,
        ttl_seconds: 30,
        updated_at: system_time_to_rfc3339(t0),
        expires_at: system_time_to_rfc3339(t0 + s(30)),
    };
    store.create(CANONICAL_KV_MASTER_KEY, serde_json::to_vec(&lease).unwrap(), 0).await.unwrap();
    for n in &nodes {
        n.elector.mark_lapse(&store, t0, s(5)).await;
    }
    for n in nodes.iter().rev() {
        n.elector.reconcile(&store, t0 + s(40)).await;
    }
    let d = nodes[0].elector.grant(&store, t0 + s(41)).await;
    assert_eq!(d.outcome, Outcome::Refused, "{d:?}");
    assert!(d.detail.contains("run REPLICAOF NO ONE on it, then grant"), "{d:?}");
    assert!(d.detail.contains("positions: a replica 120, b none, c none"), "{d:?}");
    assert!(nodes.iter().all(|n| n.eng.lock().unwrap().promotes.is_empty()), "no copy is chosen for them");
    // The operator's choice, then the grant.
    nodes[0].eng.lock().unwrap().primary = true;
    let d = nodes[0].elector.grant(&store, t0 + s(42)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Granted, true), "{d:?}");
}

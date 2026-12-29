// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What happens when one server fails or stops, and when two steps meet.

use super::promotion_tests::{kv_node, lease_config, lease_of, pg_node, pg_node_naming, pg_node_on, pg_service, s, seed_lease, trio, watch, Node, PgNode, Trio};
use super::*;
use crate::ha::promoter::Hook;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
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
    /// Once the lease is written, nothing can be listed.
    fails_after_swap: bool,
    /// A delete is held until this is told, and applied then.
    late_delete: Option<Arc<tokio::sync::Notify>>,
    /// A delete sent earlier lands just before this key is next swapped.
    deleted_before_swap: std::sync::atomic::AtomicBool,
    /// A swap of any other record answers that it did not commit.
    refuses_swaps: bool,
    /// The write of the lease after the first one does not commit.
    loses_hand_back: bool,
    lease_writes: std::sync::atomic::AtomicUsize,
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
        if self.fails_after_swap && self.lease_writes.load(Ordering::SeqCst) > 0 {
            return Err(BackendError::Internal("the store cannot be read".into()));
        }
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
            if self.lease_writes.fetch_add(1, Ordering::SeqCst) == 1 && self.loses_hand_back {
                return Err(BackendError::Internal("the write did not commit".into()));
            }
            if let Some(together) = &self.together {
                together.wait().await;
            }
            if let Some(record) = &self.record {
                let _ = self.inner().create(record, b"{}".to_vec(), 0).await;
            }
        }
        if self.deleted_before_swap.swap(false, Ordering::SeqCst) {
            self.inner().delete(key, revision).await?;
        }
        if self.refuses_swaps && key != CANONICAL_PG_WRITER_KEY {
            return Ok((revision, None, false));
        }
        self.inner().update(key, value, revision, lease).await
    }
    async fn delete(&self, key: &str, revision: i64) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
        if let Some(held) = &self.late_delete {
            held.notified().await;
        }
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

/// Whether an engine hanzod has lost can still acknowledge a write: it is a
/// primary, and either it needs no replica or one still follows it.
fn acknowledges(a: &Node, others: [&Node; 2]) -> bool {
    let a = a.eng.lock().unwrap();
    let follows = |n: &Node| {
        let e = n.eng.lock().unwrap();
        let to = e.demote_follows.iter().flatten().last();
        !e.primary && !e.detached && to.is_none_or(|t| t.starts_with("192.0.2.1:"))
    };
    a.unreachable && a.primary && (!a.floor || others.into_iter().any(follows))
}

/// Steps `live` every five seconds until one of `writers` is writable. No write
/// of another may be acknowledged beside one of a lost `a`.
async fn writes_within(t: &Trio, live: &[&Node], writers: &[&Node], t0: SystemTime, from: u64) -> Option<u64> {
    for at in (from..from + BOUND).step_by(5) {
        for n in live {
            n.elector.reconcile(&t.store, t0 + s(at)).await;
            // After every step: not for a moment are there two.
            let other_writes = [&t.b, &t.c].iter().any(|n| n.eng.lock().unwrap().writable());
            assert!(!(other_writes && acknowledges(&t.a, [&t.b, &t.c])), "two writers at +{at}s");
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
async fn a_record_its_writer_stopped_renewing_for_a_lease_halts_the_election() {
    let (t, t0) = floored().await;
    // a's last step could not renew its engine, and then its server was lost.
    t.a.eng.lock().unwrap().hook_down = true;
    t.a.elector.reconcile(&t.store, t0 + s(6)).await;
    assert!(recorded(&t, "a").await);
    assert_eq!(writes_within(&t, &[&t.b, &t.c], &[&t.b, &t.c], t0, 11).await, None);
    let d = t.b.elector.reconcile(&t.store, t0 + s(60)).await;
    assert!(d.detail.contains("within the last lease"), "{d:?}");
}

#[tokio::test]
async fn a_crashed_engine_fails_over_once_the_others_have_detached() {
    let (t, t0) = floored().await;
    t.a.eng.lock().unwrap().unreachable = true;
    assert!(acknowledges(&t.a, [&t.b, &t.c]), "hanzod lost it; its followers have not");
    let at = writes_within(&t, &[&t.a, &t.b, &t.c], &[&t.b], t0, 6).await;
    assert!(at.is_some_and(|at| at <= BOUND), "{at:?}");
    assert_eq!(lease_of(&t.store).await.node, "b");
    assert!(ledger(&t.store).await.contains("passed the unfenced record of a"), "the loss is on record");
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

/// The floor is turned off and the position reads stop arriving while the probe
/// still passes; then hanzod loses the engine and its clients do not.
#[tokio::test]
async fn a_floor_not_read_in_the_step_counts_as_off() {
    // The reading is cut off by the publication budget, or errors; the engine
    // is alive, or does not answer the probe either. A keepalive may fail too.
    for (cut_off, probe_passes, keepalive_fails) in
        [(true, true, false), (true, true, true), (false, true, false), (true, false, false)]
    {
        let case = format!("cut_off={cut_off} probe_passes={probe_passes} keepalive_fails={keepalive_fails}");
        let (t, t0) = floored().await;
        {
            let mut a = t.a.eng.lock().unwrap();
            a.floor = false;
            a.position_down = !cut_off;
            // Past the 2 s publication budget.
            a.position_delay = if cut_off { s(3) } else { s(0) };
            a.keepalive_down = keepalive_fails;
            a.unreachable = !probe_passes;
        }
        t.a.elector.reconcile(&t.store, t0 + s(6)).await;
        // Lost to hanzod: it answers no more, quickly.
        {
            let mut a = t.a.eng.lock().unwrap();
            a.unreachable = true;
            a.position_delay = s(0);
        }
        assert!(acknowledges(&t.a, [&t.b, &t.c]), "{case}: a still takes writes");
        assert_eq!(writes_within(&t, &[&t.a, &t.b, &t.c], &[&t.b, &t.c], t0, 11).await, None, "{case}");
    }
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
        n.elector.mark_lapse(&store, t0, s(5), Instant::now() + s(5)).await;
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

/// Every member has published since the lapse and none has decided.
async fn published(t: &Trio, at: SystemTime) {
    for n in [&t.a, &t.b, &t.c] {
        n.elector.mark_lapse(&t.store, at, s(5), Instant::now() + s(5)).await;
    }
    for n in [&t.a, &t.b, &t.c] {
        let hook = n.elector.hook().expect("hooked");
        n.elector.publish_position(&t.store, &hook, at, n.elector.runtime_policy(), Instant::now() + s(5), &mut "").await;
    }
}

#[tokio::test]
async fn a_swap_that_does_not_commit_is_not_reported_as_written() {
    let (t, _) = trio((100, 100, 100)).await;
    let key = marker("a");
    t.store.create(&key, b"old".to_vec(), 0).await.unwrap();
    let store: Arc<dyn StorageBackend> = Arc::new(Meddled { refuses_swaps: true, ..Meddled::over(&t.store) });
    let el = &t.a.elector;
    let slots = Arc::new(Semaphore::new(1));
    let written = el.put_if_changed(&slots, "test", Instant::now() + s(5), &store, key.clone(), b"new".to_vec()).await;
    assert!(written.is_err(), "{written:?}");
    assert_eq!(t.store.get(&key, 0, false).await.unwrap().1.unwrap().value, b"old");
}

#[tokio::test]
async fn a_late_delete_does_not_take_the_next_record_with_it() {
    let (t, t0) = trio((100, 100, 100)).await;
    let el = &t.a.elector;
    let mut policy = el.current_policy();
    policy.renew_interval_ms = 200;
    el.apply_policy(&policy);
    let held = Arc::new(tokio::sync::Notify::new());
    let store: Arc<dyn StorageBackend> = Arc::new(Meddled { late_delete: Some(held.clone()), ..Meddled::over(&t.store) });
    // The delete is not waited for; the same instant writes the record again.
    el.hold_elections(&store, 5, t0).await;
    el.release_elections(&store).await;
    el.hold_elections(&store, 5, t0).await;
    held.notify_one();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(t.store.get(&marker("a"), 0, false).await.unwrap().1.is_some(), "written, and gone");

    // It lands between the read and the swap instead: the record is created.
    let store: Arc<dyn StorageBackend> =
        Arc::new(Meddled { deleted_before_swap: true.into(), ..Meddled::over(&t.store) });
    el.hold_elections(&store, 5, t0 + s(1)).await;
    assert!(t.store.get(&marker("a"), 0, false).await.unwrap().1.is_some());
}

/// a was the only live copy: its hanzod restarted, its lease ran out and no
/// other member is there to be read, so it stays fenced until an operator grants.
async fn lone() -> (PgTrio, SystemTime, PgNode, tempfile::TempDir) {
    let (t, t0, dir) = pg_trio().await;
    let a = pg_node_on(t.a.pg.clone(), "a", dir.path()).await;
    a.api.init().await.unwrap();
    watch(&a.elector, &t.store, t0 + s(3)).await;
    let d = a.elector.reconcile(&t.store, t0 + s(90)).await;
    assert!(!d.authorized && !writable(&a), "{d:?}");
    (t, t0 + s(95), a, dir)
}

#[tokio::test]
async fn a_lone_fenced_primary_is_recovered_by_a_grant() {
    let (t, at, a, _dir) = lone().await;
    let d = a.elector.grant(&t.store, at).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Granted, true), "{d:?}");
    assert!(writable(&a));
    let d = a.elector.reconcile(&t.store, at + s(5)).await;
    assert!(d.authorized && writable(&a), "and it stays the writer: {d:?}");
}

#[tokio::test]
async fn a_grant_refuses_a_superseded_primary() {
    let (t, at, a, _dir) = lone().await;
    let hook = a.elector.hook().expect("hooked");
    hook.demote("pg", 7, "b", CANONICAL_PG_WRITER_KEY, None).await.unwrap();
    let d = a.elector.grant(&t.store, at).await;
    assert_eq!(d.outcome, Outcome::Refused, "{d:?}");
    assert!(d.detail.contains("was superseded") && d.detail.contains("Re-seed it"), "{d:?}");
    assert!(!writable(&a));
}

#[tokio::test]
async fn a_grant_refuses_a_standby() {
    let (t, at, _a, _dir) = lone().await;
    let d = t.b.elector.grant(&t.store, at).await;
    assert_eq!(d.outcome, Outcome::Refused, "{d:?}");
    assert!(d.detail.contains("is a standby, not a primary"), "{d:?}");
    assert!(t.b.pg.0.lock().unwrap().recovery);
}

/// What `hanzod host drain` writes for a's postgres writer, for 180 s.
async fn drain_a(t: &PgTrio, t0: SystemTime) {
    use crate::ha::host::{DrainOrder, DRAIN_PREFIX};
    let order = DrainOrder { services: vec!["pg".into()], until: system_time_to_rfc3339(t0 + s(186)) };
    t.store.create(&format!("{DRAIN_PREFIX}a"), serde_json::to_vec(&order).unwrap(), 0).await.unwrap();
}

fn superseded(t: &PgTrio) -> bool {
    let fence = std::fs::read_to_string(t.dir.join("fence-a")).unwrap();
    fence.contains("reseed_above")
}

/// Steps `live` every five seconds, never with two writers.
async fn steps(live: &[&PgNode], all: &PgTrio, t0: SystemTime, from: u64, to: u64) {
    for at in (from..to).step_by(5) {
        for n in live {
            n.elector.reconcile(&all.store, t0 + s(at)).await;
            let writers = [&all.a, &all.b, &all.c].iter().filter(|n| writable(n)).count();
            assert!(writers <= 1, "two writers at +{at}s");
        }
    }
}

#[tokio::test]
async fn a_drain_whose_peers_cannot_promote_returns_the_writer() {
    let (t, t0, _dir) = pg_trio().await;
    for n in [&t.b, &t.c] {
        n.pg.0.lock().unwrap().cannot_promote = true;
    }
    drain_a(&t, t0).await;
    steps(&[&t.a, &t.b, &t.c], &t, t0, 6, 400).await;
    let tried = |n: &PgNode| n.pg.0.lock().unwrap().log.iter().any(|q| q.starts_with("SELECT pg_promote"));
    assert!(tried(&t.b), "a peer won the lease and could not promote");
    assert!(writable(&t.a) && !superseded(&t), "no writer is left");
    assert_eq!(lease_of(&t.store).await.node, "a");
}

#[tokio::test]
async fn a_drain_passes_a_peer_that_cannot_promote_and_marks_the_old_writer_only_then() {
    let (t, t0, _dir) = pg_trio().await;
    t.b.pg.0.lock().unwrap().cannot_promote = true;
    drain_a(&t, t0).await;
    let mut at = 6;
    while !writable(&t.c) && at < 190 {
        steps(&[&t.a, &t.b, &t.c], &t, t0, at, at + 5).await;
        assert!(writable(&t.c) || !superseded(&t), "marked before any peer was writable, at +{at}s");
        at += 5;
    }
    assert!(writable(&t.c), "within the drain");
    steps(&[&t.c, &t.a], &t, t0, at, at + 15).await;
    assert!(superseded(&t), "then the old writer is marked");
}

/// `pg_promote` may finish after it was given up on: a has followed b by then,
/// unmarked, and b is lost with what it wrote before it could say it had opened.
#[tokio::test]
async fn a_peer_that_opened_and_was_lost_is_not_replaced_by_the_old_writer() {
    let (t, t0, _dir) = pg_trio().await;
    // c wins the lease after b and can not promote either.
    for n in [&t.b, &t.c] {
        n.pg.0.lock().unwrap().cannot_promote = true;
    }
    drain_a(&t, t0).await;
    steps(&[&t.a], &t, t0, 6, 7).await;
    let mut at = 6;
    while lease_of(&t.store).await.node != "b" && at < 100 {
        steps(&[&t.b, &t.c], &t, t0, at, at + 5).await;
        at += 5;
    }
    steps(&[&t.a], &t, t0, at, at + 1).await;
    assert!(!superseded(&t), "b has not been writable");
    {
        let mut b = t.b.pg.0.lock().unwrap();
        (b.recovery, b.timeline, b.down) = (false, b.timeline + 1, true);
    }
    for at in (at + 5..400).step_by(5) {
        for n in [&t.a, &t.c] {
            n.elector.reconcile(&t.store, t0 + s(at)).await;
        }
        assert!(!writable(&t.a), "a is writable over b's writes at +{at}s");
    }
}

/// Two members step at once, and neither writes the lease before both have
/// decided to. `stale` is what the second is shown of a member.
async fn race(t: &Trio, one: &Node, other: &Node, stale: (&'static str, u64), at: SystemTime) -> (Decision, Decision) {
    let together = Arc::new(tokio::sync::Barrier::new(2));
    let first: Arc<dyn StorageBackend> = Arc::new(Meddled { together: Some(together.clone()), ..Meddled::over(&t.store) });
    let second: Arc<dyn StorageBackend> =
        Arc::new(Meddled { together: Some(together), stale: Some(stale), ..Meddled::over(&t.store) });
    let both = async { tokio::join!(one.elector.reconcile(&first, at), other.elector.reconcile(&second, at)) };
    tokio::time::timeout(Duration::from_secs(2), both).await.expect("both decided to take the lease")
}

#[tokio::test]
async fn two_candidates_stepping_at_once_leave_one_writer() {
    let (t, t0) = trio((100, 100, 100)).await;
    let late = t0 + s(40);
    published(&t, late).await;
    // a is gone. b wins the tie; c reads an older position of b and sees itself ahead.
    t.a.eng.lock().unwrap().primary = false;
    let (b, c) = race(&t, &t.b, &t.c, ("b", 90), late + s(1)).await;
    let mut outcomes = [b.outcome, c.outcome];
    outcomes.sort_by_key(|o| *o == Outcome::Lost);
    assert_eq!(outcomes, [Outcome::TookOver, Outcome::Lost], "{b:?} {c:?}");
    let writers = [&t.b, &t.c].iter().filter(|n| n.eng.lock().unwrap().writable()).count();
    let promotes = t.b.eng.lock().unwrap().promotes.len() + t.c.eng.lock().unwrap().promotes.len();
    assert_eq!((writers, promotes), (1, 1));
}

#[tokio::test]
async fn two_primaries_stepping_at_once_on_a_lapsed_lease_leave_one_lease() {
    let (t, t0) = trio((100, 100, 100)).await;
    // b is a primary promoted at the lease epoch, as a is.
    for n in [&t.a, &t.b] {
        let mut e = n.eng.lock().unwrap();
        (e.primary, e.fenced_epoch, e.promoted_epoch) = (true, 5, 5);
    }
    let late = t0 + s(40);
    published(&t, late).await;
    // a takes its lease back while b, shown an older position of a, takes it over.
    let (a, b) = race(&t, &t.a, &t.b, ("a", 90), late + s(1)).await;
    assert!(a.authorized != b.authorized, "{a:?} {b:?}");
    assert!(a.outcome == Outcome::Lost || b.outcome == Outcome::Lost, "{a:?} {b:?}");
    for n in [&t.a, &t.b] {
        n.elector.reconcile(&t.store, late + s(6)).await;
    }
    let writers = [&t.a, &t.b].iter().filter(|n| n.eng.lock().unwrap().writable()).count();
    assert_eq!(writers, 1, "the loser is fenced");
}

#[tokio::test]
async fn an_orderly_stop_and_start_of_20_s_keeps_the_writer() {
    let (t, t0, dir) = pg_trio().await;
    t.a.api.retire().await.unwrap();
    for at in [6, 11, 16, 21] {
        t.b.elector.reconcile(&t.store, t0 + s(at)).await;
        t.c.elector.reconcile(&t.store, t0 + s(at)).await;
    }
    let a = pg_node_on(t.a.pg.clone(), "a", dir.path()).await;
    a.api.init().await.unwrap();
    let d = a.elector.reconcile(&t.store, t0 + s(22)).await;
    assert!(d.authorized, "{d:?}");
    assert!(writable(&a) && !writable(&t.b) && !writable(&t.c));
    assert_eq!(lease_of(&t.store).await.epoch, 5);
}

#[tokio::test]
async fn an_orderly_stop_of_90_s_fails_over_within_the_bound() {
    let (t, t0, dir) = pg_trio().await;
    t.a.api.retire().await.unwrap();
    // The step under way when the stop came finds the hook retired: it may not reopen.
    let d = t.a.elector.reconcile(&t.store, t0 + s(6)).await;
    assert!(!d.authorized && !writable(&t.a), "{d:?}");
    let mut at = 6;
    while at <= BOUND + 6 && !writable(&t.b) {
        t.b.elector.reconcile(&t.store, t0 + s(at)).await;
        t.c.elector.reconcile(&t.store, t0 + s(at)).await;
        at += 5;
    }
    assert!(writable(&t.b) && !writable(&t.a) && !writable(&t.c), "at +{at}s");
    assert!(t.store.get(&marker("a"), 0, false).await.unwrap().1.is_none(), "a fenced engine leaves no record");
    // a starts again after 90 s: it meets b's lease and stays fenced.
    let a = pg_node_on(t.a.pg.clone(), "a", dir.path()).await;
    a.api.init().await.unwrap();
    for at in [96, 101] {
        t.b.elector.reconcile(&t.store, t0 + s(at)).await;
        let d = a.elector.reconcile(&t.store, t0 + s(at)).await;
        assert!(!d.authorized && !writable(&a), "{d:?}");
    }
    assert_eq!(lease_of(&t.store).await.node, "b");
}

#[tokio::test]
async fn three_servers_restarted_in_the_order_van_evo_dgx_end_with_the_primary_on_dgx() {
    // a is dgx, b is evo, c is van.
    let (t, t0, dir) = pg_trio().await;
    for n in [&t.a, &t.b, &t.c] {
        n.api.retire().await.unwrap();
    }
    let mut nodes = Vec::new();
    for (id, pg) in [("c", &t.c.pg), ("b", &t.b.pg), ("a", &t.a.pg)] {
        let n = pg_node_on(pg.clone(), id, dir.path()).await;
        n.api.init().await.unwrap();
        nodes.push(n);
    }
    let restarted = t0 + s(120);
    let mut at = 0;
    while at <= BOUND && !nodes.iter().any(writable) {
        for n in &nodes {
            n.elector.reconcile(&t.store, restarted + s(at)).await;
        }
        at += 5;
    }
    let writers: Vec<bool> = nodes.iter().map(writable).collect();
    assert_eq!(writers, [false, false, true], "van, evo, dgx at +{at}s");
}

#[tokio::test]
async fn a_crashed_pg_engine_fails_over_through_the_real_hooks() {
    let (t, t0, _dir) = pg_trio().await;
    for n in [&t.b, &t.c] {
        n.elector.reconcile(&t.store, t0 + s(3)).await;
    }
    // hanzod loses a; the engine runs on and its standbys stay connected.
    t.a.pg.0.lock().unwrap().down = true;
    assert!(pg_acknowledges(&t));
    let mut at = 6;
    while at <= BOUND && !writable(&t.b) {
        for n in [&t.a, &t.b, &t.c] {
            n.elector.reconcile(&t.store, t0 + s(at)).await;
            assert!(!(writable(&t.b) && pg_acknowledges(&t)), "two writers at +{at}s");
        }
        at += 5;
    }
    assert!(writable(&t.b) && !writable(&t.c), "at +{at}s");
    let log = t.c.pg.0.lock().unwrap().log.clone();
    assert!(log.iter().any(|q| q == "ALTER SYSTEM SET primary_conninfo = ''"), "c detached: {log:?}");
    // c then follows b.
    t.c.elector.reconcile(&t.store, t0 + s(at + 5)).await;
    assert!(t.c.pg.0.lock().unwrap().live["primary_conninfo"].contains("192.0.2.2"));
}

#[tokio::test]
async fn clocks_three_seconds_apart_neither_count_an_early_position_nor_stop_the_election() {
    let (t, t0) = trio((100, 100, 150)).await;
    let fast = |at: u64| t0 + s(at) + s(3);
    let slow = |at: u64| t0 + s(at) - s(3);
    // b, 3 s fast, publishes at +28: stamped after the lease's end. Then its hook fails.
    t.b.elector.reconcile(&t.store, fast(28)).await;
    t.b.eng.lock().unwrap().position_down = true;
    let d = t.c.elector.reconcile(&t.store, slow(41)).await;
    assert!(!d.authorized && t.c.eng.lock().unwrap().promotes.is_empty(), "{d:?}");
    // It answers again, a stays gone, and the furthest copy takes over.
    t.b.eng.lock().unwrap().position_down = false;
    let mut at = 41;
    while at <= BOUND && !t.c.eng.lock().unwrap().writable() {
        t.b.elector.reconcile(&t.store, fast(at)).await;
        t.c.elector.reconcile(&t.store, slow(at)).await;
        at += 2;
    }
    assert!(t.c.eng.lock().unwrap().writable() && !t.b.eng.lock().unwrap().writable(), "at +{at}s");
}

pub(super) struct PgTrio {
    _qdir: tempfile::TempDir,
    /// Where each node's fence file is.
    dir: std::path::PathBuf,
    pub(super) store: Arc<dyn StorageBackend>,
    pub(super) a: PgNode,
    pub(super) b: PgNode,
    pub(super) c: PgNode,
}

/// Whether a's engine, whatever hanzod can reach of it, still acknowledges a
/// write: an open primary that needs no standby, or has one following it.
fn pg_acknowledges(t: &PgTrio) -> bool {
    let a = t.a.pg.0.lock().unwrap();
    let follows = |n: &PgNode| {
        let p = n.pg.0.lock().unwrap();
        p.recovery && p.live["primary_conninfo"].contains("192.0.2.1'")
    };
    !a.recovery
        && a.live["default_transaction_read_only"] == "off"
        && (a.live["synchronous_standby_names"].is_empty() || follows(&t.b) || follows(&t.c))
}

pub(super) fn writable(n: &PgNode) -> bool {
    let p = n.pg.0.lock().unwrap();
    !p.down && !p.recovery && p.live["default_transaction_read_only"] == "off"
}

/// Real hooks over fake engines; a is the writer, its floor read.
async fn pg_trio() -> (PgTrio, SystemTime, tempfile::TempDir) {
    pg_trio_of("ANY 1 (a, b, c)", false).await
}

/// [`pg_trio`] with what `a` names as its floor, and whether a role there
/// overrides `synchronous_commit`.
pub(super) async fn pg_trio_of(names: &str, role_override: bool) -> (PgTrio, SystemTime, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let qdir = tempfile::tempdir().unwrap();
    let store = super::tests::single(qdir.path()).await;
    let engine = crate::ha::hooks::fixture::fake(false, 100);
    engine.0.lock().unwrap().role_override = role_override;
    let a = pg_node_naming(engine, "a", dir.path(), names).await;
    let b = pg_node("b", dir.path(), true, 100).await;
    let c = pg_node("c", dir.path(), true, 100).await;
    let t0 = SystemTime::now();
    seed_lease(&store, "a", 5, t0).await;
    for n in [&a, &b, &c] {
        watch(&n.elector, &store, t0).await;
    }
    for at in [1, 2] {
        assert!(a.elector.reconcile(&store, t0 + s(at)).await.authorized);
    }
    (PgTrio { _qdir: qdir, dir: dir.path().to_path_buf(), store, a, b, c }, t0, dir)
}

#[tokio::test]
async fn a_detached_kv_replica_keeps_its_offset_and_the_old_writer_loses_it() {
    use crate::ha::hooks::{Backend as _, KvBackend};
    let (addr, st) = crate::ha::hooks::fixture::kv(false, 77).await;
    let kv = KvBackend::new(addr, None, 1);
    let r = kv.role_position().await.unwrap();
    assert_eq!((r.position, r.floor, r.detached), (Some(77), false, false));
    st.lock().unwrap().min_replicas = 1;
    assert!(kv.role_position().await.unwrap().floor);
    kv.detach().await.unwrap();
    let r = kv.role_position().await.unwrap();
    assert_eq!((r.position, r.linked, r.detached), (Some(77), Some(true), true));
    kv.follow("192.0.2.2:6380").await.unwrap();
    assert!(!kv.role_position().await.unwrap().detached);
}

#[tokio::test]
async fn a_detached_standby_is_pointed_at_the_holder_again() {
    let (t, t0, _dir) = pg_trio().await;
    t.c.elector.reconcile(&t.store, t0 + s(3)).await;
    let hook = t.c.elector.hook().expect("hooked");
    hook.detach("pg", 5, "a", CANONICAL_PG_WRITER_KEY).await.unwrap();
    assert!(hook.position().await.unwrap().detached);
    // The lease it was detached under still stands: postgres reports no link state.
    t.c.elector.reconcile(&t.store, t0 + s(4)).await;
    assert!(t.c.pg.0.lock().unwrap().live["primary_conninfo"].contains("192.0.2.1"));
}

#[tokio::test]
async fn an_engine_reopened_after_a_confirmed_fence_is_recorded_again() {
    let (t, t0, _dir) = pg_trio().await;
    for n in [&t.b, &t.c] {
        n.elector.reconcile(&t.store, t0 + s(3)).await;
    }
    t.a.pg.0.lock().unwrap().probe_down = true;
    let d = t.a.elector.reconcile(&t.store, t0 + s(6)).await;
    assert_eq!(d.outcome, Outcome::Withheld, "{d:?}");
    assert!(!writable(&t.a), "the fence is confirmed");
    // The next step reopens it; then neither the probe nor the demote gets an answer.
    {
        let mut a = t.a.pg.0.lock().unwrap();
        (a.probe_down, a.lost_once_open) = (false, true);
    }
    let d = t.a.elector.reconcile(&t.store, t0 + s(11)).await;
    assert!(!d.authorized && pg_acknowledges(&t), "reopened and lost: {d:?}");
    assert!(t.store.get(&marker("a"), 0, false).await.unwrap().1.is_some());
    for at in (16..=BOUND + 16).step_by(5) {
        for n in [&t.a, &t.b, &t.c] {
            n.elector.reconcile(&t.store, t0 + s(at)).await;
        }
    }
    assert!(!writable(&t.b) && !writable(&t.c));
    assert_eq!(lease_of(&t.store).await.node, "a");
}

/// a, further on than the others, is not there when the lease lapses; b wins it
/// and then cannot read the store.
async fn given_back(loses_hand_back: bool) -> (Trio, SystemTime, Arc<dyn StorageBackend>) {
    let (t, t0) = trio((150, 100, 100)).await;
    assert!(t.a.elector.reconcile(&t.store, t0 + s(1)).await.authorized);
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    let store: Arc<dyn StorageBackend> =
        Arc::new(Meddled { fails_after_swap: true, loses_hand_back, ..Meddled::over(&t.store) });
    let d = t.b.elector.reconcile(&store, late).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{d:?}");
    (t, late, store)
}

#[tokio::test]
async fn a_lease_given_back_after_a_storage_error_is_the_previous_holders_again() {
    let (t, late, _) = given_back(false).await;
    let lease = lease_of(&t.store).await;
    assert_eq!((lease.node.as_str(), lease.addr.as_str(), lease.epoch), ("a", "192.0.2.1:5432", 6));
    assert!(lease.is_expired(late));
    // a is back and says how far it is, still fenced at the epoch it knew.
    let again = late + s(40);
    for n in [&t.a, &t.b, &t.c] {
        watch(&n.elector, &t.store, late + s(1)).await;
    }
    for n in [&t.a, &t.c] {
        n.elector.mark_lapse(&t.store, again, s(5), Instant::now() + s(5)).await;
        let hook = n.elector.hook().expect("hooked");
        n.elector.publish_position(&t.store, &hook, again, n.elector.runtime_policy(), Instant::now() + s(5), &mut "").await;
    }
    let d = t.b.elector.reconcile(&t.store, again).await;
    assert!(d.detail.contains("member a is ahead"), "{d:?}");
    assert!(t.b.eng.lock().unwrap().promotes.is_empty());
}

#[tokio::test]
async fn a_lease_that_could_not_be_given_back_is_not_renewed() {
    let (t, late, store) = given_back(true).await;
    assert_eq!(lease_of(&t.store).await.node, "b", "the write was lost");
    let d = t.b.elector.reconcile(&store, late + s(1)).await;
    assert!(!d.authorized && t.b.eng.lock().unwrap().promotes.is_empty(), "{d:?}");
    let lease = lease_of(&t.store).await;
    assert_eq!(lease.node, "a", "given back on the next step");
    assert!(lease.is_expired(late + s(1)));
}

#[tokio::test]
async fn retiring_the_hooks_halts_the_coordinator_before_they_close() {
    let dir = tempfile::tempdir().unwrap();
    let qdir = tempfile::tempdir().unwrap();
    let store = super::tests::single(qdir.path()).await;
    let token = dir.path().join("token");
    std::fs::write(&token, "t\n").unwrap();
    let (addr, kv) = crate::ha::hooks::fixture::kv(true, 100).await;
    let env: HashMap<&str, String> = [
        ("HANZO_HA_KV_HOOK_URL", "http://127.0.0.1:0".to_string()),
        ("HANZO_HA_KV_HOOK_TOKEN_FILE", token.display().to_string()),
        ("HANZO_HA_NODE_ID", "a".to_string()),
        ("HANZO_HA_KV_FENCE_FILE", dir.path().join("fence").display().to_string()),
        ("HANZO_HA_KV_ADDR", addr),
    ]
    .into();
    let hooks = crate::ha::hooks::spawn_from_env(&|k| env.get(k).cloned()).await.unwrap();
    let base = format!("http://{}", hooks[0].addr().expect("loopback"));
    let mut cfg = lease_config("a", Hook { base: base.clone(), token_file: token.clone() });
    cfg.promotion.hooks.insert("kv".into(), Hook { base, token_file: token });
    let service = ServiceLease { name: "kv", key: CANONICAL_KV_MASTER_KEY, default_port: 6380, ..pg_service("a") };
    // Each probe is slow, so that the stop lands inside a step.
    let probing = Arc::new(tokio::sync::Notify::new());
    let entered = Arc::clone(&probing);
    let verify: Verifier = Arc::new(move || {
        let entered = Arc::clone(&entered);
        Box::pin(async move {
            entered.notify_one();
            tokio::time::sleep(Duration::from_millis(500)).await;
            Verdict::Primary
        })
    });
    let elector = Elector::with_verifier(&cfg, service, verify);
    let mut policy = elector.current_policy();
    policy.renew_interval_ms = 50;
    elector.apply_policy(&policy);
    let t0 = SystemTime::now();
    let lease = HaWriterLease {
        key: CANONICAL_KV_MASTER_KEY.into(),
        node: "a".into(),
        addr: "192.0.2.1:5432".into(),
        ip: String::new(),
        epoch: 5,
        ttl_seconds: 30,
        updated_at: system_time_to_rfc3339(t0),
        expires_at: system_time_to_rfc3339(t0 + s(30)),
    };
    store.create(CANONICAL_KV_MASTER_KEY, serde_json::to_vec(&lease).unwrap(), 0).await.unwrap();
    let ha = crate::ha::Ha::new(Arc::new(crate::ledger::Ledger::open(dir.path().join("ledger.db"))));
    let running = LeaseCoordinatorHandle::run(vec![Arc::new(elector)], Arc::clone(&store), &tokio::runtime::Handle::current());
    *ha.coord_ref.lock().unwrap() = Some(Arc::new(running));
    // The first step opens the engine; the stop comes during the second.
    probing.notified().await;
    probing.notified().await;
    assert_eq!(kv.lock().unwrap().min_replicas, 1);
    ha.retire_hooks(hooks).await;
    // Had the hooks closed first, the step under way would have found its hook
    // gone and recorded a fenced engine as one that was not confirmed fenced.
    tokio::time::sleep(Duration::from_millis(800)).await;
    let record = format!("{}a", unfenced_prefix(CANONICAL_KV_MASTER_KEY));
    assert!(store.get(&record, 0, false).await.unwrap().1.is_none(), "a step ran against closed hooks");
    let kv = kv.lock().unwrap();
    assert_eq!(kv.min_replicas, 99);
    assert_eq!(Some(kv.infos), kv.infos_at_fence, "a step ran after the hook fenced");
}

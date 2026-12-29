// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Failover when a hook does not answer: one member must be writing within a
//! bound, and a copy that is behind another readable one must never be it.

use super::promotion_tests::{lease_of, s, trio, watch, Node, Trio};
use super::*;
use crate::ha::promoter::{positions_prefix, unfenced_prefix};

/// The lease (30 s in these tests), its grace and two steps.
const BOUND: u64 = 45;

/// Steps `live` every five seconds from the lease's grant until one of their
/// engines is a primary under a lease of its own, and returns the second.
async fn writer_within(t: &Trio, live: &[&Node], t0: SystemTime) -> u64 {
    for at in (1..=BOUND).step_by(5) {
        for n in live {
            n.elector.reconcile(&t.store, t0 + s(at)).await;
        }
        if live.iter().any(|n| n.eng.lock().unwrap().writable()) {
            return at;
        }
    }
    panic!("no writer within {BOUND} s: {:?}", lease_of(&t.store).await);
}

/// a's engine restarted as a replica, as a restarted member does.
async fn restarted_holder(pos: (u64, u64, u64)) -> (Trio, SystemTime) {
    let (t, t0) = trio(pos).await;
    t.a.eng.lock().unwrap().primary = false;
    (t, t0)
}

#[tokio::test]
async fn the_holder_writes_again_while_another_members_hook_answers_502() {
    let (t, t0) = restarted_holder((100, 0, 100)).await;
    t.b.eng.lock().unwrap().position_down = true;
    writer_within(&t, &[&t.a, &t.b, &t.c], t0).await;
    assert_eq!(lease_of(&t.store).await.node, "a");
    assert_eq!(t.a.eng.lock().unwrap().unread, vec!["b".to_string()], "the promotion says whom it did not read");
}

#[tokio::test]
async fn another_member_writes_when_the_holders_hook_answers_502() {
    let (t, t0) = restarted_holder((100, 100, 99)).await;
    t.a.eng.lock().unwrap().position_down = true;
    writer_within(&t, &[&t.a, &t.b, &t.c], t0).await;
    assert_eq!(lease_of(&t.store).await.node, "b");
    assert_eq!(t.b.eng.lock().unwrap().unread, vec!["a".to_string()]);
}

#[tokio::test]
async fn a_hook_that_never_answers_delays_the_election_and_does_not_stop_it() {
    let (t, t0) = restarted_holder((100, 100, 99)).await;
    t.a.eng.lock().unwrap().position_hangs = true;
    writer_within(&t, &[&t.a, &t.b, &t.c], t0).await;
    assert_eq!(lease_of(&t.store).await.node, "b");
}

#[tokio::test]
async fn a_holder_restarted_as_a_primary_on_an_older_copy_does_not_take_its_lease_back() {
    let (t, t0) = trio((3, 100, 99)).await;
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    // b has not published yet in this step; c is ahead of a already.
    let d = t.a.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::Withheld, "refused and fenced: {d:?}");
    assert!(d.detail.contains("ahead"), "{d:?}");
    assert_eq!(t.a.eng.lock().unwrap().demotes, vec![5]);
    assert!(!t.a.eng.lock().unwrap().primary);
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::TookOver, "{d:?}");
    // a is then fenced and follows b.
    t.a.elector.reconcile(&t.store, late + s(1)).await;
    let a = t.a.eng.lock().unwrap().clone();
    assert!(!a.primary && a.promotes.is_empty(), "{a:?}");
}

#[tokio::test]
async fn a_primary_the_lease_never_named_does_not_take_it_while_it_is_behind() {
    let (t, t0) = restarted_holder((100, 3, 100)).await;
    t.b.eng.lock().unwrap().primary = true;
    let late = t0 + s(40);
    t.a.elector.reconcile(&t.store, late).await;
    t.c.elector.reconcile(&t.store, late).await;
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert!(!d.authorized, "{d:?}");
    assert_eq!(lease_of(&t.store).await.epoch, 5);
}

#[tokio::test]
async fn a_follower_whose_link_is_down_is_pointed_at_the_holder_again() {
    let (t, t0) = trio((100, 100, 100)).await;
    t.a.elector.reconcile(&t.store, t0 + s(1)).await;
    t.b.elector.reconcile(&t.store, t0 + s(2)).await;
    let before = t.b.eng.lock().unwrap().demotes.len();
    t.b.elector.reconcile(&t.store, t0 + s(3)).await;
    assert_eq!(t.b.eng.lock().unwrap().demotes.len(), before, "a linked follower is left alone");
    t.b.eng.lock().unwrap().link_down = true;
    t.b.elector.reconcile(&t.store, t0 + s(4)).await;
    let b = t.b.eng.lock().unwrap().clone();
    assert_eq!(b.demotes.len(), before + 1);
    assert_eq!(b.demote_follows.last().cloned(), Some(Some("192.0.2.1:5432".to_string())));
}

#[tokio::test]
async fn a_copy_that_cannot_say_its_position_is_unread_not_behind() {
    let (t, t0) = trio((100, 100, 100)).await;
    t.a.elector.reconcile(&t.store, t0 + s(1)).await;
    let key = format!("{}a", positions_prefix(CANONICAL_PG_WRITER_KEY));
    assert!(t.store.get(&key, 0, false).await.unwrap().1.is_some());
    // a restarts and cannot say how far its data goes.
    t.a.eng.lock().unwrap().no_position = true;
    t.a.elector.reconcile(&t.store, t0 + s(2)).await;
    assert!(t.store.get(&key, 0, false).await.unwrap().1.is_none(), "its earlier record does not stand in");
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::TookOver, "{d:?}");
    assert_eq!(t.b.eng.lock().unwrap().unread, vec!["a".to_string()]);
}

#[tokio::test]
async fn no_one_is_elected_while_a_writable_holder_sits_behind_a_502() {
    let (t, t0) = trio((100, 100, 99)).await;
    assert!(t.a.elector.reconcile(&t.store, t0 + s(1)).await.authorized);
    // a's hook can no longer reach the engine, which stays writable.
    t.a.eng.lock().unwrap().hook_down = true;
    for at in [6, 31, 36, 41, 46, 90] {
        if at == 90 {
            // The steps skipped here: both saw the last renewal as it landed.
            watch(&t.b.elector, &t.store, t0 + s(51)).await;
            watch(&t.c.elector, &t.store, t0 + s(51)).await;
        }
        t.c.elector.reconcile(&t.store, t0 + s(at)).await;
        let d = t.b.elector.reconcile(&t.store, t0 + s(at)).await;
        assert!(!d.authorized, "at +{at}s: {d:?}");
        t.a.elector.reconcile(&t.store, t0 + s(at)).await;
    }
    let d = t.b.elector.reconcile(&t.store, t0 + s(91)).await;
    assert!(d.detail.contains("not confirmed fenced"), "{d:?}");
    assert!(t.a.eng.lock().unwrap().primary && t.b.eng.lock().unwrap().promotes.is_empty());
    assert_eq!(lease_of(&t.store).await.epoch, 5);
    // Not by an operator's grant either, until the record is deleted.
    t.b.eng.lock().unwrap().primary = true;
    let d = t.b.elector.grant(&t.store, t0 + s(92)).await;
    assert_eq!(d.outcome, Outcome::Refused, "{d:?}");
    assert!(d.detail.contains("/hanzo/ha/pg/unfenced/a"), "{d:?}");
    t.b.eng.lock().unwrap().primary = false;
    // The hook answers again: a is fenced, and only then may another be elected.
    t.a.eng.lock().unwrap().hook_down = false;
    t.a.eng.lock().unwrap().position = 1;
    t.a.elector.reconcile(&t.store, t0 + s(96)).await;
    assert!(!t.a.eng.lock().unwrap().primary);
    t.c.elector.reconcile(&t.store, t0 + s(97)).await;
    let d = t.b.elector.reconcile(&t.store, t0 + s(97)).await;
    assert_eq!(d.outcome, Outcome::TookOver, "{d:?}");
}

#[tokio::test]
async fn a_lapsed_holder_whose_position_cannot_be_read_is_fenced() {
    let (t, t0) = trio((100, 100, 99)).await;
    t.a.eng.lock().unwrap().position_down = true;
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    let d = t.a.elector.reconcile(&t.store, late).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{d:?}");
    assert!(!t.a.eng.lock().unwrap().primary, "the probe passed and the lease was refused: it is fenced");
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::TookOver, "{d:?}");
}

#[tokio::test]
async fn a_follower_whose_position_cannot_be_read_is_still_demoted() {
    let (t, t0) = trio((100, 100, 100)).await;
    t.b.eng.lock().unwrap().primary = true;
    t.b.eng.lock().unwrap().position_down = true;
    t.b.elector.reconcile(&t.store, t0 + s(1)).await;
    let b = t.b.eng.lock().unwrap().clone();
    assert!(!b.primary && b.demotes == vec![5], "{b:?}");
}

#[tokio::test]
async fn a_position_published_before_the_lease_lapsed_does_not_count() {
    let (t, t0) = trio((100, 100, 150)).await;
    // b publishes 100, then its hook fails; a dies. b's engine may have taken
    // every commit a made until its lease ended.
    t.b.elector.reconcile(&t.store, t0 + s(6)).await;
    t.b.eng.lock().unwrap().position_down = true;
    let d = t.c.elector.reconcile(&t.store, t0 + s(35)).await;
    assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
    assert!(d.detail.contains("need majority quorum 2"), "{d:?}");
    assert!(t.c.eng.lock().unwrap().promotes.is_empty());
}

#[tokio::test]
async fn a_member_alone_takes_its_lease_back_only_by_an_operator_grant() {
    let (t, t0) = trio((100, 100, 100)).await;
    let late = t0 + s(40);
    let d = t.a.elector.reconcile(&t.store, late).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{d:?}");
    assert!(d.detail.contains("no other member"), "{d:?}");
    assert_eq!(lease_of(&t.store).await.epoch, 5);
    // A fenced kv engine still answers as a primary, which is what a grant asks.
    t.a.eng.lock().unwrap().primary = true;
    let d = t.a.elector.grant(&t.store, late + s(1)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Granted, true), "{d:?}");
    assert_eq!(lease_of(&t.store).await.epoch, 6);
}

#[tokio::test]
async fn a_holder_takes_its_lapsed_lease_back_beside_one_fresh_member() {
    let (t, t0) = trio((100, 100, 100)).await;
    let late = t0 + s(40);
    t.b.elector.reconcile(&t.store, late).await;
    let d = t.a.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::Reacquired, "{d:?}");
}

#[tokio::test]
async fn two_candidates_stepping_at_once_leave_one_writer() {
    let (t, t0) = trio((100, 100, 100)).await;
    let late = t0 + s(40);
    // a is gone; b and c have both published since the lapse.
    t.c.elector.reconcile(&t.store, late).await;
    t.b.elector.reconcile(&t.store, late).await;
    for at in 1..4 {
        tokio::join!(
            t.b.elector.reconcile(&t.store, late + s(at)),
            t.c.elector.reconcile(&t.store, late + s(at)),
        );
        let (b, c) = (t.b.eng.lock().unwrap().primary, t.c.eng.lock().unwrap().primary);
        assert!(b && !c, "exactly one writer: b={b} c={c}");
    }
    assert!(t.c.eng.lock().unwrap().promotes.is_empty());
    let lease = lease_of(&t.store).await;
    assert_eq!(lease.node, "b");
}

#[tokio::test]
async fn two_primaries_stepping_at_once_on_a_lapsed_lease_leave_one_lease() {
    let (t, t0) = trio((100, 100, 100)).await;
    t.b.eng.lock().unwrap().primary = true;
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    t.a.elector.reconcile(&t.store, late).await;
    let (a, b) = tokio::join!(
        t.a.elector.reconcile(&t.store, late + s(1)),
        t.b.elector.reconcile(&t.store, late + s(1)),
    );
    assert!(!(a.authorized && b.authorized), "{a:?} {b:?}");
}

async fn ledger(store: &Arc<dyn StorageBackend>) -> String {
    serde_json::to_string(&StateLedger::list(store, 1, 0).await.unwrap()).unwrap()
}

#[tokio::test]
async fn a_holder_taking_its_lease_back_records_whom_it_did_not_read() {
    let (t, t0) = trio((100, 100, 100)).await;
    t.c.eng.lock().unwrap().position_down = true;
    let late = t0 + s(40);
    t.b.elector.reconcile(&t.store, late).await;
    let d = t.a.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::Reacquired, "{d:?}");
    assert_eq!(t.a.eng.lock().unwrap().unread, vec!["c".to_string()]);
    assert!(ledger(&t.store).await.contains("unread: c"));
}

#[tokio::test]
async fn an_unread_member_that_is_ahead_is_named_by_the_promotion_and_the_ledger() {
    // c is ahead and cannot be read; a's engine restarted as a replica. A
    // majority decides, and says whom it did not read.
    let (t, t0) = trio((100, 100, 150)).await;
    t.a.eng.lock().unwrap().primary = false;
    t.a.eng.lock().unwrap().position = 90;
    t.c.eng.lock().unwrap().position_down = true;
    let late = t0 + s(40);
    t.a.elector.reconcile(&t.store, late).await;
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::TookOver, "{d:?}");
    assert_eq!(t.b.eng.lock().unwrap().unread, vec!["c".to_string()]);
    assert!(ledger(&t.store).await.contains("unread: c"));
}

#[tokio::test]
async fn a_slow_member_that_is_ahead_is_read_and_blocks() {
    let (t, t0) = trio((100, 100, 150)).await;
    t.c.eng.lock().unwrap().position_delay = Duration::from_millis(1200);
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
    assert!(d.detail.contains("member c is ahead"), "{d:?}");
}

#[tokio::test]
async fn a_slow_probe_does_not_carry_the_dead_man_switch_past_the_lease() {
    let (t, t0) = trio((100, 100, 100)).await;
    t.a.eng.lock().unwrap().probe_delay = Duration::from_millis(1200);
    // Held: nothing is renewed, so the engine may live to t0+30 and no further.
    let d = t.a.elector.reconcile(&t.store, t0 + s(1)).await;
    assert_eq!(d.outcome, Outcome::Held, "{d:?}");
    let ttl = t.a.eng.lock().unwrap().ttl_ms.expect("kept alive");
    assert!(ttl <= 27_800 && ttl > 20_000, "{ttl}");
    // Renewed: the lease is minted before the probe, and the ttl ends with it.
    let d = t.a.elector.reconcile(&t.store, t0 + s(10)).await;
    assert_eq!(d.outcome, Outcome::Renewed, "{d:?}");
    let ttl = t.a.eng.lock().unwrap().ttl_ms.expect("kept alive");
    assert!(ttl <= 28_800 && ttl > 20_000, "{ttl}");
}

#[tokio::test]
async fn an_old_holder_back_as_a_replica_after_the_lapse_stops_holding_elections() {
    let (t, t0) = trio((100, 100, 100)).await;
    assert!(t.a.elector.reconcile(&t.store, t0 + s(1)).await.authorized);
    t.a.eng.lock().unwrap().hook_down = true;
    t.a.elector.reconcile(&t.store, t0 + s(6)).await;
    let key = format!("{}a", unfenced_prefix(CANONICAL_PG_WRITER_KEY));
    assert!(t.store.get(&key, 0, false).await.unwrap().1.is_some());
    // Another node was named since, and its lease has lapsed too.
    let (_, kv) = t.store.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap();
    let mut lease = lease_of(&t.store).await;
    (lease.node, lease.epoch) = ("b".into(), 6);
    let value = serde_json::to_vec(&lease).unwrap();
    t.store.update(CANONICAL_PG_WRITER_KEY, value, kv.unwrap().mod_revision, 0).await.unwrap();
    {
        let mut a = t.a.eng.lock().unwrap();
        (a.hook_down, a.primary, a.position) = (false, false, 1);
    }
    t.a.elector.reconcile(&t.store, t0 + s(40)).await;
    assert!(t.store.get(&key, 0, false).await.unwrap().1.is_none());
}

#[tokio::test]
async fn a_node_holding_elections_fences_again_on_a_step_that_says_nothing_of_its_engine() {
    let (t, t0) = trio((100, 100, 100)).await;
    assert!(t.a.elector.reconcile(&t.store, t0 + s(1)).await.authorized);
    t.a.eng.lock().unwrap().hook_down = true;
    t.a.elector.reconcile(&t.store, t0 + s(6)).await;
    let key = format!("{}a", unfenced_prefix(CANONICAL_PG_WRITER_KEY));
    assert!(t.store.get(&key, 0, false).await.unwrap().1.is_some());
    // b holds a lapsed lease and its engine is down; a is still a primary.
    let (_, kv) = t.store.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap();
    let mut lease = lease_of(&t.store).await;
    (lease.node, lease.epoch) = ("b".into(), 6);
    let value = serde_json::to_vec(&lease).unwrap();
    t.store.update(CANONICAL_PG_WRITER_KEY, value, kv.unwrap().mod_revision, 0).await.unwrap();
    t.a.eng.lock().unwrap().hook_down = false;
    // Its probe cannot be trusted, so the step decides nothing about it.
    t.a.eng.lock().unwrap().misconfigured = true;
    let d = t.a.elector.reconcile(&t.store, t0 + s(40)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Misconfigured, false), "{d:?}");
    assert!(!t.a.eng.lock().unwrap().primary, "fenced, not waited for");
    assert!(t.store.get(&key, 0, false).await.unwrap().1.is_none());
}

#[tokio::test]
async fn a_fast_clock_does_not_make_an_early_position_count() {
    let (t, t0) = trio((100, 100, 150)).await;
    // b's clock runs 10 s ahead: published at +25, it is stamped +35, after
    // the lease's end. Then its hook fails while its engine takes more commits.
    let (_, kv) = t.store.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap();
    let kv = kv.unwrap();
    t.store.update(CANONICAL_PG_WRITER_KEY, kv.value, kv.mod_revision, 0).await.unwrap();
    watch(&t.b.elector, &t.store, t0 + s(10)).await;
    watch(&t.c.elector, &t.store, t0).await;
    t.b.elector.reconcile(&t.store, t0 + s(35)).await;
    t.b.eng.lock().unwrap().position_down = true;
    let d = t.c.elector.reconcile(&t.store, t0 + s(35)).await;
    assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
    assert!(d.detail.contains("need majority quorum 2"), "{d:?}");
    assert!(t.c.eng.lock().unwrap().promotes.is_empty());
}

#[tokio::test]
async fn a_halted_coordinator_has_no_step_left_to_run() {
    let (t, t0) = trio((100, 100, 100)).await;
    let _ = t0;
    t.a.eng.lock().unwrap().position_delay = Duration::from_millis(300);
    let eng = Arc::clone(&t.a.eng);
    let running = LeaseCoordinatorHandle::run(vec![Arc::new(t.a.elector)], Arc::clone(&t.store), &tokio::runtime::Handle::current());
    // Halted with the first step inside its position read.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(eng.lock().unwrap().keepalives.is_empty());
    running.halt().await;
    assert_eq!(eng.lock().unwrap().keepalives.len(), 1, "the step under way finished");
    // The hooks close after it: nothing steps against them, so nothing is recorded.
    eng.lock().unwrap().hook_down = true;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let key = format!("{}a", unfenced_prefix(CANONICAL_PG_WRITER_KEY));
    assert!(t.store.get(&key, 0, false).await.unwrap().1.is_none());
}

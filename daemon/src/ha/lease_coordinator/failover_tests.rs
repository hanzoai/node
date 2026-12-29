// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Failover when a hook does not answer: one member must be writing within a
//! bound, and a copy that is behind another readable one must never be it.

use super::promotion_tests::{lease_of, s, trio, Node, Trio};
use super::*;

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
    assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
    assert!(d.detail.contains("ahead"), "{d:?}");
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

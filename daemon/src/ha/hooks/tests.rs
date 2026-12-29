// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::kv::tests as kvt;
use super::pg::tests as pgt;
use super::*;

fn call(epoch: u64, holder: &str) -> Call {
    Call { service: "kv".into(), epoch, holder: holder.into(), key: "/hanzo/ha/kv/master".into(), follow: None, ttl_ms: Some(10_000), unread: Vec::new(), detach: false, deadline_unix_ms: None }
}

async fn kv_hook(node: &str, master: bool, offset: u64) -> (Hook<KvBackend>, std::sync::Arc<std::sync::Mutex<kvt::FakeKv>>, tempfile::TempDir) {
    let d = tempfile::tempdir().unwrap();
    let (addr, st) = kvt::fake(master, offset).await;
    let h = Hook::new(node, Fence::new(d.path().join("fence")), KvBackend::new(addr, None, 1));
    (h, st, d)
}

#[tokio::test]
async fn kv_promote_makes_a_replica_the_writer_at_the_epoch() {
    let (h, st, _d) = kv_hook("evo", false, 100).await;
    let p = h.promote(&call(7, "evo")).await.unwrap();
    assert_eq!((p.role, p.fenced_epoch, p.ready), (Role::Primary, 7, true));
    let s = st.lock().unwrap();
    assert_eq!(s.min_replicas, 1);
    assert_eq!(s.data.get("hanzo:fenced_epoch").map(String::as_str), Some("7:evo"));
}

#[tokio::test]
async fn kv_promote_is_idempotent_and_refuses_stale_or_foreign_epochs() {
    let (h, _st, _d) = kv_hook("evo", false, 100).await;
    h.promote(&call(7, "evo")).await.unwrap();
    h.promote(&call(7, "evo")).await.unwrap(); // same call, still 200
    assert_eq!(h.promote(&call(6, "evo")).await.unwrap_err().status(), 409);
    assert_eq!(h.promote(&call(7, "dgx")).await.unwrap_err().status(), 409);
    h.promote(&call(8, "evo")).await.unwrap();
}

#[tokio::test]
async fn kv_demote_refuses_writes_and_a_stale_promote_cannot_undo_it() {
    let (h, st, _d) = kv_hook("dgx", true, 500).await;
    let mut c = call(9, "evo");
    c.follow = Some("192.0.2.57:6380".into());
    let p = h.demote(&c).await.unwrap().expect("read back");
    assert_eq!(p.fenced_epoch, 9);
    {
        let s = st.lock().unwrap();
        assert_eq!(s.following.as_deref(), Some("192.0.2.57:6380"));
    }
    // The old writer's own stale epoch cannot reopen the engine.
    assert_eq!(h.promote(&call(8, "dgx")).await.unwrap_err().status(), 409);
    assert_eq!(h.promote(&call(9, "dgx")).await.unwrap_err().status(), 409);
    assert!(st.lock().unwrap().following.is_some());
}

#[tokio::test]
async fn kv_demote_fences_before_it_returns() {
    let (h, st, _d) = kv_hook("dgx", true, 500).await;
    h.demote(&call(3, "evo")).await.unwrap();
    assert_eq!(st.lock().unwrap().min_replicas, 99);
    assert!(st.lock().unwrap().data.get("hanzo:fence_probe").is_none());
}

#[tokio::test]
async fn a_restarted_hook_fences_the_engine_until_promote_or_keepalive() {
    let d = tempfile::tempdir().unwrap();
    Fence::new(d.path().join("fence")).persist(FenceRecord { epoch: 4, holder: "dgx".into(), reseed_above: None, fenced_at_unix: None, unread: Vec::new() }).unwrap();
    let (addr, st) = kvt::fake(true, 10).await;
    let h = Hook::new("dgx", Fence::new(d.path().join("fence")), KvBackend::new(addr, None, 1));
    h.init().await.unwrap();
    assert_eq!(st.lock().unwrap().min_replicas, 99, "read-only after restart even for the recorded holder");
    h.keepalive(&call(4, "dgx")).await.unwrap();
    assert_eq!(st.lock().unwrap().min_replicas, 1, "the holder's keepalive reopens it");
}

#[tokio::test]
async fn the_dead_man_switch_fences_when_keepalives_stop() {
    let (h, st, _d) = kv_hook("evo", false, 100).await;
    let mut c = call(7, "evo");
    c.ttl_ms = Some(600);
    h.promote(&c).await.unwrap();
    assert_eq!(st.lock().unwrap().min_replicas, 1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!h.watchdog().await.unwrap());
    h.keepalive(&c).await.unwrap(); // renews to now+600ms
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!h.watchdog().await.unwrap(), "still inside the renewed ttl");
    assert_eq!(st.lock().unwrap().min_replicas, 1);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(h.watchdog().await.unwrap(), "lapsed: fenced on its own");
    assert_eq!(st.lock().unwrap().min_replicas, 99);
    assert!(!h.watchdog().await.unwrap(), "already fenced, nothing to do");
}

#[tokio::test]
async fn the_ttl_counts_from_the_call_not_from_when_the_engine_opened() {
    let (h, st, _d) = kv_hook("evo", false, 100).await;
    let mut c = call(7, "evo");
    c.ttl_ms = Some(200);
    h.promote(&c).await.unwrap();
    // The next keepalive waits behind the gate for longer than its ttl.
    let gate = h.gate.lock().await;
    let (kept, ()) = tokio::join!(h.keepalive(&c), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(gate);
    });
    assert!(kept.unwrap_err().message().contains("lease expired"), "a lapsed call is refused, not applied");
    assert!(h.watchdog().await.unwrap(), "its ttl ran out while it waited");
    assert_eq!(st.lock().unwrap().min_replicas, 99);
}

#[tokio::test]
async fn a_retired_holder_is_fenced_and_not_reopened() {
    let (h, st, _d) = kv_hook("evo", false, 100).await;
    h.promote(&call(7, "evo")).await.unwrap();
    h.retire().await.unwrap();
    assert_eq!(st.lock().unwrap().min_replicas, 99);
    h.keepalive(&call(7, "evo")).await.unwrap();
    assert_eq!(st.lock().unwrap().min_replicas, 99, "answered, not reopened");
    assert_eq!(h.promote(&call(8, "evo")).await.unwrap_err().status(), 502);
    // A node that does not hold the lease is left as it is.
    let (h, st, _d) = kv_hook("van", false, 100).await;
    h.demote(&call(7, "evo")).await.unwrap();
    st.lock().unwrap().min_replicas = 1;
    h.retire().await.unwrap();
    assert_eq!(st.lock().unwrap().min_replicas, 1);
}

/// A demote for another holder records it first; if the fence then fails, the
/// engine is still open and the stop must not leave it so.
#[tokio::test]
async fn a_stopping_hook_fences_while_a_fence_is_still_due() {
    let d = tempfile::tempdir().unwrap();
    let engine = pgt::fake(false, 100);
    let h = Hook::new("a", Fence::new(d.path().join("fence")), PgBackend::new(engine.clone(), "ANY 1 (a, b)", None));
    let mut c = call(7, "b");
    c.service = "pg".into();
    engine.0.lock().unwrap().down = true;
    assert!(h.demote(&c).await.is_err());
    engine.0.lock().unwrap().down = false;
    assert_eq!(engine.0.lock().unwrap().live["default_transaction_read_only"], "off");
    h.retire().await.unwrap();
    assert_eq!(engine.0.lock().unwrap().live["default_transaction_read_only"], "on");
}

#[tokio::test]
async fn keepalive_is_refused_for_a_stale_epoch_a_foreign_holder_or_an_unpromoted_epoch() {
    let (h, _st, _d) = kv_hook("evo", false, 100).await;
    h.promote(&call(7, "evo")).await.unwrap();
    assert_eq!(h.keepalive(&call(6, "evo")).await.unwrap_err().status(), 409);
    assert_eq!(h.keepalive(&call(7, "dgx")).await.unwrap_err().status(), 409);
    assert_eq!(h.keepalive(&call(8, "evo")).await.unwrap_err().status(), 409, "a newer epoch needs a promote");
    h.demote(&call(9, "dgx")).await.unwrap();
    assert_eq!(h.keepalive(&call(7, "evo")).await.unwrap_err().status(), 409, "a demoted engine cannot be renewed");
}

#[tokio::test]
async fn a_kv_replica_says_whether_its_link_is_up() {
    let (h, st, _d) = kv_hook("van", false, 7).await;
    assert_eq!(h.position().await.unwrap().linked, Some(true));
    assert_eq!(st.lock().unwrap().infos, 1, "a position is one INFO: two would not fit the caller's timeout");
    st.lock().unwrap().link_down = true;
    assert_eq!(h.position().await.unwrap().linked, Some(false));
    st.lock().unwrap().master = true;
    assert_eq!(h.position().await.unwrap().linked, None, "a primary has no link");
}

#[tokio::test]
async fn a_restarted_kv_replica_reports_no_position_and_still_follows() {
    let (h, st, _d) = kv_hook("van", false, 1).await;
    st.lock().unwrap().link_down = true;
    let p = h.position().await.unwrap();
    assert_eq!((p.role, p.position, p.linked), (Role::Replica, None, Some(false)));
    assert!(!serde_json::to_string(&p).unwrap().contains("\"position\""));
    let mut c = call(9, "evo");
    c.follow = Some("192.0.2.57:6380".into());
    assert_eq!(h.demote(&c).await.unwrap().expect("read back").position, None, "the demote still succeeds");
}

#[tokio::test]
async fn the_unread_record_survives_a_demote_and_a_repeated_promote_at_its_epoch() {
    let (h, _st, d) = kv_hook("evo", false, 100).await;
    let read = || Fence::new(d.path().join("fence")).read().unwrap().unread;
    let mut c = call(7, "evo");
    c.unread = vec!["dgx".into()];
    h.promote(&c).await.unwrap();
    h.demote(&call(7, "evo")).await.unwrap();
    assert_eq!(read(), vec!["dgx".to_string()]);
    h.promote(&call(7, "evo")).await.unwrap();
    assert_eq!(read(), vec!["dgx".to_string()]);
    h.demote(&call(8, "van")).await.unwrap();
    assert!(read().is_empty(), "a newer epoch has its own");
}

#[tokio::test]
async fn position_reports_offset_role_and_fence() {
    let (h, _st, _d) = kv_hook("van", false, 12345).await;
    let p = h.position().await.unwrap();
    assert_eq!((p.role, p.position, p.fenced_epoch), (Role::Replica, Some(12345), 0));
}

fn pg_hook(node: &str, recovery: bool, lsn: u64) -> (Hook<PgBackend<pgt::Fake>>, pgt::Fake, tempfile::TempDir) {
    let d = tempfile::tempdir().unwrap();
    let f = pgt::fake(recovery, lsn);
    let b = PgBackend::new(f.clone(), "ANY 1 (evo_standby, van_standby)", Some(pgt::follow()));
    (Hook::new(node, Fence::new(d.path().join("fence")), b), f, d)
}

#[tokio::test]
async fn pg_promote_opens_the_standby_with_the_durability_floor() {
    let (h, f, _d) = pg_hook("evo", true, 5000);
    let p = h.promote(&call(12, "evo")).await.unwrap();
    assert_eq!((p.role, p.fenced_epoch), (Role::Primary, 12));
    let s = f.0.lock().unwrap();
    assert_eq!(s.live["synchronous_standby_names"], "ANY 1 (evo_standby, van_standby)");
    assert_eq!(s.live["default_transaction_read_only"], "off");
}

#[tokio::test]
async fn pg_demote_blocks_acknowledgement_and_refuses_writes() {
    let (h, f, _d) = pg_hook("dgx", false, 9000);
    h.demote(&call(13, "evo")).await.unwrap();
    let s = f.0.lock().unwrap();
    assert_eq!(s.live["default_transaction_read_only"], "on");
    assert!(s.live["synchronous_standby_names"].contains("hanzo_fenced"));
    assert!(s.log.iter().any(|l| l == "SELECT hanzo_ha.drop_writers()"));
    assert!(!s.log.iter().any(|l| l.contains("pg_terminate_backend")), "the hook ends sessions through the function alone");
}

#[tokio::test]
async fn a_pg_role_that_is_a_superuser_is_fenced_at_start_on_a_lapsed_lease_and_by_a_demote() {
    // A hook that starts with a conninfo naming a superuser still fences the engine.
    let (h, f, _d) = pg_hook("evo", false, 100);
    f.0.lock().unwrap().superuser = true;
    h.init().await.unwrap();
    assert_eq!(f.0.lock().unwrap().live["default_transaction_read_only"], "on");

    // The conninfo is re-rendered under a running hook, and the lease then lapses: the dead-man switch fences.
    let (h, f, _d) = pg_hook("evo", true, 100);
    let mut c = call(7, "evo");
    c.ttl_ms = Some(50);
    h.promote(&c).await.unwrap();
    assert_eq!(f.0.lock().unwrap().live["default_transaction_read_only"], "off");
    f.0.lock().unwrap().superuser = true;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(h.watchdog().await.unwrap());
    let s = f.0.lock().unwrap();
    assert_eq!(s.live["default_transaction_read_only"], "on");
    assert!(s.live["synchronous_standby_names"].contains("hanzo_fenced"));
    drop(s);

    // A demote fences and persists the new epoch, and says so although the position cannot be read after it.
    let (h, f, d) = pg_hook("dgx", false, 9000);
    f.0.lock().unwrap().superuser = true;
    assert_eq!(h.demote(&call(13, "evo")).await, Ok(None));
    assert_eq!(h.position().await.unwrap_err().status(), 502);
    assert_eq!(f.0.lock().unwrap().live["default_transaction_read_only"], "on");
    assert_eq!(Fence::new(d.path().join("fence")).read().unwrap().epoch, 13);
    assert_eq!(mark(&d), Some(UNPROVABLE), "an engine that cannot be read is marked with a timeline nothing exceeds");

    // Promoting as a superuser is still refused, and touches nothing.
    let (h, f, _d) = pg_hook("evo", true, 100);
    f.0.lock().unwrap().superuser = true;
    assert_eq!(h.promote(&call(14, "evo")).await.unwrap_err().status(), 502);
    assert!(f.0.lock().unwrap().log.is_empty());
}

#[tokio::test]
async fn pg_stale_promote_is_refused_before_the_engine_is_touched() {
    let (h, f, _d) = pg_hook("dgx", false, 9000);
    h.demote(&call(13, "evo")).await.unwrap();
    let before = f.0.lock().unwrap().log.len();
    assert_eq!(h.promote(&call(12, "dgx")).await.unwrap_err().status(), 409);
    assert_eq!(f.0.lock().unwrap().log.len(), before);
}

#[tokio::test]
async fn pg_standby_repoints_without_a_restart_and_a_primary_does_not() {
    let (h, f, _d) = pg_hook("van", true, 100);
    let mut c = call(14, "evo");
    c.follow = Some("192.0.2.57:5432".into());
    h.demote(&c).await.unwrap();
    assert!(f.0.lock().unwrap().live["primary_conninfo"].contains("hostaddr='192.0.2.57' port='5432'"));
    let (h2, _f2, _d2) = pg_hook("dgx", false, 100);
    assert_eq!(h2.demote(&c).await.unwrap_err().status(), 501);
}

#[tokio::test]
async fn pg_position_is_the_lsn_and_the_timeline() {
    let (h, _f, _d) = pg_hook("evo", true, 77);
    let p = h.position().await.unwrap();
    assert_eq!((p.role, p.position, p.timeline, p.reseeded), (Role::Replica, Some(77), Some(1), true));
}

fn mark(d: &tempfile::TempDir) -> Option<u64> {
    Fence::new(d.path().join("fence")).read().unwrap().reseed_above
}

#[tokio::test]
async fn a_primary_superseded_by_a_newer_writer_must_be_reseeded_before_it_promotes() {
    let (h, f, d) = pg_hook("dgx", false, 9000);
    h.demote(&call(13, "evo")).await.unwrap();
    assert_eq!(mark(&d), Some(1), "marked with the timeline it was superseded on");
    let p = h.position().await.unwrap();
    assert_eq!((p.role, p.timeline, p.reseeded), (Role::Primary, Some(1), false));

    let before = f.0.lock().unwrap().log.len();
    assert_eq!(h.promote(&call(14, "dgx")).await.unwrap_err().status(), 501);
    assert_eq!(f.0.lock().unwrap().log.len(), before, "refused before the engine is touched");

    // Re-seeded from the new writer: a standby on a later timeline, restored from a base backup taken on it.
    {
        let mut p = f.0.lock().unwrap();
        p.recovery = true;
        p.timeline = 2;
        p.backup = Some(2);
    }
    let p = h.position().await.unwrap();
    assert_eq!((p.role, p.timeline, p.reseeded), (Role::Replica, Some(2), true));
    let p = h.promote(&call(14, "dgx")).await.unwrap();
    assert_eq!((p.role, p.reseeded), (Role::Primary, true));
    assert_eq!(mark(&d), None, "a promote clears the mark");
}

#[tokio::test]
async fn a_standby_on_the_same_timeline_is_not_reseeded() {
    let (h, f, _d) = pg_hook("dgx", false, 9000);
    h.demote(&call(13, "evo")).await.unwrap();
    f.0.lock().unwrap().recovery = true; // standby.signal alone changes nothing
    assert!(!h.position().await.unwrap().reseeded);
    assert_eq!(h.promote(&call(14, "dgx")).await.unwrap_err().status(), 501);
}

#[tokio::test]
async fn a_standby_demoted_by_a_newer_writer_carries_no_mark() {
    let (h, _f, d) = pg_hook("van", true, 100);
    h.demote(&call(14, "evo")).await.unwrap();
    assert_eq!(mark(&d), None);
    assert!(h.position().await.unwrap().reseeded);
    h.promote(&call(15, "van")).await.unwrap();
}

#[tokio::test]
async fn fencing_oneself_does_not_mark_the_engine() {
    let (h, _f, d) = pg_hook("dgx", false, 9000);
    h.promote(&call(7, "dgx")).await.unwrap();
    h.demote(&call(8, "dgx")).await.unwrap(); // a withheld renewal or a rolled-back promote
    assert_eq!(mark(&d), None);
    assert!(h.position().await.unwrap().reseeded);
}

#[tokio::test]
async fn the_mark_survives_a_later_demote_and_a_restart() {
    let (h, f, d) = pg_hook("dgx", false, 9000);
    h.demote(&call(13, "evo")).await.unwrap();
    h.demote(&call(15, "van")).await.unwrap();
    assert_eq!(mark(&d), Some(1));
    let again = Hook::new("dgx", Fence::new(d.path().join("fence")), PgBackend::new(f, "ANY 1 (*)", None));
    assert!(!again.position().await.unwrap().reseeded);
}

/// The engine as a standby on `timeline`, restored from a base backup that began on `backup`.
fn standby(f: &pgt::Fake, timeline: u64, backup: Option<u64>) {
    let mut p = f.0.lock().unwrap();
    p.recovery = true;
    p.timeline = timeline;
    p.backup = backup;
}

#[tokio::test]
async fn an_engine_that_cannot_be_read_when_demoted_is_marked_on_the_last_timeline_seen() {
    let (h, f, d) = pg_hook("dgx", false, 9000);
    assert_eq!(h.position().await.unwrap().timeline, Some(1));
    f.0.lock().unwrap().down = true;
    assert_eq!(h.demote(&call(13, "evo")).await.unwrap_err().status(), 502);
    assert_eq!(mark(&d), Some(1), "the timeline it was last seen on, not none");
    f.0.lock().unwrap().down = false;
    assert!(!h.position().await.unwrap().reseeded, "still a primary");
    standby(&f, 1, Some(1));
    assert!(!h.position().await.unwrap().reseeded, "a standby on the same timeline is not re-seeded");
    standby(&f, 2, Some(2));
    assert!(h.position().await.unwrap().reseeded);
}

#[tokio::test]
async fn an_engine_never_seen_and_unreadable_when_demoted_is_re_seeded_on_no_timeline() {
    let (h, f, d) = pg_hook("dgx", false, 9000);
    f.0.lock().unwrap().down = true;
    assert_eq!(h.demote(&call(13, "evo")).await.unwrap_err().status(), 502);
    assert_eq!(mark(&d), Some(u64::MAX));
    f.0.lock().unwrap().down = false;
    standby(&f, 9, Some(9));
    let p = h.position().await.unwrap();
    assert_eq!((p.role, p.timeline, p.reseeded), (Role::Replica, Some(9), false), "no timeline is later than an unknown one");
    assert_eq!(h.promote(&call(14, "dgx")).await.unwrap_err().status(), 501);
}

#[tokio::test]
async fn a_mark_an_older_hanzod_left_on_no_timeline_is_not_one_any_timeline_exceeds() {
    let (h, f, d) = pg_hook("dgx", true, 9000);
    Fence::new(d.path().join("fence")).persist(FenceRecord { epoch: 13, holder: "evo".into(), reseed_above: Some(0), fenced_at_unix: None, unread: Vec::new() }).unwrap();
    standby(&f, 1, Some(1));
    assert!(!h.position().await.unwrap().reseeded);
}

#[tokio::test]
async fn a_standby_on_the_new_timeline_is_re_seeded_only_by_a_base_backup_taken_on_it() {
    let (h, f, d) = pg_hook("dgx", false, 9000);
    h.demote(&call(13, "evo")).await.unwrap();
    assert_eq!(mark(&d), Some(1));
    // An old primary that replayed an archive onto the new timeline: its files still hold its tail.
    standby(&f, 2, None);
    let p = h.position().await.unwrap();
    assert_eq!((p.role, p.timeline, p.reseeded), (Role::Replica, Some(2), false), "no base backup");
    assert_eq!(h.promote(&call(14, "dgx")).await.unwrap_err().status(), 501);
    // A base backup of the old lineage, restored.
    standby(&f, 2, Some(1));
    assert!(!h.position().await.unwrap().reseeded, "a backup taken before the new writer is no proof");
    // A role that cannot read the label cannot say.
    {
        let mut p = f.0.lock().unwrap();
        p.backup = Some(2);
        p.no_files = true;
    }
    assert!(!h.position().await.unwrap().reseeded);
    assert_eq!(h.promote(&call(14, "dgx")).await.unwrap_err().status(), 501);
    f.0.lock().unwrap().no_files = false;
    assert!(h.position().await.unwrap().reseeded, "restored from a backup taken on the new timeline");
    h.promote(&call(14, "dgx")).await.unwrap();
    assert_eq!(mark(&d), None);
}

#[tokio::test]
async fn the_label_is_read_only_of_an_engine_that_is_marked() {
    let (h, f, _d) = pg_hook("dgx", true, 100);
    f.0.lock().unwrap().no_files = true;
    assert!(h.position().await.unwrap().reseeded, "an unmarked engine has nothing to shed and nothing is read");
}

#[tokio::test]
async fn pg_rewind_standby_on_later_timeline_is_reseeded_and_stale_rewind_is_refused() {
    // Real sql-0 / sql-1 case: legacy fence (fenced_at_unix = None) with reseed_above = 6,
    // pg_rewind divergence at timeline 6 (hex 00000006), standby now streaming on timeline 11.
    let (h, f, d) = pg_hook("van", true, 9000);
    Fence::new(d.path().join("fence"))
        .persist(FenceRecord {
            epoch: 20,
            holder: "dgx".into(),
            reseed_above: Some(6),
            fenced_at_unix: None,
            unread: Vec::new(),
        })
        .unwrap();
    {
        let mut p = f.0.lock().unwrap();
        p.recovery = true;
        p.timeline = 11;
        p.backup_raw = Some("rewind:0x00000006:1797899246".into());
    }
    let pos = h.position().await.unwrap();
    assert_eq!((pos.role, pos.timeline, pos.reseeded), (Role::Replica, Some(11), true));
    let promoted = h.promote(&call(21, "van")).await.unwrap();
    assert_eq!((promoted.role, promoted.reseeded), (Role::Primary, true));
    assert_eq!(mark(&d), None);

    // Stale pg_rewind case (e.g. sql-2 carrying an old 2026-12-24 rewind from branch TLI 9 when fenced at TLI 11):
    let (h, f, d) = pg_hook("dgx", true, 9000);
    Fence::new(d.path().join("fence"))
        .persist(FenceRecord {
            epoch: 25,
            holder: "evo".into(),
            reseed_above: Some(11),
            fenced_at_unix: Some(1_798_500_000),
            unread: Vec::new(),
        })
        .unwrap();
    {
        let mut p = f.0.lock().unwrap();
        p.recovery = true;
        p.timeline = 12;
        // Old rewind from before the fence timestamp: must remain unreseeded=false.
        p.backup_raw = Some("rewind:0x00000009:1798073757".into());
    }
    assert!(!h.position().await.unwrap().reseeded);
    assert_eq!(h.promote(&call(26, "dgx")).await.unwrap_err().status(), 501);

    // Re-rewound AFTER fenced_at_unix, even with branch_timeline < mark: reseeded = true.
    f.0.lock().unwrap().backup_raw = Some("rewind:0x00000009:1798500005".into());
    assert!(h.position().await.unwrap().reseeded);
    assert_eq!(h.promote(&call(26, "dgx")).await.unwrap().role, Role::Primary);
}

#[tokio::test]
async fn a_kv_master_resyncs_instead_of_being_marked() {
    let (h, _st, d) = kv_hook("dgx", true, 500).await;
    h.demote(&call(9, "evo")).await.unwrap();
    assert_eq!(mark(&d), None);
    let p = h.position().await.unwrap();
    assert_eq!((p.timeline, p.reseeded), (None, true));
}

#[tokio::test]
async fn an_open_that_cannot_be_fenced_again_has_no_floor_and_is_retried() {
    let (mut h, st, _d) = kv_hook("evo", false, 100).await;
    h.backend.timeout = Duration::from_millis(300);
    st.lock().unwrap().stalls = Some("*");
    assert_eq!(h.promote(&call(7, "evo")).await.unwrap_err().status(), 502);
    assert!(!h.position().await.unwrap().floor);
    assert!(h.watchdog().await.is_err(), "the fence is retried at once");
    st.lock().unwrap().stalls = None;
    assert!(h.watchdog().await.unwrap());
    assert_eq!(st.lock().unwrap().min_replicas, 99);
    h.keepalive(&call(7, "evo")).await.unwrap();
    assert!(h.position().await.unwrap().floor, "opened in full");
}

#[tokio::test(start_paused = true)]
async fn failed_demote_keeps_the_watchdog_due_until_fencing_succeeds() {
    let (h, pg, _d) = pg_hook("evo", true, 100);
    h.promote(&call(7, "evo")).await.unwrap();
    let original = *h.until.lock().unwrap();
    assert_eq!(h.demote(&call(6, "van")).await.unwrap_err().status(), 409);
    assert_eq!(*h.until.lock().unwrap(), original);
    pg.0.lock().unwrap().down = true;
    assert!(h.demote(&call(8, "van")).await.is_err());
    let due = h.until.lock().unwrap().expect("demotion must leave a retry due");
    assert!(due <= Instant::now() && due <= original.unwrap());
    assert!(h.watchdog().await.is_err());
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(h.demote(&call(8, "van")).await.is_err());
    assert_eq!(*h.until.lock().unwrap(), Some(due));
    assert_eq!(h.keepalive(&call(7, "evo")).await.unwrap_err().status(), 409);
    pg.0.lock().unwrap().down = false;
    assert!(h.watchdog().await.unwrap());
    assert_eq!(pg.0.lock().unwrap().live["default_transaction_read_only"], "on");
    assert!(!h.watchdog().await.unwrap());
}

#[tokio::test]
async fn cancelling_demote_releases_a_waiting_watchdog_to_retry() {
    struct PausedFence(AtomicU64);
    impl Backend for PausedFence {
        fn role_position(&self) -> BoxFut<'_, Result<Reading, HookError>> {
            Box::pin(async {
                Ok(Reading { role: Role::Primary, position: Some(1), timeline: None, linked: None, floor: true, sealed: false, detached: false, standbys: Vec::new(), replicas: 0 })
            })
        }
        fn reseed_on_demotion(&self) -> bool { false }
        fn restored_from(&self) -> BoxFut<'_, Result<Option<BackupLabel>, HookError>> {
            Box::pin(async { Ok(None) })
        }
        fn fence_writes(&self) -> BoxFut<'_, Result<(), HookError>> {
            Box::pin(async {
                if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                    std::future::pending::<()>().await;
                }
                Ok(())
            })
        }
        fn make_writable<'a>(&'a self, _: &'a Call) -> BoxFut<'a, Result<(), HookError>> {
            Box::pin(async { Ok(()) })
        }
        fn detach(&self) -> BoxFut<'_, Result<(), HookError>> {
            unreachable!()
        }
        fn follow<'a>(&'a self, _: &'a str) -> BoxFut<'a, Result<(), HookError>> {
            unreachable!()
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let h = Hook::new("evo", Fence::new(dir.path().join("fence")), PausedFence(AtomicU64::new(0)));
    h.promote(&call(7, "evo")).await.unwrap();
    let demotion = call(8, "van");
    let mut demote = Box::pin(h.demote(&demotion));
    let mut watchdog = Box::pin(h.watchdog());
    // Poll each once, in order. The first fence is now pending inside
    // the gate and the watchdog must queue behind it, never run twice.
    tokio::select! {
        biased;
        _ = &mut demote => panic!("demotion should still be fencing"),
        _ = &mut watchdog => panic!("watchdog should wait on the gate"),
        _ = std::future::ready(()) => {}
    }
    assert_eq!(h.backend.0.load(Ordering::SeqCst), 1);
    assert_eq!(h.read_fence().unwrap().epoch, 8);
    drop(demote);
    assert!(tokio::time::timeout(Duration::from_secs(1), watchdog).await.unwrap().unwrap());
    assert_eq!(h.backend.0.load(Ordering::SeqCst), 2);
    assert!(!h.watchdog().await.unwrap());
}

#[tokio::test(start_paused = true)]
async fn queued_lease_calls_cannot_restart_the_deadline() {
    let (h, f, _d) = pg_hook("evo", true, 100);
    let mut c = call(7, "evo");
    c.ttl_ms = Some(200);
    let guard = h.gate.lock().await;
    let (result, ()) = tokio::join!(h.promote(&c), async {
        tokio::time::sleep(Duration::from_millis(250)).await;
        drop(guard);
    });
    assert!(result.is_err());
    assert!(f.0.lock().unwrap().recovery);
    assert_eq!(h.read_fence().unwrap().epoch, 0);
    h.promote(&c).await.unwrap();
    let old = *h.until.lock().unwrap();
    let guard = h.gate.lock().await;
    let (result, ()) = tokio::join!(h.keepalive(&c), async {
        tokio::time::sleep(Duration::from_millis(250)).await;
        drop(guard);
    });
    assert!(result.is_err());
    assert_eq!(*h.until.lock().unwrap(), old);
    f.0.lock().unwrap().down = true;
    assert!(h.watchdog().await.is_err());
    f.0.lock().unwrap().down = false;
    assert!(h.watchdog().await.unwrap(), "retry an unsuccessful fence");
    assert!(f.0.lock().unwrap().live["synchronous_standby_names"].contains("hanzo_fenced"));
}

#[tokio::test(start_paused = true)]
async fn same_host_deadline_caps_relative_ttl_and_legacy_calls_still_work() {
    let (h, _, _d) = pg_hook("evo", true, 100);
    let mut c: Call = serde_json::from_str(
        r#"{"service":"pg","holder":"evo","epoch":7,"ttl_ms":30000}"#
    ).unwrap();
    h.promote(&c).await.unwrap();
    let now_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    c.deadline_unix_ms = Some(now_ms + 2_000);
    h.keepalive(&c).await.unwrap();
    tokio::time::advance(Duration::from_secs(3)).await;
    assert!(h.watchdog().await.unwrap());
    c.deadline_unix_ms = Some(now_ms);
    assert!(h.keepalive(&c).await.is_err());
    assert!(h.until.lock().unwrap().is_none());
}

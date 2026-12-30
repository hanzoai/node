// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The session reaper removes what ended sessions own, and reads the znodes only for that.

use super::tests::open_test_adapter;
use super::*;

async fn node(adapter: &KeeperAdapter, path: &str, owner: Option<i64>) {
    let mode = if owner.is_some() { CreateMode::Ephemeral } else { CreateMode::Persistent };
    adapter.create(path, b"x".to_vec(), mode, owner).await.unwrap();
}

async fn there(adapter: &KeeperAdapter, path: &str) -> bool {
    adapter.exists(path, false).await.unwrap().0.is_some()
}

/// Ends a session as its time does, leaving the record in the store.
async fn expire(backend: &Arc<dyn StorageBackend>, sid: i64) {
    let (_, kvs) = backend
        .list(&format!("{SESSION_PREFIX}/"), &format!("{SESSION_PREFIX}0"), 0, 0, false)
        .await
        .unwrap();
    for kv in kvs {
        let mut sess = StoredSession::decode(&kv.value).unwrap();
        if sess.session_id == sid {
            sess.expires_at_ms = 1;
            let (_, ok) = backend
                .commit_batch(vec![BatchOp::PutOrUpdate {
                    key: kv.key,
                    value: sess.encode().unwrap(),
                    expected_rev: Some(kv.mod_revision),
                    lease: 0,
                }])
                .await
                .unwrap();
            assert!(ok);
            return;
        }
    }
    panic!("no session {sid}");
}

#[tokio::test]
async fn a_quiet_pass_does_not_read_the_znodes() {
    let (_dir, _backend, adapter) = open_test_adapter().await;
    let live = adapter.create_session(Duration::from_secs(60)).await.unwrap().session_id;
    node(&adapter, "/t", None).await;
    node(&adapter, "/t/live", Some(live)).await;
    assert!(adapter.reap_expired_sessions_with_paths().await.unwrap().is_empty());
    let before = adapter.sweeps.load(Ordering::Relaxed);
    for _ in 0..50 {
        assert!(adapter.reap_expired_sessions_with_paths().await.unwrap().is_empty());
    }
    assert_eq!(adapter.sweeps.load(Ordering::Relaxed), before);
    assert!(there(&adapter, "/t/live").await);
}

#[tokio::test]
async fn one_reading_serves_all_sessions_that_ended() {
    let (_dir, backend, adapter) = open_test_adapter().await;
    node(&adapter, "/t", None).await;
    let live = adapter.create_session(Duration::from_secs(60)).await.unwrap().session_id;
    node(&adapter, "/t/live", Some(live)).await;
    let mut gone = Vec::new();
    for i in 0..20 {
        let sid = adapter.create_session(Duration::from_secs(60)).await.unwrap().session_id;
        node(&adapter, &format!("/t/a{i:02}"), Some(sid)).await;
        node(&adapter, &format!("/t/b{i:02}"), Some(sid)).await;
        gone.push(sid);
    }
    adapter.reap_expired_sessions_with_paths().await.unwrap();
    for sid in &gone {
        expire(&backend, *sid).await;
    }
    let before = adapter.sweeps.load(Ordering::Relaxed);
    let reaped = adapter.reap_expired_sessions_with_paths().await.unwrap();
    assert_eq!(adapter.sweeps.load(Ordering::Relaxed), before + 1);
    assert_eq!(reaped.len(), gone.len());
    for (i, sid) in gone.iter().enumerate() {
        let paths = &reaped.iter().find(|(s, _)| s == sid).unwrap().1;
        assert_eq!(paths, &vec![format!("/t/a{i:02}"), format!("/t/b{i:02}")]);
        assert!(!there(&adapter, &paths[0]).await);
        assert!(!adapter.is_session_alive(*sid).await.unwrap());
    }
    let (children, stat, _, _) = adapter.get_children("/t", false).await.unwrap();
    assert_eq!(children, vec!["live".to_string()]);
    assert_eq!(stat.num_children, 1);
}

#[tokio::test]
async fn a_session_whose_record_vanished_loses_its_znodes_in_the_next_pass() {
    let (_dir, backend, adapter) = open_test_adapter().await;
    node(&adapter, "/t", None).await;
    let sid = adapter.create_session(Duration::from_secs(60)).await.unwrap().session_id;
    node(&adapter, "/t/gone", Some(sid)).await;
    adapter.reap_expired_sessions_with_paths().await.unwrap();
    let (_, record) = adapter.load_session(sid).await.unwrap().unwrap();
    backend
        .commit_batch(vec![BatchOp::Delete { key: record.key, expected_rev: Some(record.mod_revision) }])
        .await
        .unwrap();
    let reaped = adapter.reap_expired_sessions_with_paths().await.unwrap();
    assert_eq!(reaped, vec![(sid, vec!["/t/gone".to_string()])]);
    assert!(!there(&adapter, "/t/gone").await);
}

#[tokio::test]
async fn the_first_pass_finds_what_a_restart_left_behind() {
    let (_dir, backend, adapter) = open_test_adapter().await;
    node(&adapter, "/t", None).await;
    let sid = adapter.create_session(Duration::from_secs(60)).await.unwrap().session_id;
    node(&adapter, "/t/gone", Some(sid)).await;
    let (_, record) = adapter.load_session(sid).await.unwrap().unwrap();
    backend
        .commit_batch(vec![BatchOp::Delete { key: record.key, expected_rev: Some(record.mod_revision) }])
        .await
        .unwrap();
    let fresh = KeeperAdapter::start(Arc::clone(&backend)).await.unwrap();
    let reaped = fresh.reap_expired_sessions_with_paths().await.unwrap();
    assert_eq!(reaped, vec![(sid, vec!["/t/gone".to_string()])]);
}

#[tokio::test]
async fn a_znode_changed_since_the_reading_still_goes_with_its_session() {
    let (_dir, backend, adapter) = open_test_adapter().await;
    node(&adapter, "/t", None).await;
    let sid = adapter.create_session(Duration::from_secs(60)).await.unwrap().session_id;
    node(&adapter, "/t/gone", Some(sid)).await;
    let stale = adapter.ephemerals().await.unwrap().remove(&sid);
    adapter.set("/t/gone", b"y".to_vec(), -1).await.unwrap();
    node(&adapter, "/t/late", Some(sid)).await;
    expire(&backend, sid).await;
    let (_, record) = adapter.load_session(sid).await.unwrap().unwrap();
    let (_, paths) = adapter
        .destroy_session(sid, Some((record.mod_revision, stale.unwrap())))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(paths, vec!["/t/gone".to_string(), "/t/late".to_string()]);
}

#[tokio::test]
async fn a_refresh_after_the_listing_preserves_the_session_and_its_znodes() {
    let (_dir, backend, adapter) = open_test_adapter().await;
    let ttl = Duration::from_secs(60);
    let session = adapter.create_session(ttl).await.unwrap();
    let sid = session.session_id;
    node(&adapter, "/t", None).await;
    node(&adapter, "/t/live", Some(sid)).await;
    expire(&backend, sid).await;
    let (_, record) = adapter.load_session(sid).await.unwrap().unwrap();
    let nodes = adapter.ephemerals().await.unwrap().remove(&sid).unwrap();
    let guard = adapter.session_guard(sid, Some(record.mod_revision)).await.unwrap().unwrap();
    adapter.create_session_with_id(sid, session.password, ttl).await.unwrap();
    let (_, deleted) = backend.commit_batch(vec![guard]).await.unwrap();
    assert!(!deleted, "the old revision cannot authorize a delete");
    assert!(adapter.destroy_session(sid, Some((record.mod_revision, nodes))).await.unwrap().is_none());
    assert!(adapter.is_session_alive(sid).await.unwrap());
    assert!(there(&adapter, "/t/live").await);
    assert_eq!(adapter.get_children("/t", false).await.unwrap().1.num_children, 1);
    let (_, deleted) = adapter.close_session_with_paths(sid).await.unwrap();
    assert_eq!(deleted, vec!["/t/live"]);
    assert!(!there(&adapter, "/t/live").await);
}

#[tokio::test]
async fn expiry_cleanup_cannot_follow_a_replacement_revision() {
    let (_dir, backend, adapter) = open_test_adapter().await;
    let sid = adapter.create_session(Duration::from_secs(60)).await.unwrap().session_id;
    node(&adapter, "/held", Some(sid)).await;
    expire(&backend, sid).await;
    let (_, record) = adapter.load_session(sid).await.unwrap().unwrap();
    let nodes = adapter.ephemerals().await.unwrap().remove(&sid).unwrap();
    expire(&backend, sid).await;
    // The newer revision is also expired, but this pass has no claim on it.
    assert!(adapter.destroy_session(sid, Some((record.mod_revision, nodes))).await.unwrap().is_none());
    assert!(there(&adapter, "/held").await);
    assert_eq!(adapter.reap_expired_sessions().await.unwrap(), vec![sid]);
    assert!(!there(&adapter, "/held").await);
}

#[tokio::test]
async fn an_orphan_cleanup_cannot_remove_nodes_of_a_reopened_session() {
    let (_dir, backend, adapter) = open_test_adapter().await;
    let ttl = Duration::from_secs(60);
    let session = adapter.create_session(ttl).await.unwrap();
    let sid = session.session_id;
    node(&adapter, "/held", Some(sid)).await;
    let (_, record) = adapter.load_session(sid).await.unwrap().unwrap();
    let (_, ok) = backend
        .commit_batch(vec![BatchOp::Delete { key: record.key, expected_rev: Some(record.mod_revision) }])
        .await
        .unwrap();
    assert!(ok);
    let nodes = adapter.ephemerals().await.unwrap().remove(&sid).unwrap();
    let guard = adapter.session_guard(sid, Some(0)).await.unwrap().unwrap();
    adapter.create_session_with_id(sid, session.password, ttl).await.unwrap();
    let (_, deleted) = backend
        .commit_batch(vec![
            guard,
            BatchOp::Delete {
                key: znode_key("/held"),
                expected_rev: Some(nodes[0].revision),
            },
        ])
        .await
        .unwrap();
    assert!(!deleted, "the session reopened before the batch committed");
    assert!(adapter.destroy_session(sid, Some((0, nodes))).await.unwrap().is_none());
    assert!(adapter.is_session_alive(sid).await.unwrap());
    assert!(there(&adapter, "/held").await);
}

#[tokio::test]
async fn a_session_that_ends_by_its_lease_loses_its_znodes_in_the_next_pass() {
    let (_dir, _backend, adapter) = open_test_adapter().await;
    node(&adapter, "/t", None).await;
    let sid = adapter.create_session(Duration::from_secs(1)).await.unwrap().session_id;
    node(&adapter, "/t/is_active", Some(sid)).await;
    assert!(adapter.reap_expired_sessions_with_paths().await.unwrap().is_empty());
    // The store removes the record when its lease runs out. No pass sees it expired.
    for _ in 0..200 {
        if adapter.load_session(sid).await.unwrap().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(adapter.load_session(sid).await.unwrap().is_none(), "the lease ran out");
    assert!(there(&adapter, "/t/is_active").await);
    let reaped = adapter.reap_expired_sessions_with_paths().await.unwrap();
    assert_eq!(reaped, vec![(sid, vec!["/t/is_active".to_string()])]);
    assert!(!there(&adapter, "/t/is_active").await);
}

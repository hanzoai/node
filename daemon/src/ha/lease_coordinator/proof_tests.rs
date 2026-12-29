// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What the proof for passing an unfenced record rests on: each condition that
//! takes it away halts the election.

use super::promotion_tests::{kv_node, lease_config, pg_service, s, watch};
use super::scenario_tests::{pg_trio_of, writable};
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use crate::ha::hooks::{Api, Fence, Hook as Engine, HookBind, HookConfig, KvBackend};
use crate::ha::promoter::{unfenced_prefix, Hook};

/// A KV holder with a real hook over a fake engine.
struct KvHolder {
    _dir: tempfile::TempDir,
    _qdir: tempfile::TempDir,
    store: Arc<dyn StorageBackend>,
    kv: Arc<std::sync::Mutex<crate::ha::hooks::fixture::FakeKv>>,
    api: Arc<dyn Api>,
    elector: Elector,
    /// hanzod no longer reaches the engine; the engine runs on.
    cut: Arc<AtomicBool>,
    server: tokio::task::JoinHandle<std::io::Result<()>>,
}

async fn kv_holder(t0: SystemTime) -> KvHolder {
    let dir = tempfile::tempdir().unwrap();
    let qdir = tempfile::tempdir().unwrap();
    let store = super::tests::single(qdir.path()).await;
    let token = dir.path().join("token");
    std::fs::write(&token, "t\n").unwrap();
    let (addr, kv) = crate::ha::hooks::fixture::kv(true, 100).await;
    let mut backend = KvBackend::new(addr, None, 1);
    backend.timeout = Duration::from_millis(300);
    let api: Arc<dyn Api> = Arc::new(Engine::new("a", Fence::new(dir.path().join("fence")), backend));
    let config = HookConfig {
        service: "kv",
        bind: HookBind::Http("127.0.0.1:0".parse().unwrap()),
        token_file: token.clone(),
        node: "a".into(),
        fence_file: dir.path().join("fence"),
    };
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let server = tokio::spawn(crate::ha::hooks::fixture::serve_on(l, config, Arc::clone(&api)));
    let mut cfg = lease_config("a", Hook { base: base.clone(), token_file: token.clone() });
    cfg.promotion.hooks.insert("kv".into(), Hook { base, token_file: token });
    let service = ServiceLease { name: "kv", key: CANONICAL_KV_MASTER_KEY, default_port: 6380, ..pg_service("a") };
    let cut = Arc::new(AtomicBool::new(false));
    let (cell, gone) = (Arc::clone(&kv), Arc::clone(&cut));
    let verify: Verifier = Arc::new(move || {
        let v = match (gone.load(Ordering::SeqCst), cell.lock().unwrap().master) {
            (true, _) => Verdict::Unreachable,
            (false, true) => Verdict::Primary,
            (false, false) => Verdict::NotPrimary,
        };
        Box::pin(async move { v })
    });
    let lease = HaWriterLease {
        key: CANONICAL_KV_MASTER_KEY.into(),
        node: "a".into(),
        addr: service.addr.clone(),
        ip: String::new(),
        epoch: 5,
        ttl_seconds: 30,
        updated_at: system_time_to_rfc3339(t0),
        expires_at: system_time_to_rfc3339(t0 + s(30)),
    };
    store.create(CANONICAL_KV_MASTER_KEY, serde_json::to_vec(&lease).unwrap(), 0).await.unwrap();
    let elector = Elector::with_verifier(&cfg, service, verify);
    KvHolder { _dir: dir, _qdir: qdir, store, kv, api, elector, cut, server }
}

/// The floor the holder's unfenced record claims, if it left one.
async fn claimed(store: &Arc<dyn StorageBackend>, key: &str) -> Option<bool> {
    let record = format!("{}a", unfenced_prefix(key));
    let (_, kv) = store.get(&record, 0, false).await.unwrap();
    kv.map(|kv| serde_json::from_slice::<serde_json::Value>(&kv.value).unwrap()["floor"].as_bool().unwrap())
}

#[tokio::test]
async fn a_reopen_whose_set_stalls_ends_fenced_and_is_recorded_without_a_floor() {
    let t0 = SystemTime::now();
    let n = kv_holder(t0).await;
    for at in [1, 2] {
        assert!(n.elector.reconcile(&n.store, t0 + s(at)).await.authorized);
    }
    assert_eq!(n.kv.lock().unwrap().min_replicas, 1);
    // The hook fences, as after a restart; the next keepalive opens it again.
    n.api.init().await.unwrap();
    n.kv.lock().unwrap().stalls = Some("hanzo:fenced_epoch");
    n.elector.reconcile(&n.store, t0 + s(6)).await;
    assert_eq!(n.kv.lock().unwrap().min_replicas, 99, "fenced again");
    assert_eq!(claimed(&n.store, CANONICAL_KV_MASTER_KEY).await, Some(false));
}

/// Whether another copy is elected once hanzod loses a holder that feeds
/// `replicas` replicas and whose `min-replicas-max-lag` is `lag`, beside two
/// members that follow it.
async fn kv_fails_over(replicas: u64, lag: u64) -> bool {
    let t0 = SystemTime::now();
    let a = kv_holder(t0).await;
    {
        let mut kv = a.kv.lock().unwrap();
        (kv.replicas, kv.max_lag) = (replicas, Some(lag));
    }
    let dir = tempfile::tempdir().unwrap();
    let b = kv_node("b", dir.path(), 100).await;
    let c = kv_node("c", dir.path(), 100).await;
    for e in [&a.elector, &b.elector, &c.elector] {
        watch(e, &a.store, t0).await;
    }
    for at in [1, 2] {
        for e in [&b.elector, &c.elector, &a.elector] {
            e.reconcile(&a.store, t0 + s(at)).await;
        }
    }
    a.cut.store(true, Ordering::SeqCst);
    a.server.abort();
    for at in (6..=51).step_by(5) {
        for e in [&a.elector, &b.elector, &c.elector] {
            e.reconcile(&a.store, t0 + s(at)).await;
        }
    }
    [&b, &c].iter().any(|n| n.eng.lock().unwrap().primary)
}

#[tokio::test]
async fn a_kv_holder_that_feeds_only_members_is_passed() {
    assert!(kv_fails_over(2, 10).await);
}

#[tokio::test]
async fn a_kv_replica_that_is_not_a_member_halts_the_election() {
    assert!(!kv_fails_over(3, 10).await);
}

#[tokio::test]
async fn a_kv_lag_bound_above_ten_seconds_halts_the_election() {
    assert!(!kv_fails_over(2, 11).await);
}

/// Whether another member is elected once hanzod loses a Postgres holder.
async fn pg_fails_over(names: &str, role_override: bool) -> bool {
    let (t, t0, _dir) = pg_trio_of(names, role_override).await;
    t.a.pg.0.lock().unwrap().down = true;
    for at in (6..=51).step_by(5) {
        for n in [&t.a, &t.b, &t.c] {
            n.elector.reconcile(&t.store, t0 + s(at)).await;
        }
    }
    writable(&t.b) || writable(&t.c)
}

#[tokio::test]
async fn a_floor_that_any_standby_satisfies_halts_the_election() {
    assert!(!pg_fails_over("ANY 1 (*)", false).await);
}

#[tokio::test]
async fn a_floor_that_a_standby_outside_the_members_satisfies_halts_the_election() {
    assert!(!pg_fails_over("ANY 1 (a, b, spare)", false).await);
}

#[tokio::test]
async fn a_role_that_overrides_synchronous_commit_halts_the_election() {
    assert!(pg_fails_over("ANY 1 (a, b, c)", false).await);
    assert!(!pg_fails_over("ANY 1 (a, b, c)", true).await);
}

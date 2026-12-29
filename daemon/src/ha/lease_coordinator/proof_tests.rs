// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What the proof for passing an unfenced record rests on: each condition that
//! takes it away halts the election.

use super::promotion_tests::{lease_config, pg_service, s};
use super::*;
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
    tokio::spawn(crate::ha::hooks::fixture::serve_on(l, config, Arc::clone(&api)));
    let mut cfg = lease_config("a", Hook { base: base.clone(), token_file: token.clone() });
    cfg.promotion.hooks.insert("kv".into(), Hook { base, token_file: token });
    let service = ServiceLease { name: "kv", key: CANONICAL_KV_MASTER_KEY, default_port: 6380, ..pg_service("a") };
    let cell = Arc::clone(&kv);
    let verify: Verifier = Arc::new(move || {
        let v = if cell.lock().unwrap().master { Verdict::Primary } else { Verdict::NotPrimary };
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
    KvHolder { _dir: dir, _qdir: qdir, store, kv, api, elector }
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

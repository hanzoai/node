// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Five independent stores, real loopback peer listeners and separate test
//! identities. Exercises a fixed majority configuration. No production
//! configuration, addresses, service credentials or model runtime are used.

use super::*;
use crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki;

const VOTERS: [&str; 5] = ["dgx", "evo", "isis", "ra", "van"];
type Members = std::collections::BTreeMap<String, Arc<QuasarBackend>>;

async fn start(voters: &mut Members, config: &QuasarConfig) {
    let member = QuasarBackend::open_with_overrides(config.clone(), HashMap::new())
        .await
        .expect("open voter on its own journal");
    assert!(member.peer_tls_enabled());
    assert!(member.cfg.sync_writes);
    assert_eq!(member.quorum(), 3);
    assert_eq!(member.member_ids(), VOTERS);
    assert!(voters.insert(config.node_id.clone(), member).is_none());
}

async fn stop(voters: &mut Members, id: &str) {
    let member = voters.remove(id).unwrap();
    StorageBackend::stop(&member).await;
}

async fn agree(voters: &Members) {
    let ids = voters.keys().cloned().collect::<Vec<_>>();
    let majority = ids.len() >= 3;
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        let views: Vec<_> = voters.values().map(|v| v.cluster_role()).collect();
        if views.iter().all(|(quorum, writer, _, _, live)| {
            *quorum == majority && *live == ids && (!majority || writer == &ids[0])
        }) {
            return;
        }
        assert!(
            Instant::now() < until,
            "expected {ids:?}, observed {views:?}"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
}

async fn committed(voters: &Members, key: &str, value: &[u8], revision: i64) {
    for (id, v) in voters {
        let (observed, kv) = v.get(key, 0, false).await.expect("linearizable read");
        assert!(observed >= revision, "{id} read the wrong revision");
        let kv = kv.expect("committed value");
        assert_eq!(kv.mod_revision, revision, "{id}");
        assert_eq!(kv.value, value, "{id}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn five_voters_pq_majority_survives_two_losses_and_fences_a_minority() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let pki = VOTERS.map(generate_ephemeral_pure_pq_pki);
    let roots = pki
        .iter()
        .map(|p| p.ca_cert_pem.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let dirs = VOTERS.map(|_| tempfile::tempdir().unwrap());
    let listeners = VOTERS.map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let peers = VOTERS
        .iter()
        .zip(listeners.iter())
        .map(|(id, l)| peer(id, &l.local_addr().unwrap().to_string()))
        .collect::<Vec<_>>();
    let configs = (0..VOTERS.len())
        .map(|i| {
            let mut c = cfg(dirs[i].path(), VOTERS[i]);
            c.peers = peers.clone();
            c.quorum = 3;
            c.listen_addr = peers[i].addr.clone();
            c.advertise_addr = peers[i].addr.clone();
            c.heartbeat_interval = Duration::from_millis(100);
            c.lease_timeout = Duration::from_millis(1200);
            c.rpc_timeout = Duration::from_secs(3);
            c.peer_tls = Some(QuasarPeerTlsConfig {
                tls: crate::ha::quasar_zap::QuasarZapTlsConfig {
                    enabled: true,
                    require_client_cert: true,
                    ca_pem: Some(roots.clone()),
                    cert_pem: Some(pki[i].server_cert_pem.clone()),
                    key_pem: Some(pki[i].server_key_pem.clone()),
                    ..Default::default()
                },
                server_name: Some("localhost".into()),
            });
            c
        })
        .collect::<Vec<_>>();
    drop(listeners);

    let mut voters = Members::new();
    for c in &configs {
        start(&mut voters, c).await;
    }
    agree(&voters).await;
    const KEY: &str = "/test/five/placement";
    let first = voters["dgx"]
        .create(KEY, b"five".to_vec(), 0)
        .await
        .unwrap();
    committed(&voters, KEY, b"five", first).await;

    // All five submit concurrently, including four independent forwarders.
    // A healthy majority commits them in the original writer's term.
    let term = voters["dgx"].store.meta().2;
    let mut pending = FuturesUnordered::new();
    for (id, voter) in &voters {
        pending.push(async move {
            let key = format!("/test/five/concurrent/{id}");
            let rev = voter.create(&key, id.as_bytes().to_vec(), 0).await.unwrap();
            (key, id, rev)
        });
    }
    let mut writes = Vec::new();
    while let Some(write) = pending.next().await {
        writes.push(write);
    }
    drop(pending);
    writes.sort_by_key(|(_, _, rev)| *rev);
    assert_eq!(writes.len(), VOTERS.len());
    for (i, (key, id, rev)) in writes.into_iter().enumerate() {
        assert_eq!(rev, first + i as i64 + 1);
        committed(&voters, &key, id.as_bytes(), rev).await;
    }
    for member in voters.values() {
        assert_eq!(member.store.meta().2, term);
        assert_eq!(member.cluster_role().1, "dgx");
    }

    // Start with Van. Continue through two failures to prove each remaining
    // vote matters. A surviving follower must be able to serve the transaction.
    stop(&mut voters, "van").await;
    agree(&voters).await;
    let (second, _, ok) = voters["isis"]
        .update(KEY, b"four".to_vec(), first, 0)
        .await
        .unwrap();
    assert!(ok && second > first);
    committed(&voters, KEY, b"four", second).await;
    stop(&mut voters, "evo").await;
    agree(&voters).await;
    let (third, _, ok) = voters["ra"]
        .update(KEY, b"three".to_vec(), second, 0)
        .await
        .unwrap();
    assert!(ok && third > second);
    committed(&voters, KEY, b"three", third).await;

    stop(&mut voters, "dgx").await;
    agree(&voters).await;
    for v in voters.values() {
        assert!(!v.has_quorum());
        assert!(matches!(
            v.create("/test/five/refused", vec![1], 0).await,
            Err(BackendError::NoLeader)
        ));
        assert!(v.get(KEY, 0, false).await.is_err());
        assert!(v
            .store
            .get("/test/five/refused", 0, false)
            .unwrap()
            .1
            .is_none());
    }

    // Recover the last writer from its journal. The other two voters missed
    // different suffixes and must catch up without replaying the denied write.
    for i in [0, 1, 4] {
        start(&mut voters, &configs[i]).await;
        agree(&voters).await;
        committed(&voters, KEY, b"three", third).await;
    }
    for v in voters.values() {
        assert!(v
            .get("/test/five/refused", 0, false)
            .await
            .unwrap()
            .1
            .is_none());
    }
    for id in VOTERS {
        stop(&mut voters, id).await;
    }
}

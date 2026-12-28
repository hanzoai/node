// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;
use crate::ha::cluster::{QuasarBackend, QuasarConfig};
use crate::ha::keeper_adapter::KeeperAdapter;
use crate::ha::quasar_zap::{
    build_pure_pq_client_connector, decode_zap_node_id_handshake, decode_zap_raw,
    encode_zap_node_id_handshake, read_le_frame, unwrap_zap_correlated, write_le_frame,
    QuasarZapServer, QuasarZapServerConfig, QuasarZapTlsConfig, ZAP_REQ_FLAG_REQ,
};
use rustls_pki_types::ServerName;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpStream;

#[test]
fn kv_wire_codecs_roundtrip_and_reject_malformed() {
    let g = KvGetReq {
        key: "/registry/pods/default/a".into(),
        revision: 42,
        keys_only: true,
    };
    assert_eq!(decode_kv_get_req(&encode_kv_get_req(&g)), Some(g));
    assert!(decode_kv_get_req(&[1, 0, 0]).is_none());

    let r = KvRangeReq {
        key: "/registry/pods/".into(),
        end: "/registry/pods0".into(),
        limit: 500,
        revision: 7,
        keys_only: false,
        count_only: true,
    };
    assert_eq!(decode_kv_range_req(&encode_kv_range_req(&r)), Some(r));
    assert!(decode_kv_range_req(&[]).is_none());

    let c = KvCreateReq {
        key: "/k".into(),
        value: b"payload\x00\xff".to_vec(),
        lease: 30,
    };
    assert_eq!(decode_kv_create_req(&encode_kv_create_req(&c)), Some(c));

    let u = KvUpdateCasReq {
        key: "/k".into(),
        value: b"v2".to_vec(),
        expected_rev: 11,
        lease: 0,
    };
    assert_eq!(
        decode_kv_update_cas_req(&encode_kv_update_cas_req(&u)),
        Some(u)
    );

    let d = KvDeleteReq {
        key: "/k".into(),
        expected_rev: 12,
    };
    assert_eq!(decode_kv_delete_req(&encode_kv_delete_req(&d)), Some(d));

    let cmp = KvCompactReq { revision: 99 };
    assert_eq!(
        decode_kv_compact_req(&encode_kv_compact_req(&cmp)),
        Some(cmp)
    );

    let ws = KvWatchStartReq {
        watch_id: 77,
        key: "/registry/".into(),
        end: "/registry0".into(),
        start_revision: 5,
    };
    assert_eq!(
        decode_kv_watch_start_req(&encode_kv_watch_start_req(&ws)),
        Some(ws)
    );

    let wc = KvWatchCancelReq { watch_id: 77 };
    assert_eq!(
        decode_kv_watch_cancel_req(&encode_kv_watch_cancel_req(&wc)),
        Some(wc)
    );

    let kv = KeyValue {
        key: "/registry/pods/default/p1".into(),
        value: b"pod-bytes".to_vec(),
        create_revision: 2,
        mod_revision: 5,
        version: 3,
        lease: 0,
    };
    let resp = KvTxnResp {
        err_code: KV_ERR_OK,
        succeeded: true,
        revision: 5,
        compact_rev: 1,
        count: 1,
        kvs: vec![kv.clone()],
        err_msg: String::new(),
    };
    assert_eq!(decode_kv_txn_resp(&encode_kv_txn_resp(&resp)), Some(resp));
    assert!(decode_kv_txn_resp(&[0, 1, 2]).is_none());

    let push = KvWatchPush {
        watch_id: 77,
        current_rev: 5,
        compact_rev: 0,
        flags: KV_WATCH_FLAG_PROGRESS,
        err_code: KV_ERR_OK,
        err_msg: String::new(),
        events: vec![BackendEvent {
            create: false,
            delete: false,
            kv: kv.clone(),
            prev_kv: Some(KeyValue {
                value: b"old".to_vec(),
                mod_revision: 2,
                version: 1,
                ..kv
            }),
        }],
    };
    assert_eq!(
        decode_kv_watch_push(&encode_kv_watch_push(&push)),
        Some(push)
    );
}

async fn rpc_call<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    corr_id: u32,
    op: u16,
    payload: &[u8],
    queued_pushes: &mut Vec<KvWatchPush>,
) -> KvTxnResp {
    let frame = wrap_zap_correlated(corr_id, ZAP_REQ_FLAG_REQ, &encode_zap_raw(op, payload));
    write_le_frame(stream, &frame).await.expect("write rpc");
    loop {
        let raw = tokio::time::timeout(Duration::from_secs(5), read_le_frame(stream))
            .await
            .expect("rpc timeout")
            .expect("read io")
            .expect("unexpected eof");
        if let Some((cid, flag, inner)) = unwrap_zap_correlated(&raw) {
            assert_eq!(cid, corr_id);
            assert_eq!(flag, ZAP_REQ_FLAG_RESP);
            let (rop, rpayload) = decode_zap_raw(inner).expect("decode resp zap");
            assert_eq!(rop, ZAP_OP_KV_TXN_RESPONSE);
            return decode_kv_txn_resp(&rpayload).expect("decode kv txn resp");
        }
        let (pop, ppayload) = decode_zap_raw(&raw).expect("decode push zap");
        assert_eq!(pop, ZAP_OP_KV_WATCH);
        queued_pushes.push(decode_kv_watch_push(&ppayload).expect("decode watch push"));
    }
}

#[tokio::test]
async fn pure_pq_zap_kv_and_watch_roundtrip() {
    let dir = TempDir::new().unwrap();
    let qcfg = QuasarConfig {
        data_dir: dir.path().join("quasar"),
        node_id: "kv-zap-test-0".into(),
        listen_addr: String::new(),
        advertise_addr: String::new(),
        peers: Vec::new(),
        quorum: 1,
        heartbeat_interval: Duration::from_millis(200),
        lease_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(2),
        sync_writes: false,
        bft: None,
        peer_tls: None,
    };
    let qb = QuasarBackend::open(qcfg).await.unwrap();
    qb.start().await.unwrap();
    let backend: Arc<dyn StorageBackend> = Arc::new(qb);
    let adapter = KeeperAdapter::start(Arc::clone(&backend)).await.unwrap();

    let pki = crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki("kv-zap-test");
    let srv_cfg = QuasarZapServerConfig {
        node_id: "kv-zap-test-0".into(),
        tls: QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem.clone()),
            key_pem: Some(pki.server_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        },
        ..Default::default()
    };
    let srv = QuasarZapServer::serve(adapter, "127.0.0.1:0", srv_cfg)
        .await
        .expect("serve quasar zap");
    assert!(srv.tls_enabled);

    let cli_tls = QuasarZapTlsConfig {
        enabled: true,
        require_client_cert: true,
        cert_pem: Some(pki.client_cert_pem.clone()),
        key_pem: Some(pki.client_key_pem.clone()),
        ca_pem: Some(pki.ca_cert_pem.clone()),
        ..Default::default()
    };
    let connector = build_pure_pq_client_connector(&cli_tls).expect("pq client connector");
    let tcp = TcpStream::connect(srv.listen_addr).await.unwrap();
    let server_name = ServerName::try_from("127.0.0.1").unwrap();
    let mut tls = connector.connect(server_name, tcp).await.expect("pq mTLS");

    write_le_frame(&mut tls, &encode_zap_node_id_handshake("k3s-test-client"))
        .await
        .unwrap();
    let hs = read_le_frame(&mut tls).await.unwrap().unwrap();
    assert_eq!(decode_zap_node_id_handshake(&hs).as_deref(), Some("kv-zap-test-0"));

    let mut pushes = Vec::new();
    let mut cid = 1u32;

    // 1. STATUS
    let st = rpc_call(&mut tls, cid, ZAP_OP_KV_STATUS, &[], &mut pushes).await;
    cid += 1;
    assert_eq!(st.err_code, KV_ERR_OK);
    assert!(st.succeeded);
    let base_rev = st.revision;

    // 2. CREATE + duplicate CREATE
    let r1 = rpc_call(
        &mut tls,
        cid,
        ZAP_OP_KV_CREATE,
        &encode_kv_create_req(&KvCreateReq {
            key: "/registry/pods/default/p1".into(),
            value: b"pod-v1".to_vec(),
            lease: 0,
        }),
        &mut pushes,
    )
    .await;
    cid += 1;
    assert_eq!(r1.err_code, KV_ERR_OK);
    assert!(r1.succeeded);
    assert!(r1.revision > base_rev);

    let dup = rpc_call(
        &mut tls,
        cid,
        ZAP_OP_KV_CREATE,
        &encode_kv_create_req(&KvCreateReq {
            key: "/registry/pods/default/p1".into(),
            value: b"dup".to_vec(),
            lease: 0,
        }),
        &mut pushes,
    )
    .await;
    cid += 1;
    assert_eq!(dup.err_code, KV_ERR_KEY_EXISTS);
    assert!(!dup.succeeded);

    // 3. GET (full & keys_only)
    let g = rpc_call(
        &mut tls,
        cid,
        ZAP_OP_KV_GET,
        &encode_kv_get_req(&KvGetReq {
            key: "/registry/pods/default/p1".into(),
            revision: 0,
            keys_only: false,
        }),
        &mut pushes,
    )
    .await;
    cid += 1;
    assert_eq!(g.err_code, KV_ERR_OK);
    assert!(g.succeeded);
    assert_eq!(g.kvs.len(), 1);
    assert_eq!(g.kvs[0].value, b"pod-v1");
    assert_eq!(g.kvs[0].mod_revision, r1.revision);

    let gko = rpc_call(
        &mut tls,
        cid,
        ZAP_OP_KV_GET,
        &encode_kv_get_req(&KvGetReq {
            key: "/registry/pods/default/p1".into(),
            revision: 0,
            keys_only: true,
        }),
        &mut pushes,
    )
    .await;
    cid += 1;
    assert_eq!(gko.kvs[0].value, b"");

    // 4. UPDATE_CAS (stale mismatch then valid CAS)
    let stale = rpc_call(
        &mut tls,
        cid,
        ZAP_OP_KV_UPDATE_CAS,
        &encode_kv_update_cas_req(&KvUpdateCasReq {
            key: "/registry/pods/default/p1".into(),
            value: b"stale".to_vec(),
            expected_rev: r1.revision + 99,
            lease: 0,
        }),
        &mut pushes,
    )
    .await;
    cid += 1;
    assert_eq!(stale.err_code, KV_ERR_OK);
    assert!(!stale.succeeded);
    assert_eq!(stale.kvs[0].mod_revision, r1.revision);

    let u2 = rpc_call(
        &mut tls,
        cid,
        ZAP_OP_KV_UPDATE_CAS,
        &encode_kv_update_cas_req(&KvUpdateCasReq {
            key: "/registry/pods/default/p1".into(),
            value: b"pod-v2".to_vec(),
            expected_rev: r1.revision,
            lease: 0,
        }),
        &mut pushes,
    )
    .await;
    cid += 1;
    assert_eq!(u2.err_code, KV_ERR_OK);
    assert!(u2.succeeded);
    assert_eq!(u2.kvs[0].value, b"pod-v2");

    // 5. RANGE (list & count)
    let _ = rpc_call(
        &mut tls,
        cid,
        ZAP_OP_KV_CREATE,
        &encode_kv_create_req(&KvCreateReq {
            key: "/registry/pods/default/p2".into(),
            value: b"pod-2".to_vec(),
            lease: 0,
        }),
        &mut pushes,
    )
    .await;
    cid += 1;

    let list = rpc_call(
        &mut tls,
        cid,
        ZAP_OP_KV_RANGE,
        &encode_kv_range_req(&KvRangeReq {
            key: "/registry/pods/".into(),
            end: "/registry/pods0".into(),
            limit: 10,
            revision: 0,
            keys_only: false,
            count_only: false,
        }),
        &mut pushes,
    )
    .await;
    cid += 1;
    assert_eq!(list.err_code, KV_ERR_OK);
    assert_eq!(list.kvs.len(), 2);

    let cnt = rpc_call(
        &mut tls,
        cid,
        ZAP_OP_KV_RANGE,
        &encode_kv_range_req(&KvRangeReq {
            key: "/registry/pods/".into(),
            end: "/registry/pods0".into(),
            limit: 0,
            revision: 0,
            keys_only: false,
            count_only: true,
        }),
        &mut pushes,
    )
    .await;
    cid += 1;
    assert_eq!(cnt.count, 2);
    assert!(cnt.kvs.is_empty());

    // 6. WATCH (replay + live create + delete + cancel)
    let ws = rpc_call(
        &mut tls,
        cid,
        ZAP_OP_KV_WATCH,
        &encode_kv_watch_start_req(&KvWatchStartReq {
            watch_id: 101,
            key: "/registry/pods/".into(),
            end: "/registry/pods0".into(),
            start_revision: u2.revision,
        }),
        &mut pushes,
    )
    .await;
    cid += 1;
    assert_eq!(ws.err_code, KV_ERR_OK);
    assert!(ws.succeeded);

    let del = rpc_call(
        &mut tls,
        cid,
        ZAP_OP_KV_DELETE,
        &encode_kv_delete_req(&KvDeleteReq {
            key: "/registry/pods/default/p1".into(),
            expected_rev: u2.revision,
        }),
        &mut pushes,
    )
    .await;
    cid += 1;
    assert!(del.succeeded);

    // Drain watch pushes until we see the delete event for p1.
    let mut saw_update = false;
    let mut saw_delete = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !(saw_update && saw_delete) && tokio::time::Instant::now() < deadline {
        for p in pushes.drain(..) {
            assert_eq!(p.watch_id, 101);
            for ev in p.events {
                if ev.kv.key == "/registry/pods/default/p1" && !ev.delete {
                    saw_update = true;
                }
                if ev.kv.key == "/registry/pods/default/p1" && ev.delete {
                    saw_delete = true;
                }
            }
        }
        if saw_update && saw_delete {
            break;
        }
        let raw = tokio::time::timeout(Duration::from_secs(2), read_le_frame(&mut tls))
            .await
            .expect("watch push timeout")
            .unwrap()
            .unwrap();
        let (pop, ppayload) = decode_zap_raw(&raw).unwrap();
        assert_eq!(pop, ZAP_OP_KV_WATCH);
        pushes.push(decode_kv_watch_push(&ppayload).unwrap());
    }
    assert!(saw_update && saw_delete, "expected update+delete watch events");

    let wc = rpc_call(
        &mut tls,
        cid,
        ZAP_OP_KV_WATCH_CANCEL,
        &encode_kv_watch_cancel_req(&KvWatchCancelReq { watch_id: 101 }),
        &mut pushes,
    )
    .await;
    cid += 1;
    assert_eq!(wc.err_code, KV_ERR_OK);
    assert!(wc.succeeded);

    // 7. COMPACT + compacted watch error check
    let cmp = rpc_call(
        &mut tls,
        cid,
        ZAP_OP_KV_COMPACT,
        &encode_kv_compact_req(&KvCompactReq {
            revision: del.revision,
        }),
        &mut pushes,
    )
    .await;
    cid += 1;
    assert_eq!(cmp.err_code, KV_ERR_OK);
    assert!(cmp.succeeded);

    let compacted_w = rpc_call(
        &mut tls,
        cid,
        ZAP_OP_KV_WATCH,
        &encode_kv_watch_start_req(&KvWatchStartReq {
            watch_id: 102,
            key: "/registry/pods/".into(),
            end: "/registry/pods0".into(),
            start_revision: 1,
        }),
        &mut pushes,
    )
    .await;
    assert_eq!(compacted_w.err_code, KV_ERR_COMPACTED);
    assert!(compacted_w.compact_rev > 0);

    srv.stop().await;
    backend.stop().await;
}

/// Test-only interop harness used by the live Go<->Rust Pure-PQ mTLS round-trip test.
/// Ignored during normal `cargo test`; runs only when invoked explicitly with `--ignored`.
#[tokio::test]
#[ignore]
async fn live_go_interop_quasar_zap_kv_server() {
    let cert_dir = std::env::var("QUASAR_ZAP_INTEROP_CERT_DIR")
        .expect("QUASAR_ZAP_INTEROP_CERT_DIR must be set");
    let ready_file = std::env::var("QUASAR_ZAP_INTEROP_READY_FILE")
        .expect("QUASAR_ZAP_INTEROP_READY_FILE must be set");
    let stop_file = std::env::var("QUASAR_ZAP_INTEROP_STOP_FILE")
        .expect("QUASAR_ZAP_INTEROP_STOP_FILE must be set");

    std::fs::create_dir_all(&cert_dir).unwrap();
    let pki = crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki("go-rust-interop");
    std::fs::write(format!("{cert_dir}/ca.pem"), &pki.ca_cert_pem).unwrap();
    std::fs::write(format!("{cert_dir}/client.pem"), &pki.client_cert_pem).unwrap();
    std::fs::write(format!("{cert_dir}/client-key.pem"), &pki.client_key_pem).unwrap();

    let dir = TempDir::new().unwrap();
    let qcfg = QuasarConfig {
        data_dir: dir.path().join("quasar"),
        node_id: "hanzod-interop-0".into(),
        listen_addr: String::new(),
        advertise_addr: String::new(),
        peers: Vec::new(),
        quorum: 1,
        heartbeat_interval: Duration::from_millis(200),
        lease_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(2),
        sync_writes: false,
        bft: None,
        peer_tls: None,
    };
    let qb = QuasarBackend::open(qcfg).await.unwrap();
    qb.start().await.unwrap();
    let backend: Arc<dyn StorageBackend> = Arc::new(qb);
    let adapter = KeeperAdapter::start(Arc::clone(&backend)).await.unwrap();

    let srv_cfg = QuasarZapServerConfig {
        node_id: "hanzod-interop-0".into(),
        tls: QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem),
            key_pem: Some(pki.server_key_pem),
            ca_pem: Some(pki.ca_cert_pem),
            ..Default::default()
        },
        ..Default::default()
    };
    let srv = QuasarZapServer::serve(adapter, "127.0.0.1:0", srv_cfg)
        .await
        .expect("serve interop quasar zap");

    std::fs::write(&ready_file, srv.listen_addr.to_string()).unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while tokio::time::Instant::now() < deadline {
        if std::path::Path::new(&stop_file).exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    srv.stop().await;
    backend.stop().await;
}

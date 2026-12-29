// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! P0 Failure & Recovery Qualification Test Suite (CPU-only, deterministic).
//!
//! Proves all 7 P0 failure drills plus universal capability sanitization and
//! native A-Chain (`avm.submitAttestation`) ML-DSA-65 attestation bridge:
//! 1. Stop 1 validator in 5-node BFT committee -> consensus continues cleanly (`4/5` quorum).
//! 2. Lose consensus quorum (`3/5 < 4/5`) -> fail-closed (no conflicting lease / write authorized).
//! 3. Restore quorum (`5/5`) -> state converges identically across all 5 nodes.
//! 4. Expired reservation / stale fencing token -> rejected deterministically.
//! 5. Duplicate receipt submission -> strictly 1 economic settlement record & 1 A-Chain attestation.
//! 6. Old worker snapshot / stale epoch replay -> rejected deterministically.
//! 7. Outbox crash + torn-tail recovery -> 100% of persisted pending receipts recovered intact.

use hanzo_chain::{AChainVm, QChainVm, Vm as _};
use hanzod_ffi::ha::backend::{BackendError, StorageBackend};
use hanzod_ffi::ha::cluster::{PeerInfo, QuasarBackend, QuasarConfig};
use hanzod_ffi::ha::quasar_bft::{
    bft_quorum_count, derive_chain_id, QuasarBftConfig, ValidatorIdentity, ValidatorKeypair,
};
use hanzod_ffi::network_worker::{
    flush_outbox_to_achain_vm, hex_lower, submit_envelope_to_achain_vm, NodeKeypair,
    OutboxEnqueueOutcome, OutboxError, ReceiptEnvelopeV1, ReceiptKind, ReceiptOutbox,
    RECEIPT_ENVELOPE_FRAME_MAGIC, RECEIPT_ENVELOPE_VERSION, RECEIPT_OUTBOX_FILENAME,
    POAI_SIG_ALG_MLDSA65,
};
use hanzod_ffi::node_capabilities::{
    build_node_capabilities, NodeRole, NodeRuntimeContext, CANONICAL_CHAIN_COUNT,
};
use hanzod_ffi::tasks_worker::{GpuInventory, HardwareInventory};
use hanzod_ffi::vm_manager::VmGpuProfile;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::TcpListener;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

fn cluster_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().expect("local addr").to_string()
}

fn make_five_node_bft_cluster(
    label: &str,
) -> (Vec<tempfile::TempDir>, Vec<QuasarConfig>) {
    let names = ["v0", "v1", "v2", "v3", "v4"];
    let dirs: Vec<_> = (0..5).map(|_| tempfile::tempdir().unwrap()).collect();
    let addrs: Vec<String> = (0..5).map(|_| free_addr()).collect();
    let kps: Vec<ValidatorKeypair> = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let mut seed = [0u8; 32];
            seed[0] = (i as u8) + 31;
            seed[1] = 0x77;
            ValidatorKeypair::from_seed(name, &seed).expect("validator keypair")
        })
        .collect();
    let validators: Vec<ValidatorIdentity> = kps.iter().map(|kp| kp.registration(1)).collect();
    let peers: Vec<PeerInfo> = names
        .iter()
        .zip(addrs.iter())
        .map(|(id, addr)| PeerInfo {
            id: (*id).to_string(),
            addr: addr.clone(),
        })
        .collect();
    let chain_id = derive_chain_id(label);
    let quorum = bft_quorum_count(names.len());
    assert_eq!(quorum, 4, "5-node BFT committee must require 4/5 quorum");

    let cfgs = names
        .iter()
        .enumerate()
        .map(|(i, name)| QuasarConfig {
            data_dir: dirs[i].path().to_path_buf(),
            node_id: (*name).to_string(),
            listen_addr: addrs[i].clone(),
            advertise_addr: addrs[i].clone(),
            peers: peers.clone(),
            quorum,
            heartbeat_interval: Duration::from_millis(75),
            lease_timeout: Duration::from_millis(900),
            rpc_timeout: Duration::from_secs(3),
            sync_writes: true,
            bft: Some(QuasarBftConfig {
                chain_id,
                epoch_height: 1,
                local_node_id: kps[i].node_id,
                local_secret_key: kps[i].secret_key,
                validators: validators.clone(),
            }),
            peer_tls: None,
        })
        .collect();

    (dirs, cfgs)
}

async fn start_five_nodes(cfgs: &[QuasarConfig]) -> Vec<Arc<QuasarBackend>> {
    let mut nodes = Vec::with_capacity(5);
    for cfg in cfgs {
        nodes.push(QuasarBackend::open(cfg.clone()).await.unwrap());
    }
    let (r0, r1, r2, r3, r4) = tokio::join!(
        nodes[0].start(),
        nodes[1].start(),
        nodes[2].start(),
        nodes[3].start(),
        nodes[4].start()
    );
    r0.unwrap();
    r1.unwrap();
    r2.unwrap();
    r3.unwrap();
    r4.unwrap();

    // Wait for all 5 validators to converge on initial writer lease.
    for _ in 0..60 {
        let w0 = nodes[0].status().writer_id;
        if !w0.is_empty() && nodes.iter().all(|n| n.status().writer_id == w0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    nodes
}

fn make_signed_envelope(
    kp: &NodeKeypair,
    kind: ReceiptKind,
    workload_id: &str,
    reservation_id: &str,
    fencing_epoch: u64,
    issued_at_unix: i64,
    expires_at_unix: i64,
    nonce: &str,
    cost_usd_micros: u64,
) -> ReceiptEnvelopeV1 {
    let mut env = ReceiptEnvelopeV1 {
        version: RECEIPT_ENVELOPE_VERSION,
        sig_alg: POAI_SIG_ALG_MLDSA65.to_string(),
        kind,
        receipt_id: String::new(),
        device_id: String::new(),
        public_key_b64: String::new(),
        network: "hanzo-mainnet".to_string(),
        org_id: "hanzo".to_string(),
        subject_id: "usr_p0".to_string(),
        workload_id: workload_id.to_string(),
        reservation_id: reservation_id.to_string(),
        fencing_epoch,
        model_id: "zen7-35b-a3b".to_string(),
        input_hash: hex_lower(&Sha256::digest(format!("in:{workload_id}:{nonce}").as_bytes())),
        output_hash: hex_lower(&Sha256::digest(format!("out:{workload_id}:{nonce}").as_bytes())),
        tee_quote_hash: None,
        input_units: 512,
        output_units: 1024,
        compute_ms: 85,
        compute_units: 1536,
        cost_usd_micros,
        epoch: 12,
        issued_at_unix,
        expires_at_unix,
        nonce: nonce.to_string(),
        payload_sha256: String::new(),
        signature_b64: String::new(),
    };
    env.sign(kp).expect("sign ML-DSA-65 receipt envelope");
    env
}

// ---------------------------------------------------------------------------
// Drill 1: Stop 1 validator in 5-node committee -> consensus continues cleanly (4/5 quorum).
// ---------------------------------------------------------------------------
#[tokio::test]
async fn drill_1_five_node_committee_survives_single_validator_stop_with_4_of_5_quorum() {
    let _guard = cluster_lock().lock().await;
    let (_dirs, cfgs) = make_five_node_bft_cluster("p0-drill-1-5node-4of5");
    let nodes = start_five_nodes(&cfgs).await;

    assert_eq!(nodes[0].bft().unwrap().quorum_count(), 4);

    // Baseline 5/5 certified write.
    let rev1 = nodes[0]
        .create("/p0/drill1/baseline", b"five-of-five".to_vec(), 0)
        .await
        .expect("baseline 5/5 write must succeed");
    assert!(rev1 > 0);

    // Stop 1 validator (v4): 4/5 remain -> quorum (4/5) MUST continue cleanly!
    nodes[4].stop().await;
    tokio::time::sleep(Duration::from_millis(1100)).await;

    let rev2 = nodes[1]
        .create("/p0/drill1/degraded", b"four-of-five-live".to_vec(), 0)
        .await
        .expect("4/5 BFT committee must continue committing cleanly with 1 validator down");
    assert!(rev2 > rev1);

    let tip_h = nodes[0].bft().unwrap().committed_tip().0;
    let cert = nodes[0]
        .bft()
        .unwrap()
        .get_cert(tip_h)
        .expect("certified QuorumCert at degraded tip");
    nodes[0].bft().unwrap().verify_cert(&cert).unwrap();
    assert_eq!(cert.voter_count(), 4, "4/5 remaining validators must certify");

    for n in &nodes[..4] {
        let (_, kv) = n.get("/p0/drill1/degraded", 0, false).await.unwrap();
        assert_eq!(kv.unwrap().value, b"four-of-five-live");
    }

    for n in &nodes[..4] {
        n.stop().await;
    }
}

// ---------------------------------------------------------------------------
// Drill 2: Lose consensus quorum (3/5 < 4/5) -> fail-closed (no conflicting lease / write).
// ---------------------------------------------------------------------------
#[tokio::test]
async fn drill_2_quorum_loss_fails_closed_blocking_conflicting_writes_and_leases() {
    let _guard = cluster_lock().lock().await;
    let (_dirs, cfgs) = make_five_node_bft_cluster("p0-drill-2-quorum-loss");
    let nodes = start_five_nodes(&cfgs).await;

    // Establish initial lease record under full quorum.
    let lease_rev = nodes[0]
        .create("/hanzo/ha/gpu/lease-1", b"holder=v0;epoch=1".to_vec(), 0)
        .await
        .expect("initial lease grant under 5/5 quorum");
    assert!(lease_rev > 0);

    // Stop 2 validators (v3, v4): only 3/5 remain (< 4/5 BFT quorum).
    nodes[4].stop().await;
    nodes[3].stop().await;
    tokio::time::sleep(Duration::from_millis(1200)).await;

    // Attempting to authorize a conflicting lease or write MUST fail closed on every surviving node.
    for (idx, node) in nodes[..3].iter().enumerate() {
        let write_err = node
            .create(
                &format!("/p0/drill2/unauthorized-{idx}"),
                b"must-not-commit".to_vec(),
                0,
            )
            .await;
        assert!(
            matches!(
                write_err,
                Err(BackendError::NoLeader) | Err(BackendError::Internal(_))
            ),
            "node v{idx} must fail closed on new write without 4/5 quorum, got: {write_err:?}"
        );

        let lease_err = node
            .update(
                "/hanzo/ha/gpu/lease-1",
                format!("holder=v{idx};epoch=2-conflict").into_bytes(),
                lease_rev,
                0,
            )
            .await;
        assert!(
            matches!(
                lease_err,
                Err(BackendError::NoLeader) | Err(BackendError::Internal(_))
            ),
            "node v{idx} must fail closed on conflicting lease CAS without 4/5 quorum, got: {lease_err:?}"
        );

        // Zero uncommitted local state leaked.
        assert!(
            node.store()
                .get(&format!("/p0/drill2/unauthorized-{idx}"), 0, false)
                .unwrap()
                .1
                .is_none(),
            "unauthorized write must leave zero local state on v{idx}"
        );
        let (_, existing_lease) = node
            .store()
            .get("/hanzo/ha/gpu/lease-1", 0, false)
            .unwrap();
        assert_eq!(
            existing_lease.unwrap().value,
            b"holder=v0;epoch=1",
            "existing lease must remain unmodified on v{idx}"
        );
    }

    for n in &nodes[..3] {
        n.stop().await;
    }
}

// ---------------------------------------------------------------------------
// Drill 3: Restore quorum -> state converges identically across all 5 nodes.
// ---------------------------------------------------------------------------
#[tokio::test]
async fn drill_3_quorum_restore_converges_state_identically_across_all_five_nodes() {
    let _guard = cluster_lock().lock().await;
    let (_dirs, cfgs) = make_five_node_bft_cluster("p0-drill-3-restore-converge");
    let nodes = start_five_nodes(&cfgs).await;

    let rev1 = nodes[0]
        .create("/p0/drill3/k1", b"phase-1-full".to_vec(), 0)
        .await
        .unwrap();

    // Drop v4 -> still 4/5 quorum -> commit k2 while v4 is offline.
    nodes[4].stop().await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let rev2 = nodes[1]
        .create("/p0/drill3/k2", b"phase-2-degraded-4of5".to_vec(), 0)
        .await
        .unwrap();
    assert!(rev2 > rev1);

    // Drop v3 -> quorum lost (3/5 < 4/5) -> fail-closed.
    nodes[3].stop().await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(nodes[0]
        .create("/p0/drill3/blocked", b"blocked".to_vec(), 0)
        .await
        .is_err());

    // Restore v3 and v4 -> 5/5 quorum restored!
    let v3_restored = QuasarBackend::open(cfgs[3].clone()).await.unwrap();
    let v4_restored = QuasarBackend::open(cfgs[4].clone()).await.unwrap();
    let (r3, r4) = tokio::join!(v3_restored.start(), v4_restored.start());
    r3.unwrap();
    r4.unwrap();

    // Commit post-recovery key once quorum re-stabilizes.
    let mut rev3 = 0i64;
    for _ in 0..40 {
        if let Ok(r) = nodes[0]
            .create("/p0/drill3/k3", b"phase-3-restored-5of5".to_vec(), 0)
            .await
        {
            rev3 = r;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(rev3 > rev2, "writes must succeed after restoring 5/5 quorum");

    let all_five = [
        nodes[0].clone(),
        nodes[1].clone(),
        nodes[2].clone(),
        v3_restored,
        v4_restored,
    ];

    // Wait for every node (including previously stopped v3 & v4) to converge identically.
    for (idx, node) in all_five.iter().enumerate() {
        let mut converged = false;
        for _ in 0..60 {
            let k1 = node.store().get("/p0/drill3/k1", 0, false).unwrap().1;
            let k2 = node.store().get("/p0/drill3/k2", 0, false).unwrap().1;
            let k3 = node.store().get("/p0/drill3/k3", 0, false).unwrap().1;
            let blocked = node.store().get("/p0/drill3/blocked", 0, false).unwrap().1;
            if k1.as_ref().map(|v| v.value.as_slice()) == Some(b"phase-1-full")
                && k2.as_ref().map(|v| v.value.as_slice()) == Some(b"phase-2-degraded-4of5")
                && k3.as_ref().map(|v| v.value.as_slice()) == Some(b"phase-3-restored-5of5")
                && blocked.is_none()
            {
                converged = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        assert!(converged, "node v{idx} failed to converge identically after quorum restore");
    }

    // Verify identical committed state & revisions across all 5 nodes.
    let expected_tip = all_five[0].bft().unwrap().committed_tip();
    for (idx, node) in all_five.iter().enumerate() {
        assert_eq!(
            node.bft().unwrap().committed_tip(),
            expected_tip,
            "node v{idx} committed BFT tip must match v0"
        );
    }

    for n in all_five {
        n.stop().await;
    }
}

// ---------------------------------------------------------------------------
// Drill 4: Expired reservation / stale fencing token -> rejected deterministically.
// ---------------------------------------------------------------------------
#[test]
fn drill_4_expired_reservation_and_stale_fencing_token_rejected_deterministically() {
    let dir = tempfile::tempdir().unwrap();
    let outbox_path = dir.path().join(RECEIPT_OUTBOX_FILENAME);
    let mut ob = ReceiptOutbox::open(&outbox_path).unwrap();
    let kp = NodeKeypair::from_seed(&[0x51u8; 32]).unwrap();
    let now = 1_800_000_500i64;

    // 4a. Expired reservation (expires_at_unix < now) is rejected deterministically.
    let expired = make_signed_envelope(
        &kp,
        ReceiptKind::Reservation,
        "wl-expired-res",
        "res-gpu-01",
        3,
        now - 120,
        now - 1, // expired 1s ago
        "exp-nonce-1",
        5000,
    );
    assert!(
        expired.verify(now).is_err(),
        "direct verify() must reject expired reservation"
    );
    let err = ob.enqueue(expired, now).unwrap_err();
    assert!(
        matches!(
            err,
            OutboxError::ExpiredReservation {
                now_unix,
                expires_at_unix,
                ..
            } if now_unix == now && expires_at_unix == now - 1
        ),
        "expected deterministic ExpiredReservation error, got {err:?}"
    );
    assert_eq!(ob.settlement_count(), 0);
    assert_eq!(ob.pending_count(), 0);

    // 4b. Active reservation advances fencing_epoch to 5; stale token at epoch 4 is rejected.
    let valid_e5 = make_signed_envelope(
        &kp,
        ReceiptKind::Reservation,
        "wl-active-res",
        "res-gpu-01",
        5,
        now - 10,
        now + 600,
        "act-nonce-5",
        5000,
    );
    assert!(matches!(
        ob.enqueue(valid_e5, now),
        Ok(OutboxEnqueueOutcome::Enqueued {
            fencing_epoch: 5,
            ..
        })
    ));
    assert_eq!(ob.fencing_high_water("reservation:res-gpu-01"), 5);

    let stale_token_e4 = make_signed_envelope(
        &kp,
        ReceiptKind::Reservation,
        "wl-stale-token",
        "res-gpu-01",
        4, // stale fencing token (< 5)
        now - 5,
        now + 600,
        "stale-nonce-4",
        5000,
    );
    let fence_err = ob.enqueue(stale_token_e4, now).unwrap_err();
    assert_eq!(
        fence_err,
        OutboxError::StaleFencingEpoch {
            scope: "reservation:res-gpu-01".to_string(),
            got: 4,
            high_water: 5,
        }
    );
    assert_eq!(ob.settlement_count(), 1);
}

// ---------------------------------------------------------------------------
// Drill 5: Duplicate receipt submission -> strictly 1 economic settlement record.
// ---------------------------------------------------------------------------
#[test]
fn drill_5_duplicate_receipt_submission_produces_strictly_one_economic_settlement_and_achain_attestation() {
    let dir = tempfile::tempdir().unwrap();
    let outbox_path = dir.path().join(RECEIPT_OUTBOX_FILENAME);
    let kp = NodeKeypair::from_seed(&[0x62u8; 32]).unwrap();
    let now = 1_800_001_000i64;

    let env = make_signed_envelope(
        &kp,
        ReceiptKind::Inference,
        "wl-dedup-42",
        "res-dedup",
        1,
        now - 2,
        now + 300,
        "42001",
        2500,
    );

    // Submit the exact same receipt 5 times (including across outbox restart).
    {
        let mut ob = ReceiptOutbox::open(&outbox_path).unwrap();
        assert_eq!(
            ob.enqueue(env.clone(), now).unwrap(),
            OutboxEnqueueOutcome::Enqueued {
                receipt_id: env.receipt_id.clone(),
                fencing_epoch: 1,
            }
        );
        for _ in 0..3 {
            assert_eq!(
                ob.enqueue(env.clone(), now).unwrap(),
                OutboxEnqueueOutcome::DuplicateNoOp {
                    receipt_id: env.receipt_id.clone(),
                }
            );
        }
        assert_eq!(ob.settlement_count(), 1);
        assert_eq!(ob.pending_count(), 1);
    }

    // Reopen outbox from disk and submit duplicate again -> STILL strictly 1 record.
    let mut ob_reopened = ReceiptOutbox::open(&outbox_path).unwrap();
    assert_eq!(
        ob_reopened.enqueue(env.clone(), now).unwrap(),
        OutboxEnqueueOutcome::DuplicateNoOp {
            receipt_id: env.receipt_id.clone(),
        }
    );
    assert_eq!(ob_reopened.settlement_count(), 1);
    assert_eq!(
        ob_reopened
            .settlement_record(&env.receipt_id)
            .unwrap()
            .cost_usd_micros,
        2500
    );

    // Bridge to native A-Chain (`avm.submitAttestation`): first succeeds with verified=true,
    // second direct submission is rejected by A-Chain's duplicate attestation guard.
    let qchain = Arc::new(QChainVm::new_in_memory([0u8; 32]));
    let achain = AChainVm::new_in_memory(qchain);
    let att = submit_envelope_to_achain_vm(&achain, &env, &kp, now, Some(&mut ob_reopened))
        .expect("first A-Chain attestation submission must succeed");
    assert!(att.verified);
    assert_eq!(att.block_height, 1);

    let dup_achain = submit_envelope_to_achain_vm(&achain, &env, &kp, now, None);
    assert!(
        dup_achain.is_err(),
        "A-Chain must reject duplicate PoAI attestation"
    );
    let status = achain.call("avm.getStatus", &json!({})).unwrap();
    assert_eq!(status["attestationCount"], 1);
    assert_eq!(ob_reopened.settlement_count(), 1);
    assert_eq!(ob_reopened.pending_count(), 0);
}

// ---------------------------------------------------------------------------
// Drill 6: Old worker snapshot / stale epoch replay -> rejected deterministically.
// ---------------------------------------------------------------------------
#[test]
fn drill_6_old_worker_snapshot_and_stale_epoch_replay_rejected_deterministically() {
    let dir = tempfile::tempdir().unwrap();
    let outbox_path = dir.path().join(RECEIPT_OUTBOX_FILENAME);
    let kp = NodeKeypair::from_seed(&[0x73u8; 32]).unwrap();
    let now = 1_800_002_000i64;
    let scope = format!("device:{}", kp.node_id());

    // Worker runs at epoch 2, then fails over to epoch 6 (persisted in outbox journal).
    {
        let mut ob = ReceiptOutbox::open(&outbox_path).unwrap();
        let e2 = make_signed_envelope(
            &kp,
            ReceiptKind::Training,
            "wl-pre-failover",
            "",
            2,
            now - 30,
            now + 600,
            "pre-2",
            9000,
        );
        assert!(matches!(
            ob.enqueue(e2, now),
            Ok(OutboxEnqueueOutcome::Enqueued {
                fencing_epoch: 2,
                ..
            })
        ));

        // Failover event advances monotonic fencing epoch to 6.
        assert_eq!(ob.advance_fencing_epoch(&scope, 6).unwrap(), 6);
        let failover_rcpt = make_signed_envelope(
            &kp,
            ReceiptKind::Failover,
            "wl-failover-to-6",
            "",
            6,
            now - 5,
            now + 600,
            "failover-6",
            100,
        );
        assert!(matches!(
            ob.enqueue(failover_rcpt, now),
            Ok(OutboxEnqueueOutcome::Enqueued {
                fencing_epoch: 6,
                ..
            })
        ));
    }

    // Reopen outbox (simulating restart) and replay an old worker VM snapshot stuck at epoch 3.
    let mut ob_after_restart = ReceiptOutbox::open(&outbox_path).unwrap();
    assert_eq!(ob_after_restart.fencing_high_water(&scope), 6);

    let old_snapshot_replay = make_signed_envelope(
        &kp,
        ReceiptKind::Training,
        "wl-restored-old-snapshot",
        "",
        3, // stale epoch from restored old snapshot (< 6)
        now,
        now + 600,
        "snap-replay-3",
        9000,
    );
    let err = ob_after_restart
        .enqueue(old_snapshot_replay, now)
        .unwrap_err();
    assert_eq!(
        err,
        OutboxError::StaleFencingEpoch {
            scope: scope.clone(),
            got: 3,
            high_water: 6,
        }
    );

    // Regressive advance_fencing_epoch also fails deterministically.
    assert_eq!(
        ob_after_restart.advance_fencing_epoch(&scope, 5).unwrap_err(),
        OutboxError::StaleFencingEpoch {
            scope,
            got: 5,
            high_water: 6,
        }
    );
    assert_eq!(ob_after_restart.settlement_count(), 2);
}

// ---------------------------------------------------------------------------
// Drill 7: Outbox crash + torn-tail recovery -> 100% of persisted pending receipts recovered intact.
// ---------------------------------------------------------------------------
#[test]
fn drill_7_outbox_crash_and_torn_tail_recovery_preserves_100_percent_pending_receipts() {
    let dir = tempfile::tempdir().unwrap();
    let outbox_path = dir.path().join(RECEIPT_OUTBOX_FILENAME);
    let kp = NodeKeypair::from_seed(&[0x84u8; 32]).unwrap();
    let now = 1_800_003_000i64;

    // Persist 22 receipts (2x all 11 ReceiptKinds) under heavy burst saturation — zero drops.
    let mut expected_ids = Vec::new();
    {
        let mut ob = ReceiptOutbox::open(&outbox_path).unwrap();
        for round in 0..2usize {
            for (i, &kind) in ReceiptKind::ALL.iter().enumerate() {
                let env = make_signed_envelope(
                    &kp,
                    kind,
                    &format!("wl-burst-{round}-{i}"),
                    "",
                    (round as u64) + 1,
                    now - 10,
                    now + 3600,
                    &format!("burst-{round}-{i}"),
                    1000 + (i as u64),
                );
                // Confirm pure binary ZAP encoding (zero JSON).
                let raw = env.encode_binary().unwrap();
                assert_eq!(&raw[..4], &RECEIPT_ENVELOPE_FRAME_MAGIC);
                assert!(!raw.starts_with(b"{"));

                expected_ids.push(env.receipt_id.clone());
                assert!(matches!(
                    ob.enqueue(env, now),
                    Ok(OutboxEnqueueOutcome::Enqueued { .. })
                ));
            }
        }
        assert_eq!(ob.pending_count(), 22);
    }

    // Simulate mid-write crash leaving a torn/corrupted tail (valid header + truncated payload + garbage).
    let torn_tail: Vec<u8> = {
        let mut t = Vec::new();
        t.extend_from_slice(b"HRO1"); // magic
        t.push(1); // JOURNAL_REC_ENQUEUE
        t.extend_from_slice(&(4096u32).to_le_bytes()); // declared 4096 bytes
        t.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03]); // truncated mid-write!
        t
    };
    {
        let mut f = OpenOptions::new().append(true).open(&outbox_path).unwrap();
        f.write_all(&torn_tail).unwrap();
        f.sync_all().unwrap();
    }

    // Crash recovery: reopen outbox -> torn tail safely truncated, 100% (22/22) receipts recovered intact!
    let mut recovered = ReceiptOutbox::open(&outbox_path).unwrap();
    assert_eq!(
        recovered.recovered_truncated_bytes(),
        torn_tail.len() as u64,
        "exact torn tail bytes must be detected and truncated"
    );
    assert_eq!(
        recovered.pending_count(),
        expected_ids.len(),
        "100% of persisted pending receipts must survive crash + torn-tail recovery"
    );
    for id in &expected_ids {
        assert!(
            recovered.contains_receipt(id),
            "missing recovered receipt {id}"
        );
    }
    for env in recovered.pending_envelopes() {
        env.verify(now)
            .expect("every recovered receipt must pass FIPS 204 ML-DSA-65 verification");
    }

    // Flush all 22 recovered pending receipts cleanly into native A-Chain (`avm.submitAttestation`).
    let qchain = Arc::new(QChainVm::new_in_memory([0u8; 32]));
    let achain = AChainVm::new_in_memory(qchain);
    let attested = flush_outbox_to_achain_vm(&mut recovered, &achain, &kp, now)
        .expect("replaying all 22 recovered receipts to A-Chain must succeed");
    assert_eq!(attested.len(), 22);
    assert!(attested.iter().all(|a| a.verified));
    assert_eq!(recovered.pending_count(), 0);
    assert_eq!(recovered.settlement_count(), 22);

    // Subsequent enqueue after torn-tail repair works cleanly and persists across reopen.
    let post_repair = make_signed_envelope(
        &kp,
        ReceiptKind::Science,
        "wl-post-repair",
        "",
        2,
        now,
        now + 3600,
        "post-repair-1",
        777,
    );
    assert!(matches!(
        recovered.enqueue(post_repair.clone(), now),
        Ok(OutboxEnqueueOutcome::Enqueued { .. })
    ));
    drop(recovered);

    let reopened_final = ReceiptOutbox::open(&outbox_path).unwrap();
    assert_eq!(reopened_final.recovered_truncated_bytes(), 0);
    assert_eq!(reopened_final.pending_count(), 1);
    assert_eq!(reopened_final.settlement_count(), 23);
    assert!(reopened_final.contains_receipt(&post_repair.receipt_id));
}

// ---------------------------------------------------------------------------
// Bonus End-to-End Qualification: Universal Node Capabilities (14 roles, 15 chains, zero leaks).
// ---------------------------------------------------------------------------
#[test]
fn universal_node_capabilities_qualification_covers_14_roles_15_chains_and_zero_leaks() {
    let hw = HardwareInventory {
        hostname: "dgx-internal.lan".into(),
        os: "linux".into(),
        arch: "aarch64".into(),
        cpus: 20,
        cpu_model: "NVIDIA Grace ARMv9".into(),
        memory_bytes: 128u64 << 30,
        cuda: "13.0".into(),
        driver: "580.95".into(),
        rocm: String::new(),
        gpus: vec![GpuInventory {
            name: "NVIDIA GB10".into(),
            memory_total: "128 GiB".into(),
            arch: "sm_121".into(),
            unified: true,
            uuid: "GPU-private-secret-10.20.30.40".into(),
        }],
        backends: vec!["CUDA".into(), "CPU".into()],
    };
    let ctx = NodeRuntimeContext {
        device_id: Some("dev_abcdef0123456789abcdef01234567".into()),
        air_gapped: false,
        placement: "private".into(),
        embedded_chain_slots: Some(9),
        ha_active: true,
        engine_running: true,
        tasks_worker_enabled: true,
        network_worker_active: true,
        mesh_active: true,
        storage_active: true,
        research_active: true,
        runtime_available: true,
        vm_gpu: Some(VmGpuProfile {
            hypervisor: "kvm".into(),
            vm_binary_present: true,
            vm_capable: true,
            gpu_backend: "cuda".into(),
            gpu_bridge: "vfio".into(),
            vfio_available: true,
        }),
    };

    let caps = build_node_capabilities(&hw, &ctx);
    assert_eq!(caps.device_id, "dev_abcdef0123456789abcdef01234567");
    assert_eq!(caps.crypto_suite, "mlkem1024-mldsa65");
    assert_eq!(caps.kem, "ML-KEM-1024");
    assert_eq!(caps.sig, "ML-DSA-65");
    assert_eq!(caps.supported_roles.len(), 14);
    for role in NodeRole::ALL {
        assert!(caps.supported_roles.contains(role));
    }
    assert_eq!(caps.platform, "linux/arm64");
    assert_eq!(caps.gpu_backend, "cuda");
    assert_eq!(caps.runtime, "hanzo-vm");
    assert_eq!(caps.active_chains, CANONICAL_CHAIN_COUNT);
    assert_eq!(caps.active_chains, 15);
    assert!(caps.hardware_fingerprint.starts_with("sha256:"));

    let raw_json = serde_json::to_string(&caps).unwrap();
    for forbidden in ["10.20.30.40", "GPU-private-secret", "dgx-internal.lan"] {
        assert!(!raw_json.contains(forbidden), "leaked {forbidden}");
    }
}

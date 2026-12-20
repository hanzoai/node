// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Comprehensive unit and fault-injection tests for:
//! - Full Lux Quasar 4-Voter BFT (`MIN_BFT_COMMITTEE = 4`, BLS `QuorumCert::verify_weighted`)
//! - Durable vote state before signing (`PersistMode::SyncAll` + equivocation guard)
//! - Durable commit state before ack (`PersistMode::SyncData` + crash recovery)
//! - Replay / duplicate / forged `QuorumCert` rejection & uncertified append rejection
//! - Asymmetric partition & stale writer fencing
//! - LP-0400 Keeper transactions, sessions, ephemeral expiry, watches, and read barriers

use crate::ha::backend::{BackendError, StorageBackend};
use crate::ha::cluster::{parse_quasar_dsn, PeerInfo, QuasarBackend, QuasarConfig};
use crate::ha::mtls::fixture;
use crate::ha::keeper_adapter::{
    Acl, CreateMode, KeeperAdapter, KeeperError, KeeperOp, KeeperOpResult, ManifestPartCommitment,
    WatchEventType,
};
use crate::ha::quasar_bft::{
    bft_quorum_count, compute_records_digest, derive_chain_id, encode_quorum_cert,
    BftError, QuasarBftConfig, QuasarBftEngine, ValidatorIdentity, ValidatorKeypair,
    MIN_BFT_COMMITTEE,
};
use crate::ha::zap::{
    encode_append_req, encode_snapshot_payload, AppendReq, SnapshotData, WalRecord, MSG_APPEND_REQ,
    MSG_LOG_ENTRY, MSG_SNAPSHOT,
};
use lux_consensus::cert::{CertError, QuorumCert, ValidatorSet, Vote};
use lux_consensus::finality::{Finality, Position, QC_FINALITY, QUORUM_CERT_VERSION};
use lux_consensus::vote::SignedVote;
use std::sync::Arc;
use std::time::Duration;

fn free_addr() -> String {
    let port = crate::proc::free_port().expect("free port");
    format!("127.0.0.1:{port}")
}

fn make_keypairs(names: &[&str]) -> Vec<ValidatorKeypair> {
    names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let mut seed = [0u8; 32];
            seed[0] = (i as u8) + 11;
            seed[1] = 0x42;
            ValidatorKeypair::from_seed(name, &seed).expect("keypair")
        })
        .collect()
}

fn make_bft_cluster_configs(
    names: &[&str],
    weights: &[u64],
    dirs: &[tempfile::TempDir],
    addrs: &[String],
) -> Vec<QuasarConfig> {
    let kps = make_keypairs(names);
    let validators: Vec<ValidatorIdentity> = kps
        .iter()
        .zip(weights.iter())
        .map(|(kp, &w)| kp.registration(w))
        .collect();
    let peers: Vec<PeerInfo> = names
        .iter()
        .zip(addrs.iter())
        .map(|(id, addr)| PeerInfo {
            id: (*id).to_string(),
            addr: addr.clone(),
        })
        .collect();
    let chain_id = derive_chain_id("test-quasar-bft-cluster");

    names
        .iter()
        .enumerate()
        .map(|(i, name)| QuasarConfig {
            data_dir: dirs[i].path().to_path_buf(),
            node_id: (*name).to_string(),
            listen_addr: addrs[i].clone(),
            advertise_addr: addrs[i].clone(),
            peers: peers.clone(),
            quorum: bft_quorum_count(names.len()),
            heartbeat_interval: Duration::from_millis(60),
            lease_timeout: Duration::from_millis(450),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: true,
            bft: Some(QuasarBftConfig {
                chain_id,
                epoch_height: 1,
                local_node_id: kps[i].node_id,
                local_secret_key: kps[i].secret_key,
                validators: validators.clone(),
            }),
            tls: crate::ha::mtls::fixture::tls(name),
        })
        .collect()
}

fn sample_record(rev: i64, term: u64, key: &str, val: &[u8]) -> WalRecord {
    WalRecord {
        rec_type: MSG_LOG_ENTRY,
        term,
        revision: rev,
        create_revision: rev,
        version: 1,
        lease: 0,
        created: true,
        deleted: false,
        key: key.to_string(),
        value: Some(val.to_vec()),
        compact_revision: 0,
    }
}

#[tokio::test]
async fn min_bft_committee_four_enforced_and_under_four_fails_closed() {
    assert_eq!(MIN_BFT_COMMITTEE, 4);
    assert_eq!(bft_quorum_count(4), 3);
    assert_eq!(bft_quorum_count(5), 4);

    // 1. DSN requesting bft=true must fail closed rather than downgrade to 3-node CFT.
    let dsn_err = parse_quasar_dsn(
        "quasar:///tmp/nonexistent?node-id=a&peers=a@127.0.0.1:1,b@127.0.0.1:2,c@127.0.0.1:3&bft=true",
    )
    .unwrap_err();
    assert!(dsn_err.contains("MIN_BFT_COMMITTEE"));

    // 2. 1, 2, and 3 validator committees fail closed at QuasarBftConfig::validate and QuasarBackend::open.
    for count in [1usize, 2, 3] {
        let names: Vec<String> = (0..count).map(|i| format!("v{i}")).collect();
        let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let kps = make_keypairs(&name_refs);
        let validators: Vec<ValidatorIdentity> =
            kps.iter().map(|kp| kp.registration(1)).collect();
        let cfg = QuasarBftConfig {
            chain_id: derive_chain_id("too-small"),
            epoch_height: 1,
            local_node_id: kps[0].node_id,
            local_secret_key: kps[0].secret_key,
            validators,
        };
        let err = cfg.validate().unwrap_err();
        assert!(
            err.to_string().contains("MIN_BFT_COMMITTEE"),
            "committee size {count} must fail closed: {err}"
        );

        let dir = tempfile::tempdir().unwrap();
        let peers: Vec<PeerInfo> = names
            .iter()
            .map(|n| PeerInfo {
                id: n.clone(),
                addr: free_addr(),
            })
            .collect();
        let qcfg = QuasarConfig {
            data_dir: dir.path().to_path_buf(),
            node_id: names[0].clone(),
            listen_addr: String::new(),
            advertise_addr: String::new(),
            peers,
            quorum: 2.min(count),
            heartbeat_interval: Duration::from_millis(50),
            lease_timeout: Duration::from_millis(300),
            rpc_timeout: Duration::from_secs(1),
            sync_writes: false,
            bft: Some(cfg),
            tls: crate::ha::mtls::fixture::tls(&names[0]),
        };
        assert!(
            QuasarBackend::open(qcfg).await.is_err(),
            "QuasarBackend::open must reject {count}-voter BFT committee"
        );
    }

    // 3. Upstream QuorumCert::verify_weighted directly rejects 3-signer set even if all 3 sign.
    let kps3 = make_keypairs(&["n0", "n1", "n2"]);
    let mut set3 = ValidatorSet::new();
    for kp in &kps3 {
        set3.insert(kp.node_id, 100, &kp.public_key, &kp.proof)
            .unwrap();
    }
    let pos = Position {
        chain_id: derive_chain_id("three-set"),
        height: 1,
        round: 1,
        block_id: [1u8; 32],
        canonical_id: [1u8; 32],
        ..Default::default()
    };
    let mut tally = lux_consensus::Tally::new(pos, Finality::Quasar, 1).unwrap();
    for kp in &kps3 {
        let sk = blst::min_pk::SecretKey::from_bytes(&kp.secret_key).unwrap();
        let msg = tally.message().to_vec();
        let sv = SignedVote {
            position: tally.position().clone(),
            accept: true,
            node: kp.node_id,
            signature: sk
                .sign(&msg, lux_consensus::cert::DST, &[])
                .compress()
                .to_vec(),
        };
        tally.add(&sv, &set3).unwrap();
    }
    let err = tally.cert(&set3, &set3).unwrap_err();
    assert!(
        err.to_string().contains("minimum Byzantine committee"),
        "expected MinCommittee error, got: {err}"
    );
}

#[test]
fn skewed_stake_enforces_both_two_thirds_stake_and_distinct_voter_floor() {
    let names = ["heavy", "light1", "light2", "light3"];
    let weights = [700u64, 100, 100, 100]; // total = 1000, floor(2*1000/3) = 666
    let kps = make_keypairs(&names);
    let validators: Vec<ValidatorIdentity> = kps
        .iter()
        .zip(weights.iter())
        .map(|(kp, &w)| kp.registration(w))
        .collect();
    let cfg = QuasarBftConfig {
        chain_id: derive_chain_id("skewed"),
        epoch_height: 1,
        local_node_id: kps[0].node_id,
        local_secret_key: kps[0].secret_key,
        validators,
    };
    let (set, set_root) = cfg.validate().unwrap();
    let pos = Position {
        chain_id: cfg.chain_id,
        height: 1,
        round: 1,
        block_id: [9u8; 32],
        canonical_id: [9u8; 32],
        validator_set_root: set_root,
        ..Default::default()
    };
    let msg = lux_consensus::finality::canonical_vote_message(&pos, true);
    let sign_kp = |kp: &ValidatorKeypair| -> Vote {
        let sk = blst::min_pk::SecretKey::from_bytes(&kp.secret_key).unwrap();
        Vote {
            node_id: kp.node_id,
            accept: true,
            signature: sk
                .sign(&msg, lux_consensus::cert::DST, &[])
                .compress()
                .to_vec(),
        }
    };

    // Case A: Only heavy voter (700/1000 > 2/3 stake, but 1 < 3 distinct voters) -> REJECTED.
    let cert_heavy_only = QuorumCert::assemble(
        Finality::Quasar,
        pos.clone(),
        1,
        &[sign_kp(&kps[0])],
    )
    .unwrap();
    assert!(matches!(
        cert_heavy_only.verify_weighted(&set, &set, 1),
        Err(CertError::ThresholdNotDerived { .. })
    ));

    let mut cert_heavy_declared_3 = cert_heavy_only.clone();
    cert_heavy_declared_3.threshold = 3;
    assert!(matches!(
        cert_heavy_declared_3.verify(&set, 1),
        Err(CertError::BelowThreshold { have: 1, need: 3 })
    ));

    // Case B: 3 light voters (3 >= 3 distinct voters, but 300/1000 <= 666 stake) -> REJECTED.
    let cert_lights_only = QuorumCert::assemble(
        Finality::Quasar,
        pos.clone(),
        3,
        &[sign_kp(&kps[1]), sign_kp(&kps[2]), sign_kp(&kps[3])],
    )
    .unwrap();
    assert!(matches!(
        cert_lights_only.verify_weighted(&set, &set, 1),
        Err(CertError::StakeBelowSupermajority {
            voted: 300,
            signer: 1000,
            need_above: 666
        })
    ));

    // Case C: heavy + 2 lights (900/1000 > 666 AND 3 >= 3 distinct voters) -> ACCEPTED.
    let cert_valid = QuorumCert::assemble(
        Finality::Quasar,
        pos,
        3,
        &[sign_kp(&kps[0]), sign_kp(&kps[1]), sign_kp(&kps[2])],
    )
    .unwrap();
    cert_valid.verify_weighted(&set, &set, 1).unwrap();
}

#[test]
fn forged_replayed_duplicate_and_rogue_quorum_certs_are_rejected() {
    let names = ["v0", "v1", "v2", "v3"];
    let kps = make_keypairs(&names);
    let validators: Vec<ValidatorIdentity> = kps.iter().map(|kp| kp.registration(1)).collect();

    // 1. Rogue-key / invalid PoP admission must be rejected by ValidatorSet::register.
    let mut bad_pop_vals = validators.clone();
    bad_pop_vals[3].proof = kps[0].proof.clone(); // PoP bound to v0, not v3
    let bad_cfg = QuasarBftConfig {
        chain_id: derive_chain_id("rogue"),
        epoch_height: 1,
        local_node_id: kps[0].node_id,
        local_secret_key: kps[0].secret_key,
        validators: bad_pop_vals,
    };
    assert!(bad_cfg.validate().is_err());

    // 2. Open valid engine for v0.
    let dir = tempfile::tempdir().unwrap();
    let cfg = QuasarBftConfig {
        chain_id: derive_chain_id("verify-rejects"),
        epoch_height: 1,
        local_node_id: kps[0].node_id,
        local_secret_key: kps[0].secret_key,
        validators: validators.clone(),
    };
    let engine = QuasarBftEngine::open(dir.path(), cfg.clone()).unwrap();

    let rec1 = sample_record(1, 1, "/bft/k1", b"v1");
    let pos1 = engine.build_next_position(1, 1, 1, &[rec1]);
    let mut tally = engine.new_tally(pos1.clone()).unwrap();
    for kp in &kps[..3] {
        let sk = blst::min_pk::SecretKey::from_bytes(&kp.secret_key).unwrap();
        let sv = SignedVote {
            position: pos1.clone(),
            accept: true,
            node: kp.node_id,
            signature: sk
                .sign(tally.message(), lux_consensus::cert::DST, &[])
                .compress()
                .to_vec(),
        };
        engine.record_vote(&mut tally, &sv).unwrap();
    }
    let valid_cert = engine.finalize_tally(&tally).unwrap();

    // 2a. Forged signature rejected.
    let mut forged_sig = valid_cert.clone();
    forged_sig.votes[0].signature[0] ^= 0xff;
    assert!(matches!(
        engine.verify_cert(&forged_sig),
        Err(BftError::CertRejected(CertError::SigInvalid(0)))
    ));

    // 2b. Tampered position rejected.
    let mut tampered_pos = valid_cert.clone();
    tampered_pos.position.payload_root[0] ^= 0x01;
    assert!(matches!(
        engine.verify_cert(&tampered_pos),
        Err(BftError::CertRejected(CertError::SigInvalid(0)))
    ));

    // 2c. Duplicate voter NodeId rejected.
    let mut dup_voter = valid_cert.clone();
    dup_voter.votes[1] = dup_voter.votes[0].clone();
    assert!(matches!(
        engine.verify_cert(&dup_voter),
        Err(BftError::CertRejected(CertError::NotStrictlyIncreasing(1)))
    ));

    // 2d. Non-accept vote rejected.
    let mut reject_vote = valid_cert.clone();
    reject_vote.votes[2].accept = false;
    assert!(matches!(
        engine.verify_cert(&reject_vote),
        Err(BftError::CertRejected(CertError::VoteNotAccept(2)))
    ));

    // 2e. Lowered declared threshold rejected.
    let mut lowered_thresh = valid_cert.clone();
    lowered_thresh.threshold = 2;
    assert!(matches!(
        engine.verify_cert(&lowered_thresh),
        Err(BftError::CertRejected(CertError::ThresholdNotDerived {
            declared: 2,
            derived: 3,
            n: 4
        }))
    ));

    // 2f. Nova tier rejected on export finality path.
    let mut nova_cert = valid_cert.clone();
    nova_cert.tier = Finality::Nova;
    assert!(matches!(
        engine.verify_cert(&nova_cert),
        Err(BftError::NonExportTier(Finality::Nova))
    ));

    // 3. Admit valid cert once, then verify replay & fork are rejected.
    engine.admit_and_persist_cert(&valid_cert).unwrap();
    assert!(matches!(
        engine.admit_and_persist_cert(&valid_cert),
        Err(BftError::ReplayOrStaleHeight {
            height: 1,
            committed: 1
        })
    ));

    // Conflicting cert at height 1 (different identity) rejected as fork.
    let rec_fork = sample_record(1, 1, "/bft/fork", b"evil");
    let mut pos_fork = pos1.clone();
    pos_fork.canonical_id = [0xaa; 32];
    pos_fork.block_id = [0xaa; 32];
    pos_fork.payload_root = compute_records_digest(&[rec_fork]);
    let mut fork_tally = engine.new_tally(pos_fork.clone()).unwrap();
    for kp in &kps[..3] {
        let sk = blst::min_pk::SecretKey::from_bytes(&kp.secret_key).unwrap();
        let sv = SignedVote {
            position: pos_fork.clone(),
            accept: true,
            node: kp.node_id,
            signature: sk
                .sign(fork_tally.message(), lux_consensus::cert::DST, &[])
                .compress()
                .to_vec(),
        };
        engine.record_vote(&mut fork_tally, &sv).unwrap();
    }
    let fork_cert = engine.finalize_tally(&fork_tally).unwrap();
    assert!(matches!(
        engine.admit_and_persist_cert(&fork_cert),
        Err(BftError::ForkDetected { height: 1 })
    ));

    // Wire round-trip check.
    let raw = encode_quorum_cert(&valid_cert);
    let decoded = crate::ha::quasar_bft::decode_quorum_cert(&raw).unwrap();
    assert_eq!(decoded, valid_cert);
    assert_eq!(valid_cert.version, QUORUM_CERT_VERSION);
    assert_eq!(valid_cert.qc_type, QC_FINALITY);
}

#[test]
fn durable_vote_persists_before_signing_and_prevents_equivocation_across_crash() {
    let names = ["v0", "v1", "v2", "v3"];
    let kps = make_keypairs(&names);
    let validators: Vec<ValidatorIdentity> = kps.iter().map(|kp| kp.registration(1)).collect();
    let cfg = QuasarBftConfig {
        chain_id: derive_chain_id("vote-durability"),
        epoch_height: 1,
        local_node_id: kps[0].node_id,
        local_secret_key: kps[0].secret_key,
        validators,
    };
    let dir = tempfile::tempdir().unwrap();

    // 1. Injected vote fsync failure MUST refuse to sign and leave 0 standing votes.
    {
        let engine = QuasarBftEngine::open(dir.path(), cfg.clone()).unwrap();
        let rec_a = sample_record(1, 1, "/k", b"A");
        let pos_a = engine.build_next_position(1, 1, 1, &[rec_a]);
        engine.inject_next_vote_persist_failure();
        let err = engine.reserve_and_sign(&pos_a, true).unwrap_err();
        assert!(matches!(err, BftError::NotDurable(_)));
        assert_eq!(engine.standing_vote_count(), 0);
        // Journal stays broken until reopen.
        assert!(matches!(
            engine.reserve_and_sign(&pos_a, true),
            Err(BftError::BrokenJournal)
        ));
    }

    // 2. Reopen, sign block A at (height=1, round=1), then drop engine abruptly (simulated crash).
    let rec_a = sample_record(1, 1, "/k", b"A");
    let pos_a = {
        let engine = QuasarBftEngine::open(dir.path(), cfg.clone()).unwrap();
        let pos_a = engine.build_next_position(1, 1, 1, &[rec_a]);
        let vote = engine.reserve_and_sign(&pos_a, true).unwrap();
        assert_eq!(vote.node, kps[0].node_id);
        assert_eq!(engine.standing_vote_count(), 1);
        pos_a
    };

    // 3. After simulated crash, reopen:
    //    - Re-signing identical block A at (1, 1) succeeds (clone recovery).
    //    - Signing conflicting block B at (1, 1) is REFUSED as equivocation.
    //    - Injected commit fsync failure refuses commit without advancing committed_height.
    {
        let engine = QuasarBftEngine::open(dir.path(), cfg.clone()).unwrap();
        assert_eq!(engine.standing_vote_count(), 1);
        let recovered = engine.reserve_and_sign(&pos_a, true).unwrap();
        assert_eq!(recovered.position.canonical_id, pos_a.canonical_id);

        let rec_b = sample_record(1, 1, "/k", b"B");
        let pos_b = engine.build_next_position(1, 1, 1, &[rec_b]);
        let eq_err = engine.reserve_and_sign(&pos_b, true).unwrap_err();
        assert!(matches!(
            eq_err,
            BftError::Equivocation {
                height: 1,
                round: 1
            }
        ));

        // Build full 3-of-4 cert for pos_a and verify commit fsync failure blocks ack.
        let mut tally = engine.new_tally(pos_a.clone()).unwrap();
        for kp in &kps[..3] {
            let sk = blst::min_pk::SecretKey::from_bytes(&kp.secret_key).unwrap();
            let sv = SignedVote {
                position: pos_a.clone(),
                accept: true,
                node: kp.node_id,
                signature: sk
                    .sign(tally.message(), lux_consensus::cert::DST, &[])
                    .compress()
                    .to_vec(),
            };
            engine.record_vote(&mut tally, &sv).unwrap();
        }
        let cert = engine.finalize_tally(&tally).unwrap();
        engine.inject_next_commit_persist_failure();
        assert!(matches!(
            engine.admit_and_persist_cert(&cert),
            Err(BftError::NotDurable(_))
        ));
        assert_eq!(engine.committed_tip().0, 0);
    }

    // 4. Reopen again, admit cert durably, then verify committed tip survives next restart.
    {
        let engine = QuasarBftEngine::open(dir.path(), cfg.clone()).unwrap();
        assert_eq!(engine.committed_tip().0, 0);
        let mut tally = engine.new_tally(pos_a.clone()).unwrap();
        for kp in &kps[..3] {
            let sk = blst::min_pk::SecretKey::from_bytes(&kp.secret_key).unwrap();
            let sv = SignedVote {
                position: pos_a.clone(),
                accept: true,
                node: kp.node_id,
                signature: sk
                    .sign(tally.message(), lux_consensus::cert::DST, &[])
                    .compress()
                    .to_vec(),
            };
            engine.record_vote(&mut tally, &sv).unwrap();
        }
        let cert = engine.finalize_tally(&tally).unwrap();
        engine.admit_and_persist_cert(&cert).unwrap();
        assert_eq!(engine.committed_tip().0, 1);
    }
    let engine_restarted = QuasarBftEngine::open(dir.path(), cfg).unwrap();
    assert_eq!(engine_restarted.committed_tip().0, 1);
    assert!(engine_restarted.get_cert(1).is_some());
}

#[test]
fn delayed_cert_withheld_across_restart_blocks_cross_round_equivocation() {
    let names = ["A", "B", "C", "D"];
    let kps = make_keypairs(&names);
    let validators: Vec<ValidatorIdentity> = kps.iter().map(|kp| kp.registration(1)).collect();
    let chain_id = derive_chain_id("delayed-cert-cross-round-lock");

    let make_cfg = |idx: usize| QuasarBftConfig {
        chain_id,
        epoch_height: 1,
        local_node_id: kps[idx].node_id,
        local_secret_key: kps[idx].secret_key,
        validators: validators.clone(),
    };

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    let dir_d = tempfile::tempdir().unwrap();

    let eng_a = QuasarBftEngine::open(dir_a.path(), make_cfg(0)).unwrap();
    let eng_b = QuasarBftEngine::open(dir_b.path(), make_cfg(1)).unwrap();
    let eng_c = QuasarBftEngine::open(dir_c.path(), make_cfg(2)).unwrap();
    let eng_d = QuasarBftEngine::open(dir_d.path(), make_cfg(3)).unwrap();

    // (1) Collector A obtains votes from A/B/C for X in round 1 (height=1, round=1)
    //     and assembles a valid 3/4 QuorumCert(X).
    let rec_x = sample_record(1, 1, "/cross-round/key", b"value-X");
    let pos_x = eng_a.build_next_position(1, 1, 1, &[rec_x]);
    let vote_a_x = eng_a.reserve_and_sign(&pos_x, true).unwrap();
    let vote_b_x = eng_b.reserve_and_sign(&pos_x, true).unwrap();
    let vote_c_x = eng_c.reserve_and_sign(&pos_x, true).unwrap();

    let mut tally_x = eng_a.new_tally(pos_x.clone()).unwrap();
    eng_a.record_vote(&mut tally_x, &vote_a_x).unwrap();
    eng_a.record_vote(&mut tally_x, &vote_b_x).unwrap();
    eng_a.record_vote(&mut tally_x, &vote_c_x).unwrap();
    let cert_x = eng_a.finalize_tally(&tally_x).unwrap();
    eng_a.verify_cert(&cert_x).unwrap();

    // (2) Certificate for X is withheld from B (never committed locally), and B restarts.
    assert_eq!(eng_b.committed_tip().0, 0);
    assert!(eng_b.get_cert(1).is_none());
    eng_b.close();
    drop(eng_b);

    let eng_b_restarted = QuasarBftEngine::open(dir_b.path(), make_cfg(1)).unwrap();
    assert_eq!(eng_b_restarted.committed_tip().0, 0);
    assert!(eng_b_restarted.get_cert(1).is_none());
    assert_eq!(
        eng_b_restarted
            .height_lock(1)
            .expect("per-height lock must survive restart")
            .payload_root,
        pos_x.payload_root
    );

    // (3) Collector A proposes conflicting Y != X in round 2 (height=1, round=2) to A/B/D.
    let rec_y = sample_record(1, 2, "/cross-round/key", b"value-Y-fork");
    let pos_y = eng_a.build_next_position(1, 2, 2, &[rec_y]);
    assert_ne!(pos_y.payload_root, pos_x.payload_root);
    assert_ne!(pos_y.signed_identity(), pos_x.signed_identity());

    // D never voted at height 1 in round 1, so D signs Y.
    let vote_d_y = eng_d.reserve_and_sign(&pos_y, true).unwrap();
    // Honest A and restarted B MUST both reject Y at round 2 (and any higher round).
    let err_a = eng_a.reserve_and_sign(&pos_y, true).unwrap_err();
    assert!(matches!(
        err_a,
        BftError::Equivocation {
            height: 1,
            round: 2
        }
    ));
    let err_b = eng_b_restarted.reserve_and_sign(&pos_y, true).unwrap_err();
    assert!(matches!(
        err_b,
        BftError::Equivocation {
            height: 1,
            round: 2
        }
    ));
    let pos_y_r3 = eng_a.build_next_position(1, 3, 2, &[sample_record(1, 2, "/cross-round/key", b"value-Y-fork")]);
    assert!(matches!(
        eng_b_restarted.reserve_and_sign(&pos_y_r3, true),
        Err(BftError::Equivocation {
            height: 1,
            round: 3
        })
    ));
    // Clone recovery for the locked statement at (1, 1) still succeeds.
    assert_eq!(
        eng_b_restarted
            .reserve_and_sign(&pos_x, true)
            .unwrap()
            .position
            .signed_identity(),
        pos_x.signed_identity()
    );

    // (4) Prove no conflicting 3/4 QuorumCert(Y) can form even if Collector A itself is Byzantine
    //     and signs Y directly with A's key: A + D = 2/4 < 3/4 quorum!
    let mut tally_y = eng_a.new_tally(pos_y.clone()).unwrap();
    let sk_a = blst::min_pk::SecretKey::from_bytes(&kps[0].secret_key).unwrap();
    let byz_vote_a_y = SignedVote {
        position: pos_y.clone(),
        accept: true,
        node: kps[0].node_id,
        signature: sk_a
            .sign(tally_y.message(), lux_consensus::cert::DST, &[])
            .compress()
            .to_vec(),
    };
    eng_a.record_vote(&mut tally_y, &byz_vote_a_y).unwrap();
    eng_a.record_vote(&mut tally_y, &vote_d_y).unwrap();
    assert!(
        eng_a.finalize_tally(&tally_y).is_err(),
        "conflicting 3/4 QuorumCert(Y) must NOT form when B refuses cross-round equivocation"
    );
}

#[tokio::test]
async fn four_voter_bft_cluster_quorum_loss_uncertified_append_and_crash_recovery() {
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let addrs: Vec<String> = (0..4).map(|_| free_addr()).collect();
    let names = ["n0", "n1", "n2", "n3"];
    let cfgs = make_bft_cluster_configs(&names, &[1, 1, 1, 1], &dirs, &addrs);

    let mut nodes = Vec::new();
    for cfg in cfgs.clone() {
        nodes.push(Arc::new(QuasarBackend::open(cfg).await.unwrap()));
    }
    let (r0, r1, r2, r3) = tokio::join!(
        nodes[0].start(),
        nodes[1].start(),
        nodes[2].start(),
        nodes[3].start()
    );
    r0.unwrap();
    r1.unwrap();
    r2.unwrap();
    r3.unwrap();

    // BFT mode must enforce 2/3 count (3-of-4) and sync_writes=true.
    assert_eq!(nodes[0].bft().unwrap().quorum_count(), 3);

    // 1. Write through follower n3 -> forwarded to n0 -> certified by >= 3-of-4 BLS QuorumCert.
    let rev1 = nodes[3]
        .create("/bft/k1", b"certified-v1".to_vec(), 0)
        .await
        .expect("4-voter BFT write must succeed");
    assert!(rev1 > 0);
    let cert1 = nodes[0]
        .bft()
        .unwrap()
        .get_cert(nodes[0].bft().unwrap().committed_tip().0)
        .expect("QuorumCert persisted on writer");
    nodes[0].bft().unwrap().verify_cert(&cert1).unwrap();
    assert!(cert1.voter_count() >= 3);

    // 2. Uncertified AppendReq / Snapshot RPC directly against a BFT peer MUST fail closed.
    {
        // A member with a valid certificate, speaking for itself.
        let mut s = fixture::dial(&addrs[1], "n1", "n0").await;
        let frame = crate::ha::zap::ZapFrame {
            msg_type: MSG_APPEND_REQ,
            flags: 0,
            req_id: 99,
            payload: encode_append_req(&AppendReq {
                writer_id: "n0".into(),
                term: 999,
                prev_rev: rev1,
                prev_term: 1,
                records: vec![sample_record(rev1 + 1, 999, "/bft/uncertified", b"evil")],
            }),
        };
        crate::ha::zap::write_frame_async(&mut s, &frame)
            .await
            .unwrap();
        let mut br = tokio::io::BufReader::new(s);
        let resp_f = crate::ha::zap::read_frame_async(&mut br)
            .await
            .unwrap()
            .unwrap()
            .0;
        let resp = crate::ha::zap::decode_append_resp(&resp_f.payload).unwrap();
        assert!(!resp.ok, "uncertified AppendReq must be rejected in BFT mode");
        assert!(resp.err_msg.contains("uncertified append forbidden"));

        let snap_frame = crate::ha::zap::ZapFrame {
            msg_type: MSG_SNAPSHOT,
            flags: 0,
            req_id: 100,
            payload: encode_snapshot_payload(&SnapshotData::default()),
        };
        crate::ha::zap::write_frame_async(br.get_mut(), &snap_frame)
            .await
            .unwrap();
        let snap_resp_f = crate::ha::zap::read_frame_async(&mut br)
            .await
            .unwrap()
            .unwrap()
            .0;
        let snap_resp = crate::ha::zap::decode_append_resp(&snap_resp_f.payload).unwrap();
        assert!(!snap_resp.ok, "uncertified Snapshot must be rejected in BFT mode");
    }

    // 3. Stop 1 voter (n3): 3-of-4 remain (== two_thirds_count(4) = 3), so BFT writes still succeed.
    nodes[3].stop().await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    let rev2 = nodes[1]
        .create("/bft/k2", b"three-of-four-ok".to_vec(), 0)
        .await
        .expect("3-of-4 BFT quorum must remain live");
    assert!(rev2 > rev1);

    // 4. Stop a 2nd voter (n2): only 2-of-4 remain (< 3) -> MUST fail closed!
    nodes[2].stop().await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    let fail_res = nodes[0]
        .create("/bft/k3-must-fail", b"no-quorum".to_vec(), 0)
        .await;
    assert_eq!(fail_res, Err(BackendError::NoLeader));
    assert!(
        nodes[0].store().get("/bft/k3-must-fail", 0, false).unwrap().1.is_none(),
        "failed BFT write must leave zero local state"
    );

    // 5. Restart n2 and n3; verify n3 catches up to k2 via BFT-verified QuorumCert bundles.
    let n2_restarted = Arc::new(QuasarBackend::open(cfgs[2].clone()).await.unwrap());
    let n3_restarted = Arc::new(QuasarBackend::open(cfgs[3].clone()).await.unwrap());
    let (r2, r3) = tokio::join!(n2_restarted.start(), n3_restarted.start());
    r2.unwrap();
    r3.unwrap();

    let mut caught_up = false;
    for _ in 0..40 {
        if let Ok((_, Some(kv))) = n3_restarted.get("/bft/k2", 0, false).await {
            if kv.value == b"three-of-four-ok" {
                caught_up = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(caught_up, "restarted 4th voter must catch up via BFT certs");
    assert!(
        n3_restarted.bft().unwrap().committed_tip().0 >= 2,
        "restarted 4th voter must hold verified QuorumCerts"
    );

    nodes[0].stop().await;
    nodes[1].stop().await;
    n2_restarted.stop().await;
    n3_restarted.stop().await;
}

#[tokio::test]
async fn asymmetric_partition_fences_stale_writer_and_prevents_split_brain() {
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let addrs: Vec<String> = (0..4).map(|_| free_addr()).collect();
    let names = ["n0", "n1", "n2", "n3"];
    let cfgs = make_bft_cluster_configs(&names, &[1, 1, 1, 1], &dirs, &addrs);

    let mut nodes = Vec::new();
    for cfg in cfgs.clone() {
        nodes.push(Arc::new(QuasarBackend::open(cfg).await.unwrap()));
    }
    let (r0, r1, r2, r3) = tokio::join!(
        nodes[0].start(),
        nodes[1].start(),
        nodes[2].start(),
        nodes[3].start()
    );
    r0.unwrap();
    r1.unwrap();
    r2.unwrap();
    r3.unwrap();

    // Wait for n0 to establish writer role at initial term.
    for _ in 0..30 {
        if nodes[0].status().writer_id == "n0" && nodes[1].status().writer_id == "n0" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let r_init = nodes[0]
        .create("/fence/pre", b"term1".to_vec(), 0)
        .await
        .unwrap();
    assert!(r_init > 0);
    let term_before = nodes[0].status().term;

    // Partition n0 away (simulating n0 stalled/isolated while {n1, n2, n3} form 3-of-4 BFT quorum).
    nodes[0].stop().await;
    tokio::time::sleep(Duration::from_millis(700)).await;

    let mut new_writer_ready = false;
    for _ in 0..30 {
        let st = nodes[1].status();
        if st.writer_id == "n1" && st.has_quorum {
            new_writer_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    assert!(new_writer_ready, "n1 must become writer with [n1,n2,n3] 3-of-4 BFT quorum");

    let r_post = nodes[2]
        .create("/fence/post", b"term2".to_vec(), 0)
        .await
        .expect("3-of-4 quorum writes at higher term");
    assert!(r_post > r_init);
    let term_after = nodes[1].status().term;
    assert!(term_after > term_before);

    // Simulate asymmetric stale writer n0 trying to solicit a BFT vote from n1 at stale `term_before`.
    let stale_rec = sample_record(r_init + 1, term_before, "/fence/stale", b"split-brain");
    let stale_pos = nodes[1]
        .bft()
        .unwrap()
        .build_next_position(
            nodes[1].bft().unwrap().committed_tip().0 + 1,
            term_before as u32,
            term_before,
            &[stale_rec.clone()],
        );
    let stale_vote_req = crate::ha::zap::ZapFrame {
        msg_type: crate::ha::zap::MSG_BFT_VOTE_REQ,
        flags: 0,
        req_id: 777,
        payload: crate::ha::zap::encode_bft_vote_req(&crate::ha::zap::BftVoteReq {
            writer_id: "n0".into(),
            term: term_before,
            epoch_height: 1,
            prev_rev: r_init,
            prev_term: term_before,
            position_bytes: crate::ha::zap::encode_position_bytes(&stale_pos),
            records: vec![stale_rec],
        }),
    };
    let mut s = fixture::dial(&addrs[1], "n1", "n0").await;
    crate::ha::zap::write_frame_async(&mut s, &stale_vote_req)
        .await
        .unwrap();
    let mut br = tokio::io::BufReader::new(s);
    let resp_f = crate::ha::zap::read_frame_async(&mut br)
        .await
        .unwrap()
        .unwrap()
        .0;
    let resp = crate::ha::zap::decode_bft_vote_resp(&resp_f.payload).unwrap();
    assert!(!resp.ok);
    assert!(resp.stale_term, "n1 must fence stale writer term");
    assert!(resp.term >= term_after);

    // Restart n1 to prove its fenced term is durable across restart (cannot regress).
    nodes[1].stop().await;
    let n1_reopened = Arc::new(QuasarBackend::open(cfgs[1].clone()).await.unwrap());
    assert!(
        n1_reopened.bft().unwrap().persisted_term() >= term_after,
        "fenced term must survive restart"
    );
    n1_reopened.start().await.unwrap();

    // Heal n0 and verify it catches up without split-brain.
    let n0_healed = Arc::new(QuasarBackend::open(cfgs[0].clone()).await.unwrap());
    n0_healed.start().await.unwrap();
    let mut healed = false;
    for _ in 0..40 {
        if let Ok((_, Some(kv))) = n0_healed.get("/fence/post", 0, false).await {
            if kv.value == b"term2" {
                healed = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(healed, "healed n0 must catch up to /fence/post");
    assert!(n0_healed.get("/fence/stale", 0, false).await.unwrap().1.is_none());

    n0_healed.stop().await;
    n1_reopened.stop().await;
    nodes[2].stop().await;
    nodes[3].stop().await;
}

#[tokio::test]
async fn lp0400_keeper_adapter_over_four_voter_quasar_bft() {
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let addrs: Vec<String> = (0..4).map(|_| free_addr()).collect();
    let names = ["k0", "k1", "k2", "k3"];
    let cfgs = make_bft_cluster_configs(&names, &[1, 1, 1, 1], &dirs, &addrs);

    let mut nodes = Vec::new();
    for cfg in cfgs {
        nodes.push(Arc::new(QuasarBackend::open(cfg).await.unwrap()));
    }
    let (r0, r1, r2, r3) = tokio::join!(
        nodes[0].start(),
        nodes[1].start(),
        nodes[2].start(),
        nodes[3].start()
    );
    r0.unwrap();
    r1.unwrap();
    r2.unwrap();
    r3.unwrap();

    // Attach KeeperAdapter to follower k2 and another to writer k0 (zero NuRaft underneath).
    let keeper_writer = KeeperAdapter::start(Arc::clone(&nodes[0]) as Arc<dyn StorageBackend>)
        .await
        .unwrap();
    let keeper_follower = KeeperAdapter::start(Arc::clone(&nodes[2]) as Arc<dyn StorageBackend>)
        .await
        .unwrap();

    // 1. Watches + Create + Get + Set (CAS) + Sequential + Children.
    let (_, _, exists_rx) = keeper_writer.exists("/clickhouse", true).await.unwrap();
    let (p, stat_p, z1) = keeper_writer
        .create("/clickhouse", b"root".to_vec(), CreateMode::Persistent, None)
        .await
        .unwrap();
    assert_eq!(p, "/clickhouse");
    assert_eq!(stat_p.version, 0);
    let ev_created = tokio::time::timeout(Duration::from_secs(2), exists_rx.unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev_created.event_type, WatchEventType::NodeCreated);
    assert_eq!(ev_created.path, "/clickhouse");

    // Read barrier on follower observes z1 deterministically.
    let follower_zxid = keeper_follower.read_barrier(Some(z1)).await.unwrap();
    assert!(follower_zxid >= z1);
    let (data_f, stat_f, _, data_rx) = keeper_follower.get("/clickhouse", true).await.unwrap();
    assert_eq!(data_f, b"root");
    assert_eq!(stat_f.version, 0);

    // BadVersion CAS fails cleanly; matching version succeeds and fires NodeDataChanged watch.
    let bad_ver = keeper_writer
        .set("/clickhouse", b"bad".to_vec(), 99)
        .await
        .unwrap_err();
    assert!(matches!(bad_ver, KeeperError::BadVersion { .. }));
    let (stat_set, z2) = keeper_writer
        .set("/clickhouse", b"updated".to_vec(), 0)
        .await
        .unwrap();
    assert_eq!(stat_set.version, 1);
    assert!(z2 > z1);
    let ev_changed = tokio::time::timeout(Duration::from_secs(2), data_rx.unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev_changed.event_type, WatchEventType::NodeDataChanged);

    // Sequential znode creation.
    let (seq1, _, _) = keeper_writer
        .create(
            "/clickhouse/part-",
            b"p1".to_vec(),
            CreateMode::PersistentSequential,
            None,
        )
        .await
        .unwrap();
    let (seq2, _, _) = keeper_writer
        .create(
            "/clickhouse/part-",
            b"p2".to_vec(),
            CreateMode::PersistentSequential,
            None,
        )
        .await
        .unwrap();
    assert_eq!(seq1, "/clickhouse/part-0000000000");
    assert_eq!(seq2, "/clickhouse/part-0000000001");

    // 2. Atomic Multi-Op Transaction: failing CheckVersion aborts entire batch; succeeding multi commits atomically.
    let abort_err = keeper_writer
        .multi(
            vec![
                KeeperOp::Create {
                    path: "/clickhouse/never-created".into(),
                    data: b"nope".to_vec(),
                    mode: CreateMode::Persistent,
                    acls: vec![Acl::world_anyone_all()],
                },
                KeeperOp::CheckVersion {
                    path: "/clickhouse".into(),
                    version: 999,
                },
            ],
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(abort_err, KeeperError::BadVersion { .. }));
    assert!(keeper_writer
        .exists("/clickhouse/never-created", false)
        .await
        .unwrap()
        .0
        .is_none());

    // Succeeding multi with ManifestPartCommitment CRHF digest.
    let part_payload = b"MergeTree-columnar-bytes-1234";
    let manifest = ManifestPartCommitment::new(
        "all_1_1_0",
        "s3://schain/parts/all_1_1_0.bin",
        part_payload,
        42,
    );
    assert!(manifest.verify_object_bytes(part_payload));
    assert!(!manifest.verify_object_bytes(b"tampered-bytes"));
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();

    let (multi_res, z_multi) = keeper_follower
        .multi(
            vec![
                KeeperOp::CheckVersion {
                    path: "/clickhouse".into(),
                    version: 1,
                },
                KeeperOp::Create {
                    path: "/clickhouse/manifest".into(),
                    data: manifest_bytes.clone(),
                    mode: CreateMode::Persistent,
                    acls: vec![Acl::world_anyone_all()],
                },
                KeeperOp::Set {
                    path: "/clickhouse".into(),
                    data: b"committed-v2".to_vec(),
                    version: 1,
                },
                KeeperOp::Delete {
                    path: seq1.clone(),
                    version: 0,
                },
            ],
            None,
        )
        .await
        .unwrap();
    assert_eq!(multi_res.len(), 4);
    assert!(matches!(multi_res[0], KeeperOpResult::Check));
    assert!(matches!(multi_res[3], KeeperOpResult::Delete));
    assert!(keeper_writer.read_barrier(Some(z_multi)).await.unwrap() >= z_multi);
    let (children, _, _, children_rx) = keeper_writer
        .get_children("/clickhouse", true)
        .await
        .unwrap();
    assert_eq!(children, vec!["manifest", "part-0000000001"]);

    // 3. Sessions, Ephemeral Nodes, Close & Expiry Cleanup + Watches.
    let sess = keeper_writer
        .create_session(Duration::from_secs(1))
        .await
        .unwrap();
    let (eph_path, _, _) = keeper_writer
        .create(
            "/clickhouse/active-replica",
            b"replica-1".to_vec(),
            CreateMode::Ephemeral,
            Some(sess.session_id),
        )
        .await
        .unwrap();
    assert_eq!(eph_path, "/clickhouse/active-replica");
    let ev_children = tokio::time::timeout(Duration::from_secs(2), children_rx.unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev_children.event_type, WatchEventType::NodeChildrenChanged);

    // Ephemeral node cannot have children.
    let eph_child_err = keeper_writer
        .create(
            "/clickhouse/active-replica/sub",
            b"bad".to_vec(),
            CreateMode::Persistent,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        eph_child_err,
        KeeperError::NoChildrenForEphemerals(_)
    ));

    // Watch ephemeral deletion and wait for 1s session TTL expiration + reap.
    let (_, _, _, eph_del_rx) = keeper_writer.get(&eph_path, true).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let reaped = keeper_writer.reap_expired_sessions().await.unwrap();
    assert!(reaped.contains(&sess.session_id));
    let ev_deleted = tokio::time::timeout(Duration::from_secs(2), eph_del_rx.unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev_deleted.event_type, WatchEventType::NodeDeleted);
    assert!(keeper_follower
        .exists(&eph_path, false)
        .await
        .unwrap()
        .0
        .is_none());

    // Explicit close_session also atomically removes ephemeral znodes.
    let sess2 = keeper_writer
        .create_session(Duration::from_secs(30))
        .await
        .unwrap();
    keeper_writer
        .create(
            "/clickhouse/eph2",
            b"r2".to_vec(),
            CreateMode::Ephemeral,
            Some(sess2.session_id),
        )
        .await
        .unwrap();
    keeper_writer.close_session(sess2.session_id).await.unwrap();
    assert!(keeper_writer
        .exists("/clickhouse/eph2", false)
        .await
        .unwrap()
        .0
        .is_none());

    // Verify every mutation was certified by real 4-voter Quasar QuorumCerts.
    assert!(nodes[0].bft().unwrap().committed_tip().0 >= 6);
    assert!(keeper_writer.last_committed_index() >= z_multi);

    // Verify Keeper delete (NotEmpty, BadVersion, valid delete) and session heartbeat.
    assert!(matches!(
        keeper_writer.delete("/clickhouse", -1).await.unwrap_err(),
        KeeperError::NotEmpty(_)
    ));
    let sess3 = keeper_writer
        .create_session(Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(sess3.ttl, Duration::from_secs(2));
    assert!(sess3.created_zxid > 0);
    keeper_writer
        .heartbeat_session(sess3.session_id, Duration::from_secs(10))
        .await
        .unwrap();
    keeper_writer
        .create(
            "/clickhouse/temp-del",
            b"tmp".to_vec(),
            CreateMode::Persistent,
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        keeper_writer.delete("/clickhouse/temp-del", 9).await.unwrap_err(),
        KeeperError::BadVersion { .. }
    ));
    keeper_writer.delete("/clickhouse/temp-del", 0).await.unwrap();
    assert!(keeper_writer
        .exists("/clickhouse/temp-del", false)
        .await
        .unwrap()
        .0
        .is_none());
    keeper_writer.close_session(sess3.session_id).await.unwrap();

    keeper_writer.stop();
    keeper_follower.stop();
    for n in nodes {
        n.stop().await;
    }
}

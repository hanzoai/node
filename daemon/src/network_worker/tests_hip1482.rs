// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! HIP-1482 production blocker conformance tests:
//! 1. Unified FIPS 204 ML-DSA-65 PoAI compute receipt byte-for-byte parity with
//!    Cloud `apps/o11y/poai_ingest.go` (`hanzo.ai/o11y/pkg/poaireceipt`).
//! 2. Verified on-chain finality state machine (Submitted != Finalized, reverted/
//!    unfinalized rejection, reactive head advance, durable reload idempotency).
//! 3. Cryptographic fault-evidence guard (zero slashing on partition/timeout alone).

use super::*;
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const GO_VECTOR_MODEL_HASH: &str =
    "a3f5c8d9e1b204765890abcdef1234567890abcdef1234567890abcdef123456";
const GO_VECTOR_NODE_ID: &str = "node-e933697f7a3d671b";
const GO_VECTOR_PUB_PREFIX_B64: &str = "sOrXgK8nt/l0UyzYW/P4YBC1cYJsn6uo";

fn sign_settlement_rec(auth_kp: &NodeKeypair, mut rec: SettlementRecord) -> SettlementRecord {
    let canonical = rec.canonical_preimage();
    rec.payload_sha256 = hex_lower(&Sha256::digest(canonical.as_bytes()));
    rec.signature_b64 = auth_kp.sign_b64(canonical.as_bytes());
    rec
}

fn read_http_req(stream: &mut std::net::TcpStream) -> Option<(String, String, String)> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;
    while let Ok(n) = stream.read(&mut tmp) {
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                for line in String::from_utf8_lossy(&buf[..pos]).lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(end) = header_end {
            if buf.len() >= end + content_length {
                break;
            }
        }
    }
    let end = header_end?;
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let body =
        String::from_utf8_lossy(&buf[end..(end + content_length).min(buf.len())]).into_owned();
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    Some((parts.next()?.to_string(), parts.next()?.to_string(), body))
}

#[test]
fn poai_v1_mldsa65_receipt_matches_go_cloud_poai_ingest_byte_for_byte() {
    let seed: [u8; 32] = std::array::from_fn(|i| (i + 1) as u8);
    let kp = NodeKeypair::from_seed(&seed).unwrap();
    let (other_kp, _) = NodeKeypair::generate().unwrap();

    let mut rcpt = PoAIComputeReceipt {
        version: 0,
        sig_alg: String::new(),
        receipt_id: String::new(),
        node_id: String::new(),
        public_key_b64: String::new(),
        network: "mainnet".into(),
        workload_id: "wk-hip1482-parity-001".into(),
        model: "zen-7b".into(),
        model_hash: GO_VECTOR_MODEL_HASH.into(),
        input_tokens: 512,
        output_tokens: 256,
        compute_ms: 840,
        epoch: 7,
        issued_at_unix: 1_766_400_000,
        nonce: "nonce-parity-001".into(),
        payload_sha256: String::new(),
        signature_b64: String::new(),
    };
    rcpt.sign(&kp).unwrap();

    // Byte-for-byte match against Go `hanzo.ai/o11y/pkg/poaireceipt.Sign` (canonical v1)!
    assert_eq!(rcpt.version, POAI_RECEIPT_VERSION);
    assert_eq!(rcpt.version, 1);
    assert_eq!(rcpt.sig_alg, POAI_SIG_ALG_MLDSA65);
    assert_eq!(rcpt.node_id, GO_VECTOR_NODE_ID);
    let expected_preimage = format!(
        "hanzo-receipt-v1\nml-dsa-65\n{GO_VECTOR_NODE_ID}\nmainnet\nwk-hip1482-parity-001\nzen-7b\n{GO_VECTOR_MODEL_HASH}\n512\n256\n840\n7\n1766400000\nnonce-parity-001"
    );
    assert_eq!(rcpt.canonical_preimage(), expected_preimage);
    let expected_sha = hex_lower(&Sha256::digest(expected_preimage.as_bytes()));
    assert_eq!(rcpt.payload_sha256, expected_sha);
    assert_eq!(rcpt.receipt_id, format!("rcpt-{}", &expected_sha[..16]));
    assert_eq!(
        rcpt.signing_message(),
        format!("hanzo-receipt-v1:{expected_sha}").into_bytes()
    );
    assert!(rcpt.public_key_b64.starts_with(GO_VECTOR_PUB_PREFIX_B64));
    assert_eq!(
        B64_STD.decode(&rcpt.public_key_b64).unwrap().len(),
        MLDSA65_PUBKEY_BYTES
    );
    assert_eq!(
        B64_STD.decode(&rcpt.signature_b64).unwrap().len(),
        MLDSA65_SIG_BYTES
    );

    let mut allowed_nodes = BTreeMap::new();
    allowed_nodes.insert(rcpt.node_id.clone(), rcpt.public_key_b64.clone());
    let mut approved_models = BTreeMap::new();
    approved_models.insert("zen-7b".into(), GO_VECTOR_MODEL_HASH.into());

    rcpt.verify(
        Some("mainnet"),
        1_766_400_010,
        3600,
        Some(&allowed_nodes),
        Some(&approved_models),
    )
    .unwrap();

    // Non-canonical version (e.g. version = 2) rejected fail-closed.
    let mut wrong_ver = rcpt.clone();
    wrong_ver.version = 2;
    assert!(wrong_ver
        .verify(Some("mainnet"), 1_766_400_010, 3600, None, None)
        .is_err());

    // Tampered payload rejected.
    let mut tampered = rcpt.clone();
    tampered.output_tokens += 1;
    assert!(tampered
        .verify(Some("mainnet"), 1_766_400_010, 3600, None, None)
        .is_err());

    // Corrupted ML-DSA-65 signature rejected.
    let mut bad_sig = rcpt.clone();
    let mut sig_bytes = B64_STD.decode(&bad_sig.signature_b64).unwrap();
    sig_bytes[0] ^= 0xff;
    bad_sig.signature_b64 = B64_STD.encode(sig_bytes);
    assert!(bad_sig
        .verify(Some("mainnet"), 1_766_400_010, 3600, None, None)
        .is_err());

    // Wrong key (unauthorized node) rejected.
    let mut wrong_key = rcpt.clone();
    wrong_key.sign(&other_kp).unwrap();
    assert!(wrong_key
        .verify(
            Some("mainnet"),
            1_766_400_010,
            3600,
            Some(&allowed_nodes),
            Some(&approved_models),
        )
        .is_err());

    // Legacy unsigned receipt rejected.
    let mut unsigned = rcpt.clone();
    unsigned.signature_b64.clear();
    assert!(unsigned
        .verify(Some("mainnet"), 1_766_400_010, 3600, None, None)
        .is_err());

    // Legacy Ed25519 sig_alg / 32-byte key / 64-byte sig rejected.
    let mut legacy_ed = rcpt.clone();
    legacy_ed.sig_alg = "ed25519".into();
    legacy_ed.public_key_b64 = B64_STD.encode([0x55u8; 32]);
    legacy_ed.signature_b64 = B64_STD.encode([0x77u8; 64]);
    assert!(legacy_ed
        .verify(Some("mainnet"), 1_766_400_010, 3600, None, None)
        .is_err());

    // Ingest frame matches `{"table":"event.compute_receipt","row":{...}}`.
    let frame = rcpt.into_ingest_frame(
        1_766_400_010,
        "0x1111111111111111111111111111111111111111111111111111111111111111".into(),
        "0x2222222222222222222222222222222222222222222222222222222222222222".into(),
        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        1,
        4200,
    );
    assert_eq!(frame.table, "event.compute_receipt");
    assert!(frame.row.verified);
}

#[test]
fn settlement_finality_requires_verified_on_chain_receipt_and_finalized_head() {
    let (auth_kp, _) = NodeKeypair::generate().unwrap();
    let (_, relayer_seed) = NodeKeypair::generate().unwrap();

    let rec_a = sign_settlement_rec(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-fin-a".into(),
            kind: SettlementKind::SiCredit,
            device_id: "node-1111222233334444".into(),
            owner_address: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            epoch_date: "2026-12-26".into(),
            receipt_id: "rcpt-aaaa1111bbbb2222".into(),
            si_credit_units: 100_000,
            stake_amount_units: 0,
            slash_bps: 0,
            slash_reason: None,
            fault_evidence: None,
            nonce: "n-fin-a".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    let rec_b = sign_settlement_rec(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-fin-b".into(),
            kind: SettlementKind::SiCredit,
            device_id: "node-1111222233334444".into(),
            owner_address: "0xcccccccccccccccccccccccccccccccccccccccc".into(),
            epoch_date: "2026-12-26".into(),
            receipt_id: "rcpt-cccc3333dddd4444".into(),
            si_credit_units: 200_000,
            stake_amount_units: 0,
            slash_bps: 0,
            slash_reason: None,
            fault_evidence: None,
            nonce: "n-fin-b".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    // Duplicate outbox replay with different settlement_id but same receipt commitment/key!
    let rec_a_replay = sign_settlement_rec(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-fin-a-replayed".into(),
            nonce: "n-fin-a-replayed".into(),
            ..rec_a.clone()
        },
    );
    assert_eq!(rec_a.idempotency_key(), rec_a_replay.idempotency_key());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let rpc_calls = Arc::new(AtomicU64::new(0));
    let ack_calls = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let list_payload = json!({ "settlements": [rec_a.clone(), rec_b.clone(), rec_a_replay] });

    let rpc_c = Arc::clone(&rpc_calls);
    let ack_c = Arc::clone(&ack_calls);
    let stop_c = Arc::clone(&stop);
    let srv = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            let Some((method, path, body)) = read_http_req(&mut stream) else {
                continue;
            };
            let resp = match (method.as_str(), path.as_str()) {
                ("GET", "/v1/network/settlements") => list_payload.to_string(),
                ("POST", "/rpc") => {
                    let n = rpc_c.fetch_add(1, Ordering::SeqCst) + 1;
                    json!({ "jsonrpc": "2.0", "id": 1, "result": format!("0x{:064x}", n) })
                        .to_string()
                }
                ("POST", "/v1/admin/network/settlements/ack") => {
                    ack_c.fetch_add(1, Ordering::SeqCst);
                    let v: Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(v["status"], "finalized");
                    json!({ "ok": true }).to_string()
                }
                _ => json!({ "error": "unexpected" }).to_string(),
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp.len(),
                resp
            );
            let _ = stream.write_all(reply.as_bytes());
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("settlements.json");
    let cfg = SettlementConfig {
        enabled: true,
        cloud_api: addr.clone(),
        chain_rpc_url: Some(format!("{addr}/rpc")),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some("0x2222222222222222222222222222222222222222".into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_b64()),
        admin_token: Some("tok".into()),
        state_path: Some(state_path.clone()),
    };
    let client = SettlementClient::new(cfg.clone());
    let observed = Arc::new(Mutex::new(Vec::<FinalityTransition>::new()));
    let obs_c = Arc::clone(&observed);
    client.set_finality_listener(Arc::new(move |tr| {
        obs_c.lock().unwrap().push(tr.clone());
    }));

    // (a) Returned tx hash stays Submitted (NOT Confirmed/Finalized); duplicate key skipped.
    let rep = client.poll_and_settle_once().unwrap();
    assert_eq!(rep.submitted, 2);
    assert_eq!(rep.skipped_duplicate, 1);
    assert_eq!(rpc_calls.load(Ordering::SeqCst), 2);
    assert_eq!(ack_calls.load(Ordering::SeqCst), 0);

    let tx_a = client.submitted_tx_hash("stl-fin-a").unwrap();
    let tx_b = client.submitted_tx_hash("stl-fin-b").unwrap();
    assert!(client.finalized_tx_hash("stl-fin-a").is_none());
    assert!(client.confirmed_tx_hash("stl-fin-a").is_none());
    assert!(matches!(
        client.settlement_state("stl-fin-a"),
        Some(SettlementState::Submitted { .. })
    ));

    // (b1) Reverted tx (status == 0) MUST NOT be marked Finalized.
    let rev = client
        .on_chain_receipt(
            OnChainTxReceipt {
                tx_hash: tx_b.clone(),
                chain_id: HANZO_L1_MAINNET_CHAIN_ID,
                status: 0,
                block_number: Some(50),
            },
            60,
        )
        .unwrap();
    assert!(matches!(
        rev,
        FinalityTransition::Reverted {
            block_number: 50,
            ..
        }
    ));
    assert!(client.finalized_tx_hash("stl-fin-b").is_none());
    assert!(matches!(
        client.settlement_state("stl-fin-b"),
        Some(SettlementState::Reverted { .. })
    ));
    assert_eq!(ack_calls.load(Ordering::SeqCst), 0);

    // (b2) Wrong chain ID rejected.
    assert!(client
        .on_chain_receipt(
            OnChainTxReceipt {
                tx_hash: tx_a.clone(),
                chain_id: LUX_MAINNET_CHAIN_ID,
                status: 1,
                block_number: Some(50),
            },
            60,
        )
        .is_err());

    // (b3) Receipt with block_number == None stays Submitted.
    let pend_none = client
        .on_chain_receipt(
            OnChainTxReceipt {
                tx_hash: tx_a.clone(),
                chain_id: HANZO_L1_MAINNET_CHAIN_ID,
                status: 1,
                block_number: None,
            },
            60,
        )
        .unwrap();
    assert!(matches!(
        pend_none,
        FinalityTransition::Pending {
            included_block: None,
            ..
        }
    ));
    assert!(client.finalized_tx_hash("stl-fin-a").is_none());

    // (b4) Unfinalized block (block_number=75 > finalized_head=60) stays Submitted.
    let pend_unfin = client
        .on_chain_receipt(
            OnChainTxReceipt {
                tx_hash: tx_a.clone(),
                chain_id: HANZO_L1_MAINNET_CHAIN_ID,
                status: 1,
                block_number: Some(75),
            },
            60,
        )
        .unwrap();
    assert!(matches!(
        pend_unfin,
        FinalityTransition::Pending {
            included_block: Some(75),
            finalized_head: 60,
            ..
        }
    ));
    assert!(client.finalized_tx_hash("stl-fin-a").is_none());
    assert_eq!(ack_calls.load(Ordering::SeqCst), 0);

    // (c) Reactive finalized_head advance (75 <= 75) transitions Submitted -> Finalized!
    let transitions = client
        .on_finalized_head(HANZO_L1_MAINNET_CHAIN_ID, 75)
        .unwrap();
    assert_eq!(transitions.len(), 1);
    assert!(matches!(
        transitions[0],
        FinalityTransition::Finalized {
            block_number: 75,
            finalized_head: 75,
            ..
        }
    ));
    assert_eq!(client.finalized_tx_hash("stl-fin-a"), Some(tx_a.clone()));
    assert_eq!(ack_calls.load(Ordering::SeqCst), 1);

    // Replaying the same receipt is idempotent (AlreadyFinalized, zero extra ACKs).
    let replay = client
        .on_chain_receipt(
            OnChainTxReceipt {
                tx_hash: tx_a.clone(),
                chain_id: HANZO_L1_MAINNET_CHAIN_ID,
                status: 1,
                block_number: Some(75),
            },
            80,
        )
        .unwrap();
    assert!(matches!(
        replay,
        FinalityTransition::AlreadyFinalized {
            block_number: 75,
            ..
        }
    ));
    assert_eq!(ack_calls.load(Ordering::SeqCst), 1);

    // Durable reload from disk preserves Finalized state & prevents double-settlement.
    let reloaded = SettlementClient::new(cfg);
    assert_eq!(reloaded.finalized_tx_hash("stl-fin-a"), Some(tx_a));
    assert!(reloaded.finalized_tx_hash("stl-fin-b").is_none());
    let rep_after_reload = reloaded.poll_and_settle_once().unwrap();
    assert_eq!(rep_after_reload.skipped_duplicate, 2); // rec_a + rec_a_replay both deduped!

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
}

#[test]
fn slashing_requires_cryptographic_fault_evidence_never_partition_or_timeout() {
    let (auth_kp, _) = NodeKeypair::generate().unwrap();
    let (op_kp, _) = NodeKeypair::generate().unwrap();
    let (other_kp, _) = NodeKeypair::generate().unwrap();
    let client = SettlementClient::new(SettlementConfig::default());
    let auth_pub = auth_kp.public_key_bytes();

    // (d1) Partition / timeout without fault_evidence -> MUST be rejected (zero slashing).
    for reason in [
        "network_partition",
        "timeout",
        "rpc_timeout",
        "unreachable",
        "offline",
    ] {
        let rec = sign_settlement_rec(
            &auth_kp,
            SettlementRecord {
                settlement_id: format!("stl-part-{reason}"),
                kind: SettlementKind::ByzantineSlash,
                device_id: op_kp.node_id(),
                owner_address: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                epoch_date: "2026-12-26".into(),
                receipt_id: "rcpt-0000111122223333".into(),
                si_credit_units: 0,
                stake_amount_units: 1_000_000,
                slash_bps: 1000,
                slash_reason: Some(reason.into()),
                fault_evidence: None,
                nonce: format!("n-{reason}"),
                payload_sha256: String::new(),
                signature_b64: String::new(),
            },
        );
        assert!(
            client.validate_settlement_record(&rec, auth_pub).is_err(),
            "slash reason {reason:?} without fault proof MUST be rejected"
        );
    }

    // (d2) Partition/timeout reason is rejected EVEN IF evidence struct is attached.
    let sha_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let sha_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let sig_a = op_kp.sign_b64(format!("{POAI_DOMAIN_RECEIPT_PREFIX}{sha_a}").as_bytes());
    let sig_b = op_kp.sign_b64(format!("{POAI_DOMAIN_RECEIPT_PREFIX}{sha_b}").as_bytes());
    let valid_equiv = FaultEvidence::Equivocation {
        operator_pubkey_b64: op_kp.public_key_b64(),
        nonce: "nonce-slot-9".into(),
        receipt_a_id: "rcpt-aaaaaaaaaaaaaaaa".into(),
        payload_a_sha256: sha_a.into(),
        signature_a_b64: sig_a,
        receipt_b_id: "rcpt-bbbbbbbbbbbbbbbb".into(),
        payload_b_sha256: sha_b.into(),
        signature_b_b64: sig_b,
    };
    let rec_partition_reason = sign_settlement_rec(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-bad-reason".into(),
            kind: SettlementKind::ByzantineSlash,
            device_id: op_kp.node_id(),
            owner_address: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            epoch_date: "2026-12-26".into(),
            receipt_id: "rcpt-aaaaaaaaaaaaaaaa".into(),
            si_credit_units: 0,
            stake_amount_units: 1_000_000,
            slash_bps: 1500,
            slash_reason: Some("network_partition".into()),
            fault_evidence: Some(valid_equiv.clone()),
            nonce: "n-bad-reason".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    assert!(client
        .validate_settlement_record(&rec_partition_reason, auth_pub)
        .is_err());

    // (d3) Forged equivocation (signed by wrong operator key) MUST be rejected.
    let wrong_sig_a =
        other_kp.sign_b64(format!("{POAI_DOMAIN_RECEIPT_PREFIX}{sha_a}").as_bytes());
    let forged_equiv = FaultEvidence::Equivocation {
        operator_pubkey_b64: op_kp.public_key_b64(),
        nonce: "nonce-slot-9".into(),
        receipt_a_id: "rcpt-aaaaaaaaaaaaaaaa".into(),
        payload_a_sha256: sha_a.into(),
        signature_a_b64: wrong_sig_a,
        receipt_b_id: "rcpt-bbbbbbbbbbbbbbbb".into(),
        payload_b_sha256: sha_b.into(),
        signature_b_b64: op_kp
            .sign_b64(format!("{POAI_DOMAIN_RECEIPT_PREFIX}{sha_b}").as_bytes()),
    };
    let rec_forged = sign_settlement_rec(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-forged-equiv".into(),
            kind: SettlementKind::ByzantineSlash,
            device_id: op_kp.node_id(),
            owner_address: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            epoch_date: "2026-12-26".into(),
            receipt_id: "rcpt-aaaaaaaaaaaaaaaa".into(),
            si_credit_units: 0,
            stake_amount_units: 1_000_000,
            slash_bps: 2500,
            slash_reason: Some("equivocation".into()),
            fault_evidence: Some(forged_equiv),
            nonce: "n-forged".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    assert!(client
        .validate_settlement_record(&rec_forged, auth_pub)
        .is_err());

    // (d4) Valid ML-DSA-65 equivocation proof passes cleanly.
    let rec_valid_equiv = sign_settlement_rec(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-valid-equiv".into(),
            kind: SettlementKind::ByzantineSlash,
            device_id: op_kp.node_id(),
            owner_address: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            epoch_date: "2026-12-26".into(),
            receipt_id: "rcpt-aaaaaaaaaaaaaaaa".into(),
            si_credit_units: 0,
            stake_amount_units: 1_000_000,
            slash_bps: 2500,
            slash_reason: Some("equivocation".into()),
            fault_evidence: Some(valid_equiv),
            nonce: "n-valid-equiv".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    client
        .validate_settlement_record(&rec_valid_equiv, auth_pub)
        .unwrap();

    // (d5) Valid InvalidSignedReceipt proof passes; honest valid receipt rejected as non-fault.
    let bad_sig_proof = FaultEvidence::InvalidSignedReceipt {
        operator_pubkey_b64: op_kp.public_key_b64(),
        receipt_id: "rcpt-aaaaaaaaaaaaaaaa".into(),
        claimed_payload_sha256: sha_a.into(),
        computed_payload_sha256: sha_a.into(),
        signature_b64: B64_STD.encode([0x99u8; MLDSA65_SIG_BYTES]),
    };
    let rec_valid_bad_sig = sign_settlement_rec(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-bad-sig".into(),
            kind: SettlementKind::ByzantineSlash,
            device_id: op_kp.node_id(),
            owner_address: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            epoch_date: "2026-12-26".into(),
            receipt_id: "rcpt-aaaaaaaaaaaaaaaa".into(),
            si_credit_units: 0,
            stake_amount_units: 1_000_000,
            slash_bps: 1000,
            slash_reason: Some("forged_receipt_signature".into()),
            fault_evidence: Some(bad_sig_proof),
            nonce: "n-bad-sig".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    client
        .validate_settlement_record(&rec_valid_bad_sig, auth_pub)
        .unwrap();

    // Attempting to slash an honest valid receipt MUST fail!
    let honest_sig = op_kp.sign_b64(format!("{POAI_DOMAIN_RECEIPT_PREFIX}{sha_a}").as_bytes());
    let rec_honest_attempt = sign_settlement_rec(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-honest-attempt".into(),
            kind: SettlementKind::ByzantineSlash,
            device_id: op_kp.node_id(),
            owner_address: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            epoch_date: "2026-12-26".into(),
            receipt_id: "rcpt-aaaaaaaaaaaaaaaa".into(),
            si_credit_units: 0,
            stake_amount_units: 1_000_000,
            slash_bps: 1000,
            slash_reason: Some("forged_receipt_signature".into()),
            fault_evidence: Some(FaultEvidence::InvalidSignedReceipt {
                operator_pubkey_b64: op_kp.public_key_b64(),
                receipt_id: "rcpt-aaaaaaaaaaaaaaaa".into(),
                claimed_payload_sha256: sha_a.into(),
                computed_payload_sha256: sha_a.into(),
                signature_b64: honest_sig,
            }),
            nonce: "n-honest".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    assert!(client
        .validate_settlement_record(&rec_honest_attempt, auth_pub)
        .is_err());
}

#[test]
fn settlement_rpc_finality_verification_on_chain_36963() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("http://{}/rpc", listener.local_addr().unwrap());
    // phase: 0 = receipt null (pending), 1 = mined 0x64 but finalized 0x63 (pending),
    //        2 = finalized 0x65 (finalized), 3 = reverted status 0x0, 4 = wrong chain_id 0x1
    let phase = Arc::new(AtomicU64::new(0));
    let phase_c = Arc::clone(&phase);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);

    let srv = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            let Some((_, _, body)) = read_http_req(&mut stream) else {
                continue;
            };
            let v: Value = serde_json::from_str(&body).unwrap();
            let p = phase_c.load(Ordering::SeqCst);
            let resp = match v["method"].as_str().unwrap_or("") {
                "eth_chainId" => {
                    let cid = if p == 4 {
                        "0x1".to_string()
                    } else {
                        format!("0x{:x}", HANZO_L1_MAINNET_CHAIN_ID)
                    };
                    json!({ "jsonrpc": "2.0", "id": 1, "result": cid }).to_string()
                }
                "eth_getTransactionReceipt" => match p {
                    0 => json!({ "jsonrpc": "2.0", "id": 1, "result": Value::Null }).to_string(),
                    3 => json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "status": "0x0",
                            "blockNumber": "0x2a",
                            "blockHash": "0x2222222222222222222222222222222222222222222222222222222222222222"
                        }
                    })
                    .to_string(),
                    _ => json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "status": "0x1",
                            "blockNumber": "0x64",
                            "blockHash": "0x1111111111111111111111111111111111111111111111111111111111111111"
                        }
                    })
                    .to_string(),
                },
                "eth_getBlockByNumber" => {
                    let fin = if p >= 2 { "0x65" } else { "0x63" };
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": { "number": fin }
                    })
                    .to_string()
                }
                other => panic!("unexpected rpc method {other}"),
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp.len(),
                resp
            );
            let _ = stream.write_all(reply.as_bytes());
        }
    });

    let tx = "0x0000000000000000000000000000000000000000000000000000000000000001";
    // Phase 0: unmined -> Pending
    assert_eq!(
        verify_tx_finality_rpc(&addr, tx, HANZO_L1_MAINNET_CHAIN_ID, 1).unwrap(),
        TxFinalityStatus::Pending {
            block_number: None,
            finalized_block: 0,
            confirmations: 0,
        }
    );
    // Phase 1: mined at 100, finalized at 99 -> Pending
    phase.store(1, Ordering::SeqCst);
    assert_eq!(
        verify_tx_finality_rpc(&addr, tx, HANZO_L1_MAINNET_CHAIN_ID, 1).unwrap(),
        TxFinalityStatus::Pending {
            block_number: Some(100),
            finalized_block: 99,
            confirmations: 0,
        }
    );
    // Phase 2: finalized at 101 >= 100, status 0x1 on chain 36963 -> Finalized
    phase.store(2, Ordering::SeqCst);
    assert_eq!(
        verify_tx_finality_rpc(&addr, tx, HANZO_L1_MAINNET_CHAIN_ID, 1).unwrap(),
        TxFinalityStatus::Finalized {
            block_number: 100,
            block_hash: "0x1111111111111111111111111111111111111111111111111111111111111111".into(),
            finalized_block: 101,
            confirmations: 2,
        }
    );
    // Phase 3: reverted status 0x0 -> Reverted
    phase.store(3, Ordering::SeqCst);
    assert_eq!(
        verify_tx_finality_rpc(&addr, tx, HANZO_L1_MAINNET_CHAIN_ID, 1).unwrap(),
        TxFinalityStatus::Reverted { block_number: 42 }
    );
    // Phase 4: wrong chain_id (0x1 != 36963) -> Error
    phase.store(4, Ordering::SeqCst);
    assert!(verify_tx_finality_rpc(&addr, tx, HANZO_L1_MAINNET_CHAIN_ID, 1).is_err());

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
}

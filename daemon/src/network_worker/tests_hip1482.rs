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
    let env_a = B64_STD.encode(b"LWZP\x01mint-envelope-a");
    let env_b = B64_STD.encode(b"LWZP\x01mint-envelope-b");
    let safe_a = "0xf20a4a55000000000000000000000000000000aa";
    let safe_b = "0xf20a4a55000000000000000000000000000000cc";

    let rec_a = sign_settlement_rec(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-fin-a".into(),
            kind: SettlementKind::SiCredit,
            device_id: "node-1111222233334444".into(),
            owner_address: safe_a.into(),
            epoch_date: "2026-12-26".into(),
            receipt_id: "rcpt-aaaa1111bbbb2222".into(),
            si_credit_units: 100_000,
            stake_amount_units: 0,
            slash_bps: 0,
            slash_reason: None,
            fault_evidence: None,
            poai_envelope_b64: Some(env_a),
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
            owner_address: safe_b.into(),
            epoch_date: "2026-12-26".into(),
            receipt_id: "rcpt-cccc3333dddd4444".into(),
            si_credit_units: 200_000,
            stake_amount_units: 0,
            slash_bps: 0,
            slash_reason: None,
            fault_evidence: None,
            poai_envelope_b64: Some(env_b),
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
                    let v: Value = serde_json::from_str(&body).unwrap();
                    match v["method"].as_str().unwrap_or("") {
                        "eth_chainId" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": format!("0x{:x}", HANZO_L1_MAINNET_CHAIN_ID),
                        })
                        .to_string(),
                        "eth_getCode" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": "0x6080604052",
                        })
                        .to_string(),
                        "eth_getTransactionCount" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": "0x0",
                        })
                        .to_string(),
                        "eth_sendRawTransaction" => {
                            let n = rpc_c.fetch_add(1, Ordering::SeqCst) + 1;
                            json!({ "jsonrpc": "2.0", "id": 1, "result": format!("0x{:064x}", n) })
                                .to_string()
                        }
                        other => panic!("unexpected rpc method {other}"),
                    }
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
        settlement_contract: Some(POAI_PRECOMPILE_ADDRESS.into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_b64()),
        admin_token: Some("tok".into()),
        state_path: Some(state_path.clone()),
        ..Default::default()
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
                poai_envelope_b64: None,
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

    // Helpers producing REAL operator-signed PoAIComputeReceipt envelopes so
    // preimages, nonces, receipt_ids, hashes and ML-DSA-65 signatures are all bound.
    fn op_receipt(op_kp: &NodeKeypair, nonce: &str, tag: &str) -> PoAIComputeReceipt {
        let mut r = PoAIComputeReceipt {
            version: POAI_RECEIPT_VERSION,
            sig_alg: POAI_SIG_ALG_MLDSA65.to_string(),
            receipt_id: String::new(),
            node_id: String::new(),
            public_key_b64: String::new(),
            network: "mainnet".into(),
            workload_id: format!("wk-{tag}"),
            model: "zen-4b".into(),
            model_hash: "ab".repeat(32),
            input_tokens: 10,
            output_tokens: 20,
            compute_ms: 30,
            epoch: 1,
            issued_at_unix: 1_797_500_000,
            nonce: nonce.into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        };
        r.sign(op_kp).unwrap();
        r
    }
    fn slash_rec(
        auth_kp: &NodeKeypair,
        op_kp: &NodeKeypair,
        id: &str,
        receipt_id: &str,
        reason: &str,
        ev: FaultEvidence,
    ) -> SettlementRecord {
        sign_settlement_rec(
            auth_kp,
            SettlementRecord {
                settlement_id: id.into(),
                kind: SettlementKind::ByzantineSlash,
                device_id: op_kp.node_id(),
                owner_address: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                epoch_date: "2026-12-26".into(),
                receipt_id: receipt_id.into(),
                si_credit_units: 0,
                stake_amount_units: 1_000_000,
                slash_bps: 2500,
                slash_reason: Some(reason.into()),
                fault_evidence: Some(ev),
                poai_envelope_b64: None,
                nonce: format!("n-{id}"),
                payload_sha256: String::new(),
                signature_b64: String::new(),
            },
        )
    }

    let r_a = op_receipt(&op_kp, "nonce-slot-9", "A");
    let r_b = op_receipt(&op_kp, "nonce-slot-9", "B");
    let sha_a = r_a.payload_sha256.clone();
    let valid_equiv = FaultEvidence::Equivocation {
        operator_pubkey_b64: op_kp.public_key_b64(),
        nonce: "nonce-slot-9".into(),
        receipt_a_id: r_a.receipt_id.clone(),
        payload_a_sha256: r_a.payload_sha256.clone(),
        signature_a_b64: r_a.signature_b64.clone(),
        receipt_b_id: r_b.receipt_id.clone(),
        payload_b_sha256: r_b.payload_sha256.clone(),
        signature_b_b64: r_b.signature_b64.clone(),
        preimage_a: r_a.canonical_preimage(),
        preimage_b: r_b.canonical_preimage(),
    };

    // (d2) Non-fault network_partition reason still refused even with genuine proof.
    let rec_partition_reason = slash_rec(
        &auth_kp,
        &op_kp,
        "stl-bad-reason",
        &r_a.receipt_id,
        "network_partition",
        valid_equiv.clone(),
    );
    assert!(client
        .validate_settlement_record(&rec_partition_reason, auth_pub)
        .is_err());
    for reason in ["timeout", "offline", "unreachable"] {
        let r = slash_rec(
            &auth_kp,
            &op_kp,
            &format!("stl-nf-{reason}"),
            &r_a.receipt_id,
            reason,
            valid_equiv.clone(),
        );
        assert!(client.validate_settlement_record(&r, auth_pub).is_err());
    }

    // (d3) Forged equivocation (signed by wrong operator key) MUST be rejected.
    let forged_equiv = FaultEvidence::Equivocation {
        signature_a_b64: other_kp
            .sign_b64(format!("{POAI_DOMAIN_RECEIPT_PREFIX}{sha_a}").as_bytes()),
        ..valid_equiv.clone()
    };
    assert!(client
        .validate_settlement_record(
            &slash_rec(&auth_kp, &op_kp, "stl-forged-equiv", &r_a.receipt_id, "equivocation", forged_equiv),
            auth_pub,
        )
        .is_err());

    // (d4) Genuine same-nonce conflicting signed payloads ARE accepted.
    let rec_valid_equiv = slash_rec(
        &auth_kp,
        &op_kp,
        "stl-valid-equiv",
        &r_a.receipt_id,
        "equivocation",
        valid_equiv.clone(),
    );
    client
        .validate_settlement_record(&rec_valid_equiv, auth_pub)
        .unwrap();

    // Adversarial (b): two VALID receipts from different nonces cannot be packaged
    // under a victim nonce (either outer nonce or one preimage's nonce) to claim equivocation.
    let r_other_nonce = op_receipt(&op_kp, "nonce-different-10", "C");
    let cross_nonce = FaultEvidence::Equivocation {
        preimage_b: r_other_nonce.canonical_preimage(),
        payload_b_sha256: r_other_nonce.payload_sha256.clone(),
        signature_b_b64: r_other_nonce.signature_b64.clone(),
        receipt_b_id: r_other_nonce.receipt_id.clone(),
        ..valid_equiv.clone()
    };
    assert!(client
        .validate_settlement_record(
            &slash_rec(&auth_kp, &op_kp, "stl-cross-nonce", &r_a.receipt_id, "equivocation", cross_nonce),
            auth_pub,
        )
        .is_err());
    let relabelled_outer_nonce = FaultEvidence::Equivocation {
        nonce: "nonce-victim-chosen".into(),
        ..valid_equiv.clone()
    };
    assert!(client
        .validate_settlement_record(
            &slash_rec(&auth_kp, &op_kp, "stl-outer-nonce", &r_a.receipt_id, "equivocation", relabelled_outer_nonce),
            auth_pub,
        )
        .is_err());
    // Unbound sha / receipt_id swapped between preimages refused even with valid sigs.
    let swapped_ids = FaultEvidence::Equivocation {
        receipt_a_id: r_b.receipt_id.clone(),
        receipt_b_id: r_a.receipt_id.clone(),
        ..valid_equiv.clone()
    };
    let swapped_rec = slash_rec(
        &auth_kp,
        &op_kp,
        "stl-swapped",
        &r_a.receipt_id,
        "equivocation",
        swapped_ids.clone(),
    );
    assert!(verify_fault_evidence(&swapped_rec, &swapped_ids).is_err());

    // InvalidSignedReceipt: genuine operator-valid signature over `claimed` != `computed`.
    let genuine_commitment_mismatch = FaultEvidence::InvalidSignedReceipt {
        operator_pubkey_b64: op_kp.public_key_b64(),
        receipt_id: r_b.receipt_id.clone(),
        claimed_payload_sha256: r_a.payload_sha256.clone(),
        computed_payload_sha256: r_b.payload_sha256.clone(),
        signature_b64: r_a.signature_b64.clone(),
        payload_preimage: r_b.canonical_preimage(),
    };
    let rec_mismatch = slash_rec(
        &auth_kp,
        &op_kp,
        "stl-valid-commitment-mismatch",
        &r_b.receipt_id,
        "signed_commitment_mismatch",
        genuine_commitment_mismatch,
    );
    client
        .validate_settlement_record(&rec_mismatch, auth_pub)
        .unwrap();

    // Adversarial (a): garbage random sig for victim pubkey is NEVER attributable.
    let garbage_sig = FaultEvidence::InvalidSignedReceipt {
        operator_pubkey_b64: op_kp.public_key_b64(),
        receipt_id: r_b.receipt_id.clone(),
        claimed_payload_sha256: r_a.payload_sha256.clone(),
        computed_payload_sha256: r_b.payload_sha256.clone(),
        signature_b64: B64_STD.encode([0x99u8; MLDSA65_SIG_BYTES]),
        payload_preimage: r_b.canonical_preimage(),
    };
    assert!(client
        .validate_settlement_record(
            &slash_rec(&auth_kp, &op_kp, "stl-garbage-sig", &r_b.receipt_id, "forged_receipt", garbage_sig.clone()),
            auth_pub,
        )
        .is_err());

    // Well-formed ML-DSA-65 signature by a THIRD-PARTY key (wrong signer) also refused.
    let third_party_sig = FaultEvidence::InvalidSignedReceipt {
        signature_b64: other_kp
            .sign_b64(format!("{POAI_DOMAIN_RECEIPT_PREFIX}{sha_a}").as_bytes()),
        ..garbage_sig
    };
    assert!(client
        .validate_settlement_record(
            &slash_rec(&auth_kp, &op_kp, "stl-third-party-sig", &r_b.receipt_id, "forged_receipt", third_party_sig),
            auth_pub,
        )
        .is_err());

    // Honest valid signed receipt (claimed == computed, valid preimage) cannot be slashed.
    let honest_attempt = FaultEvidence::InvalidSignedReceipt {
        operator_pubkey_b64: op_kp.public_key_b64(),
        receipt_id: r_b.receipt_id.clone(),
        claimed_payload_sha256: r_b.payload_sha256.clone(),
        computed_payload_sha256: r_b.payload_sha256.clone(),
        signature_b64: r_b.signature_b64.clone(),
        payload_preimage: r_b.canonical_preimage(),
    };
    assert!(client
        .validate_settlement_record(
            &slash_rec(&auth_kp, &op_kp, "stl-honest-attempt", &r_b.receipt_id, "forged_receipt", honest_attempt),
            auth_pub,
        )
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
                    let tag = v["params"][0].as_str().unwrap_or("");
                    if tag == "finalized" {
                        if p == 5 {
                            json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "result": {
                                    "number": "0x64",
                                    "hash": "0x9999999999999999999999999999999999999999999999999999999999999999"
                                }
                            })
                            .to_string()
                        } else {
                            let fin = if p >= 2 { "0x65" } else { "0x63" };
                            let fhash = "0x3333333333333333333333333333333333333333333333333333333333333333";
                            json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "result": { "number": fin, "hash": fhash }
                            })
                            .to_string()
                        }
                    } else if tag == "0x64" {
                        let bhash = if p == 6 {
                            "0x8888888888888888888888888888888888888888888888888888888888888888"
                        } else {
                            "0x1111111111111111111111111111111111111111111111111111111111111111"
                        };
                        json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": { "number": "0x64", "hash": bhash }
                        })
                        .to_string()
                    } else {
                        panic!("unexpected block tag {tag}");
                    }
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
    // Phase 2: finalized at 101 >= 100, canonical hash matches, status 0x1 on chain 36963 -> Finalized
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

    // Phase 5: finalized_block == tx_block (0x64) but canonical hash mismatch -> Error (fail-closed)
    phase.store(5, Ordering::SeqCst);
    assert!(verify_tx_finality_rpc(&addr, tx, HANZO_L1_MAINNET_CHAIN_ID, 1)
        .unwrap_err()
        .contains("canonical block hash mismatch"));

    // Phase 6: finalized_block > tx_block (0x65 > 0x64) but canonical block 0x64 hash mismatch -> Error
    phase.store(6, Ordering::SeqCst);
    assert!(verify_tx_finality_rpc(&addr, tx, HANZO_L1_MAINNET_CHAIN_ID, 1)
        .unwrap_err()
        .contains("canonical block hash mismatch"));

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
}

#[test]
fn pq_0x50_tx_envelope_matches_lux_evm_and_poai_selectors() {
    let seed: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
    let kp = NodeKeypair::from_seed(&seed).unwrap();
    let sample_env = b"LWZP\x01\x02sample-a-chain-attestation-payload";

    for (selector, call) in [
        (
            POAI_SELECTOR_APPLY_ANCHOR,
            PoaiPrecompileCall::ApplyAnchor {
                envelope: sample_env.to_vec(),
            },
        ),
        (
            POAI_SELECTOR_MINT,
            PoaiPrecompileCall::Mint {
                envelope: sample_env.to_vec(),
            },
        ),
    ] {
        let encoded = encode_signed_pq_poai_tx(
            HANZO_L1_MAINNET_CHAIN_ID,
            42,
            1_000_000_000,
            25_000_000_000,
            500_000,
            call.selector(),
            call.envelope(),
            &seed,
        )
        .unwrap();

        assert_eq!(encoded.tx_type, lux_evm::pq_tx::PQ_TX_TYPE);
        assert_eq!(encoded.tx_type, 0x50);
        assert_eq!(PQ_TX_CONTEXT, b"lux-evm-pq-tx-v1");
        assert_eq!(encoded.to, POAI_PRECOMPILE_ADDRESS);
        assert_eq!(encoded.sender, kp.pq_evm_address());
        assert_eq!(encoded.selector, selector);
        assert_eq!(encoded.raw_tx[0], 0x50);
        assert_eq!(encoded.jsonrpc_body["method"], "eth_sendRawTransaction");
        assert_eq!(encoded.jsonrpc_body["params"][0], encoded.raw_tx_hex);

        // Byte-for-byte decode & ML-DSA-65 verification with `vendor/lux-evm/src/pq_tx.rs`!
        let mut slice = encoded.raw_tx.as_slice();
        let decoded = lux_evm::pq_tx::LuxTx::decode_2718(&mut slice).unwrap();
        assert!(slice.is_empty());
        assert!(decoded.is_pq());
        assert_eq!(decoded.tx_type_byte(), 0x50);
        assert_eq!(decoded.chain_id(), Some(HANZO_L1_MAINNET_CHAIN_ID));
        assert_eq!(decoded.nonce(), 42);
        assert_eq!(decoded.to(), Some(lux_evm::poai::ADDRESS));
        assert_eq!(
            format!("0x{}", hex_lower(decoded.tx_hash().as_slice())),
            encoded.tx_hash
        );
        let recovered = decoded.recover_signer().unwrap();
        assert_eq!(format!("0x{}", hex_lower(recovered.as_slice())), encoded.sender);
        let input = decoded.input();
        assert_eq!(&input[..4], &selector.to_be_bytes());
        assert_eq!(&input[4..], sample_env);
    }

    // Legacy / unknown selectors fail closed.
    assert!(encode_poai_calldata(0xdead_beef, sample_env).is_err());
    assert!(encode_poai_calldata(POAI_SELECTOR_MINT, &[]).is_err());
}

#[test]
fn pq_safe_payout_guard_rejects_bare_classical_eoa_and_accepts_contract_bytecode() {
    let bare_eoa = "0x1111111111111111111111111111111111111111";
    let pq_safe = "0xf20a4a551234567890abcdef1234567890abcdef";
    let (_, relayer_seed) = NodeKeypair::generate().unwrap();
    let (auth_kp, _) = NodeKeypair::generate().unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let rpc_url = format!("http://{}/rpc", listener.local_addr().unwrap());
    let send_raw_calls = Arc::new(AtomicU64::new(0));
    let send_raw_c = Arc::clone(&send_raw_calls);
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
            let resp = match v["method"].as_str().unwrap_or("") {
                "eth_chainId" => json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": format!("0x{:x}", HANZO_L1_MAINNET_CHAIN_ID),
                })
                .to_string(),
                "eth_getTransactionCount" => json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": "0x1",
                })
                .to_string(),
                "eth_getCode" => {
                    let target = v["params"][0].as_str().unwrap_or("").to_ascii_lowercase();
                    assert_eq!(v["params"][1], "latest");
                    let code = if target == pq_safe {
                        "0x6080604052348015600f57600080fd5b50"
                    } else {
                        "0x"
                    };
                    json!({ "jsonrpc": "2.0", "id": 1, "result": code }).to_string()
                }
                "eth_sendRawTransaction" => {
                    send_raw_c.fetch_add(1, Ordering::SeqCst);
                    let raw = hex_decode(v["params"][0].as_str().unwrap()).unwrap();
                    assert_eq!(raw[0], PQ_TX_TYPE);
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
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

    let client = SettlementClient::new(SettlementConfig {
        enabled: true,
        cloud_api: "http://127.0.0.1:9".into(),
        chain_rpc_url: Some(rpc_url.clone()),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some(POAI_PRECOMPILE_ADDRESS.into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_b64()),
        ..Default::default()
    });

    // 1. Bare classical EOA (`eth_getCode -> "0x"`) MUST fail closed with BareClassicalEOAFrozenUnderPQOnly
    //    and NEVER invoke eth_sendRawTransaction.
    let eoa_err = client
        .submit_poai_call(
            PoaiPrecompileCall::Mint {
                envelope: b"LWZP\x01mint-to-eoa".to_vec(),
            },
            &[bare_eoa],
        )
        .unwrap_err();
    assert!(
        eoa_err.contains(BARE_CLASSICAL_EOA_FROZEN_ERR),
        "expected {BARE_CLASSICAL_EOA_FROZEN_ERR}, got: {eoa_err}"
    );
    assert_eq!(send_raw_calls.load(Ordering::SeqCst), 0);

    // 2. Deployed PQ Safe (`eth_getCode -> "0x6080..."`) passes guard and submits 0x50 tx cleanly!
    let ok_tx = client
        .submit_poai_call(
            PoaiPrecompileCall::Mint {
                envelope: b"LWZP\x01mint-to-pq-safe".to_vec(),
            },
            &[pq_safe],
        )
        .unwrap();
    assert_eq!(ok_tx.tx_type, 0x50);
    assert_eq!(ok_tx.to, POAI_PRECOMPILE_ADDRESS);
    assert_eq!(ok_tx.selector, POAI_SELECTOR_MINT);
    assert_eq!(send_raw_calls.load(Ordering::SeqCst), 1);

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
}

#[tokio::test]
async fn tee_report_propagates_in_json_registration_heartbeat_and_zap_tlv() {
    use crate::engine::Engine;
    use crate::ledger::Ledger;
    use crate::pins::Pins;
    use crate::tasks_worker::HardwareInventory;
    use crate::tee::{classify_probe, ProbeInput, TeeMode};
    use crate::zap_ws::{
        decode_net_attach_tee_bin, decode_net_state_tee_bin, encode_net_attach_bin,
        encode_net_attach_with_tee_bin, encode_net_state_bin, encode_net_state_with_tee_bin,
    };

    let tee_blackwell = classify_probe(&ProbeInput {
        mode: TeeMode::Auto,
        gpu_names: vec!["NVIDIA RTX PRO 6000 Blackwell Workstation Edition".into()],
        nvidia_cc_active: true,
        cpu_tee: Some("amd-sev-snp".into()),
        nvtrust_present: true,
    });
    assert_eq!(tee_blackwell.tier, "confidential-tee-io");
    assert!(tee_blackwell.attestation_ready);
    assert_eq!(tee_blackwell.workload_classes, vec!["private", "public"]);

    // 1. Binary ZAP TLV preserves the exact v1 prefix byte-for-byte for Cloud 0x0200/0x0201 decoders.
    let base_attach = encode_net_attach_bin(
        "node-tee-1",
        "network",
        "pk-b64",
        "cuda",
        96,
        HANZO_L1_MAINNET_CHAIN_ID,
        true,
        true,
        true,
        1_766_500_000_000_000_000,
    );
    let tee_attach = encode_net_attach_with_tee_bin(
        "node-tee-1",
        "network",
        "pk-b64",
        "cuda",
        96,
        HANZO_L1_MAINNET_CHAIN_ID,
        true,
        true,
        true,
        1_766_500_000_000_000_000,
        tee_blackwell.tier,
        tee_blackwell.attestation_ready,
        &tee_blackwell.workload_classes,
    );
    assert!(tee_attach.starts_with(&base_attach));
    assert!(!tee_attach.contains(&b'{'));
    let dec_attach = decode_net_attach_tee_bin(&tee_attach).unwrap().unwrap();
    assert_eq!(dec_attach.tier, "confidential-tee-io");
    assert!(dec_attach.attestation_ready);
    assert_eq!(dec_attach.workload_classes, vec!["private", "public"]);
    assert_eq!(decode_net_attach_tee_bin(&base_attach).unwrap(), None);

    let base_state = encode_net_state_bin("node-tee-1", true, true, true, 1_766_500_000_000_000_000);
    let tee_state = encode_net_state_with_tee_bin(
        "node-tee-1",
        true,
        true,
        true,
        1_766_500_000_000_000_000,
        tee_blackwell.tier,
        tee_blackwell.attestation_ready,
        &tee_blackwell.workload_classes,
    );
    assert!(tee_state.starts_with(&base_state));
    assert!(!tee_state.contains(&b'{'));
    let dec_state = decode_net_state_tee_bin(&tee_state).unwrap().unwrap();
    assert_eq!(dec_state.tier, "confidential-tee-io");
    assert!(dec_state.attestation_ready);
    assert_eq!(dec_state.workload_classes, vec!["private", "public"]);
    assert_eq!(decode_net_state_tee_bin(&base_state).unwrap(), None);

    // 2. JSON fallback registration & heartbeat serialize tee_tier, attestation_ready, workload_classes.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let cap_reg: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let cap_hb: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let stop = Arc::new(AtomicBool::new(false));
    let reg_c = Arc::clone(&cap_reg);
    let hb_c = Arc::clone(&cap_hb);
    let stop_c = Arc::clone(&stop);

    let srv = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            let Some((_, path, body)) = read_http_req(&mut stream) else {
                continue;
            };
            let resp = match path.as_str() {
                "/v1/network/nodes/register" => {
                    *reg_c.lock().unwrap() = serde_json::from_str(&body).ok();
                    json!({ "ok": true }).to_string()
                }
                "/v1/network/nodes/heartbeat" => {
                    *hb_c.lock().unwrap() = serde_json::from_str(&body).ok();
                    json!({ "recorded": 1 }).to_string()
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
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let pins = Arc::new(Pins::load(&dir.path().join("pins.json")));
    let engine = Arc::new(Engine::new(pins));
    let idle = Arc::new(tokio::sync::Notify::new());
    let dev = Arc::new(crate::dev::Dev::with_notify(
        ledger.clone(),
        Some(engine),
        idle.clone(),
    ));
    let research = Arc::new(crate::research::Research::with_db_path_and_notify(
        dir.path().join("research.sqlite"),
        ledger,
        idle.clone(),
    ));
    let cfg = NetworkWorkerConfig {
        cloud_api: addr,
        policy_path: dir.path().join("contribute").join("policy.json"),
        key_path: dir.path().join("contribute").join("node.ed25519"),
        heartbeat_interval: Duration::from_secs(30),
        max_gpu_util_pct: 5.0,
        probe_gpu_util: false,
        safe_memory_cap_gb: None,
        force_busy_reason: None,
    };
    let hw = HardwareInventory {
        hostname: "tee-box".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        cpus: 16,
        cpu_model: "AMD EPYC".into(),
        memory_bytes: 128 << 30,
        cuda: "12.8".into(),
        driver: "570.0".into(),
        rocm: String::new(),
        gpus: vec![],
        backends: vec!["CPU".into()],
    };
    let worker = NetworkWorker::for_test(
        cfg,
        hw,
        dev,
        research,
        idle,
        Some("tok"),
        dir.path().join("gpu.lock"),
    );
    worker.set_tee_report(tee_blackwell);

    let kp = worker.ensure_keypair().unwrap();
    let mut policy = ContributionPolicy {
        version: 1,
        node_id: kp.node_id(),
        public_key_b64: B64_STD.encode(kp.public_key_bytes()),
        network: "mainnet".into(),
        enabled: true,
        consent_granted: Some(true),
        share_scope: "network".into(),
        execution_classes: vec!["zen8-evo".into()],
        max_cpu_cores: Some(8),
        max_memory_gb: Some(24),
        max_gpu_percent: Some(5),
        hours_per_day: Some(24.0),
        schedule: None,
        zen8_beta_opt_in: true,
        light_verifier: false,
        min_availability_pct: Some(99.0),
        qualification_hours: Some(24),
        committed_epoch_hours: Some(24),
        when_idle_only: Some(true),
        stake_amount: Some(100.0),
        owner_subject: Some("hanzo/alice".into()),
        org_id: Some("hanzo".into()),
        issued_at_unix: 1_766_400_000,
        nonce: "nonce-tee-reg".into(),
        payload_sha256: String::new(),
        signature_b64: String::new(),
    };
    let pre = policy.canonical_preimage();
    policy.payload_sha256 = hex_lower(&Sha256::digest(pre.as_bytes()));
    policy.signature_b64 = B64_STD.encode(kp.sign(policy.payload_sha256.as_bytes()));

    worker.register_node(&policy).await.unwrap();
    worker.send_heartbeat(&policy, true, Some(1.5)).await.unwrap();

    let reg = cap_reg.lock().unwrap().clone().expect("captured register");
    assert_eq!(reg["tee_tier"], "confidential-tee-io");
    assert_eq!(reg["attestation_ready"], true);
    assert_eq!(reg["workload_classes"], json!(["private", "public"]));

    let hb = cap_hb.lock().unwrap().clone().expect("captured heartbeat");
    assert_eq!(hb["heartbeats"][0]["tee_tier"], "confidential-tee-io");
    assert_eq!(hb["heartbeats"][0]["attestation_ready"], true);
    assert_eq!(
        hb["heartbeats"][0]["workload_classes"],
        json!(["private", "public"])
    );

    let st = worker.status_json();
    assert_eq!(st["tee_tier"], "confidential-tee-io");
    assert_eq!(st["attestation_ready"], true);
    assert_eq!(st["workload_classes"], json!(["private", "public"]));

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
}

#[test]
fn contribution_policy_rejects_legacy_ed25519_requires_mldsa65() {
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let ed_kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let ed_pub = ed_kp.public_key().as_ref();
    let ed_node_id = format!("node-{}", hex_lower(&Sha256::digest(ed_pub)[..8]));

    let mut ed_policy = ContributionPolicy {
        version: 1,
        node_id: ed_node_id,
        public_key_b64: B64_STD.encode(ed_pub),
        network: "mainnet".into(),
        enabled: true,
        consent_granted: Some(true),
        share_scope: "network".into(),
        execution_classes: vec!["zen8-evo".into()],
        max_cpu_cores: Some(4),
        max_memory_gb: Some(16),
        max_gpu_percent: Some(5),
        hours_per_day: Some(24.0),
        schedule: None,
        zen8_beta_opt_in: true,
        light_verifier: false,
        min_availability_pct: Some(99.0),
        qualification_hours: Some(24),
        committed_epoch_hours: Some(24),
        when_idle_only: Some(true),
        stake_amount: Some(0.0),
        owner_subject: None,
        org_id: None,
        issued_at_unix: 1_766_500_000,
        nonce: "nonce-ed25519-reject".into(),
        payload_sha256: String::new(),
        signature_b64: String::new(),
    };
    let pre = ed_policy.canonical_preimage();
    ed_policy.payload_sha256 = hex_lower(&Sha256::digest(pre.as_bytes()));
    ed_policy.signature_b64 = B64_STD.encode(ed_kp.sign(ed_policy.payload_sha256.as_bytes()));

    let err = ed_policy.verify_signature().unwrap_err();
    assert!(
        err.contains("Ed25519") || err.contains("ML-DSA-65"),
        "expected Ed25519 rejection, got: {err}"
    );
    assert!(ed_policy.check_network_opt_in().is_err());

    // Canonical ML-DSA-65 signed policy succeeds cleanly.
    let (pq_kp, _) = NodeKeypair::generate().unwrap();
    let mut pq_policy = ContributionPolicy {
        node_id: pq_kp.node_id(),
        public_key_b64: pq_kp.public_key_b64(),
        ..ed_policy
    };
    let pq_pre = pq_policy.canonical_preimage();
    pq_policy.payload_sha256 = hex_lower(&Sha256::digest(pq_pre.as_bytes()));
    pq_policy.signature_b64 = pq_kp.sign_b64(pq_policy.payload_sha256.as_bytes());
    pq_policy.check_network_opt_in().unwrap();
}

#[test]
fn settlement_finality_requires_status1_emitting_contract_exact_calldata_and_finalized_head() {
    let (auth_kp, _) = NodeKeypair::generate().unwrap();
    let (relayer_kp, relayer_seed) = NodeKeypair::generate().unwrap();
    let relayer_sender = relayer_kp.pq_evm_address();
    let pq_safe = "0xf20a4a551234567890abcdef1234567890abcdef";
    let mint_env = b"LWZP\x01strict-finality-mint-envelope";
    let expected_calldata = format!(
        "0x{}",
        hex_lower(&encode_poai_calldata(POAI_SELECTOR_MINT, mint_env).unwrap())
    );
    let block_hash_100 = "0x1111111111111111111111111111111111111111111111111111111111111111";

    let rec = sign_settlement_rec(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-strict-001".into(),
            kind: SettlementKind::SiCredit,
            device_id: "node-strict-001".into(),
            owner_address: pq_safe.into(),
            epoch_date: "2026-12-27".into(),
            receipt_id: "rcpt-strict0000000001".into(),
            si_credit_units: 42_000,
            stake_amount_units: 0,
            slash_bps: 0,
            slash_reason: None,
            fault_evidence: None,
            poai_envelope_b64: Some(B64_STD.encode(mint_env)),
            nonce: "n-strict-1".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );

    // Local deterministic keccak256 of the signed raw tx at relayer nonce 0 (matches mock eth_getTransactionCount = 0x0).
    let tx_hash_canonical = SettlementClient::new(SettlementConfig::default())
        .build_settlement_rpc_payload(&rec, POAI_PRECOMPILE_ADDRESS, &relayer_kp, 0)
        .unwrap()
        .tx_hash;

    // Volatile state_path=None MUST fail closed in poll_and_settle_once.
    let volatile_client = SettlementClient::new(SettlementConfig {
        enabled: true,
        cloud_api: "http://127.0.0.1:9".into(),
        chain_rpc_url: Some("http://127.0.0.1:9/rpc".into()),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some(POAI_PRECOMPILE_ADDRESS.into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_b64()),
        state_path: None,
        ..Default::default()
    });
    assert!(volatile_client
        .poll_and_settle_once()
        .unwrap_err()
        .contains("durable on-disk state_path"));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());

    let mode = Arc::new(AtomicU64::new(0));
    let submit_calls = Arc::new(AtomicU64::new(0));
    let ack_calls = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let list_payload = json!({ "settlements": [rec.clone()] });

    let mode_c = Arc::clone(&mode);
    let submit_c = Arc::clone(&submit_calls);
    let ack_c = Arc::clone(&ack_calls);
    let stop_c = Arc::clone(&stop);
    let sender_c = relayer_sender.clone();
    let calldata_c = expected_calldata.clone();
    let srv = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            let Some((method, path, body)) = read_http_req(&mut stream) else {
                continue;
            };
            let m = mode_c.load(Ordering::SeqCst);
            let (status_line, resp) = match (method.as_str(), path.as_str()) {
                ("GET", "/v1/network/settlements") => ("200 OK", list_payload.to_string()),
                ("POST", "/v1/admin/network/settlements/ack") => {
                    ack_c.fetch_add(1, Ordering::SeqCst);
                    if m == 7 {
                        (
                            "503 Service Unavailable",
                            json!({ "error": "transient" }).to_string(),
                        )
                    } else {
                        let v: Value = serde_json::from_str(&body).unwrap();
                        assert_eq!(v["status"], "finalized");
                        assert_eq!(v["tx_hash"], tx_hash_canonical);
                        ("200 OK", json!({ "ok": true }).to_string())
                    }
                }
                ("POST", "/rpc") => {
                    let v: Value = serde_json::from_str(&body).unwrap();
                    let body = match v["method"].as_str().unwrap_or("") {
                        "eth_chainId" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": format!("0x{:x}", HANZO_L1_MAINNET_CHAIN_ID),
                        })
                        .to_string(),
                        "eth_getCode" => {
                            json!({ "jsonrpc": "2.0", "id": 1, "result": "0x6080604052" })
                                .to_string()
                        }
                        "eth_getTransactionCount" => {
                            json!({ "jsonrpc": "2.0", "id": 1, "result": "0x0" }).to_string()
                        }
                        "eth_sendRawTransaction" => {
                            submit_c.fetch_add(1, Ordering::SeqCst);
                            json!({ "jsonrpc": "2.0", "id": 1, "result": tx_hash_canonical })
                                .to_string()
                        }
                        "eth_getTransactionReceipt" => {
                            if m == 0 {
                                json!({ "jsonrpc": "2.0", "id": 1, "result": Value::Null })
                                    .to_string()
                            } else {
                                let logs = match m {
                                    1 => json!([]),
                                    2 => json!([{
                                        "address": "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                                        "removed": false,
                                        "transactionHash": tx_hash_canonical,
                                        "transactionIndex": "0x0",
                                        "blockNumber": "0x64",
                                        "blockHash": block_hash_100
                                    }]),
                                    3 => json!([{
                                        "address": POAI_PRECOMPILE_ADDRESS,
                                        "removed": true,
                                        "transactionHash": tx_hash_canonical,
                                        "transactionIndex": "0x0",
                                        "blockNumber": "0x64",
                                        "blockHash": block_hash_100
                                    }]),
                                    _ => json!([{
                                        "address": POAI_PRECOMPILE_ADDRESS,
                                        "removed": false,
                                        "transactionHash": tx_hash_canonical,
                                        "transactionIndex": "0x0",
                                        "blockNumber": "0x64",
                                        "blockHash": block_hash_100
                                    }]),
                                };
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "result": {
                                        "transactionHash": tx_hash_canonical,
                                        "from": sender_c,
                                        "to": POAI_PRECOMPILE_ADDRESS,
                                        "status": "0x1",
                                        "blockNumber": "0x64",
                                        "blockHash": block_hash_100,
                                        "transactionIndex": "0x0",
                                        "logs": logs
                                    }
                                })
                                .to_string()
                            }
                        }
                        "eth_getTransactionByHash" => {
                            let input_hex = if m == 4 {
                                "0x07000000deadbeef".to_string()
                            } else {
                                calldata_c.clone()
                            };
                            json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "result": {
                                    "hash": tx_hash_canonical,
                                    "from": sender_c,
                                    "to": POAI_PRECOMPILE_ADDRESS,
                                    "input": input_hex,
                                    "value": "0x0",
                                    "chainId": format!("0x{:x}", HANZO_L1_MAINNET_CHAIN_ID),
                                    "blockNumber": "0x64",
                                    "blockHash": block_hash_100,
                                    "transactionIndex": "0x0"
                                }
                            })
                            .to_string()
                        }
                        "eth_getBlockByNumber" => {
                            let tag = v["params"][0].as_str().unwrap_or("");
                            if tag == "finalized" {
                                let num = if m == 5 { "0x63" } else { "0x65" };
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "result": {
                                        "number": num,
                                        "hash": "0x5555555555555555555555555555555555555555555555555555555555555555",
                                        "transactions": []
                                    }
                                })
                                .to_string()
                            } else {
                                let txs = if m == 6 {
                                    json!(["0x9999999999999999999999999999999999999999999999999999999999999999"])
                                } else {
                                    json!([tx_hash_canonical])
                                };
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "result": {
                                        "number": "0x64",
                                        "hash": block_hash_100,
                                        "transactions": txs
                                    }
                                })
                                .to_string()
                            }
                        }
                        other => panic!("unexpected rpc method {other}"),
                    };
                    ("200 OK", body)
                }
                _ => ("404 Not Found", json!({ "error": "unexpected" }).to_string()),
            };
            let reply = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp.len(),
                resp
            );
            let _ = stream.write_all(reply.as_bytes());
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("settlement_outbox.json");
    let cfg = SettlementConfig {
        enabled: true,
        cloud_api: addr.clone(),
        chain_rpc_url: Some(format!("{addr}/rpc")),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some(POAI_PRECOMPILE_ADDRESS.into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_b64()),
        admin_token: Some("tok".into()),
        state_path: Some(state_path.clone()),
        ..Default::default()
    };
    let client = SettlementClient::new(cfg.clone());

    // Cycle 1: submits tx and persists Submitted with expected_calldata on disk.
    let r1 = client.poll_and_settle_once().unwrap();
    assert_eq!(r1.submitted, 1);
    assert_eq!(r1.finalized, 0);
    assert!(client.confirmed_tx_hash("stl-strict-001").is_none());

    // Negative strict checks via verify_and_finalize_submitted_rpc:
    for (bad_mode, needle) in [
        (1, "lacks an execution log"),
        (2, "lacks an execution log"),
        (3, "removed log"),
        (4, "calldata/input mismatch"),
        (6, "does not uniquely contain transaction"),
    ] {
        mode.store(bad_mode, Ordering::SeqCst);
        let err = client.verify_and_finalize_submitted_rpc(1).unwrap_err();
        assert!(
            err.contains(needle),
            "mode {bad_mode}: expected error containing {needle:?}, got: {err}"
        );
        assert!(client.confirmed_tx_hash("stl-strict-001").is_none());
    }

    // Mode 5: unfinalized block stays Pending (never Finalized).
    mode.store(5, Ordering::SeqCst);
    let tr_pend = client.verify_and_finalize_submitted_rpc(1).unwrap();
    assert!(matches!(tr_pend[0], FinalityTransition::Pending { .. }));
    assert!(client.confirmed_tx_hash("stl-strict-001").is_none());

    // Mode 7: valid finality persists Finalized on disk even if Cloud ACK returns 503.
    mode.store(7, Ordering::SeqCst);
    let r_fail_ack = client.poll_and_settle_once().unwrap();
    assert_eq!(r_fail_ack.submitted, 0);
    assert_eq!(r_fail_ack.skipped_duplicate, 1);
    assert_eq!(
        client.confirmed_tx_hash("stl-strict-001").as_deref(),
        Some(tx_hash_canonical)
    );
    assert!(matches!(
        client.settlement_state("stl-strict-001"),
        Some(SettlementState::Finalized {
            acknowledged: false,
            ..
        })
    ));

    // Reload from disk across restart + Mode 8 (Cloud ACK healthy): retries ACK cleanly with 0 re-submits!
    mode.store(8, Ordering::SeqCst);
    let reloaded = SettlementClient::new(cfg);
    let r_ack_retry = reloaded.poll_and_settle_once().unwrap();
    assert_eq!(r_ack_retry.submitted, 0);
    assert_eq!(r_ack_retry.acknowledged, 1);
    assert_eq!(r_ack_retry.skipped_duplicate, 1);
    assert_eq!(submit_calls.load(Ordering::SeqCst), 1);
    assert!(ack_calls.load(Ordering::SeqCst) >= 2);
    assert!(matches!(
        reloaded.settlement_state("stl-strict-001"),
        Some(SettlementState::Finalized {
            acknowledged: true,
            ..
        })
    ));

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settlement_client_prefers_pure_pq_zap_transport_for_cloud_and_chain_rpc() {
    use crate::zap_ws::{
        METHOD_NET_CHAIN_RPC, METHOD_NET_SETTLE_ACK, METHOD_NET_SETTLE_LIST, METHOD_ZAP_AUTH,
        METHOD_ZAP_TICKET, ZAP_WIRE_V1,
    };
    use ring::digest;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener as AsyncTcpListener;
    use zaphttp::{router_request_parts, router_response};

    const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    async fn read_ws(sock: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).await.unwrap();
        let len_byte = (h[1] & 0x7F) as usize;
        let len = if len_byte == 126 {
            let mut ext = [0u8; 2];
            sock.read_exact(&mut ext).await.unwrap();
            u16::from_be_bytes(ext) as usize
        } else if len_byte == 127 {
            let mut ext = [0u8; 8];
            sock.read_exact(&mut ext).await.unwrap();
            u64::from_be_bytes(ext) as usize
        } else {
            len_byte
        };
        let mut mask = [0u8; 4];
        sock.read_exact(&mut mask).await.unwrap();
        let mut payload = vec![0u8; len];
        sock.read_exact(&mut payload).await.unwrap();
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        payload
    }

    async fn write_ws(sock: &mut tokio::net::TcpStream, payload: &[u8]) {
        let mut out = vec![0x82u8];
        if payload.len() < 126 {
            out.push(payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            out.push(126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(payload);
        sock.write_all(&out).await.unwrap();
    }

    let (auth_kp, _) = NodeKeypair::generate().unwrap();
    let (relayer_kp, relayer_seed) = NodeKeypair::generate().unwrap();
    let relayer_sender = relayer_kp.pq_evm_address();
    let pq_safe = "0xf20a4a551234567890abcdef1234567890abcdef";
    let env_bytes = b"LWZP\x01zap-pq-settlement-envelope";
    let expected_calldata = format!(
        "0x{}",
        hex_lower(&encode_poai_calldata(POAI_SELECTOR_MINT, env_bytes).unwrap())
    );
    let block_hash = "0x8888888888888888888888888888888888888888888888888888888888888888";

    // Plaintext zap:// MUST fail closed.
    let bad_zap = SettlementClient::new(SettlementConfig {
        enabled: true,
        cloud_api: "zap://api.hanzo.ai".into(),
        chain_rpc_url: Some("zap://rpc.hanzo.network".into()),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some(POAI_PRECOMPILE_ADDRESS.into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_b64()),
        ..Default::default()
    });
    assert!(bad_zap
        .check_ready()
        .unwrap_err()
        .contains("plain zap://"));

    let rec = sign_settlement_rec(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-zap-001".into(),
            kind: SettlementKind::SiCredit,
            device_id: "node-zap-001".into(),
            owner_address: pq_safe.into(),
            epoch_date: "2026-12-27".into(),
            receipt_id: "rcpt-zap0000000000001".into(),
            si_credit_units: 77_000,
            stake_amount_units: 0,
            slash_bps: 0,
            slash_reason: None,
            fault_evidence: None,
            poai_envelope_b64: Some(B64_STD.encode(env_bytes)),
            nonce: "n-zap-1".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    let tx_hash = SettlementClient::new(SettlementConfig::default())
        .build_settlement_rpc_payload(&rec, POAI_PRECOMPILE_ADDRESS, &relayer_kp, 0)
        .unwrap()
        .tx_hash;
    let list_bytes = serde_json::to_vec(&json!({ "settlements": [rec] })).unwrap();

    let ln = AsyncTcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let seen_opcodes = Arc::new(Mutex::new(Vec::<u32>::new()));
    let seen_c = Arc::clone(&seen_opcodes);
    let sender_c = relayer_sender.clone();
    let calldata_c = expected_calldata.clone();

    let server = tokio::spawn(async move {
        let (mut sock, _) = ln.accept().await.unwrap();
        let mut req = Vec::new();
        let mut b = [0u8; 1];
        while !req.ends_with(b"\r\n\r\n") {
            sock.read_exact(&mut b).await.unwrap();
            req.push(b[0]);
        }
        let key = String::from_utf8_lossy(&req)
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_string())
            })
            .unwrap();
        let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(key.as_bytes());
        ctx.update(WS_GUID.as_bytes());
        let accept = B64_STD.encode(ctx.finish().as_ref());
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await.unwrap();

        loop {
            let raw = match tokio::time::timeout(Duration::from_secs(5), read_ws(&mut sock)).await {
                Ok(r) => r,
                Err(_) => break,
            };
            let (m, p, _, body) = router_request_parts(&raw).unwrap();
            seen_c.lock().unwrap().push(m);
            match m {
                METHOD_ZAP_AUTH => {
                    write_ws(&mut sock, &router_response(200, p, &[ZAP_WIRE_V1])).await;
                }
                METHOD_ZAP_TICKET => {
                    write_ws(&mut sock, &router_response(501, p, b"no-ticket")).await;
                }
                METHOD_NET_SETTLE_LIST => {
                    write_ws(&mut sock, &router_response(200, p, &list_bytes)).await;
                }
                METHOD_NET_SETTLE_ACK => {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(v["status"], "finalized");
                    assert_eq!(v["tx_hash"], tx_hash);
                    write_ws(&mut sock, &router_response(200, p, b"{\"ok\":true}")).await;
                }
                METHOD_NET_CHAIN_RPC => {
                    let v: Value = serde_json::from_slice(&body).unwrap();
                    let rpc_resp = match v["method"].as_str().unwrap_or("") {
                        "eth_chainId" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": format!("0x{:x}", HANZO_L1_MAINNET_CHAIN_ID),
                        }),
                        "eth_getCode" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": "0x6080604052",
                        }),
                        "eth_getTransactionCount" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": "0x0",
                        }),
                        "eth_sendRawTransaction" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": tx_hash,
                        }),
                        "eth_getTransactionReceipt" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "transactionHash": tx_hash,
                                "from": sender_c,
                                "to": POAI_PRECOMPILE_ADDRESS,
                                "status": "0x1",
                                "blockNumber": "0x10",
                                "blockHash": block_hash,
                                "transactionIndex": "0x0",
                                "logs": [{
                                    "address": POAI_PRECOMPILE_ADDRESS,
                                    "removed": false,
                                    "transactionHash": tx_hash,
                                    "transactionIndex": "0x0",
                                    "blockNumber": "0x10",
                                    "blockHash": block_hash
                                }]
                            }
                        }),
                        "eth_getTransactionByHash" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "hash": tx_hash,
                                "from": sender_c,
                                "to": POAI_PRECOMPILE_ADDRESS,
                                "input": calldata_c,
                                "value": "0x0",
                                "chainId": format!("0x{:x}", HANZO_L1_MAINNET_CHAIN_ID),
                                "blockNumber": "0x10",
                                "blockHash": block_hash,
                                "transactionIndex": "0x0"
                            }
                        }),
                        "eth_getBlockByNumber" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "number": "0x10",
                                "hash": block_hash,
                                "transactions": [tx_hash]
                            }
                        }),
                        other => panic!("unexpected ZAP chain rpc {other}"),
                    };
                    let bytes = serde_json::to_vec(&rpc_resp).unwrap();
                    write_ws(&mut sock, &router_response(200, p, &bytes)).await;
                }
                other => panic!("unexpected ZAP opcode 0x{other:04x}"),
            }
        }
    });

    let zap_client = crate::zap_client::ZapClient::spawn(
        format!("http://{addr}"),
        Arc::new(|| Some("zap-bearer-token".to_string())),
    );
    tokio::time::timeout(Duration::from_secs(5), zap_client.wait_connected())
        .await
        .expect("zap client connected");

    let dir = tempfile::tempdir().unwrap();
    let client = SettlementClient::new(SettlementConfig {
        enabled: true,
        cloud_api: "zap+pq://api.hanzo.ai".into(),
        chain_rpc_url: Some("zap+pq://rpc.hanzo.network".into()),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some(POAI_PRECOMPILE_ADDRESS.into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_b64()),
        state_path: Some(dir.path().join("zap_settlements.json")),
        ..Default::default()
    });
    client.set_shared_zap(Arc::clone(&zap_client));

    // Cycle 1: submits over Pure-PQ ZAP (0x0205 + 0x0207).
    let r1 = client.poll_and_settle_once().unwrap();
    assert_eq!(r1.submitted, 1);
    assert_eq!(r1.finalized, 0);

    // Cycle 2: verifies canonical finality over Pure-PQ ZAP (0x0207) and ACKs over Pure-PQ ZAP (0x0206)!
    let r2 = client.poll_and_settle_once().unwrap();
    assert_eq!(r2.finalized, 1);
    assert_eq!(r2.acknowledged, 1);
    assert_eq!(r2.skipped_duplicate, 1);
    assert_eq!(
        client.confirmed_tx_hash("stl-zap-001").as_deref(),
        Some(tx_hash)
    );

    let opcodes = seen_opcodes.lock().unwrap().clone();
    assert!(opcodes.contains(&METHOD_NET_SETTLE_LIST));
    assert!(opcodes.contains(&METHOD_NET_CHAIN_RPC));
    assert!(opcodes.contains(&METHOD_NET_SETTLE_ACK));

    zap_client.stop();
    server.abort();
}


fn test_submitted_outbox_entry(idem: &str, sid: &str, tx_hash: &str) -> SettlementState {
    SettlementState::Submitted {
        settlement_id: sid.to_string(),
        idempotency_key: idem.to_string(),
        receipt_id: "rcpt-outbox00000001".into(),
        tx_hash: tx_hash.to_string(),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        kind: SettlementKind::SiCredit,
        payload_sha256: "ab".repeat(32),
        included_block: None,
        to: Some(POAI_PRECOMPILE_ADDRESS.into()),
        sender: Some("0x1111111111111111111111111111111111111111".into()),
        expected_calldata: Some("0x07000000".into()),
        relayer_nonce: Some(7),
        claim_id: Some(sid.to_string()),
    }
}

#[test]
fn durable_settlement_store_corruption_fails_closed_and_never_broadcasts() {
    use super::settlement_state::DurableSettlementStore;
    use std::os::unix::fs::PermissionsExt as _;

    assert!(DurableSettlementStore::load(None).unwrap().entries.is_empty());
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("outbox.json");
    assert!(DurableSettlementStore::load(Some(&p)).unwrap().entries.is_empty());

    // Valid persist -> load round trip and 0600 file mode.
    let mut st = DurableSettlementStore::load(Some(&p)).unwrap();
    st.upsert(test_submitted_outbox_entry("idem-1", "stl-1", "0x11"));
    st.persist(Some(&p)).unwrap();
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    let loaded = DurableSettlementStore::load(Some(&p)).unwrap();
    assert!(loaded.by_idempotency_key("idem-1").is_some());
    // Corrupt index must be healed from entries (entry never orphaned).
    let mut raw: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    raw["settlement_to_key"] = json!({});
    raw["tx_to_key"] = json!({});
    std::fs::write(&p, serde_json::to_vec(&raw).unwrap()).unwrap();
    let healed = DurableSettlementStore::load(Some(&p)).unwrap();
    assert!(healed.by_settlement_id("stl-1").is_some());

    // Corrupt JSON must fail closed in load(), try_new(), and poll_and_settle_once()
    // with ZERO network hits and original corrupt bytes untouched on disk.
    let corrupt = b"{not valid settlement json";
    std::fs::write(&p, corrupt).unwrap();
    assert!(DurableSettlementStore::load(Some(&p)).is_err());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicU64::new(0));
    let hits_c = Arc::clone(&hits);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let srv = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((_s, _)) => {
                    hits_c.fetch_add(1, Ordering::SeqCst);
                }
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    });

    let (auth_kp, _) = NodeKeypair::generate().unwrap();
    let (_, relayer_seed) = NodeKeypair::generate().unwrap();
    let cfg = SettlementConfig {
        enabled: true,
        cloud_api: addr.clone(),
        chain_rpc_url: Some(format!("{addr}/rpc")),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some(POAI_PRECOMPILE_ADDRESS.into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_b64()),
        state_path: Some(p.clone()),
        ..Default::default()
    };
    assert!(SettlementClient::try_new(cfg.clone()).is_err());
    let client = SettlementClient::new(cfg);
    let err = client.poll_and_settle_once().unwrap_err();
    assert!(err.contains("failing closed") || err.contains("corrupt"), "{err}");
    assert!(client
        .on_chain_receipt(
            OnChainTxReceipt {
                tx_hash: "0x11".into(),
                chain_id: HANZO_L1_MAINNET_CHAIN_ID,
                status: 1,
                block_number: Some(10),
            },
            10,
        )
        .is_err());
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(hits.load(Ordering::SeqCst), 0, "no network call allowed on corrupt store");
    assert_eq!(std::fs::read(&p).unwrap(), corrupt, "corrupt state file must not be overwritten with empty default");
    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

#[test]
fn outbox_persisted_before_broadcast_and_survives_rpc_error_and_simulated_crash() {
    use super::settlement_state::DurableSettlementStore;

    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("outbox.json");
    let client = SettlementClient::new(SettlementConfig {
        state_path: Some(state_path.clone()),
        ..Default::default()
    });
    let hash1 = format!("0x{}", "11".repeat(32));

    // 1. Normal order: broadcast closure observes durable entry already on disk.
    let seen_on_disk = Arc::new(AtomicBool::new(false));
    let seen_c = Arc::clone(&seen_on_disk);
    let p_c = state_path.clone();
    let h_c = hash1.clone();
    client
        .persist_then_broadcast_with(
            test_submitted_outbox_entry("idem-a", "stl-a", &hash1),
            move || {
                let raw = std::fs::read(&p_c).expect("outbox file must exist BEFORE broadcast");
                let v: Value = serde_json::from_slice(&raw).unwrap();
                let mut found = false;
                for (_k, entry) in v["entries"].as_object().unwrap() {
                    if entry["tx_hash"] == h_c && entry["state"] == "submitted" && entry["relayer_nonce"] == 7 {
                        found = true;
                    }
                }
                assert!(found, "persisted Submitted entry missing before broadcast");
                seen_c.store(true, Ordering::SeqCst);
                Ok(h_c)
            },
        )
        .unwrap();
    assert!(seen_on_disk.load(Ordering::SeqCst));

    // 2. Broadcast RPC error leaves durable pending entry (not silently dropped).
    let hash2 = format!("0x{}", "22".repeat(32));
    let err = client
        .persist_then_broadcast_with(
            test_submitted_outbox_entry("idem-b", "stl-b", &hash2),
            || Err("RPC 503 after accepting socket".into()),
        )
        .unwrap_err();
    assert!(err.contains("RPC 503"));
    let on_disk = DurableSettlementStore::load(Some(&state_path)).unwrap();
    assert!(on_disk.by_idempotency_key("idem-b").is_some(), "RPC error entry dropped");

    // 3. Simulated crash/panic between broadcast and post-broadcast persist -> reload survives.
    let hash3 = format!("0x{}", "33".repeat(32));
    let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = client.persist_then_broadcast_with(
            test_submitted_outbox_entry("idem-c", "stl-c", &hash3),
            || -> Result<String, String> {
                panic!("simulated crash after broadcast, before post-broadcast step");
            },
        );
    }));
    assert!(crash.is_err());
    // Reload a fresh client (simulated restart) and confirm all three entries durable.
    let reloaded = SettlementClient::new(SettlementConfig {
        state_path: Some(state_path.clone()),
        ..Default::default()
    });
    for (sid, h) in [("stl-a", &hash1), ("stl-b", &hash2), ("stl-c", &hash3)] {
        assert!(
            matches!(reloaded.settlement_state(sid), Some(SettlementState::Submitted { tx_hash, .. }) if &tx_hash == h),
            "durable Submitted entry missing for {sid} after restart"
        );
    }

    // 4. If persist itself fails, broadcast closure is NEVER invoked.
    let blocker_file = dir.path().join("not-a-directory");
    std::fs::write(&blocker_file, b"file").unwrap();
    let blocked_client = SettlementClient::new(SettlementConfig {
        state_path: Some(blocker_file.join("outbox.json")),
        ..Default::default()
    });
    let called = Arc::new(AtomicBool::new(false));
    let called_c = Arc::clone(&called);
    assert!(blocked_client
        .persist_then_broadcast_with(
            test_submitted_outbox_entry("idem-d", "stl-d", &hash2),
            move || {
                called_c.store(true, Ordering::SeqCst);
                Ok(hash2.clone())
            },
        )
        .is_err());
    assert!(!called.load(Ordering::SeqCst), "broadcast ran without durable persist!");
}

#[test]
fn poll_and_settle_persists_before_eth_send_raw_transaction_and_never_double_sends_on_restart() {
    use sha3::Keccak256;
    let (auth_kp, _) = NodeKeypair::generate().unwrap();
    let (relayer_kp, relayer_seed) = NodeKeypair::generate().unwrap();
    let pq_safe = "0xf20a4a551234567890abcdef1234567890abcdef";
    let mint_env = b"LWZP\x01outbox-order-envelope";

    let rec = sign_settlement_rec(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-outbox-order".into(),
            kind: SettlementKind::SiCredit,
            device_id: "node-outbox".into(),
            owner_address: pq_safe.into(),
            epoch_date: "2026-12-27".into(),
            receipt_id: "rcpt-outboxorder0001".into(),
            si_credit_units: 10_000,
            stake_amount_units: 0,
            slash_bps: 0,
            slash_reason: None,
            fault_evidence: None,
            poai_envelope_b64: Some(B64_STD.encode(mint_env)),
            nonce: "n-outbox-order".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    // Relayer nonce from mock eth_getTransactionCount is 7 -> deterministic expected hash.
    let expected_tx_hash = SettlementClient::new(SettlementConfig::default())
        .build_settlement_rpc_payload(&rec, POAI_PRECOMPILE_ADDRESS, &relayer_kp, 7)
        .unwrap()
        .tx_hash;

    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("settlement_outbox.json");
    let cfg = SettlementConfig {
        enabled: true,
        cloud_api: String::new(),
        chain_rpc_url: None,
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some(POAI_PRECOMPILE_ADDRESS.into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_b64()),
        state_path: Some(state_path.clone()),
        ..Default::default()
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let mut cfg = cfg;
    cfg.cloud_api = addr.clone();
    cfg.chain_rpc_url = Some(format!("{addr}/rpc"));

    let send_calls = Arc::new(AtomicU64::new(0));
    let persisted_before = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let list_payload = json!({ "settlements": [rec.clone()] }).to_string();

    let send_c = Arc::clone(&send_calls);
    let pb_c = Arc::clone(&persisted_before);
    let stop_c = Arc::clone(&stop);
    let sp_c = state_path.clone();
    let exp_hash_c = expected_tx_hash.clone();
    let list_c = list_payload;
    let srv = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            let Some((method, path, body)) = read_http_req(&mut stream) else {
                continue;
            };
            let (status_line, resp) = match (method.as_str(), path.as_str()) {
                ("GET", "/v1/network/settlements") => ("200 OK", list_c.clone()),
                ("POST", "/rpc") => {
                    let v: Value = serde_json::from_str(&body).unwrap();
                    match v["method"].as_str().unwrap_or("") {
                        "eth_chainId" => (
                            "200 OK",
                            json!({ "jsonrpc": "2.0", "id": 1, "result": format!("0x{:x}", HANZO_L1_MAINNET_CHAIN_ID) }).to_string(),
                        ),
                        "eth_getCode" => (
                            "200 OK",
                            json!({ "jsonrpc": "2.0", "id": 1, "result": "0x60806040" }).to_string(),
                        ),
                        "eth_getTransactionCount" => (
                            "200 OK",
                            json!({ "jsonrpc": "2.0", "id": 1, "result": "0x7" }).to_string(),
                        ),
                        "eth_getTransactionReceipt" => (
                            "200 OK",
                            json!({ "jsonrpc": "2.0", "id": 1, "result": Value::Null }).to_string(),
                        ),
                        "eth_sendRawTransaction" => {
                            send_c.fetch_add(1, Ordering::SeqCst);
                            // Verify on-disk outbox ALREADY holds Submitted entry with expected local hash & nonce 7.
                            let disk: Value = serde_json::from_slice(&std::fs::read(&sp_c).unwrap()).unwrap();
                            let found = disk["entries"].as_object().unwrap().values().any(|e| {
                                e["state"] == "submitted"
                                    && e["tx_hash"] == exp_hash_c
                                    && e["relayer_nonce"] == 7
                                    && e["claim_id"] == "stl-outbox-order"
                            });
                            if found {
                                pb_c.store(true, Ordering::SeqCst);
                            }
                            // Verify local tx hash matches keccak256 of raw bytes on wire.
                            let raw_hex = v["params"][0].as_str().unwrap();
                            let raw = hex_decode(raw_hex).unwrap();
                            let k = format!("0x{}", hex_lower(&Keccak256::digest(&raw)));
                            assert_eq!(k, exp_hash_c, "wire raw tx hash != expected local hash");
                            // Simulate RPC error AFTER tx was already persisted outbox.
                            ("503 Service Unavailable", json!({ "error": "rpc unavailable after write" }).to_string())
                        }
                        other => ("200 OK", json!({ "jsonrpc": "2.0", "id": 1, "error": { "message": other } }).to_string()),
                    }
                }
                _ => ("404 Not Found", "{}".into()),
            };
            let reply = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp.len(),
                resp
            );
            let _ = stream.write_all(reply.as_bytes());
        }
    });

    let client = SettlementClient::new(cfg.clone());
    // Cycle 1: RPC returns 503 -> poll_and_settle_once returns Err, outbox already durable.
    let e1 = client.poll_and_settle_once().unwrap_err();
    assert!(e1.contains("settlement") || e1.contains("rpc") || e1.contains("503") || e1.contains("status"), "{e1}");
    assert!(persisted_before.load(Ordering::SeqCst), "broadcast ran before durable persist!");
    assert_eq!(send_calls.load(Ordering::SeqCst), 1);

    // Restart: fresh client reloads from disk and reconciles without re-broadcasting.
    let reloaded = SettlementClient::new(cfg);
    assert!(matches!(
        reloaded.settlement_state("stl-outbox-order"),
        Some(SettlementState::Submitted { ref tx_hash, relayer_nonce: Some(7), .. }) if tx_hash == &expected_tx_hash
    ));
    let r2 = reloaded.poll_and_settle_once().unwrap();
    assert_eq!(r2.submitted, 0, "must not double-submit after restart");
    assert_eq!(r2.skipped_duplicate, 1, "recovered Submitted settlement skipped by idempotency key");
    assert_eq!(send_calls.load(Ordering::SeqCst), 1, "eth_sendRawTransaction must not be called a second time");

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

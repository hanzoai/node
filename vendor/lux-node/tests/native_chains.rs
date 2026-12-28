// Copyright (C) 2025-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! End-to-end unit & HTTP integration tests for all 6 native chains:
//! - Q-Chain (`/v1/chain/Q/rpc`, `/ext/bc/Q/rpc`, `qvm.*`)
//! - B-Chain (`/v1/chain/B/rpc`, `/ext/bc/B/rpc`, `bvm.*`)
//! - M-Chain / T-Chain (`/v1/chain/M/rpc` & `/v1/chain/T/rpc`, `mvm.*` & `tvm.*`)
//! - F-Chain (`/v1/chain/F/rpc`, `/ext/bc/F/rpc`, `fvm.*`)
//! - Z-Chain (`/v1/chain/Z/rpc`, `/ext/bc/Z/rpc`, `zvm.*`)
//! - A-Chain (`/v1/chain/A/rpc`, `/ext/bc/A/rpc`, `avm.*`)
//! - Discovery (`GET /v1/chains` + `POST /v1/info` `info.getChains`)

use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use lux_node::evm::Evm;
use lux_node::native_chains::{
    AChainVm, BChainVm, MpcCommitteeMember, MpcCommitteeProvider, MpcCommitteeSnapshot,
    NativeChainSuite,
};
use lux_node::qchain::{EpochCommitment, QBlock, QChainVm};
use lux_node::rpc::{ChainMeta, Rpc};
use ml_dsa::{Keypair, MlDsa65, Seed, SigningKey};
use serde_json::{json, Value};

const GOLDEN_QBLOCK_VECTORS: &str =
    include_str!("vectors/qblock_lp4015_vectors.json");

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lux-native-chains-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn on_big_stack<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn_scoped(s, f)
            .expect("spawn stack thread")
            .join()
            .expect("stack thread panicked")
    })
}

fn http(at: SocketAddr, method: &str, path: &str, body: &str) -> (u16, Value) {
    let mut c = TcpStream::connect(at).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(10))).ok();
    c.set_write_timeout(Some(Duration::from_secs(10))).ok();
    write!(
        c,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("write");
    let mut r = BufReader::new(c);
    let mut status = String::new();
    r.read_line(&mut status).expect("status");
    let code = status
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut rest = String::new();
    r.read_to_string(&mut rest).expect("body");
    let body = rest.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (code, serde_json::from_str(body).unwrap_or(Value::Null))
}

fn rpc(at: SocketAddr, path: &str, method: &str, params: Value) -> (u16, Value) {
    http(
        at,
        "POST",
        path,
        &json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string(),
    )
}

fn hex_arr<const N: usize>(s: &str) -> [u8; N] {
    alloy_primitives::hex::decode(s.trim_start_matches("0x"))
        .expect("hex")
        .try_into()
        .expect("len")
}

fn load_golden_qchain() -> (Arc<QChainVm>, QBlock, QBlock) {
    let root: Value = serde_json::from_str(GOLDEN_QBLOCK_VECTORS).expect("parse golden");
    let group_pk =
        alloy_primitives::hex::decode(root["group_public_key_hex"].as_str().unwrap()).unwrap();
    let ec = &root["epoch_commitment"];
    let commitment = EpochCommitment {
        epoch: ec["epoch"].as_u64().unwrap(),
        zchain_state_root: hex_arr::<48>(ec["zchain_state_root_hex"].as_str().unwrap()),
        validator_set_root: hex_arr::<48>(ec["validator_set_root_hex"].as_str().unwrap()),
        committee_root: hex_arr::<48>(ec["committee_root_hex"].as_str().unwrap()),
        dkg_transcript_root: hex_arr::<48>(ec["dkg_transcript_root_hex"].as_str().unwrap()),
        group_public_key_hash: hex_arr::<48>(ec["group_public_key_hash_hex"].as_str().unwrap()),
        group_public_key: group_pk,
    };
    let genesis_tip = hex_arr::<32>(root["cases"][0]["chain_tip_hash_hex"].as_str().unwrap());
    let b1 = QBlock::unmarshal(
        &alloy_primitives::hex::decode(root["cases"][0]["wire_hex"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let b2 = QBlock::unmarshal(
        &alloy_primitives::hex::decode(root["cases"][1]["wire_hex"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let vm = Arc::new(QChainVm::new_in_memory(genesis_tip));
    vm.register_epoch_commitment(commitment).unwrap();
    (vm, b1, b2)
}

fn test_committee_provider() -> MpcCommitteeProvider {
    Arc::new(|| MpcCommitteeSnapshot {
        epoch: 1,
        threshold: 4,
        members: (0..5)
            .map(|seat| MpcCommitteeMember {
                seat,
                node_id: format!("{:040x}", seat + 1),
                connected: true,
            })
            .collect(),
    })
}

fn deterministic_mldsa65(seed_byte: u8) -> (SigningKey<MlDsa65>, Vec<u8>) {
    let seed = Seed::try_from([seed_byte; 32].as_slice()).unwrap();
    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    let pk = sk.verifying_key().encode().as_slice().to_vec();
    (sk, pk)
}

#[test]
fn qchain_exposes_get_block_get_block_by_height_and_get_status() {
    on_big_stack(|| {
        let (qchain, b1, b2) = load_golden_qchain();
        let suite = NativeChainSuite::new_in_memory(qchain.clone(), test_committee_provider());
        let serving = suite
            .register_on_rpc(Rpc::new(1, "hanzod/v0.2.6-test"))
            .listen("127.0.0.1:0".parse().unwrap())
            .expect("listen");
        let at = serving.addr();

        // At height 0, getStatus + getBlockByHeight(0) + getBlock("latest") return genesis cleanly.
        let (code, st0) = rpc(at, "/v1/chain/Q/rpc", "qvm.getStatus", json!([]));
        assert_eq!(code, 200);
        assert_eq!(st0["result"]["chain"], "Q");
        assert_eq!(st0["result"]["healthy"], true);
        assert_eq!(st0["result"]["height"], 0);
        assert_eq!(st0["result"]["epoch"], 1);
        assert_eq!(st0["result"]["profile"], "strict-pq");

        let (code, g0) = rpc(at, "/v1/chain/Q/rpc", "qvm.getBlockByHeight", json!([0]));
        assert_eq!(code, 200);
        assert_eq!(g0["result"]["height"], 0);

        // Accept height 1 and 2 via QChainVm and browse via qvm.getBlock & qvm.getBlockByHeight.
        let h1 = qchain.accept_qblock(b1.clone()).unwrap();
        let h2 = qchain.accept_qblock(b2.clone()).unwrap();
        let h1_hex = format!("0x{}", alloy_primitives::hex::encode(h1));
        let h2_hex = format!("0x{}", alloy_primitives::hex::encode(h2));

        for path in ["/v1/chain/Q/rpc", "/ext/bc/Q/rpc"] {
            let (code, by_hash) = rpc(at, path, "qvm.getBlock", json!([h1_hex]));
            assert_eq!(code, 200, "{path}");
            assert_eq!(by_hash["result"]["height"], 1, "{path}");
            assert_eq!(by_hash["result"]["hash"], h1_hex, "{path}");
            assert_eq!(by_hash["result"]["qblockHash"], h1_hex, "{path}");

            let (code, latest) = rpc(at, path, "qvm.getBlock", json!(["latest"]));
            assert_eq!(code, 200, "{path}");
            assert_eq!(latest["result"]["height"], 2, "{path}");
            assert_eq!(latest["result"]["hash"], h2_hex, "{path}");

            let (code, by_h) = rpc(at, path, "qvm.getBlockByHeight", json!(["latest"]));
            assert_eq!(code, 200, "{path}");
            assert_eq!(by_h["result"]["height"], 2, "{path}");

            let (code, st) = rpc(at, path, "qvm.getStatus", json!([]));
            assert_eq!(code, 200, "{path}");
            assert_eq!(st["result"]["height"], 2, "{path}");
            assert_eq!(st["result"]["blockCount"], 2, "{path}");
            assert_eq!(st["result"]["tipHash"], h2_hex, "{path}");
        }
    });
}

#[test]
fn bchain_full_bridge_lifecycle_with_qchain_finality_and_mldsa65_attestation() {
    on_big_stack(|| {
        let (qchain, b1, _b2) = load_golden_qchain();
        qchain.accept_qblock(b1.clone()).unwrap();
        let suite = NativeChainSuite::new_in_memory(qchain.clone(), test_committee_provider());
        let serving = suite
            .register_on_rpc(Rpc::new(1, "hanzod/v0.2.6-test"))
            .listen("127.0.0.1:0".parse().unwrap())
            .expect("listen");
        let at = serving.addr();

        // Initial height & status
        let (code, st0) = rpc(at, "/v1/chain/B/rpc", "bvm.getStatus", json!([]));
        assert_eq!(code, 200);
        assert_eq!(st0["result"]["chain"], "B");
        assert_eq!(st0["result"]["height"], 0);
        assert_eq!(st0["result"]["qchainHeight"], 1);

        // Submit lock proof anchored to live Q-Block wire proof
        let lock_tx = "0x1111111111111111111111111111111111111111111111111111111111111111";
        let qblock_wire_hex = format!("0x{}", alloy_primitives::hex::encode(b1.marshal()));
        let (code, lock_res) = rpc(
            at,
            "/v1/chain/B/rpc",
            "bvm.submitLockProof",
            json!([{
                "sourceChainId": 96369,
                "destChainId": 36963,
                "token": "LUX",
                "sender": "0x1000000000000000000000000000000000000001",
                "recipient": "0x2000000000000000000000000000000000000002",
                "amount": "1000000000000000000",
                "nonce": 7,
                "lockTxHash": lock_tx,
                "lockBlockHeight": 42,
                "qblockWireHex": qblock_wire_hex,
            }]),
        );
        assert_eq!(code, 200);
        assert_eq!(lock_res["result"]["accepted"], true, "{lock_res}");
        assert_eq!(lock_res["result"]["blockHeight"], 1);
        let transfer_id = lock_res["result"]["transferId"].as_str().unwrap().to_string();
        let blk1_hash = lock_res["result"]["blockHash"].as_str().unwrap().to_string();

        // Replay of identical lock proof MUST be rejected!
        let (code, dup) = rpc(
            at,
            "/v1/chain/B/rpc",
            "bvm.submitLockProof",
            json!([{
                "sourceChainId": 96369,
                "destChainId": 36963,
                "token": "LUX",
                "sender": "0x1000000000000000000000000000000000000001",
                "recipient": "0x2000000000000000000000000000000000000002",
                "amount": "1000000000000000000",
                "nonce": 7,
                "lockTxHash": lock_tx,
            }]),
        );
        assert_eq!(code, 200);
        assert!(dup["error"]["message"].as_str().unwrap().contains("duplicate"), "{dup}");

        // Query transfer, listTransfers, getHeight, getBlock, getBlockByHeight
        let (_, tr) = rpc(at, "/v1/chain/B/rpc", "bvm.getTransfer", json!([transfer_id]));
        assert_eq!(tr["result"]["status"], "locked");
        assert_eq!(tr["result"]["qchainHeight"], 1);

        let (_, list) = rpc(
            at,
            "/v1/chain/B/rpc",
            "bvm.listTransfers",
            json!([{"status": "locked", "sourceChainId": 96369}]),
        );
        assert_eq!(list["result"]["total"], 1);

        let (_, b_by_hash) = rpc(at, "/v1/chain/B/rpc", "bvm.getBlock", json!([blk1_hash]));
        assert_eq!(b_by_hash["result"]["height"], 1);
        assert_eq!(b_by_hash["result"]["qchainHeight"], 1);

        let (_, b_by_h) = rpc(at, "/v1/chain/B/rpc", "bvm.getBlockByHeight", json!([1]));
        assert_eq!(b_by_h["result"]["hash"], blk1_hash);

        // Submit real FIPS 204 ML-DSA-65 signed mint attestation
        let (sk, pk) = deterministic_mldsa65(0x33);
        let tid_bytes = hex_arr::<32>(&transfer_id);
        let digest = BChainVm::mint_attestation_digest(&tid_bytes, 36963, "1000000000000000000");
        let sig = sk
            .expanded_key()
            .sign_deterministic(&digest, &[])
            .expect("sign mldsa65")
            .encode();

        // Tampered signature MUST fail ML-DSA-65 verification
        let mut bad_sig = sig.as_slice().to_vec();
        bad_sig[0] ^= 0xff;
        let (_, bad_att) = rpc(
            at,
            "/v1/chain/B/rpc",
            "bvm.submitMintAttestation",
            json!([{
                "transferId": transfer_id,
                "attester": "validator-0",
                "scheme": "mldsa65",
                "publicKey": format!("0x{}", alloy_primitives::hex::encode(&pk)),
                "signature": format!("0x{}", alloy_primitives::hex::encode(&bad_sig)),
            }]),
        );
        assert!(bad_att["error"]["message"].as_str().unwrap().contains("ML-DSA-65"), "{bad_att}");

        // Valid ML-DSA-65 attestation succeeds and transitions transfer to minted
        let mint_tx = "0x2222222222222222222222222222222222222222222222222222222222222222";
        let (_, ok_att) = rpc(
            at,
            "/v1/chain/B/rpc",
            "bvm.submitMintAttestation",
            json!([{
                "transferId": transfer_id,
                "attester": "validator-0",
                "scheme": "mldsa65",
                "publicKey": format!("0x{}", alloy_primitives::hex::encode(&pk)),
                "signature": format!("0x{}", alloy_primitives::hex::encode(sig.as_slice())),
                "mintTxHash": mint_tx,
            }]),
        );
        assert_eq!(ok_att["result"]["accepted"], true, "{ok_att}");
        assert_eq!(ok_att["result"]["verified"], true);
        assert_eq!(ok_att["result"]["status"], "minted");
        assert_eq!(ok_att["result"]["blockHeight"], 2);

        let (_, h) = rpc(at, "/v1/chain/B/rpc", "bvm.getHeight", json!([]));
        assert_eq!(h["result"]["height"], 2);
        assert_eq!(h["result"]["transferCount"], 1);
    });
}

#[test]
fn mchain_and_tchain_aliases_share_state_committee_and_keysets() {
    on_big_stack(|| {
        let (qchain, b1, _) = load_golden_qchain();
        qchain.accept_qblock(b1).unwrap();
        let suite = NativeChainSuite::new_in_memory(qchain, test_committee_provider());
        let serving = suite
            .register_on_rpc(Rpc::new(1, "hanzod/v0.2.6-test"))
            .listen("127.0.0.1:0".parse().unwrap())
            .expect("listen");
        let at = serving.addr();

        // Both /v1/chain/M/rpc (mvm.*) and /v1/chain/T/rpc (tvm.*) work identically
        for (path, prefix) in [
            ("/v1/chain/M/rpc", "mvm"),
            ("/v1/chain/T/rpc", "tvm"),
            ("/ext/bc/M/rpc", "mvm"),
            ("/ext/bc/T/rpc", "tvm"),
        ] {
            let (code, comm) = rpc(at, path, &format!("{prefix}.getCommittee"), json!([]));
            assert_eq!(code, 200, "{path}");
            assert_eq!(comm["result"]["committeeSize"], 5);
            assert_eq!(comm["result"]["threshold"], 4);
            assert_eq!(comm["result"]["epoch"], 1);

            let (code, ks) = rpc(at, path, &format!("{prefix}.getKeySet"), json!([]));
            assert_eq!(code, 200, "{path}");
            let keysets = ks["result"]["keySets"].as_array().unwrap();
            assert_eq!(keysets.len(), 4, "cggmp21, frost, mldsa65, pulsar65");

            let (code, pulsar_ks) = rpc(at, path, &format!("{prefix}.getKeySet"), json!(["pulsar65"]));
            assert_eq!(code, 200, "{path}");
            assert_eq!(pulsar_ks["result"]["protocol"], "pulsar65");
            assert!(pulsar_ks["result"]["groupPublicKey"].as_str().unwrap().starts_with("0x"));
        }

        // Submit signing request via M-Chain (mvm.submitSignRequest), read back via T-Chain (tvm.getSignRequest)
        let msg_hash = "0x3333333333333333333333333333333333333333333333333333333333333333";
        let (_, sub) = rpc(
            at,
            "/v1/chain/M/rpc",
            "mvm.submitSignRequest",
            json!([{
                "protocol": "cggmp21",
                "messageHash": msg_hash,
                "requester": "bridge-relayer",
                "nonce": 1,
            }]),
        );
        assert_eq!(sub["result"]["accepted"], true, "{sub}");
        assert_eq!(sub["result"]["blockHeight"], 1);
        let req_id = sub["result"]["requestId"].as_str().unwrap().to_string();
        let blk_hash = sub["result"]["blockHash"].as_str().unwrap().to_string();

        let (_, got) = rpc(at, "/v1/chain/T/rpc", "tvm.getSignRequest", json!([req_id]));
        assert_eq!(got["result"]["protocol"], "cggmp21");
        assert_eq!(got["result"]["status"], "pending");
        assert_eq!(got["result"]["threshold"], 4);

        let (_, th) = rpc(at, "/v1/chain/T/rpc", "tvm.getHeight", json!([]));
        assert_eq!(th["result"]["height"], 1);
        let (_, tb) = rpc(at, "/v1/chain/T/rpc", "tvm.getBlock", json!([blk_hash]));
        assert_eq!(tb["result"]["height"], 1);
        let (_, tbh) = rpc(at, "/v1/chain/T/rpc", "tvm.getBlockByHeight", json!([1]));
        assert_eq!(tbh["result"]["hash"], blk_hash);
        let (_, tst) = rpc(at, "/v1/chain/T/rpc", "tvm.getStatus", json!([]));
        assert_eq!(tst["result"]["chain"], "M");
        assert_eq!(tst["result"]["totalSignRequests"], 1);

        // Unknown protocol rejected
        let (_, bad) = rpc(
            at,
            "/v1/chain/M/rpc",
            "mvm.submitSignRequest",
            json!([{"protocol": "rsa1024", "messageHash": msg_hash, "requester": "x"}]),
        );
        assert!(bad["error"]["message"].as_str().unwrap().contains("unsupported"), "{bad}");
    });
}

#[test]
fn fchain_zchain_achain_end_to_end_and_strict_pq_gates() {
    on_big_stack(|| {
        let (qchain, b1, _) = load_golden_qchain();
        qchain.accept_qblock(b1).unwrap();
        let suite = NativeChainSuite::new_in_memory(qchain, test_committee_provider());
        let serving = suite
            .register_on_rpc(Rpc::new(1, "hanzod/v0.2.6-test"))
            .listen("127.0.0.1:0".parse().unwrap())
            .expect("listen");
        let at = serving.addr();

        // --- F-Chain ---
        let (_, f_sub) = rpc(
            at,
            "/v1/chain/F/rpc",
            "fvm.submitCiphertextTask",
            json!([{
                "scheme": "tfhe",
                "operation": "add",
                "ciphertext": "0xdeadbeefcafebabe0102030405060708",
                "requester": "0x4444444444444444444444444444444444444444",
                "nonce": 1,
            }]),
        );
        assert_eq!(f_sub["result"]["accepted"], true, "{f_sub}");
        assert_eq!(f_sub["result"]["blockHeight"], 1);
        let task_id = f_sub["result"]["taskId"].as_str().unwrap().to_string();
        let f_blk_hash = f_sub["result"]["blockHash"].as_str().unwrap().to_string();

        let (_, f_task) = rpc(at, "/v1/chain/F/rpc", "fvm.getTask", json!([task_id]));
        assert_eq!(f_task["result"]["scheme"], "tfhe");
        assert_eq!(f_task["result"]["ciphertextBytes"], 16);
        let (_, f_h) = rpc(at, "/v1/chain/F/rpc", "fvm.getHeight", json!([]));
        assert_eq!(f_h["result"]["height"], 1);
        let (_, f_b) = rpc(at, "/v1/chain/F/rpc", "fvm.getBlock", json!([f_blk_hash]));
        assert_eq!(f_b["result"]["height"], 1);
        let (_, f_bh) = rpc(at, "/v1/chain/F/rpc", "fvm.getBlockByHeight", json!([1]));
        assert_eq!(f_bh["result"]["hash"], f_blk_hash);
        let (_, f_st) = rpc(at, "/v1/chain/F/rpc", "fvm.getStatus", json!([]));
        assert_eq!(f_st["result"]["chain"], "F");
        assert_eq!(f_st["result"]["totalTasks"], 1);

        // --- Z-Chain ---
        let (_, z_root0) = rpc(at, "/v1/chain/Z/rpc", "zvm.getNoteRoot", json!([]));
        let root0 = z_root0["result"]["noteRoot"].as_str().unwrap().to_string();
        assert_eq!(z_root0["result"]["noteCount"], 0);

        // Classical Groth16 MUST be refused under LP-4015 strict PQ!
        let valid_proof_hex = format!("0x{}", "ab".repeat(64));
        let (_, z_groth) = rpc(
            at,
            "/v1/chain/Z/rpc",
            "zvm.verifyProof",
            json!([{"proofSystem": "groth16", "proofHex": valid_proof_hex}]),
        );
        assert_eq!(z_groth["result"]["valid"], false, "{z_groth}");
        assert!(z_groth["result"]["error"].as_str().unwrap().contains("strict PQ"));

        // Valid STARK-FRI-SHA3 proof with shielded note commitment & nullifier commits a Z-Chain block
        let note_c = "0x5555555555555555555555555555555555555555555555555555555555555555";
        let nullifier = "0x6666666666666666666666666666666666666666666666666666666666666666";
        let (_, z_ok) = rpc(
            at,
            "/v1/chain/Z/rpc",
            "zvm.verifyProof",
            json!([{
                "proofSystem": "stark-fri-sha3",
                "proofHex": valid_proof_hex,
                "noteCommitment": note_c,
                "nullifier": nullifier,
                "commit": true,
            }]),
        );
        assert_eq!(z_ok["result"]["valid"], true, "{z_ok}");
        assert_eq!(z_ok["result"]["committed"], true);
        assert_eq!(z_ok["result"]["blockHeight"], 1);
        assert_ne!(z_ok["result"]["noteRoot"].as_str().unwrap(), root0);
        let z_blk_hash = z_ok["result"]["blockHash"].as_str().unwrap().to_string();

        // Double-spend of same nullifier MUST fail!
        let (_, z_dbl) = rpc(
            at,
            "/v1/chain/Z/rpc",
            "zvm.verifyProof",
            json!([{
                "proofSystem": "stark-fri-sha3",
                "proofHex": valid_proof_hex,
                "nullifier": nullifier,
                "commit": true,
            }]),
        );
        assert_eq!(z_dbl["result"]["valid"], false);
        assert_eq!(z_dbl["result"]["nullifierSpent"], true);

        let (_, z_h) = rpc(at, "/v1/chain/Z/rpc", "zvm.getHeight", json!([]));
        assert_eq!(z_h["result"]["height"], 1);
        let (_, z_b) = rpc(at, "/v1/chain/Z/rpc", "zvm.getBlock", json!([z_blk_hash]));
        assert_eq!(z_b["result"]["height"], 1);
        let (_, z_bh) = rpc(at, "/v1/chain/Z/rpc", "zvm.getBlockByHeight", json!([1]));
        assert_eq!(z_bh["result"]["hash"], z_blk_hash);
        let (_, z_st) = rpc(at, "/v1/chain/Z/rpc", "zvm.getStatus", json!([]));
        assert_eq!(z_st["result"]["chain"], "Z");
        assert_eq!(z_st["result"]["noteCount"], 1);
        assert_eq!(z_st["result"]["nullifierCount"], 1);

        // --- A-Chain ---
        let weights_hash = "0x7777777777777777777777777777777777777777777777777777777777777777";
        let (_, m_reg) = rpc(
            at,
            "/v1/chain/A/rpc",
            "avm.registerModel",
            json!([{
                "modelId": "zen7-35b-a3b",
                "weightsHash": weights_hash,
                "license": "Apache-2.0",
                "publisher": "zenlm",
                "parameters": "35B-A3B",
            }]),
        );
        assert_eq!(m_reg["result"]["accepted"], true, "{m_reg}");
        assert_eq!(m_reg["result"]["blockHeight"], 1);

        let (_, reg_list) = rpc(at, "/v1/chain/A/rpc", "avm.getModelRegistry", json!([]));
        assert_eq!(reg_list["result"]["total"], 1);
        assert_eq!(reg_list["result"]["models"][0]["modelId"], "zen7-35b-a3b");

        let (_, reg_one) =
            rpc(at, "/v1/chain/A/rpc", "avm.getModelRegistry", json!(["zen7-35b-a3b"]));
        assert_eq!(reg_one["result"]["weightsHash"], weights_hash);

        // Submit FIPS 204 ML-DSA-65 signed PoAI attestation
        let (sk, pk) = deterministic_mldsa65(0x77);
        let in_h = hex_arr::<32>("0x8888888888888888888888888888888888888888888888888888888888888888");
        let out_h = hex_arr::<32>("0x9999999999999999999999999999999999999999999999999999999999999999");
        let digest = AChainVm::attestation_digest("zen7-35b-a3b", "node-dgx-01", &in_h, &out_h, 4096, 1, 9);
        let sig = sk
            .expanded_key()
            .sign_deterministic(&digest, &[])
            .expect("sign poai")
            .encode();

        let (_, att_res) = rpc(
            at,
            "/v1/chain/A/rpc",
            "avm.submitAttestation",
            json!([{
                "modelId": "zen7-35b-a3b",
                "workerId": "node-dgx-01",
                "inputHash": format!("0x{}", alloy_primitives::hex::encode(in_h)),
                "outputHash": format!("0x{}", alloy_primitives::hex::encode(out_h)),
                "computeUnits": 4096,
                "epoch": 1,
                "nonce": 9,
                "sigScheme": "ml-dsa-65",
                "publicKey": format!("0x{}", alloy_primitives::hex::encode(&pk)),
                "signature": format!("0x{}", alloy_primitives::hex::encode(sig.as_slice())),
            }]),
        );
        assert_eq!(att_res["result"]["accepted"], true, "{att_res}");
        assert_eq!(att_res["result"]["verified"], true);
        assert_eq!(att_res["result"]["blockHeight"], 2);
        let att_id = att_res["result"]["attestationId"].as_str().unwrap().to_string();
        let a_blk2_hash = att_res["result"]["blockHash"].as_str().unwrap().to_string();

        let (_, got_att) = rpc(at, "/v1/chain/A/rpc", "avm.getAttestation", json!([att_id]));
        assert_eq!(got_att["result"]["modelId"], "zen7-35b-a3b");
        assert_eq!(got_att["result"]["verified"], true);
        let (_, a_h) = rpc(at, "/v1/chain/A/rpc", "avm.getHeight", json!([]));
        assert_eq!(a_h["result"]["height"], 2);
        let (_, a_b) = rpc(at, "/v1/chain/A/rpc", "avm.getBlock", json!([a_blk2_hash]));
        assert_eq!(a_b["result"]["height"], 2);
        let (_, a_bh) = rpc(at, "/v1/chain/A/rpc", "avm.getBlockByHeight", json!([2]));
        assert_eq!(a_bh["result"]["hash"], a_blk2_hash);
        let (_, a_st) = rpc(at, "/v1/chain/A/rpc", "avm.getStatus", json!([]));
        assert_eq!(a_st["result"]["chain"], "A");
        assert_eq!(a_st["result"]["attestationCount"], 1);
        assert_eq!(a_st["result"]["modelCount"], 1);
    });
}

#[test]
fn discovery_v1_chains_and_journal_persistence_across_restart() {
    on_big_stack(|| {
        let scratch = Scratch::new("persist-discover");
        let qdir = scratch.0.join("qchain");
        let root: Value = serde_json::from_str(GOLDEN_QBLOCK_VECTORS).expect("parse golden");
        let ec = &root["epoch_commitment"];
        let commitment = EpochCommitment {
            epoch: ec["epoch"].as_u64().unwrap(),
            zchain_state_root: hex_arr::<48>(ec["zchain_state_root_hex"].as_str().unwrap()),
            validator_set_root: hex_arr::<48>(ec["validator_set_root_hex"].as_str().unwrap()),
            committee_root: hex_arr::<48>(ec["committee_root_hex"].as_str().unwrap()),
            dkg_transcript_root: hex_arr::<48>(ec["dkg_transcript_root_hex"].as_str().unwrap()),
            group_public_key_hash: hex_arr::<48>(ec["group_public_key_hash_hex"].as_str().unwrap()),
            group_public_key: alloy_primitives::hex::decode(
                root["group_public_key_hex"].as_str().unwrap(),
            )
            .unwrap(),
        };
        let genesis_tip = hex_arr::<32>(root["cases"][0]["chain_tip_hash_hex"].as_str().unwrap());
        let qb1 = QBlock::unmarshal(
            &alloy_primitives::hex::decode(root["cases"][0]["wire_hex"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let qchain = Arc::new(QChainVm::open(&qdir, genesis_tip).expect("open qchain"));
        qchain.register_epoch_commitment(commitment).unwrap();
        qchain.accept_qblock(qb1).unwrap();

        // Boot durable suite, commit blocks on B/M/F/Z/A, verify /v1/chains live heights!
        {
            let suite = NativeChainSuite::open(&scratch.0, qchain.clone(), test_committee_provider())
                .expect("open suite");
            let c_evm = Arc::new(Evm::new(lux_evm::genesis::localnet()));
            let hanzo_evm = Arc::new(Evm::new(lux_evm::genesis::localnet()));
            let zoo_evm = Arc::new(Evm::new(lux_evm::genesis::localnet()));

            let mut rpc_srv = Rpc::new(1, "hanzod/v0.2.6-test");
            rpc_srv = rpc_srv.with_meta(
                "c",
                c_evm.clone(),
                ChainMeta::evm("C", "lux/mainnet", "lux", "mainnet", 1, 96369, vec!["C".into(), "C-MAINNET".into()]),
            );
            rpc_srv = rpc_srv.with_alias("c-mainnet", "c", c_evm);
            rpc_srv = rpc_srv.with_meta(
                "hanzo",
                hanzo_evm,
                ChainMeta::evm("HANZO", "hanzo/mainnet", "hanzo", "mainnet", 1, 36963, vec!["HANZO".into()]),
            );
            rpc_srv = rpc_srv.with_meta(
                "zoo",
                zoo_evm,
                ChainMeta::evm("ZOO", "zoo/mainnet", "zoo", "mainnet", 1, 200200, vec!["ZOO".into()]),
            );
            rpc_srv = suite.register_on_rpc(rpc_srv);
            let serving = rpc_srv
                .listen("127.0.0.1:0".parse().unwrap())
                .expect("listen");
            let at = serving.addr();

            // Commit 1 block on each of B, M, F, Z, A
            let (_, r) = rpc(
                at,
                "/v1/chain/B/rpc",
                "bvm.submitLockProof",
                json!([{
                    "sourceChainId": 96369, "destChainId": 36963, "token": "LUX",
                    "sender": "0xaaa", "recipient": "0xbbb", "amount": "500", "nonce": 1,
                    "lockTxHash": "0x1010101010101010101010101010101010101010101010101010101010101010",
                }]),
            );
            assert_eq!(r["result"]["accepted"], true);
            let (_, r) = rpc(
                at,
                "/v1/chain/M/rpc",
                "mvm.submitSignRequest",
                json!([{
                    "protocol": "frost", "requester": "relayer",
                    "messageHash": "0x2020202020202020202020202020202020202020202020202020202020202020",
                }]),
            );
            assert_eq!(r["result"]["accepted"], true);
            let (_, r) = rpc(
                at,
                "/v1/chain/F/rpc",
                "fvm.submitCiphertextTask",
                json!([{
                    "scheme": "ckks", "operation": "dot", "requester": "client",
                    "ciphertext": "0x0102030405060708",
                }]),
            );
            assert_eq!(r["result"]["accepted"], true);
            let (_, r) = rpc(
                at,
                "/v1/chain/Z/rpc",
                "zvm.verifyProof",
                json!([{
                    "proofSystem": "stark-fri-sha3",
                    "proofHex": format!("0x{}", "cd".repeat(48)),
                    "noteCommitment": "0x3030303030303030303030303030303030303030303030303030303030303030",
                    "commit": true,
                }]),
            );
            assert_eq!(r["result"]["committed"], true);
            let (_, r) = rpc(
                at,
                "/v1/chain/A/rpc",
                "avm.registerModel",
                json!([{
                    "modelId": "zen7-35b-a3b", "publisher": "zenlm",
                    "weightsHash": "0x4040404040404040404040404040404040404040404040404040404040404040",
                }]),
            );
            assert_eq!(r["result"]["accepted"], true);

            // Check GET /v1/chains returns all 3 EVM + 6 native chains with live heights!
            let (code, disc) = http(at, "GET", "/v1/chains", "");
            assert_eq!(code, 200);
            assert_eq!(disc["evmCount"], 3);
            assert_eq!(disc["nativeCount"], 6);
            assert_eq!(disc["count"], 9);

            let by_id: std::collections::BTreeMap<String, Value> = disc["chains"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| (c["id"].as_str().unwrap().to_string(), c.clone()))
                .collect();
            for id in ["C", "HANZO", "ZOO", "Q", "B", "M", "F", "Z", "A"] {
                assert!(by_id.contains_key(id), "missing {id} in /v1/chains");
                assert_eq!(by_id[id]["healthy"], true, "{id} healthy");
                assert_eq!(by_id[id]["rpcPath"], format!("/v1/chain/{id}/rpc"));
            }
            assert_eq!(by_id["C"]["type"], "evm");
            assert_eq!(by_id["C"]["chainId"], 96369);
            assert_eq!(by_id["HANZO"]["chainId"], 36963);
            assert_eq!(by_id["ZOO"]["chainId"], 200200);
            assert_eq!(by_id["M"]["aliases"], json!(["M", "T"]));
            assert_eq!(
                by_id["M"]["aliasRpcPaths"],
                json!(["/v1/chain/M/rpc", "/v1/chain/T/rpc"])
            );
            for id in ["Q", "B", "M", "F", "Z", "A"] {
                assert_eq!(by_id[id]["type"], "native", "{id}");
                assert_eq!(by_id[id]["height"], 1, "{id} live height should be 1");
            }

            // info.getChains returns the same discovery payload
            let (code, info_chains) = rpc(at, "/v1/info", "info.getChains", json!([]));
            assert_eq!(code, 200);
            assert_eq!(info_chains["result"]["count"], 9);

            // All chain health endpoints return 200 healthy
            for alias in ["C", "HANZO", "ZOO", "Q", "B", "M", "T", "F", "Z", "A"] {
                let (code, h) = http(at, "GET", &format!("/v1/chain/{alias}/health"), "");
                assert_eq!(code, 200, "health {alias}");
                assert_eq!(h["healthy"], true, "health {alias}");
            }
        }

        // Simulate a torn crash write at the tail of B-Chain's blocks.log
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(scratch.0.join("bchain").join("blocks.log"))
                .expect("open bchain log");
            f.write_all(&[0x00, 0x00, 0x00, 0x42, 0xde, 0xad, 0xbe]).unwrap();
        }

        // Reopen from disk — every single native chain recovers height 1 cleanly!
        let qchain2 = Arc::new(QChainVm::open(&qdir, genesis_tip).expect("reopen qchain"));
        assert_eq!(qchain2.height(), 1);
        let reopened = NativeChainSuite::open(&scratch.0, qchain2, test_committee_provider())
            .expect("reopen suite");
        assert_eq!(reopened.bchain.height(), 1);
        assert_eq!(reopened.mchain.height(), 1);
        assert_eq!(reopened.fchain.height(), 1);
        assert_eq!(reopened.zchain.height(), 1);
        assert_eq!(reopened.achain.height(), 1);

        // Verify replayed state (transfers, requests, tasks, notes, models) survived restart
        let serving2 = reopened
            .register_on_rpc(Rpc::new(1, "hanzod/v0.2.6-test"))
            .listen("127.0.0.1:0".parse().unwrap())
            .expect("listen");
        let at2 = serving2.addr();
        assert_eq!(
            rpc(at2, "/v1/chain/B/rpc", "bvm.listTransfers", json!([])).1["result"]["total"],
            1
        );
        assert_eq!(
            rpc(at2, "/v1/chain/M/rpc", "mvm.getStatus", json!([])).1["result"]["totalSignRequests"],
            1
        );
        assert_eq!(
            rpc(at2, "/v1/chain/F/rpc", "fvm.getStatus", json!([])).1["result"]["totalTasks"],
            1
        );
        assert_eq!(
            rpc(at2, "/v1/chain/Z/rpc", "zvm.getNoteRoot", json!([])).1["result"]["noteCount"],
            1
        );
        assert_eq!(
            rpc(at2, "/v1/chain/A/rpc", "avm.getModelRegistry", json!([])).1["result"]["total"],
            1
        );
    });
}

#[test]
fn native_block_wire_codec_round_trips_and_rejects_tampering() {
    use lux_node::native_chains::NativeBlock;
    use sha3::{Digest, Sha3_256};

    let payload = br#"{"op":"test","v":1}"#.to_vec();
    let payload_root: [u8; 32] = Sha3_256::digest(&payload).into();
    let blk = NativeBlock {
        version: 1,
        chain_code: b'B',
        height: 42,
        timestamp: 1_789_776_000,
        parent_hash: [0x11; 32],
        state_root: [0x22; 32],
        payload_root,
        qchain_height: 7451,
        qchain_tip_hash: [0x33; 32],
        qchain_epoch: 1,
        kind: "lock_proof".to_string(),
        payload,
    };

    let wire = blk.marshal();
    let decoded = NativeBlock::unmarshal(&wire).expect("round-trip decode");
    assert_eq!(decoded, blk);
    assert_eq!(decoded.hash(), blk.hash());

    // Truncation rejected
    assert!(NativeBlock::unmarshal(&wire[..wire.len() - 1]).is_err());

    // Trailing bytes rejected
    let mut extended = wire.clone();
    extended.push(0x99);
    assert!(NativeBlock::unmarshal(&extended).is_err());

    // Payload tamper rejected via payload_root check
    let mut tampered = wire.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(NativeBlock::unmarshal(&tampered).is_err());
}

#[test]
fn pulsar_receipts_require_both_signatures_and_a_finalized_epoch() {
    use alloy_primitives::hex::encode_prefixed;
    use lux_node::{native_chains::MChainVm, vm::Vm};
    on_big_stack(|| {
        let (golden, mut block, _) = load_golden_qchain();
        let (sk, pk) = deterministic_mldsa65(93);
        let sign = |msg: &[u8]| {
            sk.expanded_key().sign_deterministic(msg, &[])
                .unwrap()
                .encode()
                .as_slice()
                .to_vec()
        };
        let mut ec = golden.latest_epoch_commitment().unwrap();
        ec.epoch = 1;
        ec.group_public_key = pk;
        ec.group_public_key_hash = lux_node::qchain::group_public_key_hash(&ec.group_public_key);
        block.group_public_key_hash = ec.group_public_key_hash;
        block.pulsar_threshold_signature = sign(&block.transcript_hash());
        let q = Arc::new(QChainVm::new_in_memory(block.parent_qblock_hash));
        q.register_epoch_commitment(ec.clone()).unwrap();
        let dir = Scratch::new("sign-receipts");
        let open = || MChainVm::open(&dir.0, q.clone(), test_committee_provider()).unwrap();
        let m = open();
        let digest = [33u8; 32];
        let request = |nonce| json!([{"protocol":"pulsar65","messageHash":encode_prefixed(digest),"requester":"fixture","nonce":nonce}]);
        let unanchored = m.call("mvm.submitSignRequest", &request(0)).unwrap();
        assert!(m
            .call("mvm.getReceiptDigest", &json!([unanchored["requestId"]]))
            .is_err());
        q.accept_qblock(block).unwrap();
        let new = m.call("mvm.submitSignRequest", &request(1)).unwrap();
        let id = &new["requestId"];
        let query = json!([id]);
        let challenge = m.call("mvm.getReceiptDigest", &query).unwrap();
        let h = hex_arr::<32>(challenge["receiptDigest"].as_str().unwrap());
        let submit = |payload: &Value| m.call("mvm.submitSignResult", &json!([payload]));
        let proof = json!({"requestId":id,"signature":encode_prefixed(sign(&digest)),"receiptSignature":encode_prefixed(sign(&h))});
        for field in ["signature", "receiptSignature"] {
            let mut bad = proof.clone();
            bad[field] = json!(encode_prefixed(sign(&[42; 32])));
            assert!(submit(&bad).is_err());
        }
        let other = m.call("mvm.submitSignRequest", &request(2)).unwrap();
        let mut replay = proof.clone();
        replay["requestId"] = other["requestId"].clone();
        assert!(submit(&replay).is_err());
        assert_eq!(m.height(), 3);
        let completed = submit(&proof).unwrap();
        // Same synthetic response consumed by Go's independent CIRCL verifier.
        let fixture: Value = serde_json::from_str(include_str!("vectors/rust-mvm-receipt.json")).unwrap();
        assert_eq!(fixture["publicKey"], encode_prefixed(&ec.group_public_key));
        let mut observed = completed.clone();
        observed["timestamp"] = fixture["result"]["timestamp"].clone();
        assert_eq!(observed, fixture["result"]);
        assert_eq!(completed["status"], "completed");
        assert_eq!(completed["signature"], proof["signature"]);
        assert!(submit(&proof).is_err());
        assert_eq!(m.height(), 4);
        ec.epoch = 2;
        q.register_epoch_commitment(ec).unwrap();
        assert!(submit(&replay).is_err());
        drop(m);
        let restored = open();
        assert_eq!(
            restored.call("tvm.getSignRequest", &query).unwrap(),
            completed
        );
        assert_eq!(
            restored.call("mvm.getStatus", &json!([])).unwrap()["completedSignRequests"],
            1
        );
    })
}

#[test]
fn receipt_matches_go_and_cpp_hanzo_to_zoo_vector() {
    use lux_node::native_chains::mchain::receipt_digest;
    let id = hex_arr::<32>("00ec7d51844594e550a77b22ca93519b4bde4debf06fc979bc20d00476e84afa");
    let message = hex_arr::<32>("76fa6159eec1a70eecdfd5010e885797656d3978edf092b6ff0d1656040f7bbd");
    let expected = hex_arr::<32>("f40e471e2db1d509bf3934f644d54d8e69e35cd872f8e20f7a569ff05eaa67e4");
    assert_eq!(receipt_digest(&id, &message, 1, &[0x42; 48], &[0x66; 32]), expected);
    assert_ne!(receipt_digest(&id, &message, 2, &[0x42; 48], &[0x66; 32]), expected);
}

/// Offline interoperability only. The Go peer owns a disposable 4-of-5 test
/// committee. No production keys, RPC servers or destination transactions.
#[test]
#[ignore = "requires the Pulsar Go test peer in PULSAR_TEST_PEER"]
fn pulsar_four_of_five_q_m_b_receipt() {
    use alloy_primitives::hex::{decode, encode, encode_prefixed};
    use lux_node::{native_chains::MChainVm, vm::Vm};
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    on_big_stack(|| {
        let mut child = Command::new(std::env::var_os("PULSAR_TEST_PEER").unwrap())
            .args(["-test.run=^TestMVMReceiptPeer$", "-test.timeout=45s"])
            .env("MVM_OFFLINE_PEER", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut tx = child.stdin.take().unwrap();
        let mut rx = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut receive = |tag: &str| {
            let line = rx.next().expect("peer exited").unwrap();
            let (label, bytes) = line.split_once(' ').expect("missing response");
            assert_eq!(label, tag, "unexpected test peer output");
            decode(bytes).unwrap()
        };
        let pk = receive("public");
        let mut sign = |tag: &str, msg: &[u8; 32]| {
            writeln!(tx, "{}", encode(msg)).unwrap();
            receive(tag)
        };
        let (golden, mut block, _) = load_golden_qchain();
        let mut ec = golden.latest_epoch_commitment().unwrap();
        ec.epoch = 1;
        ec.group_public_key = pk;
        ec.group_public_key_hash = lux_node::qchain::group_public_key_hash(&ec.group_public_key);
        block.group_public_key_hash = ec.group_public_key_hash;
        block.pulsar_threshold_signature = sign("qblock", &block.transcript_hash());
        let q = Arc::new(QChainVm::new_in_memory(block.parent_qblock_hash));
        q.register_epoch_commitment(ec.clone()).unwrap();
        q.accept_qblock(block.clone()).unwrap();
        let b = BChainVm::new_in_memory(q.clone());
        let m = MChainVm::new_in_memory(q.clone(), test_committee_provider());
        let lock = json!([{
            "sourceChainId":96369,"destChainId":36963,"token":"LUX","amount":"100",
            "sender":"0x1000000000000000000000000000000000000001",
            "recipient":"0x2000000000000000000000000000000000000002",
            "nonce":7,"lockTxHash":encode_prefixed([17u8;32]),"lockBlockHeight":42,
            "qblockWireHex":encode_prefixed(block.marshal())
        }]);
        let locked = b.call("bvm.submitLockProof", &lock).unwrap();
        assert_eq!(locked["accepted"], true);
        assert!(b.call("bvm.submitLockProof", &lock).is_err());
        let transfer = hex_arr::<32>(locked["transferId"].as_str().unwrap());
        let digest = BChainVm::mint_attestation_digest(&transfer, 36963, "100");
        let req = json!([{"protocol":"pulsar65","requester":"fixture","nonce":7,"messageHash":encode_prefixed(digest)}]);
        let record = m.call("mvm.submitSignRequest", &req).unwrap();
        let id = &record["requestId"];
        let challenge = m.call("mvm.getReceiptDigest", &json!([id])).unwrap();
        let h = hex_arr::<32>(challenge["receiptDigest"].as_str().unwrap());
        let signature = sign("mint", &digest);
        let receipt = sign("receipt", &h);
        assert!(child.wait().unwrap().success());
        let proof = json!([{"requestId":id,"signature":encode_prefixed(signature),"receiptSignature":encode_prefixed(receipt)}]);
        let completed = m.call("mvm.submitSignResult", &proof).unwrap();
        assert_eq!(completed["status"], "completed");
        if let Some(client) = std::env::var_os("MVM_HTTP_CLIENT") {
            // Replay into a fresh VM through the Go client's HTTP transport.
            let suite = NativeChainSuite::new_in_memory(q.clone(), test_committee_provider());
            let serving = suite
                .register_on_rpc(Rpc::new(1, "hanzod/test"))
                .listen("127.0.0.1:0".parse().unwrap())
                .unwrap();
            let mut peer = Command::new(client)
                .args(["-test.run=^TestRustReceiptHTTP$", "-test.timeout=30s", "-test.v"])
                .env("MVM_LOOPBACK_TEST", "1")
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            let input = json!({
                "port":serving.addr().port(),
                "key":ec.group_public_key,
                "tip":encode_prefixed(q.tip_snapshot().1),
                "result":completed
            });
            serde_json::to_writer(peer.stdin.take().unwrap(), &input).unwrap();
            assert!(peer.wait().unwrap().success());
            let remote = suite.mchain.call("mvm.getSignRequest", &json!([id])).unwrap();
            assert_eq!(remote["status"], "completed");
            assert_eq!(remote["receiptDigest"], completed["receiptDigest"]);
        }
        assert!(m.call("mvm.submitSignResult", &proof).is_err());
        let attestation = json!([{"transferId":locked["transferId"],"scheme":"pulsar65",
            "attester":"pulsar65-epoch-1","signature":completed["signature"]}]);
        let result = b.call("bvm.submitMintAttestation", &attestation).unwrap();
        assert_eq!(result["verified"], true);
        assert!(b.call("bvm.submitMintAttestation", &attestation).is_err());
        assert_eq!(
            b.call("bvm.getStatus", &json!([])).unwrap()["mintedTransfers"],
            0
        );
        if std::env::var_os("MVM_PRINT_PUBLIC_FIXTURE").is_some() {
            println!(
                "PUBLIC_FIXTURE {}",
                json!({"publicKey":encode_prefixed(ec.group_public_key),"result":completed})
            );
        }
    });
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Shared normative cross-client cryptographic test vectors (Go / Rust / C++).
//!
//! Reads the byte-identical `normative_crypto_vectors.json` verified by Go
//! (`lux.network/consensus/validator/pop`), C++ (`luxcpp/crypto` and `lux-cpp/node`),
//! and proves `hanzo-chain` + `lux-node` + `lux-consensus` agree byte-for-byte on:
//!   1. `NODE_ID_V1` derivation (LP-10602 / LP-10603)
//!   2. LP-10603 BLS12-381 chain-scoped PoP + legacy V1 registration PoP
//!   3. FIPS 204 ML-DSA-65 deterministic context-string signing & verification
//!   4. FIPS 203 ML-KEM-768 decapsulation & fresh encapsulation round-trip

use hanzo_chain::pop::{self, PopPolicy, PopVersion};
use lux_consensus::pop::PopError;
use lux_node::engine::Committee;
use lux_node::pq;
use ml_dsa::{ExpandedSigningKey, MlDsa65};
use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
use ml_kem::ml_kem_768::{DecapsulationKey, EncapsulationKey, MlKem768};
use serde_json::Value;
use sha3::digest::{ExtendableOutput, Update, XofReader};

const VECTORS_JSON: &str = include_str!("vectors/normative_crypto_vectors.json");

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("valid hex")
}

fn left_encode(mut value: u64) -> Vec<u8> {
    let mut bytes = [0u8; 8];
    let mut n = 0usize;
    loop {
        bytes[7 - n] = (value & 0xff) as u8;
        value >>= 8;
        n += 1;
        if value == 0 {
            break;
        }
    }
    let mut out = Vec::with_capacity(1 + n);
    out.push(n as u8);
    out.extend_from_slice(&bytes[8 - n..]);
    out
}

fn derive_node_id_with_chain(chain: &[u8; 32], scheme: u8, pk: &[u8]) -> [u8; 20] {
    let mut input = Vec::with_capacity(pk.len() + 64);
    for (field, bits) in [
        (&b"NODE_ID_V1"[..], (b"NODE_ID_V1".len() * 8) as u64),
        (&chain[..], 32u64 * 8),
        (&[scheme][..], 8u64),
        (pk, (pk.len() * 8) as u64),
    ] {
        input.extend_from_slice(&left_encode(bits));
        input.extend_from_slice(field);
    }
    let mut digest = [0u8; 48];
    let mut h = sha3::Shake256::default();
    h.update(&input);
    h.finalize_xof().read(&mut digest);
    let mut id = [0u8; 20];
    id.copy_from_slice(&digest[..20]);
    id
}

#[test]
fn shared_vectors_node_id_v1_matches_go_and_cpp() {
    let v: Value = serde_json::from_str(VECTORS_JSON).expect("parse vectors");
    let sec = &v["node_id_v1"];
    assert_eq!(sec["domain"].as_str(), Some("NODE_ID_V1"));

    for tc in sec["cases"].as_array().expect("cases") {
        let name = tc["name"].as_str().unwrap();
        let chain: [u8; 32] = unhex(&tc["chain_id"]).try_into().unwrap();
        let scheme = tc["scheme"].as_u64().unwrap() as u8;
        let pk = unhex(&tc["public_key"]);
        let want: [u8; 20] = unhex(&tc["node_id"]).try_into().unwrap();

        let got = derive_node_id_with_chain(&chain, scheme, &pk);
        assert_eq!(got, want, "node_id_v1/{name} mismatch");

        if chain == [0u8; 32] {
            assert_eq!(
                pq::name(&pk),
                want,
                "lux_node::pq::name must match Go NODE_ID_V1 at chain zero"
            );
        }
    }
}

#[test]
fn shared_vectors_lp10603_pop_and_v1_matches_go_and_cpp() {
    let v: Value = serde_json::from_str(VECTORS_JSON).expect("parse vectors");
    let sec = &v["lp10603_pop"];

    assert_eq!(
        sec["dst"].as_str().unwrap().as_bytes(),
        pop::POP_DST,
        "POP DST mismatch"
    );
    assert_eq!(
        hex::encode(pop::chain_id(36963)),
        sec["chain_id_hanzo_mainnet"].as_str().unwrap(),
        "Hanzo mainnet chain_id(36963) mismatch"
    );
    assert_eq!(
        hex::encode(pop::chain_id(36962)),
        sec["chain_id_hanzo_testnet"].as_str().unwrap(),
        "Hanzo testnet chain_id(36962) mismatch"
    );

    let mldsa_pk = unhex(&v["mldsa65_ctx_det"]["public_key"]);

    for tc in sec["cases"].as_array().expect("cases") {
        let name = tc["name"].as_str().unwrap();
        let ver = match tc["version"].as_str().unwrap() {
            "v2_lp10603" => PopVersion::V2Lp10603,
            "v1_node_bound" => PopVersion::V1NodeBound,
            other => panic!("unexpected version {other}"),
        };
        let chain: [u8; 32] = unhex(&tc["chain_id"]).try_into().unwrap();
        let node: [u8; 20] = unhex(&tc["node_id"]).try_into().unwrap();
        let pk = unhex(&tc["pubkey"]);
        let proof = unhex(&tc["proof"]);
        let accepted = tc["accepted"].as_bool().unwrap();

        let expected_msg = tc["message"].as_str().unwrap();
        if !expected_msg.is_empty() {
            let got_msg = pop::claim_bytes(ver, &chain, &node, &pk).expect("claim_bytes");
            assert_eq!(hex::encode(&got_msg), expected_msg, "claim bytes mismatch for {name}");
            if ver == PopVersion::V2Lp10603 {
                assert_eq!(
                    Committee::claim(&chain, &node, &pk),
                    got_msg,
                    "Committee::claim must equal PopVersion::V2Lp10603 claim_bytes"
                );
            }
        }

        let res = pop::verify(ver, &chain, &node, &pk, &proof);
        if accepted {
            assert_eq!(res, Ok(()), "expected accept for {name}, got {res:?}");
            if ver == PopVersion::V2Lp10603 {
                // Also verify end-to-end through lux_node::engine::Committee!
                let line = Committee::line(&mldsa_pk, &pk, &proof);
                let committee = Committee::read(&line, chain).expect("committee read");
                committee.set().expect("committee set must admit valid LP-10603 vector");

                // And strict policy accepts V2
                assert_eq!(
                    pop::verify_with_policy(PopPolicy::StrictLp10603, &chain, &node, &pk, &proof),
                    Ok(PopVersion::V2Lp10603)
                );
            }
        } else {
            let err = res.expect_err(&format!("expected refusal for {name}"));
            match tc["error"].as_str().unwrap() {
                "possession" => assert_eq!(err, PopError::Possession, "{name}"),
                "key" => assert_eq!(err, PopError::Key, "{name}"),
                "proof" => assert_eq!(err, PopError::Proof, "{name}"),
                other => panic!("unexpected error class {other}"),
            }
        }
    }
}

#[test]
fn shared_vectors_mldsa65_ctx_det_matches_go_and_cpp() {
    let v: Value = serde_json::from_str(VECTORS_JSON).expect("parse vectors");
    let sec = &v["mldsa65_ctx_det"];
    let pk = unhex(&sec["public_key"]);
    let sk_bytes = unhex(&sec["secret_key"]);

    #[allow(deprecated)]
    let sk = ExpandedSigningKey::<MlDsa65>::from_expanded(
        sk_bytes.as_slice().try_into().expect("4032-byte sk"),
    );

    for tc in sec["cases"].as_array().expect("cases") {
        let name = tc["name"].as_str().unwrap();
        let ctx = tc["ctx"].as_str().unwrap().as_bytes();
        let msg = unhex(&tc["msg_hex"]);
        let want_sig = unhex(&tc["sig_hex"]);

        let got_sig = sk
            .sign_deterministic(&msg, ctx)
            .expect("sign_deterministic")
            .encode()
            .to_vec();
        assert_eq!(
            got_sig, want_sig,
            "mldsa65_ctx_det/{name} Rust signature must match Go & C++ byte-for-byte"
        );

        pq::verify(&pk, &msg, ctx, &got_sig).expect("lux_node::pq::verify must accept");
        let mut wrong_ctx = ctx.to_vec();
        wrong_ctx.extend_from_slice(b"/wrong");
        assert!(
            pq::verify(&pk, &msg, &wrong_ctx, &got_sig).is_err(),
            "mldsa65_ctx_det/{name} wrong context must be refused"
        );
    }
}

#[test]
fn shared_vectors_mlkem768_matches_go_and_cpp() {
    let v: Value = serde_json::from_str(VECTORS_JSON).expect("parse vectors");
    let sec = &v["mlkem768"];
    let pk_bytes = unhex(&sec["public_key"]);
    let sk_bytes = unhex(&sec["secret_key"]);
    let ct_bytes = unhex(&sec["ciphertext"]);
    let want_ss = unhex(&sec["shared_secret"]);

    #[allow(deprecated)]
    let dk = DecapsulationKey::from_expanded(
        sk_bytes.as_slice().try_into().expect("2400-byte mlkem768 sk"),
    )
    .expect("valid mlkem768 dk");
    let got_ss = dk.decapsulate_slice(&ct_bytes).expect("decapsulate");
    assert_eq!(
        got_ss.as_slice(),
        want_ss.as_slice(),
        "ML-KEM-768 decapsulation must match Go & C++ shared secret byte-for-byte"
    );

    // Fresh encapsulate against vector pk + decapsulate with vector sk
    let ek = EncapsulationKey::new(pk_bytes.as_slice().try_into().expect("1184-byte pk"))
        .expect("valid mlkem768 ek");
    let (ct2, ss_a) = ek.encapsulate();
    let ss_b = dk.decapsulate_slice(ct2.as_slice()).expect("decapsulate roundtrip");
    assert_eq!(ss_a.as_slice(), ss_b.as_slice());

    // Fresh keypair roundtrip
    let (dk_fresh, ek_fresh) = MlKem768::generate_keypair();
    let (ct_fresh, ss_1) = ek_fresh.encapsulate();
    let ss_2 = dk_fresh.decapsulate_slice(ct_fresh.as_slice()).expect("fresh decap");
    assert_eq!(ss_1.as_slice(), ss_2.as_slice());
}

// Copyright (C) 2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Cross-client LP-10603 committee PoP known-answer tests (KAT).
//!
//! Fixtures under `tests/vectors/committee/` were published directly by the C++
//! `lux-cpp/node` (`zood --data vN --publish`) with real ML-DSA-65 identities,
//! real compressed BLS12-381 G1 voting keys, and real LP-10603 chain-scoped
//! proofs of possession over `chain(32) ‖ node(20) ‖ key(48)` under
//! `BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`.
//!
//! The expected 20-byte NodeIDs and 32-byte `validators.SetRoot` were computed
//! independently by Go (`luxfi/ids` + `luxfi/validators`).

use lux_consensus::pop::{self, PopError};
use lux_node::engine::{evm_chain_id, Committee};
use lux_node::pq::Identity;

const EXPECTED_CHAIN_HEX: &str = "c066f0c6c80088c742bf27c7e3f8d5ad18a903a4162ba17dba4168e1c51ede87";

const EXPECTED_NAMES: [&str; 4] = [
    "bafa8bdb0612e1c07161b50c705270b835a19b03",
    "dbe40be3fb369a4a21bdbc92ffd15983f4904374",
    "d34f2b65e4d42df87011e4b61dc669cf1a8df4da",
    "21e1c5fb625cec5450231e6d922a42d734ea7329",
];

const EXPECTED_ROOT_HEX: &str = "de34e8d1948f90d09610c8737c6487d494e093ba01680f1a54095a1cdfa696e7";

const FOUR_TXT: &str = include_str!("vectors/committee/four.txt");
const ELSEWHERE_TXT: &str = include_str!("vectors/committee/elsewhere.txt");
const FORGED_TXT: &str = include_str!("vectors/committee/forged.txt");
const NOISY_TXT: &str = include_str!("vectors/committee/noisy.txt");
const EMPTY_TXT: &str = include_str!("vectors/committee/empty.txt");
const SHORT_TXT: &str = include_str!("vectors/committee/short.txt");
const BADHEX_TXT: &str = include_str!("vectors/committee/badhex.txt");
const TWICE_TXT: &str = include_str!("vectors/committee/twice.txt");

#[test]
fn cpp_zood_committee_four_validates_identically_in_rust() {
    let chain = evm_chain_id(31337);
    assert_eq!(alloy_primitives::hex::encode(chain), EXPECTED_CHAIN_HEX);

    let four = Committee::read(FOUR_TXT, chain).expect("four.txt parses");
    assert_eq!(four.len(), 4);
    assert_eq!(four.chain(), chain);

    for (i, m) in four.members().iter().enumerate() {
        assert_eq!(alloy_primitives::hex::encode(m.node), EXPECTED_NAMES[i], "seat {i}");
        assert_eq!(m.identity.len(), 1952);
        assert_eq!(m.key.len(), 48);
        assert_eq!(m.proof.len(), 96);
        assert_eq!(m.weight, 1);
        assert_eq!(four.seat(&m.node), Some(i));
        Committee::verify_pop(&chain, &m.node, &m.key, &m.proof)
            .unwrap_or_else(|e| panic!("seat {i} LP-10603 PoP failed: {e:?}"));
    }

    assert_eq!(alloy_primitives::hex::encode(four.root()), EXPECTED_ROOT_HEX);

    let set = four.set().expect("all four C++ LP-10603 PoPs verify in ValidatorSet");
    assert_eq!(set.len(), 4);
    assert_eq!(set.carried(), 4);
}

#[test]
fn cpp_committee_po_ps_do_not_transfer_across_chains() {
    let chain = evm_chain_id(31337);
    let other_chain = [0x11u8; 32];

    // Reading four.txt under a different chain preserves names and root,
    // but refuses every member's PoP at the door.
    let there = Committee::read(FOUR_TXT, other_chain).expect("parses on another chain");
    assert_eq!(alloy_primitives::hex::encode(there.root()), EXPECTED_ROOT_HEX);
    let err = there.set().expect_err("must refuse proofs scoped to another chain");
    assert!(err.contains("PopInvalid"), "{err}");

    // elsewhere.txt: same four C++ validators published for a different chain.
    let elsewhere = Committee::read(ELSEWHERE_TXT, chain).expect("elsewhere.txt parses");
    for (i, m) in elsewhere.members().iter().enumerate() {
        assert_eq!(alloy_primitives::hex::encode(m.node), EXPECTED_NAMES[i]);
    }
    let err = elsewhere.set().expect_err("elsewhere.txt must be refused here");
    assert!(err.contains("PopInvalid"), "{err}");
}

#[test]
fn cpp_committee_forged_and_bitflipped_proofs_are_refused() {
    let chain = evm_chain_id(31337);

    // forged.txt: validator 0 carries validator 1's valid proof.
    let forged = Committee::read(FORGED_TXT, chain).expect("forged.txt parses");
    assert_eq!(forged.len(), 4);
    let err = forged.set().expect_err("swapped proof must fail");
    assert!(err.contains("PopInvalid"), "{err}");

    // One-bit flip in seat 0's proof fails verification.
    let four = Committee::read(FOUR_TXT, chain).expect("four.txt parses");
    let mut mutated = String::new();
    for (i, m) in four.members().iter().enumerate() {
        let mut proof = m.proof.clone();
        if i == 0 {
            *proof.last_mut().expect("non-empty proof") ^= 0x01;
        }
        mutated.push_str(&Committee::line(&m.identity, &m.key, &proof));
        mutated.push('\n');
    }
    let err = Committee::read(&mutated, chain)
        .expect("parses")
        .set()
        .expect_err("bit-flipped proof must fail");
    assert!(err.contains("PopInvalid"), "{err}");
}

#[test]
fn cpp_committee_noisy_zero_x_and_refusal_fixtures_match() {
    let chain = evm_chain_id(31337);

    let noisy = Committee::read(NOISY_TXT, chain).expect("noisy.txt parses");
    assert_eq!(noisy.len(), 4);
    assert_eq!(alloy_primitives::hex::encode(noisy.root()), EXPECTED_ROOT_HEX);
    assert!(noisy.set().is_ok());

    // 0x-prefixed fields decode and verify identically.
    let mut prefixed = String::new();
    for (i, m) in noisy.members().iter().enumerate() {
        if i == 0 {
            prefixed.push_str(&format!(
                "0x{} 0x{} 0x{}\n",
                alloy_primitives::hex::encode(&m.identity),
                alloy_primitives::hex::encode(&m.key),
                alloy_primitives::hex::encode(&m.proof),
            ));
        } else {
            prefixed.push_str(&Committee::line(&m.identity, &m.key, &m.proof));
            prefixed.push('\n');
        }
    }
    let with_0x = Committee::read(&prefixed, chain).expect("0x-prefixed parses");
    assert_eq!(alloy_primitives::hex::encode(with_0x.root()), EXPECTED_ROOT_HEX);
    assert!(with_0x.set().is_ok());

    // Malformed fixtures are each refused on the exact same clause as C++.
    assert!(Committee::read(EMPTY_TXT, chain)
        .expect_err("empty")
        .contains("a committee with no validators is not a committee"));
    assert!(Committee::read(SHORT_TXT, chain)
        .expect_err("short")
        .contains("line 3: expected <identity> <key> <proof>"));
    assert!(Committee::read(BADHEX_TXT, chain)
        .expect_err("badhex")
        .contains("line 2: proof is not hex"));
    assert!(Committee::read(TWICE_TXT, chain).expect_err("twice").contains("is listed twice"));
}

#[test]
fn rust_lp10603_pop_rejects_node_bound_and_scopes_across_all_nine_environments() {
    let id = Identity::generate().expect("identity");
    let sk = blst::min_pk::SecretKey::key_gen(&[0x33u8; 32], &[]).expect("sk");
    let pk = sk.sk_to_pk().compress();

    // Node-bound PoP (68 bytes, no chain) is rejected on every canonical environment.
    let legacy = pop::sign(&sk, &id.node(), &pk);
    let entries = lux_node::NetworkRegistry::all();
    assert_eq!(entries.len(), 9);
    for entry in entries {
        let chain = entry.blockchain_id();
        assert_eq!(
            Committee::verify_pop(&chain, &id.node(), &pk, &legacy),
            Err(PopError::Possession)
        );
        // Chain-scoped LP-10603 PoP succeeds on its own environment and fails on the other 8.
        let proof = pop::sign_over(&sk, &entry.committee_claim(&id.node(), &pk));
        Committee::verify_pop(&chain, &id.node(), &pk, &proof)
            .expect("chain-scoped PoP verifies on target environment");
        for other in entries {
            if other.network.chain != entry.network.chain {
                assert_eq!(
                    Committee::verify_pop(&other.blockchain_id(), &id.node(), &pk, &proof),
                    Err(PopError::Possession),
                    "PoP for {}/{} must not verify on {}/{}",
                    entry.brand.as_str(),
                    entry.environment.as_str(),
                    other.brand.as_str(),
                    other.environment.as_str(),
                );
            }
        }
    }
}

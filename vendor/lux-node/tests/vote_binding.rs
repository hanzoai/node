// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

use alloy_primitives::hex;
use blst::min_pk::SecretKey;
use lux_consensus::cert::{QuorumCert, ValidatorSet, Vote, DST};
use lux_consensus::finality::{canonical_vote_message, Finality, Position, EMPTY};
use lux_node::engine::{
    aggregate_bls_signature, verify_cert_bls_aggregate_weighted, Committee, Engine, VoteBinding,
    VoteBindingPolicy,
};
use lux_node::pq::Identity;
use lux_node::vm::{Block, Id};

struct DummyBlock {
    height: u64,
    id: Id,
    parent: Id,
    state_root: Id,
}

impl Block for DummyBlock {
    fn id(&self) -> Id {
        self.id
    }
    fn parent(&self) -> Id {
        self.parent
    }
    fn height(&self) -> u64 {
        self.height
    }
    fn timestamp(&self) -> u64 {
        1_700_000_000
    }
    fn bytes(&self) -> Vec<u8> {
        vec![0xaa]
    }
    fn state_root(&self) -> Id {
        self.state_root
    }
    fn payload_root(&self) -> Id {
        EMPTY
    }
}

fn executed_root_vector() -> Id {
    let mut r = [0u8; 32];
    r[0] = 0xde;
    r[1] = 0xad;
    r[2] = 0xbe;
    r[3] = 0xef;
    for (i, b) in r.iter_mut().enumerate().skip(4) {
        *b = i as u8;
    }
    r
}

fn make_committee(chain: Id, seeds: &[[u8; 32]]) -> (Committee, Vec<(Identity, SecretKey)>) {
    let mut lines = Vec::with_capacity(seeds.len());
    let mut keys = Vec::with_capacity(seeds.len());
    for seed in seeds {
        let id = Identity::from_seed(&(*seed).into());
        let sk = SecretKey::key_gen(seed, &[]).expect("BLS keygen");
        let pk = sk.sk_to_pk().compress();
        let claim = Committee::claim(&chain, &id.node(), &pk);
        let proof = lux_consensus::pop::sign_over(&sk, &claim);
        lines.push(Committee::line(id.public(), &pk, &proof));
        keys.push((id, sk));
    }
    let committee = Committee::read(&lines.join("\n"), chain).expect("committee parses");
    (committee, keys)
}

#[test]
fn vote_binding_policy_parse_and_height_gating() {
    assert_eq!(VoteBinding::parse("").unwrap(), VoteBinding::Transport);
    assert_eq!(VoteBinding::parse("TRANSPORT").unwrap(), VoteBinding::Transport);
    assert_eq!(VoteBinding::parse("executed").unwrap(), VoteBinding::Executed);
    assert!(VoteBinding::parse("invalid").is_err());

    let root = [0x7e; 32];
    assert_eq!(VoteBindingPolicy::transport().effective_state_root(999, root), EMPTY);
    assert_eq!(VoteBindingPolicy::executed().effective_state_root(0, root), root);

    let gated = VoteBindingPolicy::upgrade_gated(500);
    assert_eq!(gated.effective(499), VoteBinding::Transport);
    assert_eq!(gated.effective_state_root(499, root), EMPTY);
    assert_eq!(gated.effective(500), VoteBinding::Executed);
    assert_eq!(gated.effective_state_root(500, root), root);
}

#[test]
fn engine_position_respects_vote_binding_policy() {
    let chain = [0x11; 32];
    let seeds = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32], [0x44u8; 32]];
    let (committee, keys) = make_committee(chain, &seeds);
    let root = executed_root_vector();

    let blk_pre = DummyBlock { height: 9, id: [0x21; 32], parent: [0x20; 32], state_root: root };
    let blk_post = DummyBlock { height: 10, id: [0x22; 32], parent: [0x21; 32], state_root: root };

    let eng_transport = Engine::new(keys[0].0.node(), keys[0].1.clone(), &committee, 1, chain)
        .unwrap()
        .with_vote_binding(VoteBindingPolicy::transport());
    assert_eq!(eng_transport.position(&blk_post).execution_state_root, EMPTY);

    let eng_gated = Engine::new(keys[0].0.node(), keys[0].1.clone(), &committee, 1, chain)
        .unwrap()
        .with_vote_binding(VoteBindingPolicy::upgrade_gated(10));
    assert_eq!(eng_gated.position(&blk_pre).execution_state_root, EMPTY);
    assert_eq!(eng_gated.position(&blk_post).execution_state_root, root);
}

#[test]
fn cross_client_bls12381_co_certification_transport_and_executed() {
    let chain = [0x11; 32];
    let wrong_chain = [0x99; 32];
    let seeds = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32], [0x44u8; 32]];
    let (committee, keys) = make_committee(chain, &seeds);
    let set = committee.set().unwrap();
    let exec_root = executed_root_vector();

    // Verify all 4 BLS12-381 public keys match Go (luxfi/consensus) and C++
    // (lux-cpp/node) byte-for-byte.
    let want_pks = [
        "8e5a712e4cb2c51893c27ae19afb3455f3efcc66030dc25e13eb1afc2edf397317a0bb2d28a55513a32d7dcc404be3ba",
        "84640d72d66e4a7be7e62fc909109e8af3034540b68fe9fe6220cf90f0d1bd5d634dea9aef0eec55ca67604671b5cdc4",
        "b4ba9ccea9faac4f0b81846450099e3dc73fb24cb108fa22dd0ed525597d1adeaeda5bae25dd14918ceb70a8ddc9ae7d",
        "b8c60a603491e3da613602a90bb139450d1a3da406e462082adbf8a6cfc1bb49d73b43c74e46a80db6105d5610b2711c",
    ];
    for (i, (_, sk)) in keys.iter().enumerate() {
        assert_eq!(hex::encode(sk.sk_to_pk().compress()), want_pks[i], "v{i} pubkey parity");
    }

    let cases = [
        (
            VoteBindingPolicy::transport(),
            "b1b5c9672187199a7ccccf768fd1f7996b17745ac7a82582e17b62633ec2a311d1dc8412b3f5c3f01ddd6c5026f7b2950bd1c802f98bd656d64c4767cde264fcff3a6258892a489f3808f4e3f9bab42621a654cbee59c2c099b706d4d6a4f29d",
        ),
        (
            VoteBindingPolicy::executed(),
            "b643301f387ef9f4db2930c19a95d92877447e174b91077917ccecd7f122c2ef54e168c9519d339678481800f2ad2f1609ae12ffc1398c1e35ff290d338c2a0ce1a190dc13f9dc35f99a96e9f35d847689652d7a705e54bcc691caa4a4d53c13",
        ),
    ];

    for (policy, want_agg_hex) in cases {
        let pos = policy.normalize_position(Position {
            chain_id: chain,
            height: 42,
            round: 0,
            block_id: [0x22; 32],
            parent_id: [0x33; 32],
            canonical_id: [0x44; 32],
            parent_canonical_id: [0x55; 32],
            execution_state_root: exec_root,
            payload_root: EMPTY,
            validator_set_root: [0x88; 32],
        });
        let msg = canonical_vote_message(&pos, true);
        assert_eq!(msg.len(), 226);

        let votes: Vec<Vote> = keys
            .iter()
            .map(|(id, sk)| Vote {
                node_id: id.node(),
                accept: true,
                signature: sk.sign(&msg, DST, &[]).compress().to_vec(),
            })
            .collect();

        let cert = QuorumCert::assemble(Finality::Quasar, pos.clone(), 3, &votes).unwrap();
        let agg = aggregate_bls_signature(&cert).unwrap();
        assert_eq!(hex::encode(agg), want_agg_hex, "cross-client BLS12-381 aggregate parity");

        // Verify portable wire round-trip (764 bytes, byte-identical to Go & C++).
        let wire = lux_node::ledger::encode(&cert);
        assert_eq!(wire.len(), 764);
        let decoded = lux_node::ledger::decode(&wire).expect("decode portable wire cert");

        decoded.verify_weighted(&set, &set, 1).expect("per-vote weighted verify");
        verify_cert_bls_aggregate_weighted(&decoded, chain, &committee, Some(&agg))
            .expect("BLS aggregate weighted verify");

        // 1. Tampered execution_state_root MUST be rejected.
        let mut tampered = decoded.clone();
        tampered.position.execution_state_root[0] ^= 0xff;
        assert!(tampered.verify_weighted(&set, &set, 1).is_err());
        assert!(
            verify_cert_bls_aggregate_weighted(&tampered, chain, &committee, Some(&agg)).is_err()
        );

        // 2. Wrong chain ID MUST be rejected.
        assert!(verify_cert_bls_aggregate_weighted(&decoded, wrong_chain, &committee, Some(&agg))
            .is_err());

        // 3. Under-quorum (2 of 4 = 50% <= 2/3) MUST be rejected.
        let under = QuorumCert::assemble(Finality::Quasar, pos, 2, &votes[..2]).unwrap();
        assert!(under.verify_weighted(&set, &set, 1).is_err());
        assert!(verify_cert_bls_aggregate_weighted(&under, chain, &committee, None).is_err());
    }

    // 4. Exact 2/3 stake (200/300 with 3-of-4 signers) MUST be rejected (strict > 2/3).
    let weights = [100u64, 50, 50, 100];
    let mut exact_set = ValidatorSet::new();
    for ((id, sk), w) in keys.iter().zip(weights) {
        let pk = sk.sk_to_pk().compress();
        let proof = lux_consensus::pop::sign(sk, &id.node(), &pk);
        exact_set.insert(id.node(), w, &pk, &proof).unwrap();
    }
    let pos_exact = Position {
        chain_id: chain,
        height: 43,
        round: 0,
        block_id: [0x45; 32],
        parent_id: [0x44; 32],
        canonical_id: [0x45; 32],
        parent_canonical_id: [0x44; 32],
        execution_state_root: exec_root,
        payload_root: EMPTY,
        validator_set_root: [0x88; 32],
    };
    let msg_exact = canonical_vote_message(&pos_exact, true);
    let votes3: Vec<Vote> = keys[..3]
        .iter()
        .map(|(id, sk)| Vote {
            node_id: id.node(),
            accept: true,
            signature: sk.sign(&msg_exact, DST, &[]).compress().to_vec(),
        })
        .collect();
    let cert_exact = QuorumCert::assemble(Finality::Quasar, pos_exact, 3, &votes3).unwrap();
    assert!(cert_exact.verify_weighted(&exact_set, &exact_set, 1).is_err());
}

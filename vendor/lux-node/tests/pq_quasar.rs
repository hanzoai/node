// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! End-to-end integration tests for Track 1: Versioned ML-DSA-65 PQ Quasar
//! consensus with independent consensus keys, height-gated historical BLS12-381
//! preservation, durable fsync'd double-sign protection, and strict X-Wing exclusion.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_consensus::{SignableTransaction, TxEip1559};
use alloy_eips::eip2718::Encodable2718 as _;
use alloy_primitives::{keccak256, Address, Signature, U256};
use blst::min_pk::SecretKey as BlsSecretKey;
use lux_consensus::cert::{NodeId, DST};
use lux_consensus::finality::{canonical_vote_message, Position};
use lux_consensus::pq::{
    canonical_pq_vote_message, PqActivationPolicy, PqCertError, PqQuorumCert, PqSigningKey,
    PqSuite, QUORUM_CERT_VERSION_PQ,
};
use lux_consensus::vote::{SignedVote, VoteTransport as _};
use lux_node::engine::{Committee, Engine, Event};
use lux_node::evm::Evm;
use lux_node::ledger::{self, Ledger};
use lux_node::pq::{self, Identity, Kem};
use lux_node::vm::Vm;
use lux_node::{Config, Host, Journal, Refused, Relay};
use revm::primitives::TxKind;
use serde_json::json;

const CHAIN: [u8; 32] = [0xd1; 32];
const EPOCH: u64 = 1;
const WINDOW: Duration = Duration::from_millis(400);

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("lux-pq-quasar-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn on_large_stack<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn_scoped(s, f)
            .expect("spawn")
            .join()
            .expect("join")
    })
}

fn evm_signer() -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_bytes(&[9u8; 32].into()).expect("evm key")
}

fn genesis() -> lux_evm::Genesis {
    let point = evm_signer().verifying_key().to_encoded_point(false);
    let from = Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..]);
    lux_evm::Genesis {
        alloc: vec![(from, lux_evm::Alloc::funded(U256::from(10u64).pow(U256::from(21u64))))],
        fee: lux_evm::fee::Config {
            gas_limit: 12_000_000,
            target_gas: 1_000_000_000_000,
            block_gas_cost_step: 0,
            ..lux_evm::fee::Config::DEFAULT
        },
        ..lux_evm::genesis::localnet()
    }
}

fn signed_tx(nonce: u64, mark: u8) -> Vec<u8> {
    let t = TxEip1559 {
        chain_id: genesis().chain_id,
        nonce,
        gas_limit: 100_000,
        max_fee_per_gas: 30_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(Address::from([mark; 20])),
        value: U256::from(1_000u64),
        access_list: Default::default(),
        input: Default::default(),
    };
    let hash = t.signature_hash();
    let (sig, rec) = evm_signer().sign_prehash_recoverable(hash.as_slice()).expect("sign tx");
    let parity = rec.is_y_odd();
    let r = U256::from_be_slice(sig.r().to_bytes().as_slice());
    let s = U256::from_be_slice(sig.s().to_bytes().as_slice());
    let env = alloy_consensus::TxEnvelope::Eip1559(t.into_signed(Signature::new(r, s, parity)));
    env.encoded_2718()
}

struct NodeSeat {
    id: Arc<Identity>,
    pq_key: Arc<PqSigningKey>,
    bls_key: BlsSecretKey,
}

fn make_cast(n: usize, upgrade_format: bool) -> (Vec<NodeSeat>, Committee) {
    let mut seats: Vec<NodeSeat> = (0..n)
        .map(|i| {
            // Strictly independent ML-DSA-65 P2P identity key vs ML-DSA-65 consensus key!
            let id = Arc::new(Identity::from_seed(&[(i as u8) + 1; 32].into()));
            let pq_key = Arc::new(PqSigningKey::from_seed_bytes(&[(i as u8) + 101; 32]));
            assert_ne!(
                id.public(),
                pq_key.public_key(),
                "PQ consensus key must remain independent from P2P identity key"
            );
            let bls_key =
                BlsSecretKey::key_gen(&[(i as u8) + 201; 32], &[]).expect("bls keygen");
            NodeSeat { id, pq_key, bls_key }
        })
        .collect();
    seats.sort_by_key(|s| s.id.node());

    let mut lines = Vec::with_capacity(n);
    for s in &seats {
        let node = s.id.node();
        let pq_pop = s.pq_key.sign_pop(&CHAIN, &node).expect("pq pop");
        if upgrade_format {
            let bls_pk = s.bls_key.sk_to_pk().compress();
            let bls_pop = lux_consensus::pop::sign_over(
                &s.bls_key,
                &Committee::claim(&CHAIN, &node, &bls_pk),
            );
            lines.push(Committee::upgrade_line(
                s.id.public(),
                &bls_pk,
                &bls_pop,
                s.pq_key.public_key(),
                &pq_pop,
            ));
        } else {
            lines.push(Committee::pq_line(s.id.public(), s.pq_key.public_key(), &pq_pop));
        }
    }
    let committee = Committee::read(&lines.join("\n"), CHAIN).expect("committee");
    (seats, committee)
}

#[test]
fn five_node_pure_pq_mldsa65_quasar_certifies_rejects_bls_and_catches_up_fifth_node() {
    on_large_stack(|| {
        let scratch = Scratch::new("5node-pq");
        let (seats, committee) = make_cast(5, false);
        assert!(committee.has_pq_keys());
        assert!(!committee.has_bls_keys());

        let mut hosts = Vec::new();
        let mut engines = Vec::new();
        let mut chains: Vec<Arc<dyn Vm>> = Vec::new();
        let mut ledgers = Vec::new();
        let mut journals = Vec::new();

        for (i, s) in seats.iter().enumerate() {
            let dir = scratch.0.join(format!("n{i}"));
            std::fs::create_dir_all(&dir).unwrap();
            let host = Host::bind(Config {
                identity: s.id.clone(),
                bind: "127.0.0.1:0".parse().unwrap(),
            })
            .unwrap();
            let ledger = Arc::new(Ledger::open(dir.join("certs")).unwrap());
            let evm: Arc<dyn Vm> = Arc::new(Evm::open(genesis(), &dir).unwrap());
            let chain = Relay::attach(evm, ledger.clone(), &host);
            let engine = Engine::new_pq(s.id.node(), s.pq_key.clone(), &committee, EPOCH, CHAIN)
                .expect("pure PQ engine")
                .with_ledger(ledger.clone())
                .with_window(WINDOW);
            let journal = Journal::open(dir.join("votes")).unwrap();

            hosts.push(host);
            engines.push(engine);
            chains.push(chain);
            ledgers.push(ledger);
            journals.push(journal);
        }

        // Connect ONLY the first 4 of 5 validators (4/5 BFT quorum; node 4 stays offline).
        let peers_4: BTreeMap<NodeId, SocketAddr> =
            hosts[..4].iter().map(|h| (h.node(), h.addr())).collect();
        std::thread::scope(|scope| {
            for h in &mut hosts[..4] {
                let p = peers_4.clone();
                scope.spawn(move || h.connect(&p, Duration::from_secs(10)));
            }
        });
        for h in &hosts[..4] {
            assert_eq!(h.peer_count(), 3, "4-node active mesh");
        }

        // Submit a real EVM tx on node 0.
        let raw_tx = signed_tx(0, 0xaa);
        chains[0]
            .call(
                "eth_sendRawTransaction",
                &json!([format!("0x{}", alloy_primitives::hex::encode(&raw_tx))]),
            )
            .expect("submit tx");

        // Inject a classical BLS vote on the mesh — PQ engines MUST ignore/reject it!
        let fake_pos = Position { chain_id: CHAIN, height: 1, ..Default::default() };
        let fake_msg = canonical_vote_message(&fake_pos, true);
        let fake_bls_vote = SignedVote {
            position: fake_pos,
            accept: true,
            node: seats[0].id.node(),
            signature: seats[0].bls_key.sign(&fake_msg, DST, &[]).compress().to_vec(),
        };
        hosts[0].mesh().broadcast(&fake_bls_vote);

        // Drive all 4 online nodes until height 1 finalizes under a pure ML-DSA-65 v4 cert.
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut decided = [false; 4];
        while Instant::now() < deadline && decided.iter().any(|d| !d) {
            for i in 0..4 {
                let step = engines[i].step(chains[i].as_ref(), &hosts[i], &mut journals[i]);
                for ev in step.events {
                    if let Event::Decided { height: 1, cert, .. } = ev {
                        assert_eq!(cert.version, QUORUM_CERT_VERSION_PQ);
                        assert!(ledger::is_pq_cert(&cert));
                        assert_eq!(cert.threshold, 4);
                        assert_eq!(cert.votes.len(), 4);
                        let pq_cert = PqQuorumCert::from_wire_cert(&cert).expect("PQ cert");
                        pq_cert
                            .verify(engines[i].pq_set().unwrap(), Some(CHAIN))
                            .expect("PQ cert verifies");
                        decided[i] = true;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(decided.iter().all(|d| *d), "all 4 active validators must decide height 1 on ML-DSA-65 cert");

        // Now bring the 5th offline validator online and catch up from peers using the ML-DSA-65 cert!
        let all_peers: BTreeMap<NodeId, SocketAddr> =
            hosts.iter().map(|h| (h.node(), h.addr())).collect();
        std::thread::scope(|scope| {
            for h in &mut hosts {
                let p = all_peers.clone();
                scope.spawn(move || h.connect(&p, Duration::from_secs(5)));
            }
        });
        let caught = engines[4]
            .catch_up(chains[4].as_ref(), &hosts[4], Duration::from_secs(10))
            .expect("5th node catches up on ML-DSA-65 cert");
        assert_eq!(caught.accepted, 1);
        assert!(caught.refused.is_empty(), "refused: {:?}", caught.refused);
        assert_eq!(chains[4].last_accepted(), chains[0].last_accepted());

        for h in &hosts {
            h.mesh().close();
        }
    });
}

#[test]
fn upgrade_gated_cluster_transitions_from_historical_bls_v3_to_mldsa65_v4_and_catches_up() {
    on_large_stack(|| {
        let scratch = Scratch::new("upgrade-v3-to-v4");
        let (seats, committee) = make_cast(5, true);
        assert!(committee.has_bls_keys());
        assert!(committee.has_pq_keys());

        let policy = PqActivationPolicy::upgrade_at(2);

        let mut hosts = Vec::new();
        let mut engines = Vec::new();
        let mut chains: Vec<Arc<dyn Vm>> = Vec::new();
        let mut journals = Vec::new();

        for (i, s) in seats.iter().enumerate() {
            let dir = scratch.0.join(format!("n{i}"));
            std::fs::create_dir_all(&dir).unwrap();
            let host = Host::bind(Config {
                identity: s.id.clone(),
                bind: "127.0.0.1:0".parse().unwrap(),
            })
            .unwrap();
            let ledger = Arc::new(Ledger::open(dir.join("certs")).unwrap());
            let evm: Arc<dyn Vm> = Arc::new(Evm::open(genesis(), &dir).unwrap());
            let chain = Relay::attach(evm, ledger.clone(), &host);
            let engine = Engine::new(s.id.node(), s.bls_key.clone(), &committee, EPOCH, CHAIN)
                .unwrap()
                .with_pq_activation(s.pq_key.clone(), policy)
                .unwrap()
                .with_ledger(ledger)
                .with_window(WINDOW);
            let journal = Journal::open(dir.join("votes")).unwrap();

            hosts.push(host);
            engines.push(engine);
            chains.push(chain);
            journals.push(journal);
        }

        let peers_4: BTreeMap<NodeId, SocketAddr> =
            hosts[..4].iter().map(|h| (h.node(), h.addr())).collect();
        std::thread::scope(|scope| {
            for h in &mut hosts[..4] {
                let p = peers_4.clone();
                scope.spawn(move || h.connect(&p, Duration::from_secs(10)));
            }
        });

        // Submit tx 0 -> height 1 (historical BLS v3)
        let tx0 = signed_tx(0, 0x11);
        chains[0]
            .call(
                "eth_sendRawTransaction",
                &json!([format!("0x{}", alloy_primitives::hex::encode(&tx0))]),
            )
            .unwrap();

        let mut h1_bls = [false; 4];
        let mut h2_pq = [false; 4];
        let mut tx1_sent = false;
        let deadline = Instant::now() + Duration::from_secs(25);
        while Instant::now() < deadline && h2_pq.iter().any(|d| !d) {
            if !tx1_sent && h1_bls.iter().all(|d| *d) {
                let tx1 = signed_tx(1, 0x22);
                chains[0]
                    .call(
                        "eth_sendRawTransaction",
                        &json!([format!("0x{}", alloy_primitives::hex::encode(&tx1))]),
                    )
                    .unwrap();
                tx1_sent = true;
            }
            for i in 0..4 {
                let step = engines[i].step(chains[i].as_ref(), &hosts[i], &mut journals[i]);
                for ev in step.events {
                    if let Event::Decided { height: 1, cert, .. } = ev {
                        assert_eq!(cert.version, 3, "height 1 (< 2) must use historical BLS v3");
                        assert!(!ledger::is_pq_cert(&cert));
                        h1_bls[i] = true;
                    } else if let Event::Decided { height: 2, cert, .. } = ev {
                        assert_eq!(
                            cert.version, QUORUM_CERT_VERSION_PQ,
                            "height 2 (>= 2) must transition to pure ML-DSA-65 v4"
                        );
                        assert!(ledger::is_pq_cert(&cert));
                        h2_pq[i] = true;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(h1_bls.iter().all(|d| *d), "height 1 must decide under historical BLS v3");
        assert!(h2_pq.iter().all(|d| *d), "height 2 must decide under ML-DSA-65 v4");

        // 5th node catches up across BOTH historical BLS block 1 AND PQ ML-DSA-65 block 2!
        let all_peers: BTreeMap<NodeId, SocketAddr> =
            hosts.iter().map(|h| (h.node(), h.addr())).collect();
        std::thread::scope(|scope| {
            for h in &mut hosts {
                let p = all_peers.clone();
                scope.spawn(move || h.connect(&p, Duration::from_secs(5)));
            }
        });
        let caught = engines[4]
            .catch_up(chains[4].as_ref(), &hosts[4], Duration::from_secs(10))
            .expect("catch up across v3 -> v4 upgrade boundary");
        assert_eq!(caught.accepted, 2);
        assert!(caught.refused.is_empty(), "refused: {:?}", caught.refused);
        assert_eq!(chains[4].last_accepted(), chains[0].last_accepted());

        for h in &hosts {
            h.mesh().close();
        }
    });
}

#[test]
fn durable_journal_prevents_pq_equivocation_across_restart_and_version_boundary() {
    let scratch = Scratch::new("journal-pq");
    let path = scratch.0.join("votes");
    let pos_a = Position {
        chain_id: CHAIN,
        height: 50,
        round: 0,
        canonical_id: [0xaa; 32],
        ..Default::default()
    };
    let pos_b = Position {
        chain_id: CHAIN,
        height: 50,
        round: 0,
        canonical_id: [0xbb; 32],
        ..Default::default()
    };
    let pq_a = canonical_pq_vote_message(&pos_a, true);
    let pq_b = canonical_pq_vote_message(&pos_b, true);
    let legacy_b = canonical_vote_message(&pos_b, true);

    {
        let mut j = Journal::open(&path).expect("open");
        j.admit(&pq_a).expect("admit PQ vote for block A");
    }

    // Reopen after crash/restart: conflicting PQ vote OR conflicting legacy vote at same slot refused!
    let mut j = Journal::open(&path).expect("reopen");
    assert_eq!(j.len(), 1);
    assert!(matches!(j.admit(&pq_b), Err(Refused::Equivocation(_))));
    assert!(matches!(j.admit(&legacy_b), Err(Refused::Equivocation(_))));
    // Re-sending identical standing statement is allowed (crash recovery).
    j.admit(&pq_a).expect("identical PQ statement re-admitted");
}

#[test]
fn xwing_is_explicitly_excluded_from_strict_pq_transport_and_consensus() {
    assert!(Kem::XWING_EXCLUDED.is_forbidden_in_pq_mode());
    assert!(!Kem::XWING_EXCLUDED.is_post_quantum());
    assert!(Kem::MLKEM768.is_post_quantum());
    assert!(Kem::MLKEM1024.is_post_quantum());

    let mut cfg = pq::Config::strict_pq();
    cfg.kem = Kem::XWING_EXCLUDED;
    // Strict PQ config refuses X-Wing at the handshake door.
    let id_a = Identity::from_seed(&[1u8; 32].into());
    let id_b = Identity::from_seed(&[2u8; 32].into());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg_resp = cfg.clone();
    let t = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        pq::greet(&mut s, &cfg_resp, &id_b, pq::Role::Responder, None)
    });
    let mut client = std::net::TcpStream::connect(addr).unwrap();
    let err = pq::greet(&mut client, &cfg, &id_a, pq::Role::Initiator, None)
        .expect_err("X-Wing MUST be refused by strict PQ handshake");
    assert!(matches!(err, pq::Error::ClassicalKem(Kem::XWING_EXCLUDED)));
    let _ = t.join();

    // And consensus suite policy excludes X-Wing explicitly.
    assert_eq!(PqSuite::XWing.validate_strict_pq(), Err(PqCertError::XWingExcluded));
    assert_eq!(PqSuite::MlDsa65.validate_strict_pq(), Ok(()));
    assert_eq!(PqSuite::Corona.validate_strict_pq(), Ok(()));
}

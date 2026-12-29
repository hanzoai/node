// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Comprehensive Post-Quantum Transport & Migration Conformance Suite
//! (Tracks 4 & 5: LP-10602 v2 Strict-PQ Transport + All 8 Migration Gates).
//!
//! All tests execute against real TCP sockets, real ML-DSA-65 + ML-KEM-768/1024
//! handshakes, real ChaCha20-Poly1305 AEAD wire_v2 framing, real revm EVM
//! execution, real flat-ledger persistence, and real BLS12-381 Quasar
//! certificates inside isolated local 5-validator harnesses.
//!
//! Gates verified:
//!   - Track 4: Strict-PQ transport (ML-DSA-65 + ML-KEM-768/1024 pure-PQ only;
//!              X25519 & X-Wing excluded; cross-chain replay rejected; AEAD
//!              nonce monotonicity, replay rejection, deterministic rekeying,
//!              max frame bounds, fail-closed session & mesh eviction on tamper).
//!   - Gate 1: Historical replay (pre-upgrade secp256k1 RLP blocks + BLS12-381
//!             certs replayed with exact state-root & blockHash equality).
//!   - Gate 2: Restart recovery (clean stop + abrupt crash mid-epoch with torn
//!             ledger tail, disk recovery & catch-up with zero corruption).
//!   - Gate 3: Validator rotation (epoch committee update with independent keys
//!             & stake-weight changes; cross-epoch cert rejection & weighted quorum).
//!   - Gate 4: One-validator failure (5-validator strict-PQ harness with 1 killed,
//!             continuous 4/5 finality with zero stalls, rejoin & full catch-up).
//!   - Gate 5: Invalid certificates (below-quorum 3/5, duplicate voter, wrong
//!             chain, wrong height, tampered signature, classical/non-finality).
//!   - Gate 6: Mixed versions (LP-10602 v1 vs v2, wire_v2 greeting downgrade,
//!             VoteBindingPolicy boundary — fail-closed, zero silent split-brain).
//!   - Gate 7: State-root equality (byte-identical stateRoot & blockHash across
//!             all 5 validators after every finalized block).
//!   - Gate 8: Finality latency (p50/p95/p99 measured in 5-validator strict-PQ
//!             harness and asserted within SLA bounds).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{Cursor, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_primitives::{keccak256, Address, B256, U256};
use blst::min_pk::SecretKey;
use lux_consensus::cert::{NodeId, QuorumCert, Vote};
use lux_consensus::finality::{canonical_vote_message, Finality};
use lux_consensus::pop;
use lux_node::engine::{
    evm_chain_id, verify_cert_bls_aggregate_weighted, Committee, Engine, Event, Member,
    VoteBindingPolicy,
};
use lux_node::evm::Evm;
use lux_node::gate::Gate;
use lux_node::held::Held;
use lux_node::host::{Config as HostConfig, Host};
use lux_node::journal::Journal;
use lux_node::ledger::{self, Ledger};
use lux_node::mesh::Mesh;
use lux_node::pq::{
    self, Config as PqConfig, GreetOptions, Identity, Init, Kem, Profile, Role,
    IDENTITY_SIGNATURE_LEN, NODE_ID_LEN, PROTOCOL_VERSION_V2,
};
use lux_node::relay::Relay;
use lux_node::vm::{Block, Id, Vm};
use lux_node::wire_v2::{
    self, Error as WireError, Greeting, Sealer, Session, FLAG_AEAD_SEALED, FLAG_LP0117_VOTE,
    FLAG_SIGNED_PROPOSAL, LINK_MAX, MSG_TX, WIRE_VERSION_V1, WIRE_VERSION_V2,
};
use serde_json::json;

/// Deterministic 32-byte chain scope for Hanzo mainnet conformance tests.
fn hanzo_chain_id() -> Id {
    evm_chain_id(36963)
}

fn lux_chain_id() -> Id {
    evm_chain_id(96369)
}

fn zoo_chain_id() -> Id {
    evm_chain_id(200200)
}

const EPOCH_1: u64 = 1;
const EPOCH_2: u64 = 2;
const WINDOW: Duration = Duration::from_millis(250);
const REACH: Duration = Duration::from_secs(20);

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lux-pq-conformance-{}-{tag}-{n}",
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

struct Cast {
    ids: Vec<Arc<Identity>>,
    keys: Vec<SecretKey>,
    committee: Committee,
}

fn make_cast(n: usize, chain: Id, seed_offset: u8) -> Cast {
    let mut ids: Vec<Arc<Identity>> =
        (0..n).map(|_| Arc::new(Identity::generate().expect("identity"))).collect();
    ids.sort_by_key(|id| id.node());
    let mut keys = Vec::with_capacity(n);
    let mut lines = String::new();
    for (i, id) in ids.iter().enumerate() {
        let mut seed = [0u8; 32];
        seed.fill((i as u8).wrapping_add(seed_offset).wrapping_add(1));
        seed[0] ^= seed_offset;
        seed[31] ^= i as u8;
        let sk = SecretKey::key_gen(&seed, &[]).expect("bls key_gen");
        let pk = sk.sk_to_pk().compress();
        let proof = pop::sign_over(&sk, &Committee::claim(&chain, &id.node(), &pk));
        lines.push_str(&Committee::line(id.public(), &pk, &proof));
        lines.push('\n');
        keys.push(sk);
    }
    let committee = Committee::read(&lines, chain).expect("committee");
    Cast { ids, keys, committee }
}

fn make_weighted_cast(
    ids: Vec<Arc<Identity>>,
    keys: Vec<SecretKey>,
    weights: &[u64],
    chain: Id,
) -> Cast {
    assert_eq!(ids.len(), keys.len());
    assert_eq!(ids.len(), weights.len());
    let mut members = Vec::with_capacity(ids.len());
    for ((id, sk), &weight) in ids.iter().zip(keys.iter()).zip(weights.iter()) {
        let pk = sk.sk_to_pk().compress().to_vec();
        let proof = pop::sign_over(sk, &Committee::claim(&chain, &id.node(), &pk));
        members.push(Member {
            node: id.node(),
            weight,
            identity: id.public().to_vec(),
            key: pk,
            proof,
            pq_key: Vec::new(),
            pq_proof: Vec::new(),
        });
    }
    let committee = Committee::from_members(members, chain).expect("weighted committee");
    Cast { ids, keys, committee }
}

fn signer(i: u8) -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_bytes(&[i + 11; 32].into()).expect("ecdsa key")
}

fn account(i: u8) -> Address {
    let point = signer(i).verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..])
}

fn test_genesis() -> lux_evm::Genesis {
    lux_evm::Genesis {
        alloc: (0..16)
            .map(|i| {
                (
                    account(i),
                    lux_evm::Alloc::funded(U256::from(10u64).pow(U256::from(21u64))),
                )
            })
            .collect(),
        fee: lux_evm::fee::Config {
            gas_limit: 12_000_000,
            target_gas: 1_000_000_000_000,
            block_gas_cost_step: 0,
            ..lux_evm::fee::Config::DEFAULT
        },
        ..lux_evm::genesis::localnet()
    }
}

fn signed_transfer(from: u8, nonce: u64, to: u8, value: u64) -> Vec<u8> {
    use alloy_consensus::{SignableTransaction, TxEip1559};
    use alloy_eips::eip2718::Encodable2718 as _;
    use alloy_primitives::Signature;
    use revm::primitives::TxKind;

    let t = TxEip1559 {
        chain_id: test_genesis().chain_id,
        nonce,
        gas_limit: 100_000,
        max_fee_per_gas: 30_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: TxKind::Call(Address::repeat_byte(to)),
        value: U256::from(value),
        ..Default::default()
    };
    let (sig, recid) =
        signer(from).sign_prehash_recoverable(t.signature_hash().as_slice()).expect("sign tx");
    alloy_consensus::TxEnvelope::Eip1559(t.into_signed(Signature::new(
        U256::from_be_slice(&sig.r().to_bytes()),
        U256::from_be_slice(&sig.s().to_bytes()),
        recid.is_y_odd(),
    )))
    .encoded_2718()
}

struct StrictPqNode {
    engine: Engine,
    host: Host,
    chain: Arc<Relay>,
    evm: Arc<Evm>,
    ledger: Arc<Ledger>,
    votes: Journal,
    data: PathBuf,
    decided: Vec<u64>,
}

impl StrictPqNode {
    fn start(
        cast: &Cast,
        i: usize,
        dir: &Path,
        bind: SocketAddr,
        chain_id: Id,
        epoch: u64,
        window: Duration,
        vote_binding: VoteBindingPolicy,
    ) -> Self {
        let data = dir.join(format!("n{i}"));
        std::fs::create_dir_all(&data).expect("node dir");
        let host = Host::bind_strict_pq(
            HostConfig { identity: cast.ids[i].clone(), bind },
            chain_id,
        )
        .expect("bind strict-PQ host");
        assert!(host.is_strict_pq(), "host must enforce strict-PQ + AEAD");
        let evm = Arc::new(Evm::open(test_genesis(), &data).expect("open evm"));
        let ledger = Arc::new(Ledger::open(data.join("certs")).expect("open ledger"));
        let engine = Engine::new(
            cast.ids[i].node(),
            cast.keys[i].clone(),
            &cast.committee,
            epoch,
            chain_id,
        )
        .expect("engine")
        .with_vote_binding(vote_binding)
        .with_ledger(ledger.clone())
        .with_held(Held::open(data.join("held")).expect("open held"))
        .with_window(window);
        let chain = Relay::attach(evm.clone(), ledger.clone(), &host);
        let votes = Journal::open(data.join("votes")).expect("open votes");
        Self { engine, host, chain, evm, ledger, votes, data, decided: Vec::new() }
    }

    fn step(&mut self) -> bool {
        let step = self.engine.step(self.chain.as_ref(), &self.host, &mut self.votes);
        for e in &step.events {
            if let Event::Decided { height, .. } = e {
                self.decided.push(*height);
            }
        }
        step.quiet && step.events.is_empty()
    }

    fn height(&self) -> u64 {
        self.evm.height()
    }

    fn tip_block(&self) -> Box<dyn Block> {
        let tip = self.evm.last_accepted();
        self.evm.get(&tip).expect("tip block")
    }

    fn block_at(&self, h: u64) -> Box<dyn Block> {
        let id =
            self.evm.block_id_at(h).unwrap_or_else(|e| panic!("missing block at height {h}: {e}"));
        self.evm.get(&id).expect("block at height")
    }

    fn cert_at(&self, h: u64) -> QuorumCert {
        let (_, raw) = self.ledger.get(h).unwrap_or_else(|| panic!("missing cert at height {h}"));
        ledger::decode(&raw).expect("decode cert")
    }

    fn send_tx(&self, raw: &[u8]) {
        self.chain
            .call(
                "eth_sendRawTransaction",
                &json!([format!("0x{}", alloy_primitives::hex::encode(raw))]),
            )
            .expect("admit tx");
    }
}

fn ephemeral_addr() -> SocketAddr {
    "127.0.0.1:0".parse().expect("loopback addr")
}

fn peer_map_from_nodes(nodes: &[StrictPqNode]) -> BTreeMap<NodeId, SocketAddr> {
    nodes.iter().map(|n| (n.host.node(), n.host.addr())).collect()
}

fn peer_map_from_opt_nodes(nodes: &[Option<StrictPqNode>]) -> BTreeMap<NodeId, SocketAddr> {
    nodes
        .iter()
        .filter_map(|n| n.as_ref().map(|node| (node.host.node(), node.host.addr())))
        .collect()
}

fn meet_hosts(hosts: Vec<(&mut Host, BTreeMap<NodeId, SocketAddr>)>) {
    std::thread::scope(|s| {
        for (h, peers) in hosts {
            s.spawn(move || {
                let want: BTreeSet<NodeId> =
                    peers.keys().copied().filter(|n| *n != h.node()).collect();
                let held = || h.mesh().members().into_iter().collect::<BTreeSet<_>>();
                let end = Instant::now() + REACH;
                while !want.is_subset(&held()) && Instant::now() < end {
                    h.sweep(&peers);
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert!(
                    want.is_subset(&held()),
                    "strict-PQ peer rendezvous timed out: want {} got {}",
                    want.len(),
                    held().len()
                );
            });
        }
    });
}

fn drive_until(
    nodes: &mut [StrictPqNode],
    live_indices: &[usize],
    target_height: u64,
    deadline: Duration,
) {
    let start = Instant::now();
    while start.elapsed() < deadline {
        let mut all_quiet = true;
        for &idx in live_indices {
            if !nodes[idx].step() {
                all_quiet = false;
            }
        }
        if live_indices.iter().all(|&idx| nodes[idx].height() >= target_height) {
            return;
        }
        if all_quiet {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    let heights: Vec<(usize, u64)> = live_indices.iter().map(|&i| (i, nodes[i].height())).collect();
    panic!("cluster did not reach height {target_height} within {deadline:?}: heights={heights:?}");
}

// ============================================================================
// TRACK 4: Strict-PQ Transport Hardening & Classical Fallback Elimination
// ============================================================================

#[test]
fn track4_strict_pq_transport_rejects_classical_xwing_wrong_chain_and_tampered_aead() {
    let hanzo = hanzo_chain_id();
    let lux = lux_chain_id();
    let zoo = zoo_chain_id();
    let a = Arc::new(Identity::generate().expect("id a"));
    let b = Arc::new(Identity::generate().expect("id b"));

    // 1. Pure-PQ ML-KEM-768 and ML-KEM-1024 + ML-DSA-65 succeed; X25519 & X-Wing excluded.
    assert!(Kem::MLKEM768.is_post_quantum());
    assert!(Kem::MLKEM1024.is_post_quantum());
    assert!(!Kem::X25519_UNSAFE.is_post_quantum());
    assert!(!Kem::XWING_HYBRID.is_post_quantum());
    assert!(Kem::X25519_UNSAFE.is_forbidden_in_pq_mode());
    assert!(Kem::XWING_HYBRID.is_forbidden_in_pq_mode());

    // 2. Zero chain_id is hard-rejected by strict-PQ host & session openers.
    assert!(Host::bind_strict_pq(
        HostConfig { identity: a.clone(), bind: "127.0.0.1:0".parse().unwrap() },
        [0u8; 32],
    )
    .is_err());
    {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let s = TcpStream::connect(l.local_addr().unwrap()).expect("dial");
        let err = Session::open_strict_pq(
            s,
            [0u8; 32],
            Vec::new(),
            &a,
            Role::Initiator,
            None,
            LINK_MAX,
        )
        .err()
        .expect("zero chain_id must fail");
        assert_eq!(err, WireError::ZeroChainId);
    }

    // 3. Classical X25519 and X-Wing hybrid INIT frames are hard-rejected over TCP.
    for forbidden_kem in [Kem::X25519_UNSAFE, Kem::XWING_HYBRID] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let a_clone = a.clone();
        let forged_init = Init {
            version: PROTOCOL_VERSION_V2,
            profile: Profile::STRICT_PQ,
            chain: hanzo,
            kem: forbidden_kem,
            node: a_clone.node(),
            identity_key: a_clone.public().to_vec(),
            kem_key: vec![0x42u8; 32],
            signature: vec![0x11u8; IDENTITY_SIGNATURE_LEN],
        }
        .canonical();

        std::thread::spawn(move || {
            let mut s = TcpStream::connect(addr).expect("dial");
            let _ = pq::write_frame(&mut s, &forged_init);
            let _ = std::io::copy(&mut s, &mut std::io::sink());
        });

        let (mut s, _) = listener.accept().expect("accept");
        let cfg = PqConfig::for_chain(hanzo);
        let err = pq::greet(&mut s, &cfg, &b, Role::Responder, None)
            .expect_err("classical/X-Wing KEM must be rejected");
        assert!(
            matches!(err, pq::Error::ClassicalKem(k) if k == forbidden_kem),
            "expected ClassicalKem({forbidden_kem:?}), got {err:?}"
        );
    }

    // 4. Cross-chain replay between Lux / Hanzo / Zoo is hard-rejected at handshake transcript.
    for (chain_a, chain_b) in [(hanzo, lux), (hanzo, zoo), (lux, zoo)] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let b_clone = b.clone();
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().expect("accept");
            Session::open_strict_pq(
                s,
                chain_b,
                Vec::new(),
                &b_clone,
                Role::Responder,
                None,
                LINK_MAX,
            )
        });
        let client_stream = TcpStream::connect(addr).expect("dial");
        let client_res = Session::open_strict_pq(
            client_stream,
            chain_a,
            Vec::new(),
            &a,
            Role::Initiator,
            Some(b.node()),
            LINK_MAX,
        );
        assert!(client_res.is_err(), "cross-chain initiator must fail");
        let server_res = server.join().expect("server");
        assert!(server_res.is_err(), "cross-chain responder must fail");
    }

    // 5. Strict-AEAD Mesh refuses unsealed plaintext peers.
    {
        let strict_mesh = Mesh::new_sealed();
        assert!(strict_mesh.is_strict_aead());
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let s = TcpStream::connect(l.local_addr().unwrap()).expect("dial");
        let err = strict_mesh
            .add([0x55; NODE_ID_LEN], s)
            .expect_err("strict mesh must refuse unsealed peer");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    // 6. AEAD nonce monotonicity, replay rejection, deterministic rekeying, max frame bounds,
    //    and fail-closed Session + Host eviction on tampered AEAD frame.
    {
        let key = [0xA5u8; 32];
        let mut s_init = Sealer::new(&key, hanzo, true).with_rekey_after(3);
        let mut s_resp = Sealer::new(&key, hanzo, false).with_rekey_after(3);

        let mut old_ct = Vec::new();
        for i in 0u64..8 {
            let msg = format!("frame-{i}");
            let ct = s_init.seal(MSG_TX, msg.as_bytes()).expect("seal");
            if i == 0 {
                old_ct = ct.clone();
            }
            let pt = s_resp.open(MSG_TX, &ct).expect("open");
            assert_eq!(pt, msg.as_bytes());
        }
        assert_eq!(s_init.send_epoch(), 2, "rekeyed across 2 epochs after 8 frames (cadence=3)");
        assert_eq!(s_resp.recv_epoch(), 2);
        assert_eq!(s_init.send_seq(), 2);
        assert_eq!(s_resp.recv_seq(), 2);

        // Replaying frame 0 from epoch 0 fails closed!
        assert_eq!(s_resp.open(MSG_TX, &old_ct), Err(WireError::DecryptFailed));

        // Oversized plaintext rejected before encryption.
        assert!(matches!(
            s_init.seal(MSG_TX, &vec![0u8; LINK_MAX as usize + 1]),
            Err(WireError::FrameTooLarge { .. })
        ));
    }

    // 7. Fail-closed Session over live TCP when ciphertext is tampered in flight.
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let b_clone = b.clone();
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().expect("accept");
            let mut sess = Session::open_strict_pq(
                s,
                hanzo,
                Vec::new(),
                &b_clone,
                Role::Responder,
                None,
                LINK_MAX,
            )
            .expect("open responder");
            // First frame valid
            let (mt, pt) = sess.read_message().expect("valid frame 0");
            assert_eq!((mt, pt.as_slice()), (MSG_TX, b"ok-0".as_slice()));
            // Second frame tampered -> must return DecryptFailed AND close session!
            let err = sess.read_message().expect_err("tampered frame must fail");
            assert_eq!(err, WireError::DecryptFailed);
            assert!(sess.is_closed(), "session MUST fail closed after AEAD decrypt failure");
            // Subsequent read/write MUST fail with SessionClosed!
            assert_eq!(sess.read_message(), Err(WireError::SessionClosed));
            assert_eq!(sess.write_message(MSG_TX, b"after"), Err(WireError::SessionClosed));
        });

        let s = TcpStream::connect(addr).expect("dial");
        let mut client = Session::open_strict_pq(
            s,
            hanzo,
            Vec::new(),
            &a,
            Role::Initiator,
            Some(b.node()),
            LINK_MAX,
        )
        .expect("open initiator");
        client.write_message(MSG_TX, b"ok-0").expect("send valid");
        // Tamper next sealed frame directly on the raw TCP stream.
        let mut ct = client.sealer.as_mut().unwrap().seal(MSG_TX, b"bad-1").expect("seal");
        ct[0] ^= 0xFF;
        wire_v2::write_frame(&mut client.stream, MSG_TX, &ct).expect("write tampered");
        server.join().expect("server thread");
    }

    // 8. Strict-PQ Host evicts a peer immediately upon receiving a tampered AEAD frame.
    {
        let host = Host::bind_strict_pq(
            HostConfig { identity: b.clone(), bind: "127.0.0.1:0".parse().unwrap() },
            hanzo,
        )
        .expect("bind host");
        let addr = host.addr();
        let peers = BTreeMap::from([(a.node(), addr)]);
        let a_clone = a.clone();
        let attacker = std::thread::spawn(move || {
            let s = TcpStream::connect(addr).expect("dial");
            let mut sess = Session::open_strict_pq(
                s,
                hanzo,
                Vec::new(),
                &a_clone,
                Role::Initiator,
                None,
                LINK_MAX,
            )
            .expect("handshake");
            let mut ct = sess.sealer.as_mut().unwrap().seal(MSG_TX, b"forged").expect("seal");
            let last = ct.len() - 1;
            ct[last] ^= 0x01; // flip Poly1305 tag bit
            let _ = wire_v2::write_frame(&mut sess.stream, MSG_TX, &ct);
            std::thread::sleep(Duration::from_millis(200));
        });
        // Accept peer on host
        let deadline = Instant::now() + Duration::from_secs(5);
        while host.mesh().joined() == 0 && Instant::now() < deadline {
            host.sweep(&peers);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(host.mesh().joined(), 1, "peer joined after valid PQ handshake");
        // Wait for reader to detect tampered AEAD tag and evict peer
        let evict_deadline = Instant::now() + Duration::from_secs(3);
        while host.peer_count() > 0 && Instant::now() < evict_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(host.peer_count(), 0, "tampered AEAD frame must evict peer");
        assert!(host.mesh().evicted() >= 1, "eviction counter must record AEAD failure");
        attacker.join().expect("attacker");
    }
}

// ============================================================================
// GATE 1: Historical Replay (Pre-Upgrade secp256k1 RLP Blocks + BLS12-381 Certs)
// ============================================================================

#[test]
fn gate1_historical_replay_pre_upgrade_rlp_and_bls_certs_state_root_equality() {
    let chain = hanzo_chain_id();
    let scratch = Scratch::new("gate1");
    let cast = make_cast(5, chain, 10);
    let mut nodes: Vec<StrictPqNode> = (0..5)
        .map(|i| {
            StrictPqNode::start(
                &cast,
                i,
                &scratch.0,
                ephemeral_addr(),
                chain,
                EPOCH_1,
                WINDOW,
                VoteBindingPolicy::executed(),
            )
        })
        .collect();
    let pmap = peer_map_from_nodes(&nodes);
    meet_hosts(nodes.iter_mut().map(|n| (&mut n.host, pmap.clone())).collect());

    // Produce 4 pre-upgrade blocks containing real secp256k1 EIP-1559 transfers + BLS12-381 certs.
    for h in 1..=4u64 {
        let tx = signed_transfer(0, h - 1, (h as u8) + 1, 1_000_000 * h);
        nodes[0].send_tx(&tx);
        drive_until(&mut nodes, &[0, 1, 2, 3, 4], h, Duration::from_secs(15));
    }

    // Export bare concatenated RLP blocks (heights 1..=4) + snapshot expected hashes/roots/certs.
    let mut rlp_export = Vec::new();
    let mut expected: Vec<(u64, Id, Id, Vec<u8>)> = Vec::new();
    for h in 1..=4u64 {
        let blk = nodes[0].block_at(h);
        rlp_export.extend_from_slice(&blk.bytes());
        let (cert_block_id, cert_raw) = nodes[0].ledger.get(h).expect("cert on disk");
        assert_eq!(cert_block_id, blk.id());
        expected.push((h, blk.id(), blk.state_root(), cert_raw));
    }

    // Replay exported RLP blocks into a brand-new EVM on disk and verify every stateRoot & cert!
    let replay_dir = scratch.0.join("replay");
    std::fs::create_dir_all(&replay_dir).expect("replay dir");
    let replayed = Evm::open(test_genesis(), &replay_dir).expect("fresh evm");
    let gate = Gate::memory();
    let imported =
        lux_node::import::from_reader(&replayed, Cursor::new(&rlp_export), &gate)
            .expect("historical RLP replay must succeed");
    assert_eq!(imported.blocks, 4);
    assert_eq!(imported.height, 4);

    for (h, want_id, want_root, cert_raw) in &expected {
        let got_id = replayed.block_id_at(*h).expect("replayed block height");
        let got_blk = replayed.get(&got_id).expect("replayed block");
        assert_eq!(got_id, *want_id, "height {h} blockHash mismatch on replay");
        assert_eq!(got_blk.state_root(), *want_root, "height {h} stateRoot mismatch on replay");

        let cert = ledger::decode(cert_raw).expect("decode historical BLS cert");
        verify_cert_bls_aggregate_weighted(&cert, chain, &cast.committee, None)
            .unwrap_or_else(|e| panic!("height {h} BLS12-381 cert failed verification: {e}"));
        assert_eq!(cert.position.block_id, *want_id);
        assert_eq!(cert.position.execution_state_root, *want_root);
    }

    // Reopen replayed EVM from disk and confirm exact state-root persistence.
    drop(replayed);
    let reopened = Evm::open(test_genesis(), &replay_dir).expect("reopen evm");
    assert_eq!(reopened.height(), 4);
    let tip = reopened.get(&reopened.last_accepted()).expect("reopened tip");
    assert_eq!(tip.id(), expected[3].1);
    assert_eq!(tip.state_root(), expected[3].2);
}

// ============================================================================
// GATE 2: Restart Recovery (Clean Stop + Abrupt Crash Mid-Epoch, Zero Corruption)
// ============================================================================

#[test]
fn gate2_restart_recovery_clean_and_abrupt_mid_epoch_zero_corruption() {
    let chain = hanzo_chain_id();
    let scratch = Scratch::new("gate2");
    let cast = make_cast(5, chain, 20);
    let mut nodes: Vec<Option<StrictPqNode>> = (0..5)
        .map(|i| {
            Some(StrictPqNode::start(
                &cast,
                i,
                &scratch.0,
                ephemeral_addr(),
                chain,
                EPOCH_1,
                WINDOW,
                VoteBindingPolicy::executed(),
            ))
        })
        .collect();
    let pmap = peer_map_from_opt_nodes(&nodes);
    meet_hosts(nodes.iter_mut().map(|n| (&mut n.as_mut().unwrap().host, pmap.clone())).collect());

    let drive_opt = |nodes: &mut [Option<StrictPqNode>], active: &[usize], target: u64| {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            let mut quiet = true;
            for &i in active {
                if !nodes[i].as_mut().unwrap().step() {
                    quiet = false;
                }
            }
            if active.iter().all(|&i| nodes[i].as_ref().unwrap().height() >= target) {
                return;
            }
            if quiet {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        panic!("did not reach target height {target}");
    };

    // Heights 1..=2 with all 5 validators live.
    for h in 1..=2u64 {
        nodes[0].as_ref().unwrap().send_tx(&signed_transfer(1, h - 1, 9, 100 * h));
        drive_opt(&mut nodes, &[0, 1, 2, 3, 4], h);
    }

    // 1. Clean stop of validator 4 (explicit mesh.close() before drop).
    {
        let n4 = nodes[4].take().expect("n4");
        n4.host.mesh().close();
        drop(n4);
    }

    // Remaining 4 validators (0..=3) finalize heights 3..=4 without n4.
    for h in 3..=4u64 {
        nodes[0].as_ref().unwrap().send_tx(&signed_transfer(1, h - 1, 9, 100 * h));
        drive_opt(&mut nodes, &[0, 1, 2, 3], h);
    }

    // 2. Abrupt crash of validator 3 (drop WITHOUT clean close + append torn tail bytes
    //    to its flat certs ledger to simulate power loss mid-record!).
    let n3_data = nodes[3].as_ref().unwrap().data.clone();
    {
        let n3 = nodes[3].take().expect("n3");
        drop(n3); // abrupt drop
        let mut f = OpenOptions::new()
            .append(true)
            .open(n3_data.join("certs"))
            .expect("open certs for torn tail");
        // Write a partial record header (announced 512 bytes, only 11 written -> torn crash tail)
        f.write_all(&512u32.to_be_bytes()).expect("write torn len");
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00]).expect("write torn body");
        f.sync_all().expect("sync torn tail");
    }

    // 3. Restart BOTH n3 (abrupt crash recovery) and n4 (clean restart) from disk!
    nodes[3] = Some(StrictPqNode::start(
        &cast,
        3,
        &scratch.0,
        ephemeral_addr(),
        chain,
        EPOCH_1,
        WINDOW,
        VoteBindingPolicy::executed(),
    ));
    nodes[4] = Some(StrictPqNode::start(
        &cast,
        4,
        &scratch.0,
        ephemeral_addr(),
        chain,
        EPOCH_1,
        WINDOW,
        VoteBindingPolicy::executed(),
    ));

    // Re-establish strict-PQ AEAD links across all 5 validators.
    let pmap = peer_map_from_opt_nodes(&nodes);
    meet_hosts(nodes.iter_mut().map(|n| (&mut n.as_mut().unwrap().host, pmap.clone())).collect());

    // Catch up n4 (from height 2 -> 4) and verify n3 recovered cleanly to height 4.
    let n4 = nodes[4].as_mut().unwrap();
    let caught = n4
        .engine
        .catch_up(n4.chain.as_ref(), &n4.host, Duration::from_secs(5))
        .expect("n4 catch_up");
    assert_eq!(caught.accepted, 2, "n4 must catch up heights 3 and 4");
    assert_eq!(n4.height(), 4);
    assert_eq!(nodes[3].as_ref().unwrap().height(), 4, "n3 recovered intact from torn ledger");

    // Advance height 5 with all 5 validators back online!
    nodes[1].as_ref().unwrap().send_tx(&signed_transfer(1, 4, 9, 500));
    drive_opt(&mut nodes, &[0, 1, 2, 3, 4], 5);

    // Assert exact convergence of height, blockHash, and stateRoot across all 5!
    let ref_blk = nodes[0].as_ref().unwrap().tip_block();
    assert_eq!(ref_blk.height(), 5);
    for (i, n) in nodes.iter().enumerate() {
        let b = n.as_ref().unwrap().tip_block();
        assert_eq!(b.height(), 5, "node {i} height");
        assert_eq!(b.id(), ref_blk.id(), "node {i} blockHash diverged after restart");
        assert_eq!(b.state_root(), ref_blk.state_root(), "node {i} stateRoot diverged after restart");
    }
}

// ============================================================================
// GATE 3: Validator Rotation (Epoch Committee Update, Independent Keys & Weights)
// ============================================================================

#[test]
fn gate3_validator_rotation_epoch_keys_and_stake_weights() {
    let chain = hanzo_chain_id();
    let scratch = Scratch::new("gate3");

    // Epoch 1: 5 validators, equal weights [1, 1, 1, 1, 1].
    let cast_e1 = make_cast(5, chain, 30);
    let mut nodes_e1: Vec<StrictPqNode> = (0..5)
        .map(|i| {
            StrictPqNode::start(
                &cast_e1,
                i,
                &scratch.0.join("e1"),
                ephemeral_addr(),
                chain,
                EPOCH_1,
                WINDOW,
                VoteBindingPolicy::executed(),
            )
        })
        .collect();
    let pmap_e1 = peer_map_from_nodes(&nodes_e1);
    meet_hosts(nodes_e1.iter_mut().map(|n| (&mut n.host, pmap_e1.clone())).collect());
    nodes_e1[0].send_tx(&signed_transfer(2, 0, 7, 1000));
    drive_until(&mut nodes_e1, &[0, 1, 2, 3, 4], 1, Duration::from_secs(15));
    let cert_e1 = nodes_e1[0].cert_at(1);
    verify_cert_bls_aggregate_weighted(&cert_e1, chain, &cast_e1.committee, None)
        .expect("epoch 1 cert valid under epoch 1 committee");

    // Epoch 2 rotation:
    // - Validators 0..=3 rotate to fresh independent BLS consensus keys.
    // - Validator 4 exits; brand-new Validator 5 joins with independent ML-DSA-65 + BLS keys.
    // - Stake weights shift to [40, 25, 15, 10, 10] (total = 100, >2/3 requires >66 stake).
    let new_v5_id = Arc::new(Identity::generate().expect("new v5 identity"));
    let mut e2_ids: Vec<Arc<Identity>> = cast_e1.ids[0..4].to_vec();
    e2_ids.push(new_v5_id);
    e2_ids.sort_by_key(|id| id.node());
    let e2_keys: Vec<SecretKey> = (0..5)
        .map(|i| SecretKey::key_gen(&[90 + i as u8; 32], &[]).expect("fresh e2 bls key"))
        .collect();
    let weights_e2 = [40u64, 25, 15, 10, 10];
    let cast_e2 = make_weighted_cast(e2_ids, e2_keys, &weights_e2, chain);

    assert_ne!(
        cast_e1.committee.root(),
        cast_e2.committee.root(),
        "rotated committee must have a distinct validator_set_root"
    );

    // Old Epoch 1 cert MUST be rejected by Epoch 2 committee!
    assert!(
        verify_cert_bls_aggregate_weighted(&cert_e1, chain, &cast_e2.committee, None).is_err(),
        "Epoch 1 cert must be rejected under rotated Epoch 2 committee"
    );

    // Run Epoch 2 strict-PQ cluster and produce an Epoch 2 certificate.
    let mut nodes_e2: Vec<StrictPqNode> = (0..5)
        .map(|i| {
            StrictPqNode::start(
                &cast_e2,
                i,
                &scratch.0.join("e2"),
                ephemeral_addr(),
                chain,
                EPOCH_2,
                WINDOW,
                VoteBindingPolicy::executed(),
            )
        })
        .collect();
    let pmap_e2 = peer_map_from_nodes(&nodes_e2);
    meet_hosts(nodes_e2.iter_mut().map(|n| (&mut n.host, pmap_e2.clone())).collect());
    nodes_e2[0].send_tx(&signed_transfer(3, 0, 8, 2000));
    drive_until(&mut nodes_e2, &[0, 1, 2, 3, 4], 1, Duration::from_secs(15));
    let cert_e2 = nodes_e2[0].cert_at(1);

    // Epoch 2 cert MUST pass Epoch 2 committee and FAIL Epoch 1 committee!
    verify_cert_bls_aggregate_weighted(&cert_e2, chain, &cast_e2.committee, None)
        .expect("Epoch 2 cert valid under Epoch 2 committee");
    assert!(
        verify_cert_bls_aggregate_weighted(&cert_e2, chain, &cast_e1.committee, None).is_err(),
        "Epoch 2 cert must be rejected under retired Epoch 1 committee"
    );

    // Weighted stake enforcement on Epoch 2 (deterministic 4-of-5 subsets):
    // Sign `cert_e2.position` with all 5 Epoch-2 validator keys so we test exact 4-of-5 subsets.
    let e2_msg = canonical_vote_message(&cert_e2.position, true);
    let all_e2_votes: Vec<Vote> = (0..5)
        .map(|i| Vote {
            node_id: cast_e2.ids[i].node(),
            accept: true,
            signature: cast_e2.keys[i].sign(&e2_msg, lux_consensus::cert::DST, &[]).compress().to_vec(),
        })
        .collect();

    // Subset missing index 0 (weight 40) -> 4 signers with 25+15+10+10 = 60 <= 66 (MUST REJECT!)
    let mut underweight_cert = cert_e2.clone();
    underweight_cert.votes = all_e2_votes[1..5].to_vec();
    assert_eq!(underweight_cert.votes.len(), 4, "4 distinct signers present");
    assert!(
        verify_cert_bls_aggregate_weighted(&underweight_cert, chain, &cast_e2.committee, None)
            .is_err(),
        "4/5 signers carrying only 60/100 stake must be rejected under >2/3 weighted quorum"
    );

    // Subset missing index 4 (weight 10) -> 4 signers with 40+25+15+10 = 90 > 66 (MUST ACCEPT!)
    let mut weighted_quorum_cert = cert_e2.clone();
    weighted_quorum_cert.votes = all_e2_votes[0..4].to_vec();
    assert_eq!(weighted_quorum_cert.votes.len(), 4);
    verify_cert_bls_aggregate_weighted(&weighted_quorum_cert, chain, &cast_e2.committee, None)
        .expect("4/5 signers carrying 90/100 stake must pass weighted quorum");
}

// ============================================================================
// GATE 4: One-Validator Failure (4/5 Continuous Finality + Rejoin Catch-Up)
// ============================================================================

#[test]
fn gate4_one_validator_failure_4of5_liveness_and_rejoin_catchup() {
    let chain = hanzo_chain_id();
    let scratch = Scratch::new("gate4");
    let cast = make_cast(5, chain, 40);
    let mut nodes: Vec<Option<StrictPqNode>> = (0..5)
        .map(|i| {
            Some(StrictPqNode::start(
                &cast,
                i,
                &scratch.0,
                ephemeral_addr(),
                chain,
                EPOCH_1,
                WINDOW,
                VoteBindingPolicy::executed(),
            ))
        })
        .collect();
    let pmap = peer_map_from_opt_nodes(&nodes);
    meet_hosts(nodes.iter_mut().map(|n| (&mut n.as_mut().unwrap().host, pmap.clone())).collect());

    let drive_opt = |nodes: &mut [Option<StrictPqNode>], active: &[usize], target: u64| {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            let mut quiet = true;
            for &i in active {
                if !nodes[i].as_mut().unwrap().step() {
                    quiet = false;
                }
            }
            if active.iter().all(|&i| nodes[i].as_ref().unwrap().height() >= target) {
                return;
            }
            if quiet {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        panic!("did not reach height {target} with active={active:?}");
    };

    // Baseline 5/5 finality for heights 1..=2.
    for h in 1..=2u64 {
        nodes[0].as_ref().unwrap().send_tx(&signed_transfer(4, h - 1, 5, 50 * h));
        drive_opt(&mut nodes, &[0, 1, 2, 3, 4], h);
    }

    // Kill validator 4 -> 4/5 live.
    drop(nodes[4].take());

    // Verify continuous finality across heights 3..=6 with ZERO stalls!
    for h in 3..=6u64 {
        nodes[0].as_ref().unwrap().send_tx(&signed_transfer(4, h - 1, 5, 50 * h));
        drive_opt(&mut nodes, &[0, 1, 2, 3], h);
    }

    // Bring validator 4 back online and verify full catch-up!
    nodes[4] = Some(StrictPqNode::start(
        &cast,
        4,
        &scratch.0,
        ephemeral_addr(),
        chain,
        EPOCH_1,
        WINDOW,
        VoteBindingPolicy::executed(),
    ));
    let pmap = peer_map_from_opt_nodes(&nodes);
    meet_hosts(nodes.iter_mut().map(|n| (&mut n.as_mut().unwrap().host, pmap.clone())).collect());

    {
        let n4 = nodes[4].as_mut().unwrap();
        let caught = n4
            .engine
            .catch_up(n4.chain.as_ref(), &n4.host, Duration::from_secs(5))
            .expect("rejoined validator catch_up");
        assert_eq!(caught.accepted, 4, "validator 4 must catch up heights 3..=6");
        assert_eq!(n4.height(), 6);
    }
    assert_eq!(
        nodes[4].as_ref().unwrap().tip_block().id(),
        nodes[0].as_ref().unwrap().tip_block().id()
    );
    assert_eq!(
        nodes[4].as_ref().unwrap().tip_block().state_root(),
        nodes[0].as_ref().unwrap().tip_block().state_root()
    );

    // Finalize height 7 with all 5 live again.
    nodes[4].as_ref().unwrap().send_tx(&signed_transfer(4, 6, 5, 700));
    drive_opt(&mut nodes, &[0, 1, 2, 3, 4], 7);
    let ref_tip = nodes[0].as_ref().unwrap().tip_block();
    for i in 0..5 {
        let tip = nodes[i].as_ref().unwrap().tip_block();
        assert_eq!(tip.height(), 7);
        assert_eq!(tip.id(), ref_tip.id());
        assert_eq!(tip.state_root(), ref_tip.state_root());
    }
}

// ============================================================================
// GATE 5: Invalid Certificates Hard-Rejected
// ============================================================================

#[test]
fn gate5_invalid_certificates_hard_rejected() {
    let chain = hanzo_chain_id();
    let scratch = Scratch::new("gate5");
    let cast = make_cast(5, chain, 50);
    let mut nodes: Vec<StrictPqNode> = (0..5)
        .map(|i| {
            StrictPqNode::start(
                &cast,
                i,
                &scratch.0,
                ephemeral_addr(),
                chain,
                EPOCH_1,
                WINDOW,
                VoteBindingPolicy::executed(),
            )
        })
        .collect();
    let pmap = peer_map_from_nodes(&nodes);
    meet_hosts(nodes.iter_mut().map(|n| (&mut n.host, pmap.clone())).collect());
    nodes[0].send_tx(&signed_transfer(5, 0, 6, 1234));
    drive_until(&mut nodes, &[0, 1, 2, 3, 4], 1, Duration::from_secs(15));

    let valid_cert = nodes[0].cert_at(1);
    verify_cert_bls_aggregate_weighted(&valid_cert, chain, &cast.committee, None)
        .expect("baseline cert must verify");

    // 5a. Below-quorum (3/5): Quasar on n=5 requires 4/5 signers.
    let mut below_quorum = valid_cert.clone();
    below_quorum.votes.truncate(3);
    assert!(
        verify_cert_bls_aggregate_weighted(&below_quorum, chain, &cast.committee, None).is_err(),
        "3/5 below-quorum cert must be rejected"
    );

    // 5b. Duplicate voter padding 3 distinct signers up to 4 votes.
    let mut dup_voter = valid_cert.clone();
    dup_voter.votes.truncate(3);
    let dup = dup_voter.votes[0].clone();
    dup_voter.votes.push(dup);
    assert!(
        verify_cert_bls_aggregate_weighted(&dup_voter, chain, &cast.committee, None).is_err(),
        "duplicate voter cert must be rejected"
    );

    // 5c. Wrong chain_id.
    let mut wrong_chain = valid_cert.clone();
    wrong_chain.position.chain_id = lux_chain_id();
    assert!(
        verify_cert_bls_aggregate_weighted(&wrong_chain, chain, &cast.committee, None).is_err(),
        "wrong-chain cert must be rejected"
    );

    // 5d. Wrong height (mutated without valid quorum signatures).
    let mut wrong_height = valid_cert.clone();
    wrong_height.position.height += 1;
    assert!(
        verify_cert_bls_aggregate_weighted(&wrong_height, chain, &cast.committee, None).is_err(),
        "wrong-height cert must be rejected"
    );

    // 5e. Tampered signature (1 bit flipped in a voter's BLS12-381 signature).
    let mut tampered_sig = valid_cert.clone();
    tampered_sig.votes[0].signature[0] ^= 0x01;
    assert!(
        verify_cert_bls_aggregate_weighted(&tampered_sig, chain, &cast.committee, None).is_err(),
        "tampered BLS signature cert must be rejected"
    );

    // 5f. Non-accept vote / non-finality tier / classical fallback rejection.
    let mut non_accept = valid_cert.clone();
    non_accept.votes[0].accept = false;
    assert!(
        verify_cert_bls_aggregate_weighted(&non_accept, chain, &cast.committee, None).is_err(),
        "non-accept vote in finality cert must be rejected"
    );
    let mut bad_tier = valid_cert.clone();
    bad_tier.tier = Finality::Photon;
    assert!(
        verify_cert_bls_aggregate_weighted(&bad_tier, chain, &cast.committee, None).is_err(),
        "non-finality Photon tier cert must be rejected"
    );
    let mut forged_classical_sig = valid_cert.clone();
    // 65-byte secp256k1 classical sig instead of 96-byte BLS12-381 sig
    forged_classical_sig.votes[0] = Vote {
        node_id: forged_classical_sig.votes[0].node_id,
        accept: true,
        signature: vec![0x42u8; 65],
    };
    assert!(
        verify_cert_bls_aggregate_weighted(&forged_classical_sig, chain, &cast.committee, None)
            .is_err(),
        "classical 65-byte signature cert must be rejected"
    );
}

// ============================================================================
// GATE 6: Mixed Versions (Protocol Boundary Fail-Closed, Zero Split-Brain)
// ============================================================================

#[test]
fn gate6_mixed_versions_protocol_boundary_fail_closed() {
    let chain = hanzo_chain_id();
    let a = Arc::new(Identity::generate().expect("id a"));
    let b = Arc::new(Identity::generate().expect("id b"));

    // 6a. Strict-PQ v2 responder hard-rejects legacy LP-10602 v1 (0x01) initiator.
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let b_clone = b.clone();
        let server = std::thread::spawn(move || {
            let (s, _) = listener.accept().expect("accept");
            Session::open_strict_pq(s, chain, Vec::new(), &b_clone, Role::Responder, None, LINK_MAX)
        });
        let s = TcpStream::connect(addr).expect("dial");
        let v1_opts = GreetOptions::legacy_v1(chain);
        let flags = FLAG_AEAD_SEALED | FLAG_SIGNED_PROPOSAL | FLAG_LP0117_VOTE;
        let client = Session::open(s, &v1_opts, &a, Role::Initiator, None, flags, LINK_MAX, true);
        assert!(client.is_err(), "v1 initiator must fail against strict v2 responder");
        let err = server.join().expect("server").err().expect("v2 responder must reject v1");
        assert!(
            matches!(err, WireError::Handshake(_)),
            "expected Handshake(BadVersion(0x01)), got {err:?}"
        );
    }

    // 6b. Unknown future handshake version (0x03) hard-rejected.
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let future_init = Init {
            version: 0x03,
            profile: Profile::STRICT_PQ,
            chain,
            kem: Kem::MLKEM1024,
            node: a.node(),
            identity_key: a.public().to_vec(),
            kem_key: vec![0x22u8; 1568],
            signature: vec![0x33u8; IDENTITY_SIGNATURE_LEN],
        }
        .canonical();
        std::thread::spawn(move || {
            let mut s = TcpStream::connect(addr).expect("dial");
            let _ = pq::write_frame(&mut s, &future_init);
            let _ = std::io::copy(&mut s, &mut std::io::sink());
        });
        let (mut s, _) = listener.accept().expect("accept");
        let err = pq::greet(&mut s, &PqConfig::for_chain(chain), &b, Role::Responder, None)
            .expect_err("future version 0x03 must be rejected");
        assert!(matches!(err, pq::Error::BadVersion(0x03)), "got {err:?}");
    }

    // 6c. Wire v2 Greeting version/flag downgrade hard-rejected.
    let g_v2 = Greeting {
        wire_version: WIRE_VERSION_V2,
        flags: FLAG_AEAD_SEALED | FLAG_SIGNED_PROPOSAL | FLAG_LP0117_VOTE,
        chain_id: chain,
        max_frame: LINK_MAX,
        node_id: a.node(),
    };
    let g_v1 = Greeting { wire_version: WIRE_VERSION_V1, node_id: b.node(), ..g_v2 };
    assert_eq!(wire_v2::negotiate(&g_v2, &g_v1, true), Err(WireError::UnsupportedVersion(1)));
    let g_no_aead = Greeting {
        flags: FLAG_SIGNED_PROPOSAL | FLAG_LP0117_VOTE,
        node_id: b.node(),
        ..g_v2
    };
    assert_eq!(wire_v2::negotiate(&g_v2, &g_no_aead, true), Err(WireError::AeadRequired));

    // 6d. Upgrade-gated VoteBindingPolicy boundary:
    //     4 nodes run upgrade_gated(activation = 3); 1 misconfigured node runs Executed from h=1.
    //     Heights 1..=2: the 4 upgrade-gated nodes finalize under Transport binding (zero split-brain;
    //     mismatched node's Executed-bound vote is refused and cannot forge a cert).
    //     Height 3 (at upgrade boundary): all 5 align on Executed binding and finalize together!
    let scratch = Scratch::new("gate6-boundary");
    let cast = make_cast(5, chain, 60);
    let upgrade_height = 3u64;
    let mut nodes: Vec<StrictPqNode> = (0..5)
        .map(|i| {
            let policy = if i < 4 {
                VoteBindingPolicy::upgrade_gated(upgrade_height)
            } else {
                VoteBindingPolicy::executed()
            };
            StrictPqNode::start(
                &cast,
                i,
                &scratch.0,
                ephemeral_addr(),
                chain,
                EPOCH_1,
                WINDOW,
                policy,
            )
        })
        .collect();
    let pmap = peer_map_from_nodes(&nodes);
    meet_hosts(nodes.iter_mut().map(|n| (&mut n.host, pmap.clone())).collect());

    // Heights 1..=2 finalize cleanly on the 4 Transport-bound validators even while
    // node 4 actively runs and broadcasts mismatched Executed-bound votes on the mesh.
    for h in 1..=2u64 {
        nodes[0].send_tx(&signed_transfer(6, h - 1, 7, 10 * h));
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(15) {
            let mut quiet = true;
            for n in nodes.iter_mut() {
                if !n.step() {
                    quiet = false;
                }
            }
            if (0..4).all(|i| nodes[i].height() >= h) {
                break;
            }
            if quiet {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        assert!(
            (0..4).all(|i| nodes[i].height() >= h),
            "4 Transport-bound validators must finalize height {h}"
        );
        let cert = nodes[0].cert_at(h);
        assert_eq!(
            cert.position.execution_state_root, [0u8; 32],
            "pre-upgrade height {h} must use Transport binding"
        );
        // Verify node 4's mismatched Executed-bound vote did NOT sneak into the cert!
        assert!(!cert.votes.iter().any(|v| v.node_id == cast.ids[4].node()));
        assert_eq!(nodes[4].height(), 0, "mismatched node 4 must fail closed at pre-upgrade boundary");
    }

    // Also verify a standalone mismatched-binding vote cannot validate against Transport cert.
    let h1_blk = nodes[0].block_at(1);
    let pos_transport = nodes[0].engine.position(h1_blk.as_ref());
    let pos_executed = nodes[4].engine.position(h1_blk.as_ref());
    assert_ne!(
        canonical_vote_message(&pos_transport, true),
        canonical_vote_message(&pos_executed, true),
        "Transport and Executed vote messages must be cryptographically disjoint"
    );

    // At height 3 (upgrade boundary), all upgrade-gated nodes switch to Executed binding!
    // Catch up node 4 first (re-accepting certified heights 1..=2 via catch_up) then finalize h=3.
    let node4_transport_catchup_engine = Engine::new(
        cast.ids[4].node(),
        cast.keys[4].clone(),
        &cast.committee,
        EPOCH_1,
        chain,
    )
    .expect("engine")
    .with_vote_binding(VoteBindingPolicy::upgrade_gated(upgrade_height))
    .with_ledger(nodes[4].ledger.clone())
    .with_window(WINDOW);
    let caught = node4_transport_catchup_engine
        .catch_up(nodes[4].chain.as_ref(), &nodes[4].host, Duration::from_secs(5))
        .expect("node4 catch_up");
    assert_eq!(caught.accepted, 2);
    nodes[4].engine = node4_transport_catchup_engine;

    nodes[0].send_tx(&signed_transfer(6, 2, 7, 30));
    drive_until(&mut nodes, &[0, 1, 2, 3, 4], upgrade_height, Duration::from_secs(15));
    let cert_h3 = nodes[0].cert_at(upgrade_height);
    let blk_h3 = nodes[0].block_at(upgrade_height);
    assert_eq!(
        cert_h3.position.execution_state_root,
        blk_h3.state_root(),
        "post-upgrade height {upgrade_height} must bind executed stateRoot"
    );
    assert_ne!(cert_h3.position.execution_state_root, [0u8; 32]);
    // Verify all 5 converged identically at height 3.
    for i in 0..5 {
        assert_eq!(nodes[i].tip_block().id(), blk_h3.id());
        assert_eq!(nodes[i].tip_block().state_root(), blk_h3.state_root());
    }
}

// ============================================================================
// GATE 7: State-Root & Block-Hash Equality Across All 5 Validators
// ============================================================================

#[test]
fn gate7_state_root_and_block_hash_equality_across_all_5_validators() {
    let chain = hanzo_chain_id();
    let scratch = Scratch::new("gate7");
    let cast = make_cast(5, chain, 70);
    let mut nodes: Vec<StrictPqNode> = (0..5)
        .map(|i| {
            StrictPqNode::start(
                &cast,
                i,
                &scratch.0,
                ephemeral_addr(),
                chain,
                EPOCH_1,
                WINDOW,
                VoteBindingPolicy::executed(),
            )
        })
        .collect();
    let pmap = peer_map_from_nodes(&nodes);
    meet_hosts(nodes.iter_mut().map(|n| (&mut n.host, pmap.clone())).collect());

    let mut prev_state_root = nodes[0].tip_block().state_root();
    for h in 1..=8u64 {
        let sender = (h % 5) as u8;
        let nonce = (h - 1) / 5;
        let tx = signed_transfer(sender, nonce, 0xA0 + (h as u8), 10_000 * h);
        nodes[(h as usize) % 5].send_tx(&tx);
        drive_until(&mut nodes, &[0, 1, 2, 3, 4], h, Duration::from_secs(15));

        let ref_blk = nodes[0].block_at(h);
        let ref_cert = nodes[0].cert_at(h);
        assert_ne!(
            ref_blk.state_root(),
            prev_state_root,
            "height {h} must mutate stateRoot"
        );
        assert_eq!(ref_cert.position.execution_state_root, ref_blk.state_root());
        prev_state_root = ref_blk.state_root();

        for i in 1..5 {
            let blk = nodes[i].block_at(h);
            let cert = nodes[i].cert_at(h);
            assert_eq!(
                blk.id(),
                ref_blk.id(),
                "height {h} blockHash mismatch between node 0 ({}) and node {i} ({})",
                B256::from(ref_blk.id()),
                B256::from(blk.id()),
            );
            assert_eq!(
                blk.state_root(),
                ref_blk.state_root(),
                "height {h} stateRoot mismatch between node 0 ({}) and node {i} ({})",
                B256::from(ref_blk.state_root()),
                B256::from(blk.state_root()),
            );
            assert_eq!(blk.payload_root(), ref_blk.payload_root(), "height {h} payloadRoot mismatch");
            assert_eq!(
                cert.position.execution_state_root,
                ref_blk.state_root(),
                "height {h} cert execution_state_root mismatch on node {i}"
            );
        }
    }
}

// ============================================================================
// GATE 8: Finality Latency (p50 / p95 / p99 in 5-Validator Strict-PQ Harness)
// ============================================================================

fn percentile(sorted: &[f64], p: f64) -> f64 {
    assert!(!sorted.is_empty());
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

#[test]
fn gate8_finality_latency_p50_p95_p99_sla() {
    use std::sync::atomic::{AtomicBool, AtomicU64};

    let chain = hanzo_chain_id();
    let scratch = Scratch::new("gate8");
    let cast = make_cast(5, chain, 80);

    // 800ms proposer window -> settle window = 160ms, giving 640ms headroom for
    // ML-DSA-65 + AEAD + BLS12-381 + durable disk fsync before slot 1 opens.
    let latency_window = Duration::from_millis(800);
    let mut nodes: Vec<StrictPqNode> = (0..5)
        .map(|i| {
            StrictPqNode::start(
                &cast,
                i,
                &scratch.0,
                ephemeral_addr(),
                chain,
                EPOCH_1,
                latency_window,
                VoteBindingPolicy::executed(),
            )
        })
        .collect();
    let pmap = peer_map_from_nodes(&nodes);
    meet_hosts(nodes.iter_mut().map(|n| (&mut n.host, pmap.clone())).collect());

    // Drive all 5 validators concurrently on dedicated threads (mirroring real
    // independent validator processes) while submitting transactions via Relay.
    let relays: Vec<Arc<Relay>> = nodes.iter().map(|n| n.chain.clone()).collect();
    let heights: Arc<Vec<AtomicU64>> = Arc::new((0..5).map(|_| AtomicU64::new(0)).collect());
    let running = Arc::new(AtomicBool::new(true));

    let submit = |idx: usize, raw: &[u8]| {
        relays[idx]
            .call(
                "eth_sendRawTransaction",
                &json!([format!("0x{}", alloy_primitives::hex::encode(raw))]),
            )
            .expect("admit tx");
    };
    let wait_quorum_and_all = |target: u64, deadline: Duration| -> (f64, f64) {
        let start = Instant::now();
        let mut quorum_ms: Option<f64> = None;
        while start.elapsed() < deadline {
            let reached = heights.iter().filter(|h| h.load(Ordering::Acquire) >= target).count();
            if quorum_ms.is_none() && reached >= 4 {
                quorum_ms = Some(start.elapsed().as_secs_f64() * 1000.0);
            }
            if reached == 5 {
                let all_ms = start.elapsed().as_secs_f64() * 1000.0;
                return (quorum_ms.unwrap_or(all_ms), all_ms);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let snap: Vec<u64> = heights.iter().map(|h| h.load(Ordering::Acquire)).collect();
        panic!("5-validator strict-PQ cluster did not reach height {target}: heights={snap:?}");
    };

    let mut quorum_samples_ms: Vec<f64> = Vec::with_capacity(15);
    let mut full_samples_ms: Vec<f64> = Vec::with_capacity(15);
    std::thread::scope(|scope| {
        for (i, mut node) in nodes.into_iter().enumerate() {
            let heights = heights.clone();
            let running = running.clone();
            std::thread::Builder::new()
                .name(format!("gate8-v{i}"))
                .stack_size(4 << 20)
                .spawn_scoped(scope, move || {
                    while running.load(Ordering::Acquire) {
                        let quiet = node.step();
                        heights[i].store(node.height(), Ordering::Release);
                        if quiet {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    }
                })
                .expect("spawn validator driver");
        }

        // Warm up 1 block so revm caches and AEAD sockets are warm.
        submit(0, &signed_transfer(10, 0, 11, 1));
        let _ = wait_quorum_and_all(1, Duration::from_secs(15));

        const SAMPLES: usize = 15;
        for s in 0..SAMPLES {
            let target_h = (s + 2) as u64;
            let tx = signed_transfer(10, (s + 1) as u64, 11, (s + 2) as u64);
            submit(s % 5, &tx);
            let (q_ms, all_ms) = wait_quorum_and_all(target_h, Duration::from_secs(15));
            quorum_samples_ms.push(q_ms);
            full_samples_ms.push(all_ms);
        }

        running.store(false, Ordering::Release);
    });

    quorum_samples_ms.sort_by(|a, b| a.total_cmp(b));
    full_samples_ms.sort_by(|a, b| a.total_cmp(b));
    let q_p50 = percentile(&quorum_samples_ms, 50.0);
    let q_p95 = percentile(&quorum_samples_ms, 95.0);
    let q_p99 = percentile(&quorum_samples_ms, 99.0);
    let f_min = full_samples_ms[0];
    let f_p50 = percentile(&full_samples_ms, 50.0);
    let f_p95 = percentile(&full_samples_ms, 95.0);
    let f_p99 = percentile(&full_samples_ms, 99.0);
    let f_mean = full_samples_ms.iter().sum::<f64>() / full_samples_ms.len() as f64;

    eprintln!(
        "GATE 8 Strict-PQ 5-Validator Finality Latency (n={}): quorum(4/5) p50={q_p50:.1}ms p95={q_p95:.1}ms p99={q_p99:.1}ms | full(5/5) min={f_min:.1}ms p50={f_p50:.1}ms p95={f_p95:.1}ms p99={f_p99:.1}ms mean={f_mean:.1}ms",
        full_samples_ms.len()
    );

    // SLA bounds for 5-validator strict-PQ debug+fsync harness (160ms settle window +
    // ML-DSA-65 + ChaCha20-Poly1305 AEAD + BLS12-381 Quasar + durable disk fsync).
    assert!(q_p50 <= 2000.0, "quorum p50 finality latency {q_p50:.1}ms exceeded 2000ms SLA");
    assert!(q_p95 <= 4000.0, "quorum p95 finality latency {q_p95:.1}ms exceeded 4000ms SLA");
    assert!(q_p99 <= 5000.0, "quorum p99 finality latency {q_p99:.1}ms exceeded 5000ms SLA");
    assert!(f_p50 <= 2500.0, "full 5/5 p50 latency {f_p50:.1}ms exceeded 2500ms SLA");
    assert!(f_p95 <= 4500.0, "full 5/5 p95 latency {f_p95:.1}ms exceeded 4500ms SLA");
    assert!(f_p99 <= 5500.0, "full 5/5 p99 latency {f_p99:.1}ms exceeded 5500ms SLA");
}

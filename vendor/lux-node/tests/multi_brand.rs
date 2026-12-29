// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! End-to-end tests for the unified multi-brand, multi-network validator
//! runtime (`MultiNode` and `luxd --multi`).
//!
//! Spins up 5 in-process unified validators running Lux, Hanzo, and Zoo
//! concurrently over real PQ ML-DSA-65 / ML-KEM-768 validator meshes and a
//! single shared HTTP JSON-RPC server per node, verifies exact chain IDs and
//! genesis block 0 hashes across all 9 real chains (`{lux, hanzo, zoo} x
//! {mainnet, testnet, devnet}`), submits real EIP-155 signed EVM transactions,
//! proves single-host-loss (4-of-5) BFT resilience, and reports process RSS.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Command as Process, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alloy_consensus::{SignableTransaction, TxEnvelope, TxLegacy};
use alloy_eips::eip2718::Encodable2718 as _;
use alloy_primitives::{Address, Signature, U256};
use lux_node::engine::{self, Peers};
use lux_node::multi::{self, ChainConfig, MultiNode};
use lux_node::spec;
use lux_node::vm::Id;
use serde_json::{json, Value};

/// Anvil default account #0 private key (publicly known dev key for local/test
/// EVM signing).
const ANVIL_KEY_HEX: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/// Run `f` on an 8 MiB stack so unoptimised ML-DSA-65 keygen/signing never
/// overflows a 2 MiB test thread stack.
fn on_main_stack<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn_scoped(s, f)
            .expect("spawn stack thread")
            .join()
            .expect("stack thread finished")
    })
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("lux-multi-brand-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// One HTTP/1.1 request over a real TCP socket.
fn http(at: SocketAddr, method: &str, path: &str, body: &str) -> (u16, Value) {
    let mut c = TcpStream::connect(at).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(10))).ok();
    c.set_write_timeout(Some(Duration::from_secs(10))).ok();
    write!(
        c,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("write request");
    let mut r = BufReader::new(c);
    let mut status = String::new();
    r.read_line(&mut status).expect("read status");
    let code = status.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    let mut rest = String::new();
    r.read_to_string(&mut rest).expect("read response");
    let body = rest.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (code, serde_json::from_str(body).unwrap_or(Value::Null))
}

fn rpc_call(at: SocketAddr, path: &str, method: &str, params: Value) -> (u16, Value) {
    http(
        at,
        "POST",
        path,
        &json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string(),
    )
}

/// Read current VmRSS and VmHWM from `/proc/self/status`.
fn process_memory() -> (String, String) {
    let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let find = |prefix: &str| {
        text.lines()
            .find(|l| l.starts_with(prefix))
            .map(|l| l[prefix.len()..].trim().to_string())
            .unwrap_or_else(|| "unknown".into())
    };
    (find("VmRSS:"), find("VmHWM:"))
}

/// Anvil signing key and derived Ethereum address.
fn anvil_signer() -> (k256::ecdsa::SigningKey, Address) {
    let raw = alloy_primitives::hex::decode(ANVIL_KEY_HEX).expect("anvil key hex");
    let key = k256::ecdsa::SigningKey::from_slice(&raw).expect("signing key");
    let point = key.verifying_key().to_encoded_point(false);
    let addr = Address::from_slice(&alloy_primitives::keccak256(&point.as_bytes()[1..])[12..]);
    (key, addr)
}

/// Build an EIP-155 signed legacy EVM transfer from Anvil account #0.
fn sign_eip155_legacy_tx(chain_id: u64, nonce: u64, to: Address, value: U256) -> Vec<u8> {
    let (key, _) = anvil_signer();
    let tx = TxLegacy {
        chain_id: Some(chain_id),
        nonce,
        gas_price: 30_000_000_000,
        gas_limit: 21_000,
        to: revm::primitives::TxKind::Call(to),
        value,
        input: Default::default(),
    };
    let (sig, recid) =
        key.sign_prehash_recoverable(tx.signature_hash().as_slice()).expect("sign eip155");
    let signed = tx.into_signed(Signature::new(
        U256::from_be_slice(&sig.r().to_bytes()),
        U256::from_be_slice(&sig.s().to_bytes()),
        recid.is_y_odd(),
    ));
    TxEnvelope::Legacy(signed).encoded_2718()
}

/// Deterministic FIPS 204 ML-DSA-65 signer for native `0x50` PQ transactions
/// (required on `hanzo/mainnet` 36963 where `pqOnlyTimestamp = 0`).
fn pq_signer() -> (ml_dsa::SigningKey<ml_dsa::MlDsa65>, Address) {
    use ml_dsa::Keypair;
    let seed = ml_dsa::Seed::try_from([0x42u8; 32].as_slice()).expect("32-byte seed");
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed);
    let pk = sk.verifying_key().encode();
    let addr = lux_evm::pq_tx::derive_pq_address(lux_evm::pq_tx::PqSigScheme::MlDsa65, pk.as_slice());
    (sk, addr)
}

/// Build an EIP-2718 `0x50` ML-DSA-65 signed PQ transfer.
fn sign_pq_tx(chain_id: u64, nonce: u64, to: Address, value: U256) -> Vec<u8> {
    let (sk, _) = pq_signer();
    let signed = lux_evm::pq_tx::TxPq {
        chain_id,
        nonce,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 30_000_000_000,
        gas_limit: 21_000,
        to: Some(to),
        value,
        data: Default::default(),
        access_list: Default::default(),
        sig_scheme: lux_evm::pq_tx::PqSigScheme::MlDsa65,
        public_key: Default::default(),
    }
    .sign_mldsa65(&sk);
    signed.encoded_2718()
}

/// Create a minimal funded genesis JSON for `chain_id` (both Anvil classical
/// account #0 and the deterministic ML-DSA-65 PQ account, zero block gas cost
/// step so rapid test blocks never stall on dynamic fees).
fn funded_test_genesis(chain_id: u64) -> String {
    let (_, from) = anvil_signer();
    let (_, pq_from) = pq_signer();
    format!(
        r#"{{"config":{{"chainId":{chain_id},"feeConfig":{{"gasLimit":12000000,"targetBlockRate":2,"minBaseFee":25000000000,"targetGas":1000000000000,"baseFeeChangeDenominator":36,"minBlockGasCost":0,"maxBlockGasCost":1000000,"blockGasCostStep":0}}}},"gasLimit":"0xb71b00","difficulty":"0x0","baseFeePerGas":"0x5d21dba00","alloc":{{"{from:#x}":{{"balance":"0x3635c9adc5dea00000"}},"{pq_from:#x}":{{"balance":"0x3635c9adc5dea00000"}}}}}}"#
    )
}

/// Spin up `n` unified `MultiNode`s for `slots`, publish a single multi-chain
/// committee file, bind ephemeral RPC & mesh ports, and connect every chain's
/// full PQ ML-DSA-65 mesh concurrently.
fn boot_cluster(
    root: &std::path::Path,
    n: usize,
    slots: &[ChainConfig],
    produce: Duration,
) -> Vec<MultiNode> {
    let dirs: Vec<PathBuf> = (0..n).map(|i| root.join(format!("node-{i}"))).collect();

    // 1. Each validator opens its ONE shared keypair and publishes lines for all slots.
    let mut committee_lines = Vec::with_capacity(n);
    for dir in &dirs {
        let lines = multi::publish_slots(dir, slots).expect("publish multi slots");
        committee_lines.push(lines);
    }
    let committee_text = committee_lines.join("\n");
    let committee_path = root.join("committee.txt");
    std::fs::write(&committee_path, &committee_text).expect("write committee");

    let slot_ids: Vec<(String, Id)> = slots
        .iter()
        .map(|s| {
            let g = multi::prepare_slot_genesis(s, None).expect("prepare genesis");
            (s.key(), engine::stand_in(g.hash().0))
        })
        .collect();
    let committees =
        multi::parse_committee_file(&committee_text, &slot_ids, "committee.txt").expect("parse");

    // 2. Bind all N nodes with ephemeral RPC and mesh ports (zero collisions).
    let rpc_eph: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mesh_eph: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut nodes: Vec<MultiNode> = dirs
        .iter()
        .map(|dir| {
            MultiNode::bind_custom(
                format!("lux-node/v{}", env!("CARGO_PKG_VERSION")),
                dir,
                slots.to_vec(),
                committees.clone(),
                rpc_eph,
                mesh_eph,
                produce,
            )
            .expect("bind multi node")
        })
        .collect();

    // 3. Exchange each node's bound mesh addresses per slot and connect all N
    //    nodes concurrently across all K chains.
    let mut peers_by_slot: BTreeMap<String, Peers> = BTreeMap::new();
    for node in &nodes {
        let id = node.node_id();
        for (slot_key, addr) in node.mesh_addrs() {
            peers_by_slot.entry(slot_key).or_default().insert(id, addr);
        }
    }

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(nodes.len());
        for node in &mut nodes {
            let peers = &peers_by_slot;
            let h = std::thread::Builder::new()
                .stack_size(4 << 20)
                .spawn_scoped(scope, move || {
                    node.connect_per_slot(peers, Duration::from_secs(15));
                })
                .expect("spawn connect");
            handles.push(h);
        }
        for h in handles {
            h.join().expect("connect finished");
        }
    });

    nodes
}

fn block_number(at: SocketAddr, path: &str) -> u64 {
    let (code, resp) = rpc_call(at, path, "eth_blockNumber", json!([]));
    assert_eq!(code, 200, "eth_blockNumber on {path}");
    let hex = resp["result"].as_str().expect("hex block number");
    u64::from_str_radix(hex.trim_start_matches("0x"), 16).expect("parse hex")
}

fn wait_for_height(rpcs: &[SocketAddr], path: &str, want: u64, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let heights: Vec<u64> = rpcs.iter().map(|&at| block_number(at, path)).collect();
        if heights.iter().all(|&h| h >= want) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {path} to reach height {want}; heights={heights:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn five_nodes_three_brands_real_mainnet_mesh_and_rpc() {
    on_main_stack(|| {
        let scratch = Scratch::new("3brands-mainnet");
        let slots = multi::resolve_slots(&[], &["mainnet".into()]).expect("3 mainnet slots");
        assert_eq!(slots.len(), 3);

        let nodes = boot_cluster(&scratch.0, 5, &slots, Duration::from_millis(200));

        // Verify full 5/5 PQ ML-DSA-65 mesh on every node and every brand.
        for (i, node) in nodes.iter().enumerate() {
            for info in node.slots() {
                assert_eq!(
                    info.peers_connected, 4,
                    "node {i} slot {} should have 4 connected PQ peers",
                    info.key
                );
                assert_eq!(info.quorum, 4, "5-validator Quasar quorum is 4");
            }
        }

        // Verify health, directory, exact chain IDs, and canonical block 0 hashes.
        let expected = [
            ("c", "0x17871", spec::LUX.network("mainnet").unwrap().genesis),
            ("hanzo", "0x9063", spec::HANZO.network("mainnet").unwrap().genesis),
            ("zoo", "0x30e08", spec::ZOO.network("mainnet").unwrap().genesis),
        ];
        for (i, node) in nodes.iter().enumerate() {
            let at = node.rpc();
            let (code, health) = http(at, "GET", "/v1/health", "");
            assert_eq!(code, 200, "node {i} /v1/health");
            assert_eq!(health["healthy"], true);

            let (code, dir) = http(at, "GET", "/", "");
            assert_eq!(code, 200, "node {i} /");
            assert_eq!(
                dir["chains"],
                json!({
                    "a": "/v1/chain/a",
                    "b": "/v1/chain/b",
                    "c": "/v1/chain/c",
                    "f": "/v1/chain/f",
                    "hanzo": "/v1/chain/hanzo",
                    "m": "/v1/chain/m",
                    "q": "/v1/chain/q",
                    "t": "/v1/chain/t",
                    "z": "/v1/chain/z",
                    "zoo": "/v1/chain/zoo",
                })
            );

            // Auto-discovery endpoint GET /v1/chains lists all 3 EVM + 6 native chains.
            let (code, disc) = http(at, "GET", "/v1/chains", "");
            assert_eq!(code, 200, "node {i} /v1/chains");
            assert_eq!(disc["evmCount"], 3);
            assert_eq!(disc["nativeCount"], 6);
            assert_eq!(disc["count"], 9);
            let disc_ids: Vec<&str> = disc["chains"]
                .as_array()
                .expect("chains array")
                .iter()
                .filter_map(|c| c["id"].as_str())
                .collect();
            for want_id in ["C", "HANZO", "ZOO", "Q", "B", "M", "F", "Z", "A"] {
                assert!(disc_ids.contains(&want_id), "GET /v1/chains missing {want_id}: {disc_ids:?}");
            }

            // M-Chain / T-Chain reflects all 5 live validator committee seats.
            let (code, m_comm) = rpc_call(at, "/v1/chain/M/rpc", "mvm.getCommittee", json!([]));
            assert_eq!(code, 200, "node {i} mvm.getCommittee");
            assert_eq!(m_comm["result"]["committeeSize"], 5);
            assert_eq!(m_comm["result"]["threshold"], 4);
            let (code, t_comm) = rpc_call(at, "/v1/chain/T/rpc", "tvm.getCommittee", json!([]));
            assert_eq!(code, 200, "node {i} tvm.getCommittee");
            assert_eq!(t_comm["result"]["committeeSize"], 5);

            // Public committee & peer info RPCs must return all 5 seats with zero private IPs.
            let (code, comm) = http(at, "GET", "/v1/committee", "");
            assert_eq!(code, 200, "node {i} /v1/committee");
            assert_eq!(comm["chainCount"], 3);
            assert!(!comm.to_string().contains("127.0.0.1"), "committee leaked loopback IP: {comm}");
            let (code, peers_rpc) = rpc_call(at, "/v1/info", "info.peers", json!({}));
            assert_eq!(code, 200, "node {i} info.peers");
            assert_eq!(peers_rpc["result"]["numPeers"], 4);
            assert!(!peers_rpc.to_string().contains("127.0.0.1"), "info.peers leaked IP: {peers_rpc}");

            for (alias, want_chain_hex, raw_genesis) in expected {
                let (code, ch) = http(at, "GET", &format!("/v1/chain/{alias}/health"), "");
                assert_eq!(code, 200, "node {i} {alias} health");
                assert_eq!(ch["healthy"], true);

                let path = format!("/v1/chain/{alias}/rpc");
                let (code, cid) = rpc_call(at, &path, "eth_chainId", json!([]));
                assert_eq!(code, 200);
                assert_eq!(cid["result"], want_chain_hex, "node {i} {path} eth_chainId");

                let mut want_g = lux_node::genesis::parse(raw_genesis).unwrap();
                lux_node::genesis::apply_default_pq_upgrade(&mut want_g).unwrap();
                let want_hash = want_g.hash().to_string();
                let (code, blk) =
                    rpc_call(at, &path, "eth_getBlockByNumber", json!(["0x0", false]));
                assert_eq!(code, 200);
                assert_eq!(
                    blk["result"]["hash"].as_str().map(str::to_lowercase),
                    Some(want_hash.to_lowercase()),
                    "node {i} {path} block 0 hash"
                );
            }
        }

        // Start driver loops briefly and verify clean shutdown via shared flag.
        let running = Arc::new(AtomicBool::new(true));
        let rpcs: Vec<SocketAddr> = nodes.iter().map(MultiNode::rpc).collect();
        let handles: Vec<_> = nodes
            .into_iter()
            .map(|n| {
                let flag = running.clone();
                std::thread::Builder::new()
                    .stack_size(4 << 20)
                    .spawn(move || n.run(&flag))
                    .expect("spawn run")
            })
            .collect();
        std::thread::sleep(Duration::from_millis(100));
        running.store(false, Ordering::SeqCst);
        for h in handles {
            h.join().expect("thread").expect("clean stop");
        }
        for at in rpcs {
            assert!(TcpStream::connect(at).is_err(), "RPC port {at} closed after stop");
        }
    });
}

#[test]
fn five_nodes_all_nine_real_chains_mesh_routes_and_rss() {
    on_main_stack(|| {
        let scratch = Scratch::new("9chains-all");
        let slots = multi::resolve_slots(&[], &[]).expect("all 9 slots");
        assert_eq!(slots.len(), 9);

        let nodes = boot_cluster(&scratch.0, 5, &slots, Duration::from_millis(200));

        // All 5 nodes x 9 chains = 45 live EVM chains & 45 PQ ML-DSA-65 meshes!
        let (rss, hwm) = process_memory();
        println!(
            "RSS with 5 unified nodes x 9 real chains (45 live EVM+PQ chains in-process): VmRSS={rss}  VmHWM={hwm}"
        );

        for (i, node) in nodes.iter().enumerate() {
            let infos = node.slots();
            assert_eq!(infos.len(), 9);
            for info in infos {
                assert_eq!(
                    info.peers_connected, 4,
                    "node {i} slot {} should have 4 connected PQ peers",
                    info.key
                );
            }
        }

        // Verify all 12 routes (3 canonical mainnet + 9 explicit <chain>-<env>).
        let routes = [
            ("c", "0x17871", spec::LUX.network("mainnet").unwrap().genesis),
            ("c-mainnet", "0x17871", spec::LUX.network("mainnet").unwrap().genesis),
            ("c-testnet", "0x17870", spec::LUX.network("testnet").unwrap().genesis),
            ("c-devnet", "0x1786f", spec::LUX.network("devnet").unwrap().genesis),
            ("hanzo", "0x9063", spec::HANZO.network("mainnet").unwrap().genesis),
            ("hanzo-mainnet", "0x9063", spec::HANZO.network("mainnet").unwrap().genesis),
            ("hanzo-testnet", "0x9062", spec::HANZO.network("testnet").unwrap().genesis),
            ("hanzo-devnet", "0x9064", spec::HANZO.network("devnet").unwrap().genesis),
            ("zoo", "0x30e08", spec::ZOO.network("mainnet").unwrap().genesis),
            ("zoo-mainnet", "0x30e08", spec::ZOO.network("mainnet").unwrap().genesis),
            ("zoo-testnet", "0x30e09", spec::ZOO.network("testnet").unwrap().genesis),
            ("zoo-devnet", "0x30e0a", spec::ZOO.network("devnet").unwrap().genesis),
        ];

        for (i, node) in nodes.iter().enumerate() {
            let at = node.rpc();
            let (code, health) = http(at, "GET", "/v1/health", "");
            assert_eq!(code, 200, "node {i} /v1/health");
            assert_eq!(health["healthy"], true);

            let (code, dir) = http(at, "GET", "/", "");
            assert_eq!(code, 200);
            let chains_obj = dir["chains"].as_object().expect("chains map");
            assert_eq!(
                chains_obj.len(),
                19,
                "3 canonical + 9 explicit EVM routes + 6 embedded native chains (Q, B, M/T, F, Z, A)"
            );
            let (code, disc) = http(at, "GET", "/v1/chains", "");
            assert_eq!(code, 200, "node {i} /v1/chains");
            assert_eq!(disc["evmCount"], 9);
            assert_eq!(disc["nativeCount"], 6);
            assert_eq!(disc["count"], 15);

            for (alias, want_chain_hex, raw_genesis) in routes {
                assert!(chains_obj.contains_key(alias), "GET / missing {alias}");
                let (code, ch) = http(at, "GET", &format!("/v1/chain/{alias}/health"), "");
                assert_eq!(code, 200, "node {i} {alias} health");
                assert_eq!(ch["healthy"], true);

                let path = format!("/v1/chain/{alias}/rpc");
                let (code, cid) = rpc_call(at, &path, "eth_chainId", json!([]));
                assert_eq!(code, 200);
                assert_eq!(cid["result"], want_chain_hex, "node {i} {path}");

                let mut want_g = lux_node::genesis::parse(raw_genesis).unwrap();
                lux_node::genesis::apply_default_pq_upgrade(&mut want_g).unwrap();
                let want_hash = want_g.hash().to_string();
                let (code, blk) =
                    rpc_call(at, &path, "eth_getBlockByNumber", json!(["0x0", false]));
                assert_eq!(code, 200);
                assert_eq!(
                    blk["result"]["hash"].as_str().map(str::to_lowercase),
                    Some(want_hash.to_lowercase()),
                    "node {i} {path} block 0 hash"
                );
            }
        }
    });
}

#[test]
fn five_nodes_signed_evm_tx_and_single_host_loss_bft_resilience() {
    on_main_stack(|| {
        let scratch = Scratch::new("bft-3brands");

        // Three EVM brands with exact mainnet chain IDs (96369, 36963, 200200),
        // funding the Anvil dev account so we can sign real EIP-155 legacy txs.
        let slots = vec![
            ChainConfig {
                brand: "hanzo".into(),
                chain_alias: "hanzo".into(),
                network: "mainnet".into(),
                network_id: 1,
                chain_id: 36963,
                genesis: funded_test_genesis(36963),
            },
            ChainConfig {
                brand: "lux".into(),
                chain_alias: "c".into(),
                network: "mainnet".into(),
                network_id: 1,
                chain_id: 96369,
                genesis: funded_test_genesis(96369),
            },
            ChainConfig {
                brand: "zoo".into(),
                chain_alias: "zoo".into(),
                network: "mainnet".into(),
                network_id: 1,
                chain_id: 200200,
                genesis: funded_test_genesis(200200),
            },
        ];

        let nodes = boot_cluster(&scratch.0, 5, &slots, Duration::from_millis(50));
        let rpcs: Vec<SocketAddr> = nodes.iter().map(MultiNode::rpc).collect();

        // Each node gets its own AtomicBool so we can stop 1 host cleanly while
        // the remaining 4 keep validating.
        let flags: Vec<Arc<AtomicBool>> = (0..5).map(|_| Arc::new(AtomicBool::new(true))).collect();
        let mut handles: Vec<_> = nodes
            .into_iter()
            .zip(flags.iter())
            .map(|(node, flag)| {
                let flag = flag.clone();
                std::thread::Builder::new()
                    .stack_size(4 << 20)
                    .spawn(move || node.run(&flag))
                    .expect("spawn multi node")
            })
            .collect();

        let recipient = Address::repeat_byte(0xbe);
        let value = U256::from(1_000_000_000_000_000u64); // 0.001 native token
        let chains = [
            ("lux", "/v1/chain/c/rpc", 96369u64),
            ("hanzo", "/v1/chain/hanzo/rpc", 36963u64),
            ("zoo", "/v1/chain/zoo/rpc", 200200u64),
        ];

        // --- Phase 1: 5/5 validators alive, submit real signed tx on all 3 brands ---
        // hanzo/mainnet (36963) enforces strict-PQ (0x50 ML-DSA-65) from genesis.
        let mut tx_hashes_round1 = Vec::new();
        for (brand, path, chain_id) in chains {
            let raw = if chain_id == 36963 {
                sign_pq_tx(chain_id, 0, recipient, value)
            } else {
                sign_eip155_legacy_tx(chain_id, 0, recipient, value)
            };
            let (code, resp) = rpc_call(
                rpcs[0],
                path,
                "eth_sendRawTransaction",
                json!([format!("0x{}", alloy_primitives::hex::encode(&raw))]),
            );
            assert_eq!(code, 200, "{brand} submit tx0");
            let tx_hash = resp["result"]
                .as_str()
                .unwrap_or_else(|| panic!("{brand} tx0 rejected: {resp}"))
                .to_string();
            tx_hashes_round1.push((brand, path, tx_hash));
        }

        for (brand, path, tx_hash) in &tx_hashes_round1 {
            wait_for_height(&rpcs, path, 1, Duration::from_secs(20));

            // Every validator must agree on block 1 hash, receipt status 0x1, and balance.
            let mut block_hashes = Vec::new();
            for (i, &at) in rpcs.iter().enumerate() {
                let (_, blk) = rpc_call(at, path, "eth_getBlockByNumber", json!(["0x1", false]));
                block_hashes.push(blk["result"]["hash"].as_str().expect("hash").to_string());

                let (_, rcpt) = rpc_call(at, path, "eth_getTransactionReceipt", json!([tx_hash]));
                assert_eq!(rcpt["result"]["status"], "0x1", "node {i} {brand} tx0 receipt: {rcpt}");

                let (_, bal) = rpc_call(
                    at,
                    path,
                    "eth_getBalance",
                    json!([format!("{recipient:#x}"), "latest"]),
                );
                assert_eq!(
                    bal["result"],
                    format!("{value:#x}"),
                    "node {i} {brand} balance after tx0"
                );
            }
            assert!(
                block_hashes.windows(2).all(|w| w[0] == w[1]),
                "{brand} block 1 hash diverged: {block_hashes:?}"
            );

            // Verify durable BLS quorum certificate was persisted per-chain on disk.
            let cert_dir = scratch.0.join("node-0").join(brand).join("mainnet").join("certs");
            assert!(cert_dir.exists(), "missing per-chain certs dir {}", cert_dir.display());
        }

        // --- Phase 2: Stop 1 of 5 hosts (4/5 alive) and prove BFT liveness & finality ---
        flags[4].store(false, Ordering::SeqCst);
        handles.pop().unwrap().join().expect("stopped node 4 thread").expect("node 4 clean stop");
        assert!(TcpStream::connect(rpcs[4]).is_err(), "node 4 RPC closed");
        let live_rpcs = &rpcs[..4];

        let mut tx_hashes_round2 = Vec::new();
        for (brand, path, chain_id) in chains {
            let raw = if chain_id == 36963 {
                sign_pq_tx(chain_id, 1, recipient, value)
            } else {
                sign_eip155_legacy_tx(chain_id, 1, recipient, value)
            };
            let (code, resp) = rpc_call(
                live_rpcs[0],
                path,
                "eth_sendRawTransaction",
                json!([format!("0x{}", alloy_primitives::hex::encode(&raw))]),
            );
            assert_eq!(code, 200, "{brand} submit tx1 under 4/5");
            let tx_hash = resp["result"]
                .as_str()
                .unwrap_or_else(|| panic!("{brand} tx1 rejected: {resp}"))
                .to_string();
            tx_hashes_round2.push((brand, path, tx_hash));
        }

        let doubled = value + value;
        for (brand, path, tx_hash) in &tx_hashes_round2 {
            wait_for_height(live_rpcs, path, 2, Duration::from_secs(20));

            let mut block_hashes = Vec::new();
            for (i, &at) in live_rpcs.iter().enumerate() {
                let (_, blk) = rpc_call(at, path, "eth_getBlockByNumber", json!(["0x2", false]));
                block_hashes.push(blk["result"]["hash"].as_str().expect("hash").to_string());

                let (_, rcpt) = rpc_call(at, path, "eth_getTransactionReceipt", json!([tx_hash]));
                assert_eq!(
                    rcpt["result"]["status"], "0x1",
                    "survivor {i} {brand} tx1 receipt: {rcpt}"
                );

                let (_, bal) = rpc_call(
                    at,
                    path,
                    "eth_getBalance",
                    json!([format!("{recipient:#x}"), "latest"]),
                );
                assert_eq!(
                    bal["result"],
                    format!("{doubled:#x}"),
                    "survivor {i} {brand} balance after tx1"
                );
            }
            assert!(
                block_hashes.windows(2).all(|w| w[0] == w[1]),
                "{brand} block 2 hash diverged under 4/5: {block_hashes:?}"
            );
        }

        let (rss, hwm) = process_memory();
        println!(
            "RSS after 5-node->4-node BFT consensus on Lux+Hanzo+Zoo: VmRSS={rss}  VmHWM={hwm}"
        );

        // Clean shutdown of the 4 surviving nodes.
        for f in &flags[..4] {
            f.store(false, Ordering::SeqCst);
        }
        for h in handles {
            h.join().expect("thread").expect("clean stop");
        }
    });
}

#[test]
fn luxd_binary_multi_publish_and_run_sigterm() {
    let scratch = Scratch::new("bin-multi");
    let data = scratch.0.to_str().expect("utf-8");

    // 1. Publish structured lines for Lux, Hanzo, Zoo on mainnet.
    let out = Process::new(env!("CARGO_BIN_EXE_luxd"))
        .args([
            "--multi",
            "--brands",
            "lux,hanzo,zoo",
            "--networks",
            "mainnet",
            "--data",
            data,
            "--publish",
        ])
        .output()
        .expect("luxd --multi --publish");
    assert!(out.status.success(), "publish failed: {}", String::from_utf8_lossy(&out.stderr));
    let published = String::from_utf8_lossy(&out.stdout).into_owned();
    let lines: Vec<&str> = published.lines().collect();
    assert_eq!(lines.len(), 3, "expected 3 structured lines, got: {published}");
    assert!(lines[0].starts_with("hanzo/mainnet "));
    assert!(lines[1].starts_with("lux/mainnet "));
    assert!(lines[2].starts_with("zoo/mainnet "));

    let committee = scratch.0.join("committee.txt");
    std::fs::write(&committee, &published).expect("write committee");

    // 2. Start luxd --multi, verify RPC health + chain IDs, then cleanly stop on SIGTERM.
    let mut child = Process::new(env!("CARGO_BIN_EXE_luxd"))
        .args([
            "--multi",
            "--brands",
            "lux,hanzo,zoo",
            "--networks",
            "mainnet",
            "--data",
            data,
            "--committee",
            committee.to_str().expect("utf-8"),
            "--rpc",
            "127.0.0.1:0",
            "--mesh",
            "127.0.0.1:0",
            "--produce",
            "20",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn luxd --multi");

    let mut reader = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let rpc_line = reader
        .by_ref()
        .map_while(Result::ok)
        .find(|l| l.trim_start().starts_with("rpc "))
        .expect("luxd prints rpc address");
    let rpc_addr: SocketAddr = rpc_line
        .trim()
        .strip_prefix("rpc")
        .unwrap()
        .trim()
        .strip_prefix("http://")
        .unwrap()
        .parse()
        .expect("parse rpc addr");

    let (code, health) = http(rpc_addr, "GET", "/v1/health", "");
    assert_eq!(code, 200);
    assert_eq!(health["healthy"], true);
    assert_eq!(
        rpc_call(rpc_addr, "/v1/chain/c/rpc", "eth_chainId", json!([])).1["result"],
        "0x17871"
    );
    assert_eq!(
        rpc_call(rpc_addr, "/v1/chain/hanzo/rpc", "eth_chainId", json!([])).1["result"],
        "0x9063"
    );
    assert_eq!(
        rpc_call(rpc_addr, "/v1/chain/zoo/rpc", "eth_chainId", json!([])).1["result"],
        "0x30e08"
    );

    // Check child's own single-process RSS!
    let child_pid = child.id();
    let child_status =
        std::fs::read_to_string(format!("/proc/{child_pid}/status")).unwrap_or_default();
    let child_rss = child_status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .map(|l| l[6..].trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    println!("Single luxd --multi process (3 real mainnet chains) VmRSS={child_rss}");

    let pid = libc::pid_t::try_from(child_pid).expect("pid");
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    let status = child.wait().expect("wait");
    assert!(status.success(), "SIGTERM must exit cleanly: {status}");
    let rest: Vec<String> = reader.map_while(Result::ok).collect();
    assert_eq!(rest.last().map(String::as_str), Some("stopping"), "{rest:?}");
}

#[test]
fn configured_validator_serves_bridge_reads_but_holds_local_writes() {
    on_main_stack(|| {
        let scratch = Scratch::new("bridge-hold");
        let slots = multi::resolve_slots(&["lux".into()], &["devnet".into()]).unwrap();
        let nodes = boot_cluster(&scratch.0, 1, &slots, Duration::from_millis(200));
        let at = nodes[0].rpc();
        for (alias, read, write) in [
            ("B", "bvm.getHeight", "bvm.submitLockProof"),
            ("M", "mvm.getHeight", "mvm.submitSignRequest"),
            ("T", "tvm.getHeight", "tvm.submitSignRequest"),
        ] {
            let path = format!("/v1/chain/{alias}/rpc");
            let (_, denied) = rpc_call(at, &path, write, json!([]));
            assert_eq!(denied["error"]["message"], "native bridge writes held pending consensus");
            let (_, readback) = rpc_call(at, &path, read, json!([]));
            assert_eq!(readback["result"]["height"], 0);
        }
    });
}

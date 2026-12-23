//! Five validators, test keys made here, one in-memory chain: a zero-premine
//! `applyAnchor` seals block 1 and their settlement seals block 2's `mint`
//! through `block::execute`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use alloy_primitives::{Address, B256, U256};
use lux_consensus::pq::PqSigningKey;
use lux_evm::block::{execute, Env};
use lux_evm::poai::envelope::{signing_bytes, Message, HASH_SUITE};
use lux_evm::poai::value::AnchorAttestation;
use lux_evm::poai::{self as precompile, selector};
use lux_evm::pq_tx::{LuxTx, PqSigScheme, TxPq};
use lux_evm::precompile::Activation;
use lux_evm::state::World;
use lux_node::Identity;
use ml_dsa::{MlDsa65, Seed, SigningKey};
use poai::evidence::{Pair, Policy, SETTLE};
use poai::receipt::{self, Compute, Usage};
use poai::settle::{Peer, TURN};
use poai::state::Chain;
use poai::{envelope, Candidate, Validator};
use serde_json::{json, Value};

const CHAIN: u64 = 36963;
const START: u64 = 1_797_567_600;
const DAY: u64 = 86_400;
const AI: u128 = 1_000_000_000_000_000_000;
/// $1 of metered usage is 1 $AI.
const RATE: u128 = AI / 1_000_000;
const USER: [u8; 20] = [0x11; 20];
const PROVIDER: [u8; 20] = [0x22; 20];

struct Net {
    world: Mutex<World>,
    now: AtomicU64,
    mempool: Mutex<Vec<Vec<u8>>>,
}

impl Chain for Net {
    fn word(&self, who: Address, key: B256) -> Result<B256, String> {
        Ok(B256::from(
            self.world.lock().unwrap().storage(&who, key.into()),
        ))
    }
    fn nonce(&self, who: Address) -> Result<u64, String> {
        Ok(self.world.lock().unwrap().nonce(&who))
    }
    fn send(&self, raw: &[u8]) -> Result<(), String> {
        self.mempool.lock().unwrap().push(raw.to_vec());
        Ok(())
    }
    fn now(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

fn consensus(i: u8) -> Arc<PqSigningKey> {
    Arc::new(PqSigningKey::from_seed_bytes(&[i + 1; 32]))
}

fn identity(i: u8) -> Arc<Identity> {
    Arc::new(Identity::from_seed(&Seed::from([i + 101; 32])))
}

fn issuer() -> PqSigningKey {
    PqSigningKey::from_seed_bytes(&[200; 32])
}

fn policy() -> Policy {
    Policy {
        issuers: vec![hex::encode(issuer().public_key())],
        quorum: 1,
        wei_per_micro_usd: RATE,
        operators: HashMap::from([(
            hex::encode(receipt::node_id(identity(0).public())),
            hex::encode(PROVIDER),
        )]),
    }
}

struct Fixture {
    net: Arc<Net>,
    nodes: Vec<Validator>,
    env: Env,
    parent: lux_evm::header::Lux,
    genesis: lux_evm::genesis::Genesis,
    config: precompile::Config,
    dirs: Vec<tempfile::TempDir>,
}

impl Fixture {
    fn env_at(&self, parent: &lux_evm::header::Lux, cost: u64, at: u64) -> Env {
        let mut env = self.genesis.env().next(parent, cost, at).expect("env");
        activate(&mut env, &self.config);
        env
    }

    fn open(&self, i: usize) -> Validator {
        Validator::open(
            self.dirs[i].path(),
            identity(i as u8),
            consensus(i as u8),
            &policy(),
            CHAIN as u32,
            self.net.clone(),
        )
        .expect("opens")
    }

    fn at(&self, t: u64) {
        self.net.now.store(t, Ordering::SeqCst);
    }

    fn peers(&self, which: &[usize]) -> Vec<&dyn Peer> {
        which.iter().map(|&i| &self.nodes[i] as &dyn Peer).collect()
    }
}

fn activate(env: &mut Env, config: &precompile::Config) {
    env.chain_id = CHAIN;
    env.chain.pq_only_timestamp = Some(0);
    env.activations.push(Activation {
        address: precompile::ADDRESS,
        at: 0,
    });
    env.poai = Some(config.clone());
}

/// Zero-premine genesis, then block 1: the anchor at floor 1.
fn fixture() -> Fixture {
    let config = precompile::Config {
        chain_id: CHAIN,
        network_id: 1,
        a_chain: [7; 32],
        generation: 1,
        corona_group_key: Vec::new(),
        corona_key_era: 0,
        attesters: (0..5).map(|i| consensus(i).public_key().to_vec()).collect(),
        threshold: 4,
        asset: precompile::Asset::Native,
        genesis_start: START,
        params: None,
    };
    let genesis = lux_evm::genesis::Genesis {
        alloc: Vec::new(),
        ..lux_evm::genesis::mainnet()
    };
    let parent = genesis.sealed();
    let mut world = genesis.world();
    precompile::configure(&mut precompile::WorldLedger(&mut world), &config).expect("configures");

    let anchor = AnchorAttestation {
        chain_id: CHAIN,
        generation: 1,
        anchor_digest: [3; 32],
        seq_floor: 1,
        era: 0,
        replay_epochs: 0,
        claims_root: [0; 32],
        cumulative: U256::ZERO,
    };
    let m = Message {
        network_id: 1,
        source_chain: [7; 32],
        nebula_root: [0; 32],
        key_era: 0,
        generation: 1,
        hash_suite: HASH_SUITE.into(),
        payload: anchor.marshal().to_vec(),
    };
    let sigs = (0..4u8)
        .map(|i| {
            let sig = consensus(i).sign_ctx(&signing_bytes(&m.id()), &[]).unwrap();
            (usize::from(i), sig)
        })
        .collect();
    let mut data = selector::APPLY_ANCHOR.to_be_bytes().to_vec();
    data.extend(envelope(m, &sigs));
    let tx = TxPq {
        chain_id: CHAIN,
        nonce: 0,
        max_priority_fee_per_gas: 0,
        max_fee_per_gas: 0,
        gas_limit: 1_000_000,
        to: Some(precompile::ADDRESS),
        value: U256::ZERO,
        data: data.into(),
        access_list: Default::default(),
        sig_scheme: PqSigScheme::MlDsa65,
        public_key: Default::default(),
    }
    .sign_mldsa65(&SigningKey::<MlDsa65>::from_seed(&Seed::from([0x77; 32])));
    let sender = tx.verify_and_recover().unwrap();
    let mut env = genesis.env().next(&parent, 0, START + 100).expect("env");
    activate(&mut env, &config);
    let block1 = execute(&mut world, &parent, &env, vec![(LuxTx::Pq(tx), sender)])
        .expect("applyAnchor seals block 1");
    assert_eq!(block1.header.header.number, 1);

    let net = Arc::new(Net {
        world: Mutex::new(world),
        now: AtomicU64::new(START + 200),
        mempool: Mutex::new(Vec::new()),
    });
    let mut f = Fixture {
        net,
        nodes: Vec::new(),
        env,
        parent: block1.header,
        genesis,
        config,
        dirs: (0..5).map(|_| tempfile::tempdir().unwrap()).collect(),
    };
    f.nodes = (0..5).map(|i| f.open(i)).collect();
    f
}

/// Node 0 runs a workload; the issuer meters and bills it.
fn pair(f: &Fixture, workload: [u8; 32], paid_micro_usd: u64) -> Pair {
    f.nodes[0]
        .observe(workload, [5; 32], 120, 480, 2300)
        .expect("observes");
    let c = f.nodes[0].compute(&hex::encode(workload)).unwrap();
    let text = |k: &str| c[k].as_str().unwrap().to_string();
    let compute = Compute::unmarshal(&hex::decode(text("compute")).unwrap()).unwrap();
    let usage = Usage {
        network: compute.network,
        workload,
        node: compute.node,
        model: compute.model,
        input_tokens: 120,
        output_tokens: 480,
        epoch: compute.epoch,
        user: USER,
        provider: PROVIDER,
        paid_micro_usd,
        issued_at: compute.issued_at + 1,
    }
    .marshal();
    let mut set = vec![0, 0];
    set.extend(
        issuer()
            .sign_ctx(&receipt::message(receipt::DOMAIN_USAGE, &usage), &[])
            .unwrap(),
    );
    Pair {
        compute: text("compute"),
        node_key: text("node_key"),
        compute_sig: text("compute_sig"),
        usage: hex::encode(usage),
        usage_sig: hex::encode(set),
    }
}

/// Epoch 0 is ready and node 0 is its proposer.
const READY: u64 = START + DAY + SETTLE + 10;

#[test]
fn five_validators_seal_block_two_mint() {
    let f = fixture();
    let p = pair(&f, [1; 32], 1_000_000);
    // Evidence reaches only the node that served the work.
    f.nodes[0]
        .call("poai_evidence", serde_json::to_value(&p).unwrap())
        .expect("accepts");
    f.at(READY);
    let all = [0, 1, 2, 3, 4];
    for i in 1..5 {
        assert_eq!(
            f.nodes[i].settle(&f.peers(&all)).unwrap().0,
            0,
            "not {i}'s turn"
        );
    }
    let (sent, held) = f.nodes[0].settle(&f.peers(&all)).unwrap();
    assert_eq!((sent, held), (1, Vec::new()));

    let raw = f.net.mempool.lock().unwrap().pop().unwrap();
    let tx = LuxTx::decode_2718(&mut raw.as_slice()).expect("decodes");
    let sender = tx.recover_signer().expect("recovers");
    let env = f.env_at(&f.parent, f.env.block_gas_cost, READY);
    let mut world = f.net.world.lock().unwrap();
    assert_eq!(world.balance(&sender), U256::ZERO);
    let block2 =
        execute(&mut world, &f.parent, &env, vec![(tx, sender)]).expect("the mint seals block 2");
    assert_eq!(block2.header.header.number, 2);
    assert_eq!(world.balance(&Address::from(USER)), U256::from(AI / 10 * 7));
    assert_eq!(
        world.balance(&Address::from(PROVIDER)),
        U256::from(AI / 10 * 3)
    );
    drop(world);

    // The claim is spent: nothing is sent again, by this proposer or the next.
    assert_eq!(f.nodes[0].settle(&f.peers(&all)).unwrap().0, 0);
    f.at(READY + TURN);
    assert_eq!(f.nodes[1].settle(&f.peers(&all)).unwrap().0, 0);
    assert!(f.net.mempool.lock().unwrap().is_empty());
}

#[test]
fn three_signatures_are_no_mint_and_four_are() {
    let f = fixture();
    f.nodes[0].put(pair(&f, [1; 32], 1_000_000)).unwrap();
    f.at(READY);
    let (sent, held) = f.nodes[0].settle(&f.peers(&[1, 2])).unwrap();
    assert_eq!(sent, 0);
    assert!(held[0].contains("3 of 4 signatures"), "{held:?}");
    assert!(f.net.mempool.lock().unwrap().is_empty());
    // The next round, with a fourth reachable, settles the same payload.
    assert_eq!(f.nodes[0].settle(&f.peers(&[1, 2, 4])).unwrap().0, 1);
}

#[test]
fn a_signer_signs_one_payload_and_only_what_it_derives() {
    let f = fixture();
    let first = f.nodes[0].put(pair(&f, [1; 32], 1_000_000)).unwrap();
    let second = pair(&f, [2; 32], 2_000_000);
    let second_leaf = f.nodes[0].put(second.clone()).unwrap();
    f.nodes[1].put(f.nodes[0].pair(&first).unwrap()).unwrap();
    f.nodes[1].put(second).unwrap();
    let mut both = vec![first.clone(), second_leaf.clone()];
    both.sort();
    let view = poai::state::view(f.net.as_ref()).unwrap();
    let ask = |seq: u64, leaves: &[String]| -> Candidate {
        f.nodes[0]
            .candidate(&view, 0, seq, leaves.to_vec())
            .unwrap()
    };
    let signer = &f.nodes[1];

    f.at(START + DAY);
    assert!(signer
        .sign(&ask(1, &both))
        .unwrap_err()
        .contains("not ready"));
    f.at(READY);
    let omits = signer
        .sign(&ask(1, std::slice::from_ref(&first)))
        .unwrap_err();
    assert!(omits.contains("omits"), "{omits}");
    assert!(signer.sign(&ask(0, &both)).unwrap_err().contains("floor"));
    assert!(signer
        .sign(&ask(u64::MAX, &both))
        .unwrap_err()
        .contains("out of range"));
    let mut forged = ask(1, &both);
    forged.seq_base = 2;
    assert!(signer.sign(&forged).unwrap_err().contains("proposer"));
    assert!(signer
        .sign(&ask(1, &["00".repeat(32)]))
        .unwrap_err()
        .contains("missing pair"));

    let (index, signatures) = signer.sign(&ask(1, &both)).unwrap();
    assert_eq!((index, signatures.len()), (1, 2));
    // Asked again: the same signatures. Asked differently: nothing.
    assert_eq!(signer.sign(&ask(1, &both)).unwrap().1, signatures);
    assert!(signer
        .sign(&ask(9, &both))
        .unwrap_err()
        .contains("already signed"));
    // And after a restart.
    let again = f.open(1);
    assert!(again
        .sign(&ask(9, &both))
        .unwrap_err()
        .contains("already signed"));
    assert_eq!(again.sign(&ask(1, &both)).unwrap().1, signatures);
    // The epoch is closed to further evidence of its work.
    f.at(START + 300);
    assert!(again
        .put(pair(&f, [3; 32], 1_000_000))
        .unwrap_err()
        .contains("already signed"));
}

#[test]
fn evidence_the_policy_does_not_cover_is_refused() {
    let f = fixture();
    let good = pair(&f, [1; 32], 1_000_000);
    let node = &f.nodes[1];

    let mut unsigned = good.clone();
    let other = PqSigningKey::from_seed_bytes(&[201; 32]);
    let mut set = vec![0, 0];
    set.extend(
        other
            .sign_ctx(
                &receipt::message(receipt::DOMAIN_USAGE, &hex::decode(&good.usage).unwrap()),
                &[],
            )
            .unwrap(),
    );
    unsigned.usage_sig = hex::encode(set);
    assert!(node.put(unsigned).unwrap_err().contains("signature"));

    let mut tampered = good.clone();
    let mut usage = Usage::unmarshal(&hex::decode(&good.usage).unwrap()).unwrap();
    usage.paid_micro_usd += 1;
    tampered.usage = hex::encode(usage.marshal());
    assert!(node.put(tampered).is_err());

    node.put(good.clone()).unwrap();
    assert!(node
        .put(pair(&f, [1; 32], 5_000_000))
        .unwrap_err()
        .contains("already claimed"));

    // Payment below the emission it would earn is not signed.
    let cheap = node.put(pair(&f, [2; 32], 1)).unwrap();
    let view = poai::state::view(f.net.as_ref()).unwrap();
    f.at(READY);
    let fresh = f.open(2);
    fresh.put(node.pair(&cheap).unwrap()).unwrap();
    let c = node.candidate(&view, 0, 1, vec![cheap]).unwrap();
    assert!(fresh.sign(&c).unwrap_err().contains("covers"));
}

#[test]
fn the_node_rpc_serves_the_methods() {
    let f = fixture();
    let node = Arc::new(f.open(0));
    lux_node::rpc::register_method_provider(
        "poai_",
        Arc::new(move |method, params| node.handle(method, params)),
    );
    let server = lux_node::Rpc::new(1, "test")
        .listen("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let call = |method: &str, params: Value| -> Value {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": [params] });
        let text = ureq::post(&format!("http://{}/v1/info", server.addr()))
            .send_string(&body.to_string())
            .unwrap()
            .into_string()
            .unwrap();
        serde_json::from_str(&text).unwrap()
    };
    let p = pair(&f, [1; 32], 1_000_000);
    let kept = call("poai_evidence", serde_json::to_value(&p).unwrap());
    let leaf = kept["result"]["leaf"].as_str().expect("kept").to_string();
    let status = call("poai_status", json!({ "epoch": 0 }));
    assert_eq!(status["result"]["leaves"], json!([leaf]));
    assert!(call("poai_nothing", json!({}))["error"].is_object());
}

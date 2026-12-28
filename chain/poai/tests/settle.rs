//! Five validators, test keys made here, hanzo/mainnet's genesis with their
//! keys pinned and one in-memory chain: their settlement seals block 1's
//! `applyAnchor` and block 2's `mint` through `block::execute`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use alloy_primitives::{Address, B256, U256};
use lux_consensus::pq::PqSigningKey;
use lux_evm::block::execute;
use lux_evm::genesis::Genesis;
use lux_evm::header::Lux as Header;
use lux_evm::poai::selector;
use lux_evm::poai::value::AnchorAttestation;
use lux_evm::pq_tx::LuxTx;
use lux_evm::state::World;
use lux_node::Identity;
use ml_dsa::Seed;
use poai::evidence::{Pair, Policy, SETTLE};
use poai::receipt::{self, Compute, Usage};
use poai::settle::{Peer, TURN};
use poai::state::Chain;
use poai::{Candidate, Validator};
use serde_json::{json, Value};

const CHAIN: u64 = 36963;
const START: u64 = 1_789_776_000;
/// The historic epochs the anchor replays, and the genesis supply they earned.
const REPLAY: u32 = 85;
const SUPPLY: u128 = 81_314 * AI;
/// The live epoch the work is done in; node 0 proposes it first.
const EPOCH: u32 = 95;
/// The upgrade document hanzo/mainnet starts under.
const UPGRADE: &str = include_str!("../../../vendor/lux-node/upgrades/hanzo/mainnet.json");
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

fn anchor(cumulative: u128) -> String {
    hex::encode(
        AnchorAttestation {
            chain_id: CHAIN,
            generation: 1,
            anchor_digest: [3; 32],
            seq_floor: 1,
            era: 0,
            replay_epochs: REPLAY,
            claims_root: [4; 32],
            cumulative: U256::from(cumulative),
        }
        .marshal(),
    )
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
        anchor: Some(anchor(SUPPLY)),
    }
}

/// hanzo/mainnet's genesis under its upgrade document with `attesters` pinned.
fn genesis(attesters: Option<Vec<String>>) -> Genesis {
    let entry = lux_node::NetworkRegistry::resolve("hanzo", "mainnet").unwrap();
    let mut g = lux_node::genesis::parse(entry.network.genesis).unwrap();
    let mut doc: Value = serde_json::from_str(UPGRADE).unwrap();
    if let Some(keys) = attesters {
        for u in doc["precompileUpgrades"].as_array_mut().unwrap() {
            if let Some(c) = u.get_mut("aiMiningConfig") {
                c["attesters"] = json!(keys.iter().map(|k| format!("0x{k}")).collect::<Vec<_>>());
            }
        }
    }
    lux_node::genesis::upgrade(&mut g, &doc.to_string()).unwrap();
    g
}

struct Fixture {
    net: Arc<Net>,
    nodes: Vec<Validator>,
    genesis: Genesis,
    dirs: Vec<tempfile::TempDir>,
}

impl Fixture {
    fn open_with(&self, i: usize, policy: &Policy) -> Validator {
        Validator::open(
            self.dirs[i].path(),
            identity(i as u8),
            consensus(i as u8),
            policy,
            CHAIN as u32,
            U256::from(SUPPLY),
            self.net.clone(),
        )
        .expect("opens")
    }

    fn open(&self, i: usize) -> Validator {
        self.open_with(i, &policy())
    }

    fn at(&self, t: u64) {
        self.net.now.store(t, Ordering::SeqCst);
    }

    fn peers(&self, which: &[usize]) -> Vec<&dyn Peer> {
        which.iter().map(|&i| &self.nodes[i] as &dyn Peer).collect()
    }

    /// Seal the one transaction waiting into a block on `parent`, as any
    /// validator would verify it.
    fn seal(&self, parent: &Header) -> Header {
        let raw = self
            .net
            .mempool
            .lock()
            .unwrap()
            .pop()
            .expect("a transaction");
        assert!(self.net.mempool.lock().unwrap().is_empty());
        let tx = LuxTx::decode_2718(&mut raw.as_slice()).expect("decodes");
        let sender = tx.recover_signer().expect("recovers");
        let at = self.net.now.load(Ordering::SeqCst);
        let env = self.genesis.env().next(parent, 0, at).expect("env");
        let mut world = self.net.world.lock().unwrap();
        assert_eq!(world.balance(&sender), U256::ZERO);
        execute(&mut world, parent, &env, vec![(tx, sender)])
            .expect("seals")
            .header
    }
}

/// When the chain is anchored; node 0 holds that turn.
const ANCHORING: u64 = START + EPOCH as u64 * DAY + 10;

/// Block zero: no anchor yet.
fn unanchored() -> Fixture {
    let keys = (0..5)
        .map(|i| hex::encode(consensus(i).public_key()))
        .collect();
    let genesis = genesis(Some(keys));
    let net = Arc::new(Net {
        world: Mutex::new(genesis.world()),
        now: AtomicU64::new(ANCHORING),
        mempool: Mutex::new(Vec::new()),
    });
    let mut f = Fixture {
        net,
        nodes: Vec::new(),
        genesis,
        dirs: (0..5).map(|_| tempfile::tempdir().unwrap()).collect(),
    };
    f.nodes = (0..5).map(|i| f.open(i)).collect();
    f
}

/// Block 1: the anchor the five validators settle.
fn fixture() -> (Fixture, Header) {
    let f = unanchored();
    let all = f.peers(&[0, 1, 2, 3, 4]);
    for i in 1..5 {
        assert_eq!(f.nodes[i].settle(&all).unwrap().0, 0, "not {i}'s turn");
    }
    assert_eq!(f.nodes[0].settle(&all).unwrap(), (1, Vec::new()));
    let block1 = f.seal(&f.genesis.sealed());
    assert_eq!(block1.header.number, 1);
    f.at(ANCHORING + 10);
    (f, block1)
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

/// The work's epoch is ready and node 0 is its proposer.
const READY: u64 = START + (EPOCH as u64 + 1) * DAY + SETTLE + 10;

#[test]
fn the_chain_under_the_live_upgrade_is_the_live_chain() {
    assert_eq!(
        format!("{:#x}", genesis(None).hash()),
        "0x1ca1d0b12bba5894a57a6cbaf20f774e0659bafed4c2f2d1ddd6f1eed8ac3c9c"
    );
}

#[test]
fn five_validators_seal_the_anchor_then_a_mint() {
    let (f, block1) = fixture();
    let p = pair(&f, [1; 32], 1_000_000);
    // Evidence reaches only one validator, not the one that did the work.
    f.nodes[2]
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
    assert_eq!(f.nodes[0].settle(&f.peers(&all)).unwrap(), (1, Vec::new()));
    let block2 = f.seal(&block1);
    assert_eq!(block2.header.number, 2);
    let balance = |a: [u8; 20]| f.net.world.lock().unwrap().balance(&Address::from(a));
    assert_eq!(balance(USER), U256::from(AI / 10 * 7));
    assert_eq!(balance(PROVIDER), U256::from(AI / 10 * 3));

    // The claim is spent: nothing is sent again, by this proposer or the next.
    assert_eq!(f.nodes[0].settle(&f.peers(&all)).unwrap().0, 0);
    f.at(READY + TURN);
    assert_eq!(f.nodes[1].settle(&f.peers(&all)).unwrap().0, 0);
    assert!(f.net.mempool.lock().unwrap().is_empty());
}

#[test]
fn an_anchor_is_signed_only_as_pinned_and_as_the_genesis_supply() {
    let f = unanchored();
    let all = [0, 1, 2, 3, 4];
    let view = poai::state::view(f.net.as_ref()).unwrap();
    let candidate = f.nodes[0].anchor_candidate(&view).unwrap();
    let mut pinned = policy();

    pinned.anchor = None;
    let none = f.open_with(1, &pinned);
    assert!(none
        .sign_anchor(&candidate)
        .unwrap_err()
        .contains("no anchor is pinned"));
    assert_eq!(none.settle(&f.peers(&[])).unwrap().0, 0);

    pinned.anchor = Some(anchor(SUPPLY + 1));
    let other = f.open_with(1, &pinned);
    assert!(other
        .sign_anchor(&candidate)
        .unwrap_err()
        .contains("not the anchor pinned"));
    let inflated = other.anchor_candidate(&view).unwrap();
    assert!(other
        .sign_anchor(&inflated)
        .unwrap_err()
        .contains("genesis supply"));

    // Three signatures anchor nothing; four do.
    let (sent, held) = f.nodes[0].settle(&f.peers(&[1, 2])).unwrap();
    assert_eq!(sent, 0);
    assert!(held[0].contains("3 of 4 signatures"), "{held:?}");
    assert_eq!(f.nodes[0].settle(&f.peers(&all)).unwrap().0, 1);
    let raw = f.net.mempool.lock().unwrap()[0].clone();
    let tx = LuxTx::decode_2718(&mut raw.as_slice()).unwrap();
    assert_eq!(tx.input()[..4], selector::APPLY_ANCHOR.to_be_bytes());
}

#[test]
fn three_signatures_are_no_mint_and_four_are() {
    let (f, _) = fixture();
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
    let (f, _) = fixture();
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
            .candidate(&view, EPOCH, seq, leaves.to_vec())
            .unwrap()
    };
    let signer = &f.nodes[1];

    f.at(START + (EPOCH as u64 + 1) * DAY);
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
    f.at(ANCHORING + 300);
    assert!(again
        .put(pair(&f, [3; 32], 1_000_000))
        .unwrap_err()
        .contains("already signed"));
}

#[test]
fn evidence_the_policy_does_not_cover_is_refused() {
    let (f, _) = fixture();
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
    let c = node.candidate(&view, EPOCH, 1, vec![cheap]).unwrap();
    assert!(fresh.sign(&c).unwrap_err().contains("covers"));
}

#[test]
fn the_node_rpc_serves_the_methods() {
    let (f, _) = fixture();
    let node = Arc::new(f.open(0));
    lux_node::rpc::register_method_provider(
        "hanzo",
        "poai_",
        Arc::new(move |method, params| node.handle(method, params)),
    );
    let server = lux_node::Rpc::new(1, "test")
        .with("hanzo", Arc::new(lux_node::evm::Evm::new(genesis(None))))
        .listen("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let call = |method: &str, params: Value| -> Value {
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": [params] });
        let text = ureq::post(&format!("http://{}/v1/chain/hanzo/rpc", server.addr()))
            .send_string(&body.to_string())
            .unwrap()
            .into_string()
            .unwrap();
        serde_json::from_str(&text).unwrap()
    };
    let p = pair(&f, [1; 32], 1_000_000);
    let kept = call("poai_evidence", serde_json::to_value(&p).unwrap());
    let leaf = kept["result"]["leaf"].as_str().expect("kept").to_string();
    let status = call("poai_status", json!({ "epoch": EPOCH }));
    assert_eq!(status["result"]["leaves"], json!([leaf]));
    let info = call("poai_info", json!({}));
    assert_eq!(info["result"]["chain_id"], json!(CHAIN));
    assert_eq!(info["result"]["held_pairs"], json!(1));
    assert_eq!(info["result"]["anchor_pinned"], json!(true));
    assert!(call("poai_nothing", json!({}))["error"].is_object());
}

#[test]
fn cloud_issuer_pairs_unpaired_compute_and_advances_hanzo_mainnet_blocks() {
    // fixture() seals Block 1 (applyAnchor, 4-of-5 ML-DSA-65 attested, zero-fee PQ 0x50 tx).
    let (f, header1) = fixture();
    assert_eq!(header1.header.number, 1);

    let issuer_key = issuer();
    let p = policy();
    let iss = poai::issuer::Issuer::from_policy(issuer_key, 0, CHAIN as u32, &p).unwrap();

    // Node 0 records a real measured engine run during EPOCH.
    f.at(START + u64::from(EPOCH) * DAY + 120);
    let workload = [0x99; 32];
    f.nodes[0]
        .observe(workload, [0x42; 32], 512, 128, 340)
        .unwrap();

    // Issuer discovers the unpaired Compute statement via poai_unpaired.
    let unpaired = f.nodes[0].unpaired(16).unwrap();
    assert_eq!(unpaired.len(), 1);
    let user = poai::issuer::deterministic_user_address("hanzo", "usr_prod_01");
    let paired = iss
        .pair_compute(&unpaired[0], user, 2_000_000, f.net.now.load(Ordering::SeqCst))
        .unwrap();

    // Issuer delivers the verified (Compute + Usage) pair to validator 0.
    f.nodes[0].put(paired).unwrap();
    assert_eq!(f.nodes[0].unpaired(16).unwrap().len(), 0);

    // Once EPOCH closes + SETTLE grace passes, 4-of-5 validators seal Block 2 (mint)!
    f.at(READY);
    let (sent, held) = f.nodes[0].settle(&f.peers(&[1, 2, 3])).unwrap();
    assert_eq!((sent, held.as_slice()), (1, &[][..]));
    let header2 = f.seal(&header1);
    assert_eq!(header2.header.number, 2);

    let world = f.net.world.lock().unwrap();
    assert_eq!(
        world.balance(&Address::from(user)) + world.balance(&Address::from(PROVIDER)),
        U256::from(AI),
        "block 2 minted 1 $AI split between user and provider"
    );
}

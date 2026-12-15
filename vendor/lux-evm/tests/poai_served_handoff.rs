// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! A handoff as the A-chain (chains v1.7.53) serves it, taken through
//! `applyAttesters`. The fixture is the served warp message and its payload;
//! the generation-1 attesters are re-derived here from their seeds, which also
//! checks the Go and Rust ML-DSA-65 key derivations agree.

use std::collections::BTreeMap;

use alloy_primitives::{hex, Address, Log, B256, U256};
use lux_evm::poai::envelope::Envelope;
use lux_evm::poai::{self, Asset, Config, Host, Ledger};
use ml_dsa::{ExpandedSigningKey, MlDsa65, Seed};
use serde_json::Value;

const FILE: &str = include_str!("vectors/served_handoff.json");

#[derive(Default)]
struct Chain {
    storage: BTreeMap<(Address, B256), B256>,
}

impl Ledger for Chain {
    fn get(&mut self, who: Address, key: B256) -> B256 {
        self.storage.get(&(who, key)).copied().unwrap_or_default()
    }
    fn set(&mut self, who: Address, key: B256, value: B256) {
        self.storage.insert((who, key), value);
    }
}

impl Host for Chain {
    fn timestamp(&self) -> u64 {
        0
    }
    fn credit_native(&mut self, _: Address, _: U256) {}
    fn log(&mut self, _: Log) {}
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex")).expect("hex")
}

/// Sign `env`'s message with every seed, as the A-chain's generation-1 quorum.
fn sign(env: &mut Envelope, seeds: &[Vec<u8>]) {
    let msg = poai::envelope::signing_bytes(&env.message.id());
    let mut set = Vec::new();
    for (i, s) in seeds.iter().enumerate() {
        let sk =
            ExpandedSigningKey::<MlDsa65>::from_seed(&Seed::try_from(&s[..]).expect("32 bytes"));
        let sig = sk.sign_deterministic(&msg, &[]).expect("signs").encode();
        set.extend_from_slice(&(i as u16).to_be_bytes());
        set.extend_from_slice(&sig);
    }
    env.mldsa_cert_set = set;
}

fn setup() -> (Chain, Envelope, Vec<Vec<u8>>, Value) {
    let f: Value = serde_json::from_str(FILE).expect("json");
    let seeds: Vec<Vec<u8>> = f["seeds"].as_array().unwrap().iter().map(bytes).collect();
    let pubs: Vec<Vec<u8>> = f["pubs"].as_array().unwrap().iter().map(bytes).collect();
    for (s, p) in seeds.iter().zip(&pubs) {
        let sk = ExpandedSigningKey::<MlDsa65>::from_seed(&Seed::try_from(&s[..]).unwrap());
        assert_eq!(
            &sk.verifying_key().encode()[..],
            &p[..],
            "Go and Rust derive one key from one seed"
        );
    }
    // The served message, wrapped as an envelope with no signatures yet.
    let msg = bytes(&f["message"]);
    let mut wire = b"LWZP\x01\x02".to_vec();
    wire.extend_from_slice(&msg);
    wire.extend_from_slice(&0u32.to_be_bytes()); // beam signers
    wire.extend_from_slice(&[0u8; 96]);
    wire.extend_from_slice(&0u32.to_be_bytes()); // corona
    wire.extend_from_slice(&0u32.to_be_bytes()); // mldsa cert set
    let env = Envelope::parse(&wire).expect("the served message parses");
    assert_eq!(env.message.payload, bytes(&f["payload"]));
    let m = &env.message;
    let cfg = Config {
        chain_id: 0x9063,
        network_id: m.network_id,
        a_chain: m.source_chain,
        generation: 1,
        corona_group_key: Vec::new(),
        corona_key_era: 0,
        attesters: pubs,
        threshold: f["threshold"].as_u64().unwrap() as u32,
        asset: Asset::Native,
        genesis_start: 1_789_776_000,
        params: None,
    };
    let mut chain = Chain::default();
    poai::configure(&mut chain, &cfg).expect("configures");
    (chain, env, seeds, f)
}

fn call(chain: &mut Chain, env: &Envelope) -> Result<Vec<u8>, poai::Error> {
    let mut input = 0x0e00_0000u32.to_be_bytes().to_vec();
    input.extend_from_slice(&env.marshal());
    poai::run(chain, Address::ZERO, &input, 10_000_000, false).result
}

#[test]
fn a_served_handoff_names_generation_two_and_the_served_message_names_generation_zero() {
    let (_, env, _, f) = setup();
    assert_eq!(f["generation"], 2);
    // The A-chain serves the message with generation 0, not the generation of the
    // set that signed it. A chain pinned at generation 1 cannot open it.
    assert_eq!(
        env.message.generation,
        f["served_source_generation"].as_u64().unwrap()
    );
    assert_eq!(env.message.generation, 0);
}

#[test]
fn the_message_as_served_is_refused_by_a_chain_pinned_to_generation_one() {
    let (mut chain, mut env, seeds, _) = setup();
    sign(&mut env, &seeds);
    assert_eq!(call(&mut chain, &env), Err(poai::Error::BadEnvelope));
}

#[test]
fn stamped_with_the_signing_generation_it_rotates_the_set() {
    let (mut chain, mut env, seeds, f) = setup();
    env.message.generation = 1;
    sign(&mut env, &seeds);
    assert_eq!(call(&mut chain, &env), Ok(Vec::new()));
    // The new set is live: a replay of the same handoff names generation 2 again.
    assert_eq!(
        call(&mut chain, &env),
        Err(poai::Error::BadEnvelope),
        "signed under a set that was replaced"
    );
    let next = f["next_set"].as_array().unwrap().len();
    assert_eq!(next, 4);
}

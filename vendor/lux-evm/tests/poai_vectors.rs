// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! The shared Proof-of-AI conformance vectors, vendored from
//! `luxfi/precompile` v0.19.35 `poai/testdata/vectors.json`. The Go precompile
//! owns the file; this suite runs the same inputs and requires the same state
//! diff, the same return bytes, the same gas and the same logs.

use std::collections::BTreeMap;

use alloy_primitives::{hex, Address, Log, B256, U256};
use lux_evm::poai::{self, Asset, Config, Host, Ledger};
use serde_json::Value;
use sha2::{Digest, Sha256};

const FILE: &str = include_str!("vectors/poai.json");
const ATTESTERS: &str = include_str!("vectors/attesters.json");
const ATTESTERS_PINNED: &str = "c2cad2749e817be75e7fc8da2d04042abe81858ce94ff40ecc551a4729e01ccf";
const PINNED: &str = "584cd458675f44c3a21dc51d489fd5fa56112317972886e8e79e5a783c2f83c2";

#[derive(Clone, Default)]
struct Account {
    balance: U256,
    storage: BTreeMap<B256, B256>,
}

#[derive(Clone, Default)]
struct Chain {
    accounts: BTreeMap<Address, Account>,
    logs: Vec<Log>,
    now: u64,
}

impl Ledger for Chain {
    fn get(&mut self, who: Address, key: B256) -> B256 {
        self.accounts
            .get(&who)
            .and_then(|a| a.storage.get(&key))
            .copied()
            .unwrap_or_default()
    }
    fn set(&mut self, who: Address, key: B256, value: B256) {
        self.accounts
            .entry(who)
            .or_default()
            .storage
            .insert(key, value);
    }
}

impl Host for Chain {
    fn timestamp(&self) -> u64 {
        self.now
    }
    fn credit_native(&mut self, to: Address, amount: U256) {
        self.accounts.entry(to).or_default().balance += amount;
    }
    fn log(&mut self, log: Log) {
        self.logs.push(log);
    }
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

fn address(s: &str) -> Address {
    s.parse().expect("address")
}

fn word(s: &str) -> B256 {
    B256::from(U256::from_str_radix(s.trim_start_matches("0x"), 16).expect("word"))
}

fn config(v: &Value) -> Config {
    let c = &v["aiMiningConfig"];
    let u = |k: &str| c.get(k).and_then(Value::as_u64).unwrap_or(0);
    let asset = match c["asset"].as_str().expect("asset") {
        "native" => Asset::Native,
        "erc20" => Asset::Erc20 {
            token: address(c["token"].as_str().expect("token")),
            balance_slot: u("balanceSlot"),
            supply_slot: u("supplySlot"),
        },
        other => panic!("asset {other}"),
    };
    Config {
        chain_id: u("chainId"),
        network_id: u("networkId") as u32,
        a_chain: bytes(&c["aChainId"]).try_into().expect("32 bytes"),
        generation: u("generation"),
        corona_group_key: c.get("coronaGroupKey").map(bytes).unwrap_or_default(),
        corona_key_era: u("coronaKeyEra"),
        attesters: c
            .get("attesters")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(bytes).collect())
            .unwrap_or_default(),
        threshold: u("threshold") as u32,
        asset,
        genesis_start: u("genesisStart"),
        params: c
            .get("params")
            .map(|p| poai::value::Params::unmarshal(&bytes(p)).expect("params")),
    }
}

/// What changed between two chains, as `{address: {storage, balance}}`, with
/// zero equal to absent.
fn diff(before: &Chain, after: &Chain) -> BTreeMap<Address, (BTreeMap<B256, B256>, Option<U256>)> {
    let mut out = BTreeMap::new();
    let zero = Account::default();
    for who in before.accounts.keys().chain(after.accounts.keys()) {
        let (b, a) = (
            before.accounts.get(who).unwrap_or(&zero),
            after.accounts.get(who).unwrap_or(&zero),
        );
        let mut storage = BTreeMap::new();
        for k in b.storage.keys().chain(a.storage.keys()) {
            let (x, y) = (
                b.storage.get(k).copied().unwrap_or_default(),
                a.storage.get(k).copied().unwrap_or_default(),
            );
            if x != y {
                storage.insert(*k, y);
            }
        }
        let balance = (b.balance != a.balance).then_some(a.balance);
        if !storage.is_empty() || balance.is_some() {
            out.insert(*who, (storage, balance));
        }
    }
    out
}

fn expected(post: &Value) -> BTreeMap<Address, (BTreeMap<B256, B256>, Option<U256>)> {
    let mut out = BTreeMap::new();
    for (who, acc) in post.as_object().expect("post") {
        let storage = acc
            .get("storage")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (word(k), word(v.as_str().expect("word"))))
                    .collect()
            })
            .unwrap_or_default();
        let balance = acc.get("balance").map(|b| {
            U256::from_str_radix(b.as_str().expect("b").trim_start_matches("0x"), 16)
                .expect("balance")
        });
        out.insert(address(who), (storage, balance));
    }
    out
}

#[test]
fn the_vendored_file_is_the_pinned_one() {
    assert_eq!(hex::encode(Sha256::digest(FILE.as_bytes())), PINNED);
    assert_eq!(
        hex::encode(Sha256::digest(ATTESTERS.as_bytes())),
        ATTESTERS_PINNED
    );
}

#[test]
fn every_rust_lane_vector_gives_the_go_state_diff() {
    let file: Value = serde_json::from_str(FILE).expect("json");
    let mut ran = 0;
    for v in file["vectors"].as_array().expect("vectors") {
        let name = v["name"].as_str().expect("name");
        if !v["lanes"]
            .as_array()
            .expect("lanes")
            .iter()
            .any(|l| l == "rust")
        {
            continue;
        }
        ran += 1;
        let mut chain = Chain::default();
        if let Some(pre) = v.get("pre").and_then(Value::as_object) {
            for (who, acc) in pre {
                let balance = acc["balance"].as_str().expect("balance");
                chain.accounts.entry(address(who)).or_default().balance =
                    U256::from_str_radix(balance.trim_start_matches("0x"), 16).expect("balance");
            }
        }
        let cfg = (!v["config"].is_null()).then(|| config(&v["config"]));
        let steps = v["steps"].as_array().expect("steps");
        if let (Some(c), false) = (&cfg, steps[0]["kind"] == "configure") {
            poai::configure(&mut chain, c)
                .unwrap_or_else(|e| panic!("{name}: implicit configure {e:?}"));
        }
        for (i, step) in steps.iter().enumerate() {
            let at = format!("{name} step {i}");
            let want = &step["expect"];
            let before = chain.clone();
            chain.logs.clear();
            if step["kind"] == "configure" {
                let c = cfg.as_ref().expect("a configure step has a config");
                poai::configure(&mut chain, c).unwrap_or_else(|e| panic!("{at}: {e:?}"));
            } else {
                let call = &step["call"];
                chain.now = call["timestamp"].as_u64().expect("timestamp");
                let gas = call["gas"].as_u64().expect("gas");
                let out = poai::run(
                    &mut chain,
                    caller(call),
                    &bytes(&call["input"]),
                    gas,
                    call["read_only"].as_bool().expect("read_only"),
                );
                assert_eq!(
                    out.gas.checked_sub(0).map(|r| gas - r),
                    want["gas_used"].as_u64(),
                    "{at}: gas"
                );
                match (&out.result, want["error"].as_str()) {
                    (Ok(ret), None) => {
                        assert_eq!(
                            hex::encode(ret),
                            hex::encode(bytes(&want["return"])),
                            "{at}: return"
                        )
                    }
                    (Err(e), Some(name)) => {
                        assert_eq!(e.name(), name, "{at}: error");
                        // A failed call is all-or-nothing: the frame is reverted.
                        chain = before.clone();
                        chain.logs.clear();
                    }
                    (got, want) => panic!("{at}: got {got:?}, want {want:?}"),
                }
            }
            assert_eq!(
                diff(&before, &chain),
                expected(&want["post"]),
                "{at}: state diff"
            );
            let logs: Vec<Value> = want
                .get("logs")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            assert_eq!(chain.logs.len(), logs.len(), "{at}: log count");
            for (got, want) in chain.logs.iter().zip(&logs) {
                assert_eq!(
                    got.address,
                    address(want["address"].as_str().expect("address")),
                    "{at}: log address"
                );
                let topics: Vec<B256> = want["topics"]
                    .as_array()
                    .expect("topics")
                    .iter()
                    .map(|t| B256::from_slice(&bytes(t)))
                    .collect();
                assert_eq!(got.data.topics(), &topics[..], "{at}: topics");
                assert_eq!(
                    got.data.data.as_ref(),
                    &bytes(&want["data"])[..],
                    "{at}: log data"
                );
            }
        }
    }
    assert!(ran >= 34, "ran {ran}");
}

/// The call's caller; absent means the zero address.
fn caller(call: &Value) -> alloy_primitives::Address {
    call["caller"]
        .as_str()
        .map_or(alloy_primitives::Address::ZERO, |s| {
            s.parse().expect("caller is an address")
        })
}

#[test]
fn claim_replay_is_retired_for_any_input_and_mode() {
    for input in [
        &hex::decode("0f000000").unwrap()[..],
        &hex::decode("0f00000000").unwrap()[..],
        &[&hex::decode("0f000000").unwrap()[..], &[7u8; 96]].concat()[..],
    ] {
        for read_only in [false, true] {
            let mut chain = Chain::default();
            let out = poai::run(&mut chain, Address::ZERO, input, 1_000_000, read_only);
            assert_eq!(out.result, Err(poai::Error::ReplayInGenesis));
            assert_eq!(1_000_000 - out.gas, poai::exec::GAS_REPLAY);
            assert!(chain.accounts.is_empty() && chain.logs.is_empty());
            let out = poai::run(
                &mut chain,
                Address::ZERO,
                input,
                poai::exec::GAS_REPLAY - 1,
                read_only,
            );
            assert_eq!(out.result, Err(poai::Error::OutOfGas));
        }
    }
    assert_eq!(
        poai::required_gas(&hex::decode("0f000000").unwrap()),
        poai::exec::GAS_REPLAY
    );
}

/// Go no longer pins this in the shared vectors (a chain with no PoAI state runs
/// the legacy module there), so the Rust port pins its own: a mint on a chain
/// with no PoAI config is refused ErrNotConfigured for 153,000 gas.
#[test]
fn a_mint_on_an_unconfigured_chain_is_not_configured() {
    let mut chain = Chain::default();
    let out = poai::run(
        &mut chain,
        Address::ZERO,
        &hex::decode("0700000001").unwrap(),
        10_000_000,
        false,
    );
    assert_eq!(out.result, Err(poai::Error::NotConfigured));
    assert_eq!(10_000_000 - out.gas, 153_000);
    assert!(chain.accounts.is_empty() && chain.logs.is_empty());
}

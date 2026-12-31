// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Rust Genesis Hash & StateRoot Parity Tests across all 9 canonical environments
//! (`{lux, hanzo, zoo} × {mainnet, testnet, devnet}`).
//!
//! Explicitly verifies:
//! 1. Direct parsing of every embedded `vendor/lux-node/genesis/*.json` document
//!    produces the exact canonical Block 0 hash and Block 0 `stateRoot`
//!    (`header().state_root == world().root()`), matching `NetworkRegistry`,
//!    `prepare_slot_genesis`, `live_genesis.tsv`, and `daemon/pins.json`.
//! 2. `vendor/lux-node/genesis/zoo/mainnet.json` (`zoo/mainnet`, EVM chainId `200200`)
//!    produces the exact live Zoo Mainnet Block 0 hash
//!    `0x7c548af47de27560779ccc67dda32a540944accc71dac3343da3b9cd18f14933`
//!    and `stateRoot`
//!    `0x2d1cedac263020c5c56ef962f6abe0da1f5217bdc6468f8c9258a0ea23699e80`
//!    (matching `zooai/node@acc7df79` bit-for-bit).
//! 3. Applying default PQ upgrade schedules (`default_pq_upgrade`) preserves
//!    every environment's Block 0 hash and `stateRoot` bit-for-bit.

use alloy_primitives::B256;
use lux_node::genesis::{apply_default_pq_upgrade, parse};
use lux_node::multi::{prepare_slot_genesis, resolve_slots_for_spec};
use lux_node::spec::NetworkRegistry;
use std::collections::BTreeSet;

struct CanonicalGenesisPin {
    brand: &'static str,
    env: &'static str,
    network_id: u32,
    chain_id: u64,
    raw_genesis: &'static str,
    block0_hash: &'static str,
    state_root: &'static str,
}

const ZOO_MAINNET_RAW: &str = include_str!("../../vendor/lux-node/genesis/zoo/mainnet.json");
const ZOO_MAINNET_BLOCK0_HASH: &str =
    "0x7c548af47de27560779ccc67dda32a540944accc71dac3343da3b9cd18f14933";
const ZOO_MAINNET_STATE_ROOT: &str =
    "0x2d1cedac263020c5c56ef962f6abe0da1f5217bdc6468f8c9258a0ea23699e80";

const CANONICAL_NINE: &[CanonicalGenesisPin] = &[
    CanonicalGenesisPin {
        brand: "lux",
        env: "mainnet",
        network_id: 1,
        chain_id: 96369,
        raw_genesis: include_str!("../../vendor/lux-node/genesis/mainnet.json"),
        block0_hash: "0x3f4fa2a0b0ce089f52bf0ae9199c75ffdd76ecafc987794050cb0d286f1ec61e",
        state_root: "0x2d1cedac263020c5c56ef962f6abe0da1f5217bdc6468f8c9258a0ea23699e80",
    },
    CanonicalGenesisPin {
        brand: "lux",
        env: "testnet",
        network_id: 2,
        chain_id: 96368,
        raw_genesis: include_str!("../../vendor/lux-node/genesis/testnet.json"),
        block0_hash: "0x1c5fe37764b8bc146dc88bc1c2e0259cd8369b07a06439bcfa1782b5d4fb0995",
        state_root: "0x2d1cedac263020c5c56ef962f6abe0da1f5217bdc6468f8c9258a0ea23699e80",
    },
    CanonicalGenesisPin {
        brand: "lux",
        env: "devnet",
        network_id: 3,
        chain_id: 96367,
        raw_genesis: include_str!("../../vendor/lux-node/genesis/devnet.json"),
        block0_hash: "0x10675b7751fe8aa5ea634e7516ef4206daf982a4b472cf5a505f45b300310aad",
        state_root: "0xaeef4d294f43ca6f6d0420de6776be3c41b0b8ec2c6d4e0b16d036db483b8c00",
    },
    CanonicalGenesisPin {
        brand: "hanzo",
        env: "mainnet",
        network_id: 1,
        chain_id: 36963,
        raw_genesis: include_str!("../../vendor/lux-node/genesis/hanzo/mainnet.json"),
        block0_hash: "0x1ca1d0b12bba5894a57a6cbaf20f774e0659bafed4c2f2d1ddd6f1eed8ac3c9c",
        state_root: "0x1bebbd0e33c34826c8d11870a994dc2d6282f363e6a647c18944d46654fad97a",
    },
    CanonicalGenesisPin {
        brand: "hanzo",
        env: "testnet",
        network_id: 2,
        chain_id: 36962,
        raw_genesis: include_str!("../../vendor/lux-node/genesis/hanzo/testnet.json"),
        block0_hash: "0xde3769d7ea9689757f55d7f56929061ee3a3cbce59ce7db2b14f3b7a87f5fdbb",
        state_root: "0x24558437bb4598807cdc0ff3bf772787528ba408b33d6e757d279baf0bdbf57d",
    },
    CanonicalGenesisPin {
        brand: "hanzo",
        env: "devnet",
        network_id: 3,
        chain_id: 36964,
        raw_genesis: include_str!("../../vendor/lux-node/genesis/hanzo/devnet.json"),
        block0_hash: "0x6b7ad62025711020d236e9f4b9d9de49db5cab94564bf8380e5063415f75c77a",
        state_root: "0xbcb50dbe24ba0b723cd18c902e50e737b0e53c4ffb5b1c1470a97380c4a852ba",
    },
    CanonicalGenesisPin {
        brand: "zoo",
        env: "mainnet",
        network_id: 1,
        chain_id: 200200,
        raw_genesis: ZOO_MAINNET_RAW,
        block0_hash: ZOO_MAINNET_BLOCK0_HASH,
        state_root: ZOO_MAINNET_STATE_ROOT,
    },
    CanonicalGenesisPin {
        brand: "zoo",
        env: "testnet",
        network_id: 2,
        chain_id: 200201,
        raw_genesis: include_str!("../../vendor/lux-node/genesis/zoo/testnet.json"),
        block0_hash: "0x0652fb2fde1460544a5893e5eba5095ff566861cbc87fcb1c73be2b81d6d1979",
        state_root: "0x2d1cedac263020c5c56ef962f6abe0da1f5217bdc6468f8c9258a0ea23699e80",
    },
    CanonicalGenesisPin {
        brand: "zoo",
        env: "devnet",
        network_id: 3,
        chain_id: 200202,
        raw_genesis: include_str!("../../vendor/lux-node/genesis/zoo/devnet.json"),
        block0_hash: "0x3835aaa878b8fcb7ff3115eedfdbe614f451d49d56b927b337ad1fb5c76a8796",
        state_root: "0xc3dcd6eeb95cb197762d4ac829c5dc25e863e8130006431822ef87904684fb84",
    },
];

#[test]
fn zoo_mainnet_genesis_matches_live_zoo_200200_bit_for_bit() {
    let g = parse(ZOO_MAINNET_RAW).expect("parse vendor/lux-node/genesis/zoo/mainnet.json");
    assert_eq!(g.chain_id, 200200, "zoo/mainnet EVM chainId must be 200200");

    let header = g.header();
    assert_eq!(header.number, 0);
    assert_eq!(header.parent_hash, B256::ZERO);

    let state_root = g.world().root();
    assert_eq!(header.state_root, state_root);
    assert_eq!(
        state_root.to_string(),
        ZOO_MAINNET_STATE_ROOT,
        "zoo/mainnet stateRoot must match live Zoo Mainnet (zooai/node@acc7df79)"
    );

    let block0_hash = g.hash();
    assert_eq!(g.sealed().seal(), block0_hash);
    assert_eq!(
        block0_hash.to_string(),
        ZOO_MAINNET_BLOCK0_HASH,
        "zoo/mainnet Block 0 hash must match live Zoo Mainnet (zooai/node@acc7df79)"
    );
}

#[test]
fn all_nine_canonical_environments_match_genesis_hash_and_state_root_parity() {
    assert_eq!(CANONICAL_NINE.len(), 9);
    let pins_json: serde_json::Value = serde_json::from_str(include_str!("../../daemon/pins.json"))
        .expect("parse daemon/pins.json");
    let live_tsv = include_str!("live_genesis.tsv");
    let slots = resolve_slots_for_spec(&hanzo_chain::HANZO, &[], &[]).expect("resolve 9 slots");
    assert_eq!(slots.len(), 9);

    let mut seen_hashes = BTreeSet::new();
    let mut seen_chain_ids = BTreeSet::new();

    for pin in CANONICAL_NINE {
        let key = format!("{}/{}", pin.brand, pin.env);
        let entry = NetworkRegistry::resolve(pin.brand, pin.env)
            .unwrap_or_else(|e| panic!("resolve {key}: {e}"));
        assert_eq!(entry.network.id, pin.network_id, "{key} network_id");
        assert_eq!(entry.network.chain, pin.chain_id, "{key} chain_id");
        assert_eq!(
            entry.network.genesis, pin.raw_genesis,
            "{key}: vendor/lux-node/genesis file must match compiled NetworkRegistry genesis"
        );

        let g = parse(pin.raw_genesis).unwrap_or_else(|e| panic!("parse {key}: {e}"));
        assert_eq!(g.chain_id, pin.chain_id, "{key} parsed chain_id");

        // Cross-check multi-chain slot preparation (which applies built-in upgrades,
        // including hanzo/mainnet's t=0 strict-PQ + PoAI activation).
        let slot = slots
            .iter()
            .find(|s| s.brand == pin.brand && s.network == pin.env)
            .unwrap_or_else(|| panic!("missing multi-chain slot for {key}"));
        let prepared = prepare_slot_genesis(slot, None)
            .unwrap_or_else(|e| panic!("prepare_slot_genesis {key}: {e}"));

        let header = prepared.header();
        assert_eq!(header.number, 0, "{key} block number");
        assert_eq!(header.parent_hash, B256::ZERO, "{key} parent hash");

        let state_root = prepared.world().root();
        assert_eq!(header.state_root, state_root, "{key} header vs world stateRoot");
        let block0_hash = prepared.hash();
        assert_eq!(prepared.sealed().seal(), block0_hash, "{key} sealed vs hash");

        let mut upgraded = g.clone();
        apply_default_pq_upgrade(&mut upgraded)
            .unwrap_or_else(|e| panic!("apply_default_pq_upgrade {key}: {e}"));
        assert_eq!(upgraded.hash(), block0_hash, "{key} default upgrade hash vs slot");
        assert_eq!(
            upgraded.world().root(),
            state_root,
            "{key} default upgrade stateRoot vs slot"
        );

        // On every environment except hanzo/mainnet (which activates strict-PQ + PoAI at t=0
        // via upgrades/hanzo/mainnet.json), raw genesis Block 0 hash and stateRoot equal
        // prepared slot genesis bit-for-bit.
        if !(pin.brand == "hanzo" && pin.env == "mainnet") {
            assert_eq!(g.hash(), block0_hash, "{key} raw parse hash vs slot");
            assert_eq!(g.world().root(), state_root, "{key} raw parse stateRoot vs slot");
        }

        assert_eq!(block0_hash.to_string(), pin.block0_hash, "{key} block0_hash");
        assert_eq!(state_root.to_string(), pin.state_root, "{key} state_root");

        // Cross-check live_genesis.tsv and daemon/pins.json.
        let tsv_hash = live_tsv
            .lines()
            .filter_map(|l| l.split_once('\t'))
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v)
            .unwrap_or_else(|| panic!("missing {key} in live_genesis.tsv"));
        assert_eq!(tsv_hash, pin.block0_hash, "{key} live_genesis.tsv mismatch");

        let pinned = &pins_json["networks"][pin.env]["chains"][pin.brand];
        assert_eq!(
            pinned["chain_id"].as_u64(),
            Some(pin.chain_id),
            "{key} daemon/pins.json chain_id mismatch"
        );
        assert_eq!(
            pinned["genesis_hash"].as_str(),
            Some(pin.block0_hash),
            "{key} daemon/pins.json genesis_hash mismatch"
        );

        assert!(seen_hashes.insert(block0_hash), "duplicate block0_hash for {key}");
        assert!(seen_chain_ids.insert(pin.chain_id), "duplicate chain_id for {key}");
    }

    assert_eq!(seen_hashes.len(), 9);
    assert_eq!(seen_chain_ids.len(), 9);
}

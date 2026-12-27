// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Pin block zero independently of the embedded genesis files. These are the
//! nine committee genesis hashes reported by the live fleet on 2026-12-27.
//! Changes to precompiles on existing networks must preserve block zero.
//! Set HANZO_MAINNET_UPGRADE_FILE to preflight a candidate operator schedule.
use lux_node::multi::{prepare_slot_genesis, resolve_slots_for_spec};

#[test]
fn fleet_matches_live_genesis_with_default_and_operator_schedules() {
    let slots = resolve_slots_for_spec(&hanzo_chain::HANZO, &[], &[]).unwrap();
    let pins = include_str!("live_genesis.tsv");
    assert_eq!(slots.len(), 9);
    assert_eq!(pins.lines().count(), slots.len());
    for slot in slots {
        let key = slot.key();
        let (_, expected) = pins
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .find(|(name, _)| *name == key)
            .expect("missing live genesis hash");
        let default = prepare_slot_genesis(&slot, None).unwrap();
        assert_eq!(default.hash().to_string(), expected, "{key}");
        if key == "hanzo/mainnet" {
            // The deployed upgrade directory overrides only this slot.
            let schedule = match std::env::var_os("HANZO_MAINNET_UPGRADE_FILE") {
                Some(path) => std::fs::read_to_string(path).expect("read candidate upgrade"),
                None => {
                    include_str!("../../vendor/lux-node/upgrades/hanzo/mainnet.json").to_owned()
                }
            };
            let explicit = prepare_slot_genesis(&slot, Some(&schedule)).unwrap();
            assert_eq!(explicit.hash().to_string(), expected);
            assert_eq!(explicit.chain.pq_only_timestamp, Some(0));
            assert_eq!(explicit.poai, default.poai);
            assert!(explicit.poai.is_some());
            assert_eq!(explicit.activations, default.activations);
        }
    }
}

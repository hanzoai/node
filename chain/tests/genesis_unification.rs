// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Single-chain (`On::read` + default upgrade) and multi-chain slot genesis for
//! `hanzo` mainnet/testnet/devnet must agree byte-for-byte on block 0: same
//! state root, same block-0 hash, same blockchain id and EVM chain id, and the
//! same `aiMiningConfig` (PoAI) activation/config.

use hanzo_chain::HANZO;
use lux_node::engine;
use lux_node::multi::{prepare_slot_genesis, resolve_slots, resolve_slots_for_spec};
use lux_node::run::{resolve_genesis, Flags};
use lux_node::spec::{self, NetworkRegistry};

#[test]
fn hanzo_single_chain_and_multi_chain_genesis_are_identical() {
    HANZO.check().expect("hanzo_chain::HANZO checks");
    spec::HANZO.check().expect("lux_node spec::HANZO checks");

    for (net_name, chain_id, network_id) in [
        ("mainnet", 36963u64, 1u32),
        ("testnet", 36962u64, 2u32),
        ("devnet", 36964u64, 3u32),
    ] {
        let chain_spec_net = HANZO.network(net_name).expect("chain spec network");
        let vendor_spec_net = spec::HANZO.network(net_name).expect("vendor spec network");
        let registry_net = NetworkRegistry::resolve("hanzo", net_name).expect("registry entry").network;

        assert_eq!(chain_spec_net.chain, chain_id);
        assert_eq!(chain_spec_net.id, network_id);
        assert_eq!(
            chain_spec_net.genesis, vendor_spec_net.genesis,
            "hanzo/{net_name}: vendor spec genesis must be byte-identical to chain/genesis"
        );
        assert_eq!(
            chain_spec_net.genesis, registry_net.genesis,
            "hanzo/{net_name}: NetworkRegistry genesis must match single-chain"
        );

        // Single-chain path: exact On::read genesis + default upgrade + chain ids.
        let flags = Flags {
            network: Some(net_name.to_string()),
            ..Default::default()
        };
        let (single_g, single_blockchain_id, single_evm_chain_id) =
            resolve_genesis(&HANZO, &flags).expect("single-chain On::read genesis");

        // Multi-chain path from the caller-supplied Spec (`hanzo_chain::HANZO`).
        let caller_slots = resolve_slots_for_spec(
            &HANZO,
            &["hanzo".to_string()],
            &[net_name.to_string()],
        )
        .expect("caller-spec multi slots");
        assert_eq!(caller_slots.len(), 1);
        let caller_slot = &caller_slots[0];
        assert_eq!(caller_slot.genesis, chain_spec_net.genesis);
        assert_eq!(caller_slot.chain_id, chain_id);
        assert_eq!(caller_slot.network_id, network_id);
        let caller_multi_g = prepare_slot_genesis(caller_slot, None).expect("caller slot genesis");

        // Multi-chain path from global brand lookup (`--brands hanzo`).
        let global_slots = resolve_slots(&["hanzo".to_string()], &[net_name.to_string()])
            .expect("global brand multi slots");
        let global_multi_g =
            prepare_slot_genesis(&global_slots[0], None).expect("global slot genesis");

        for multi_g in [&caller_multi_g, &global_multi_g] {
            assert_eq!(
                multi_g.hash(),
                single_g.hash(),
                "hanzo/{net_name}: block-0 hash differs between single and multi chain"
            );
            assert_eq!(
                multi_g.world().root(),
                single_g.world().root(),
                "hanzo/{net_name}: block-0 state root differs between single and multi chain"
            );
            assert_eq!(multi_g.chain_id, single_evm_chain_id);
            assert_eq!(multi_g.chain_id, chain_id);
            assert_eq!(
                engine::stand_in(multi_g.hash().0),
                single_blockchain_id,
                "hanzo/{net_name}: blockchain id differs between single and multi chain"
            );
            assert_eq!(multi_g.activations, single_g.activations);
            assert_eq!(
                multi_g.poai.is_some(),
                single_g.poai.is_some(),
                "hanzo/{net_name}: aiMining Some/None differs"
            );
            assert_eq!(
                multi_g.poai.is_some(),
                net_name == "mainnet",
                "hanzo/{net_name}: unexpected PoAI schedule"
            );
            assert_eq!(multi_g.poai, single_g.poai);
            let poai_addr = lux_node::precompile::address_of("aiMiningConfig")
                .expect("aiMiningConfig precompile registered");
            assert_eq!(
                multi_g
                    .activations
                    .iter()
                    .any(|a| a.address == poai_addr && a.at == 0),
                net_name == "mainnet",
                "hanzo/{net_name}: unexpected aiMiningConfig activation"
            );
        }
    }
}

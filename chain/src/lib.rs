// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `hanzo-chain` — the Hanzo network validator library, embedded directly into
//! the unified `hanzod` binary (and wrapped by the standalone `hanzo-chain` bin).
//!
//! Powered by the native Rust Lux node SDK (`lux-node`), which holds the keys,
//! validator mesh, EVM (with PoAI v2 + ML-DSA verify `0x012202`), chain journal,
//! catch-up, LP-10603 chain-scoped committee PoP, and JSON-RPC.
//!
//! Defaults to Hanzo mainnet (`network_id = 1`, `chain_id = 36963`,
//! `/v1/chain/hanzo/rpc`) while exposing all 9 canonical environments
//! (`{lux, hanzo, zoo} × {mainnet, testnet, devnet}`) via
//! `--network <lux|hanzo|zoo> --environment <mainnet|testnet|devnet>` and
//! [`NetworkRegistry`].

pub use lux_node::engine::{evm_chain_id, Committee};
pub use lux_node::multi::{ChainConfig, MultiMetrics, MultiNode, SlotInfo, SlotMetrics};
pub use lux_node::rpc::{register_cloud_state_provider, sanitize_public_value, PublicStateProvider};
pub use lux_node::run::{Command, Flags};
pub use lux_node::spec::{
    Brand, Environment, Network, NetworkEntry, NetworkRegistry, SigningDomain, Spec, LUX, ZOO,
};

pub mod pop;

/// Hanzo's three networks. Mainnet is first so Hanzo mainnet (`id = 1`,
/// `chain = 36963`) is the default when no `--network`/`--environment` is given.
pub const HANZO: Spec = Spec::new(
    "hanzo",
    "hanzod",
    env!("CARGO_PKG_VERSION"),
    &[
        Network {
            name: "mainnet",
            id: 1,
            chain: 36963,
            genesis: include_str!("../genesis/mainnet.json"),
        },
        Network {
            name: "testnet",
            id: 2,
            chain: 36962,
            genesis: include_str!("../genesis/testnet.json"),
        },
        Network {
            name: "devnet",
            id: 3,
            chain: 36964,
            genesis: include_str!("../genesis/devnet.json"),
        },
    ],
);

/// Run the validator using process arguments (`std::env::args`).
///
/// Defaults to Hanzo mainnet; supports `--network <lux|hanzo|zoo>`,
/// `--environment <mainnet|testnet|devnet>`, and `--multi` across all 9
/// canonical environments.
pub fn run() -> std::process::ExitCode {
    lux_node::run(&HANZO)
}

/// Run the validator using either the Zoo (`zoo == true`) or Hanzo brand spec.
pub fn run_brand(zoo: bool) -> std::process::ExitCode {
    if zoo {
        lux_node::run(&ZOO)
    } else {
        lux_node::run(&HANZO)
    }
}

/// Run the validator using the spec for a canonical brand id (`"hanzo"`,
/// `"zoo"`, or `"lux"`). Unknown values default to Hanzo.
pub fn run_brand_id(brand: &str) -> std::process::ExitCode {
    match brand.trim().to_ascii_lowercase().as_str() {
        "zoo" | "zood" => lux_node::run(&ZOO),
        "lux" | "luxd" => lux_node::run(&LUX),
        _ => lux_node::run(&HANZO),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn default_is_hanzo_mainnet_and_spec_is_valid() {
        HANZO.check().expect("HANZO spec checks cleanly");
        assert_eq!(HANZO.name(), "hanzo");
        assert_eq!(HANZO.chain(), "hanzo");
        let default = HANZO.default_network().expect("default network");
        assert_eq!(default.name, "mainnet");
        assert_eq!(default.id, 1);
        assert_eq!(default.chain, 36963);
    }

    #[test]
    fn all_nine_environments_are_exposed_with_distinct_signing_domains() {
        let entries = NetworkRegistry::all();
        assert_eq!(entries.len(), 9);

        let expected = [
            ("lux", "mainnet", 1u32, 96369u64),
            ("lux", "testnet", 2, 96368),
            ("lux", "devnet", 3, 96367),
            ("hanzo", "mainnet", 1, 36963),
            ("hanzo", "testnet", 2, 36962),
            ("hanzo", "devnet", 3, 36964),
            ("zoo", "mainnet", 1, 200200),
            ("zoo", "testnet", 2, 200201),
            ("zoo", "devnet", 3, 200202),
        ];

        let mut chain_ids = BTreeSet::new();
        let mut blockchain_ids = BTreeSet::new();
        let mut genesis_hashes = BTreeSet::new();
        let mut domain_separators = BTreeSet::new();

        for (brand, env, net_id, chain_id) in expected {
            let entry = NetworkRegistry::resolve(brand, env).expect("resolves");
            assert_eq!(entry.network.id, net_id);
            assert_eq!(entry.network.chain, chain_id);
            let domain = entry.signing_domain().expect("signing domain");
            assert!(chain_ids.insert(domain.chain_id));
            assert!(blockchain_ids.insert(domain.blockchain_id));
            assert!(genesis_hashes.insert(domain.genesis_hash));
            assert!(domain_separators.insert(domain.domain_separator));
        }

        assert_eq!(chain_ids.len(), 9);
        assert_eq!(blockchain_ids.len(), 9);
        assert_eq!(genesis_hashes.len(), 9);
        assert_eq!(domain_separators.len(), 9);
    }

    #[test]
    fn lp10603_cpp_committee_kat_verifies_through_hanzo_chain() {
        let chain = evm_chain_id(31337);
        let four_txt = include_str!("../../vendor/lux-node/tests/vectors/committee/four.txt");
        let committee = Committee::read(four_txt, chain).expect("read cpp four.txt");
        assert_eq!(committee.len(), 4);
        assert_eq!(
            committee
                .set()
                .expect("LP-10603 chain-scoped PoP verifies")
                .len(),
            4
        );

        // Wrong chain must reject with PopInvalid.
        let wrong = Committee::read(four_txt, [0x11u8; 32]).expect("parses");
        assert!(wrong.set().is_err());
    }

    #[test]
    fn mldsa_verify_precompile_0x012202_and_poai_are_registered() {
        let mldsa = lux_node::precompile::address_of("mldsaConfig").expect("mldsaConfig");
        assert_eq!(
            format!("{mldsa:#x}"),
            "0x0000000000000000000000000000000000012202"
        );
        let poai = lux_node::precompile::address_of("aiMiningConfig").expect("aiMiningConfig");
        assert_eq!(
            format!("{poai:#x}"),
            "0x0300000000000000000000000000000000000000"
        );
    }

    #[test]
    fn unified_cli_parses_network_and_environment_flags() {
        let args: Vec<String> = ["--network", "zoo", "--environment", "devnet"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        match lux_node::run::Command::parse(&args).expect("parses") {
            lux_node::run::Command::Run(flags) => {
                assert_eq!(flags.network.as_deref(), Some("zoo"));
                assert_eq!(flags.environment.as_deref(), Some("devnet"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}

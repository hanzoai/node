// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `hanzo-chain` — the Hanzo network validator library, embedded directly into
//! the unified `hanzod` binary (and wrapped by the standalone `hanzo-chain` bin).
//!
//! Powered by the Lux node SDK (`lux-node`), which holds the keys, validator
//! mesh, EVM, chain journal, catch-up, and JSON-RPC at `/v1/chain/hanzo/rpc`.

use lux_node::spec::{Network, Spec};

/// Hanzo's three networks.
///
/// `Network::id` (network ID, validator P2P greeting) and `Network::chain`
/// (EVM chain ID, EIP-155 transaction signing) are distinct concepts. For
/// Hanzo's sovereign L1 chains their numeric values coincide (`36963`,
/// `36962`, `36964`), whereas Lux primary network IDs remain `1`/`2`/`3`/`1337`.
/// The genesis each network starts from is compiled in.
pub const HANZO: Spec = Spec::new(
    "hanzo",
    "hanzod",
    env!("CARGO_PKG_VERSION"),
    &[
        Network {
            name: "mainnet",
            id: 36963,
            chain: 36963,
            genesis: include_str!("../genesis/mainnet.json"),
        },
        Network {
            name: "testnet",
            id: 36962,
            chain: 36962,
            genesis: include_str!("../genesis/testnet.json"),
        },
        Network {
            name: "devnet",
            id: 36964,
            chain: 36964,
            genesis: include_str!("../genesis/devnet.json"),
        },
    ],
);

/// Run the Hanzo validator using process arguments (`std::env::args`).
pub fn run() -> std::process::ExitCode {
    lux_node::run(&HANZO)
}

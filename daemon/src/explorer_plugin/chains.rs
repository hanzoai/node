// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Static registry of configured EVM and native (`Q/B/M/F/Z/A`) chains for
//! `/v1/explorer/*`, compatible with `explore.{lux,zoo,hanzo}.network` clients.

use super::ExplorerPluginConfig;
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainKind {
    Evm,
    Native,
}

impl ChainKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ChainKind::Evm => "evm",
            ChainKind::Native => "native",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ExplorerChainSpec {
    pub chain_id: &'static str,
    pub slug: &'static str,
    pub aliases: &'static [&'static str],
    pub name: &'static str,
    pub coin_symbol: &'static str,
    pub kind: ChainKind,
    pub vm_type: &'static str,
    pub is_testnet: bool,
    pub default_rpc_url: &'static str,
    pub native_rpc_path: Option<&'static str>,
    pub native_rpc_prefix: Option<&'static str>,
    pub explorer_url: &'static str,
}

pub static EXPLORER_CHAINS: &[ExplorerChainSpec] = &[
    // ── Sovereign EVM C-Chains ───────────────────────────────────────────
    ExplorerChainSpec {
        chain_id: "96369",
        slug: "cchain",
        aliases: &["lux", "lux-mainnet"],
        name: "Lux C-Chain",
        coin_symbol: "LUX",
        kind: ChainKind::Evm,
        vm_type: "evm",
        is_testnet: false,
        default_rpc_url: "https://api.lux.network/v1/chain/C/rpc",
        native_rpc_path: None,
        native_rpc_prefix: None,
        explorer_url: "https://explore.lux.network",
    },
    ExplorerChainSpec {
        chain_id: "96368",
        slug: "lux-testnet",
        aliases: &["lux-test"],
        name: "Lux Testnet C-Chain",
        coin_symbol: "LUX",
        kind: ChainKind::Evm,
        vm_type: "evm",
        is_testnet: true,
        default_rpc_url: "https://api-testnet.lux.network/v1/chain/C/rpc",
        native_rpc_path: None,
        native_rpc_prefix: None,
        explorer_url: "https://explore.lux-test.network",
    },
    ExplorerChainSpec {
        chain_id: "200200",
        slug: "zoo",
        aliases: &["zoo-mainnet"],
        name: "Zoo C-Chain",
        coin_symbol: "ZOO",
        kind: ChainKind::Evm,
        vm_type: "evm",
        is_testnet: false,
        default_rpc_url: "https://api.zoo.network/v1/chain/C/rpc",
        native_rpc_path: None,
        native_rpc_prefix: None,
        explorer_url: "https://explore.zoo.network",
    },
    ExplorerChainSpec {
        chain_id: "200201",
        slug: "zoo-testnet",
        aliases: &["zoo-test"],
        name: "Zoo Testnet C-Chain",
        coin_symbol: "ZOO",
        kind: ChainKind::Evm,
        vm_type: "evm",
        is_testnet: true,
        default_rpc_url: "https://api.zoo-test.network/v1/chain/zoo",
        native_rpc_path: None,
        native_rpc_prefix: None,
        explorer_url: "https://explore.zoo.network",
    },
    ExplorerChainSpec {
        chain_id: "36963",
        slug: "hanzo",
        aliases: &["hanzo-mainnet"],
        name: "Hanzo L1 Mainnet",
        coin_symbol: "AI",
        kind: ChainKind::Evm,
        vm_type: "evm",
        is_testnet: false,
        default_rpc_url: "https://api.hanzo.network/v1/bc/C/rpc",
        native_rpc_path: None,
        native_rpc_prefix: None,
        explorer_url: "https://explore.hanzo.network",
    },
    ExplorerChainSpec {
        chain_id: "36962",
        slug: "hanzo-testnet",
        aliases: &["hanzo-test"],
        name: "Hanzo Testnet C-Chain",
        coin_symbol: "AI",
        kind: ChainKind::Evm,
        vm_type: "evm",
        is_testnet: true,
        default_rpc_url: "https://rpc.hanzo-test.network/v1/chain/hanzo/rpc",
        native_rpc_path: None,
        native_rpc_prefix: None,
        explorer_url: "https://explore.hanzo.network",
    },
    ExplorerChainSpec {
        chain_id: "494949",
        slug: "pars",
        aliases: &["pars-mainnet"],
        name: "Pars C-Chain",
        coin_symbol: "PARS",
        kind: ChainKind::Evm,
        vm_type: "evm",
        is_testnet: false,
        default_rpc_url: "https://api.pars.network/v1/chain/C/rpc",
        native_rpc_path: None,
        native_rpc_prefix: None,
        explorer_url: "https://explore.pars.network",
    },
    // ── Native Lux DAG / Multi-VM Chains (Q / B / M / F / Z / A) ─────────
    ExplorerChainSpec {
        chain_id: "Q",
        slug: "qchain",
        aliases: &["quantum"],
        name: "Q-Chain (Quantum)",
        coin_symbol: "LUX",
        kind: ChainKind::Native,
        vm_type: "dag",
        is_testnet: false,
        default_rpc_url: "https://api.lux.network/v1/chain/Q/rpc",
        native_rpc_path: Some("/v1/chain/Q/rpc"),
        native_rpc_prefix: Some("qvm"),
        explorer_url: "https://explore.lux.network",
    },
    ExplorerChainSpec {
        chain_id: "B",
        slug: "bchain",
        aliases: &["bridge"],
        name: "B-Chain (Bridge)",
        coin_symbol: "LUX",
        kind: ChainKind::Native,
        vm_type: "dag",
        is_testnet: false,
        default_rpc_url: "https://api.lux.network/v1/chain/B/rpc",
        native_rpc_path: Some("/v1/chain/B/rpc"),
        native_rpc_prefix: Some("bvm"),
        explorer_url: "https://explore.lux.network",
    },
    ExplorerChainSpec {
        chain_id: "M",
        slug: "mchain",
        aliases: &["mpc"],
        name: "M-Chain (MPC)",
        coin_symbol: "LUX",
        kind: ChainKind::Native,
        vm_type: "dag",
        is_testnet: false,
        default_rpc_url: "https://api.lux.network/v1/chain/M/rpc",
        native_rpc_path: Some("/v1/chain/M/rpc"),
        native_rpc_prefix: Some("mvm"),
        explorer_url: "https://explore.lux.network",
    },
    ExplorerChainSpec {
        chain_id: "F",
        slug: "fchain",
        aliases: &["fhe"],
        name: "F-Chain (FHE)",
        coin_symbol: "LUX",
        kind: ChainKind::Native,
        vm_type: "dag",
        is_testnet: false,
        default_rpc_url: "https://api.lux.network/v1/chain/F/rpc",
        native_rpc_path: Some("/v1/chain/F/rpc"),
        native_rpc_prefix: Some("fvm"),
        explorer_url: "https://explore.lux.network",
    },
    ExplorerChainSpec {
        chain_id: "Z",
        slug: "zchain",
        aliases: &["zk", "privacy"],
        name: "Z-Chain (Privacy)",
        coin_symbol: "LUX",
        kind: ChainKind::Native,
        vm_type: "dag",
        is_testnet: false,
        default_rpc_url: "https://api.lux.network/v1/chain/Z/rpc",
        native_rpc_path: Some("/v1/chain/Z/rpc"),
        native_rpc_prefix: Some("zvm"),
        explorer_url: "https://explore.lux.network",
    },
    ExplorerChainSpec {
        chain_id: "A",
        slug: "achain",
        aliases: &["ai"],
        name: "A-Chain (AI)",
        coin_symbol: "LUX",
        kind: ChainKind::Native,
        vm_type: "dag",
        is_testnet: false,
        default_rpc_url: "https://api.lux.network/v1/chain/A/rpc",
        native_rpc_path: Some("/v1/chain/A/rpc"),
        native_rpc_prefix: Some("avm"),
        explorer_url: "https://explore.lux.network",
    },
];

pub fn find_chain(id_or_slug: &str) -> Option<&'static ExplorerChainSpec> {
    EXPLORER_CHAINS.iter().find(|c| {
        c.chain_id.eq_ignore_ascii_case(id_or_slug)
            || c.slug.eq_ignore_ascii_case(id_or_slug)
            || c.aliases
                .iter()
                .any(|a| a.eq_ignore_ascii_case(id_or_slug))
    })
}

pub fn chain_to_json(cfg: &ExplorerPluginConfig, c: &ExplorerChainSpec) -> Value {
    let numeric_chain_id = c.chain_id.parse::<u64>().ok();
    json!({
        "chain_id": c.chain_id,
        "numeric_chain_id": numeric_chain_id,
        "slug": c.slug,
        "name": c.name,
        "coin_symbol": c.coin_symbol,
        "kind": c.kind.as_str(),
        "type": c.vm_type,
        "is_testnet": c.is_testnet,
        "rpc_url": cfg.rpc_url_for(c),
        "explorer_url": c.explorer_url,
    })
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Static Lux-family bridge network, token, native-chain, and cross-chain route
//! registries for `/v1/bridge/*`, matching `bridge.lux.network` wire shapes.

use super::BridgePluginConfig;
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug)]
pub struct BridgeNetworkSpec {
    pub internal_name: &'static str,
    pub display_name: &'static str,
    pub native_currency: &'static str,
    pub chain_id: &'static str,
    pub is_testnet: bool,
    pub is_featured: bool,
    pub avg_completion_time: &'static str,
    pub tx_explorer_template: &'static str,
    pub addr_explorer_template: &'static str,
    pub default_rpc_url: &'static str,
    pub bridge_contract: Option<&'static str>,
    pub vault_contract: Option<&'static str>,
    pub wrapped_native: Option<&'static str>,
}

#[derive(Clone, Copy, Debug)]
pub struct BridgeTokenSpec {
    pub asset: &'static str,
    pub name: &'static str,
    pub decimals: u8,
    pub network: &'static str,
    pub chain_id: &'static str,
    pub contract_address: Option<&'static str>,
    pub origin_chain_id: &'static str,
    pub is_native: bool,
    pub is_deposit_enabled: bool,
    pub is_withdrawal_enabled: bool,
    pub is_refuel_enabled: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct NativeChainSpec {
    pub id: &'static str,
    pub slug: &'static str,
    pub name: &'static str,
    pub role: &'static str,
    pub rpc_path: &'static str,
    pub primary_method: &'static str,
    pub fallback_method: Option<&'static str>,
}

#[derive(Clone, Debug)]
pub struct BridgeRoute {
    pub id: String,
    pub source_network: &'static str,
    pub source_chain_id: &'static str,
    pub source_asset: &'static str,
    pub destination_network: &'static str,
    pub destination_chain_id: &'static str,
    pub destination_asset: &'static str,
    pub mechanism: &'static str,
    pub settlement: &'static str,
    pub is_testnet: bool,
    pub average_completion_time: &'static str,
}

pub static BRIDGE_NETWORKS: &[BridgeNetworkSpec] = &[
    BridgeNetworkSpec {
        internal_name: "LUX_MAINNET",
        display_name: "Lux",
        native_currency: "LUX",
        chain_id: "96369",
        is_testnet: false,
        is_featured: true,
        avg_completion_time: "1m",
        tx_explorer_template: "https://explore.lux.network/tx/{tx}",
        addr_explorer_template: "https://explore.lux.network/address/{addr}",
        default_rpc_url: "https://api.lux.network/v1/chain/C/rpc",
        bridge_contract: None,
        vault_contract: None,
        wrapped_native: None,
    },
    BridgeNetworkSpec {
        internal_name: "LUX_TESTNET",
        display_name: "Lux Testnet",
        native_currency: "LUX",
        chain_id: "96368",
        is_testnet: true,
        is_featured: true,
        avg_completion_time: "30s",
        tx_explorer_template: "https://explore.lux-test.network/tx/{tx}",
        addr_explorer_template: "https://explore.lux-test.network/address/{addr}",
        default_rpc_url: "https://api-testnet.lux.network/v1/chain/C/rpc",
        bridge_contract: None,
        vault_contract: None,
        wrapped_native: None,
    },
    BridgeNetworkSpec {
        internal_name: "ZOO_MAINNET",
        display_name: "Zoo",
        native_currency: "ZOO",
        chain_id: "200200",
        is_testnet: false,
        is_featured: true,
        avg_completion_time: "1m",
        tx_explorer_template: "https://explore.zoo.network/tx/{tx}",
        addr_explorer_template: "https://explore.zoo.network/address/{addr}",
        default_rpc_url: "https://api.zoo.network/v1/chain/C/rpc",
        bridge_contract: None,
        vault_contract: None,
        wrapped_native: None,
    },
    BridgeNetworkSpec {
        internal_name: "ZOO_TESTNET",
        display_name: "Zoo Testnet",
        native_currency: "ZOO",
        chain_id: "200201",
        is_testnet: true,
        is_featured: true,
        avg_completion_time: "30s",
        tx_explorer_template: "https://explore.zoo.network/tx/{tx}",
        addr_explorer_template: "https://explore.zoo.network/address/{addr}",
        default_rpc_url: "https://api.zoo-test.network/v1/chain/zoo",
        bridge_contract: None,
        vault_contract: None,
        wrapped_native: None,
    },
    BridgeNetworkSpec {
        internal_name: "HANZO_MAINNET",
        display_name: "Hanzo",
        native_currency: "AI",
        chain_id: "36963",
        is_testnet: false,
        is_featured: true,
        avg_completion_time: "1m",
        tx_explorer_template: "https://explore.hanzo.network/tx/{tx}",
        addr_explorer_template: "https://explore.hanzo.network/address/{addr}",
        default_rpc_url: "https://api.hanzo.network/v1/bc/C/rpc",
        bridge_contract: None,
        vault_contract: None,
        wrapped_native: Some("0x0167D15BA5fAfB7138047963aE17baDA3B4A0a06"),
    },
    BridgeNetworkSpec {
        internal_name: "HANZO_TESTNET",
        display_name: "Hanzo Testnet",
        native_currency: "AI",
        chain_id: "36962",
        is_testnet: true,
        is_featured: true,
        avg_completion_time: "30s",
        tx_explorer_template: "https://explore.hanzo.network/tx/{tx}",
        addr_explorer_template: "https://explore.hanzo.network/address/{addr}",
        default_rpc_url: "https://rpc.hanzo-test.network/v1/chain/hanzo/rpc",
        bridge_contract: None,
        vault_contract: None,
        wrapped_native: None,
    },
    BridgeNetworkSpec {
        internal_name: "PARS_MAINNET",
        display_name: "Pars",
        native_currency: "PARS",
        chain_id: "494949",
        is_testnet: false,
        is_featured: false,
        avg_completion_time: "1m",
        tx_explorer_template: "https://explore.pars.network/tx/{tx}",
        addr_explorer_template: "https://explore.pars.network/address/{addr}",
        default_rpc_url: "https://api.pars.network/v1/chain/C/rpc",
        bridge_contract: None,
        vault_contract: None,
        wrapped_native: None,
    },
];

pub static NATIVE_CHAINS: &[NativeChainSpec] = &[
    NativeChainSpec {
        id: "Q",
        slug: "qchain",
        name: "Q-Chain (Quantum Finality)",
        role: "quantum-finality",
        rpc_path: "/v1/chain/Q/rpc",
        primary_method: "qvm.getHeight",
        fallback_method: None,
    },
    NativeChainSpec {
        id: "B",
        slug: "bchain",
        name: "B-Chain (BridgeVM)",
        role: "bridge-settlement",
        rpc_path: "/v1/chain/B/rpc",
        primary_method: "bvm.getHeight",
        fallback_method: None,
    },
    NativeChainSpec {
        id: "M",
        slug: "mchain",
        name: "M-Chain (MPC ThresholdVM)",
        role: "mpc-signing-committee",
        rpc_path: "/v1/chain/M/rpc",
        primary_method: "mvm.getCommittee",
        fallback_method: Some("mvm.getHeight"),
    },
];

pub static BRIDGE_TOKENS: &[BridgeTokenSpec] = &[
    // Native assets on each Lux-family chain
    BridgeTokenSpec {
        asset: "LUX",
        name: "Lux",
        decimals: 18,
        network: "LUX_MAINNET",
        chain_id: "96369",
        contract_address: None,
        origin_chain_id: "96369",
        is_native: true,
        is_deposit_enabled: true,
        is_withdrawal_enabled: true,
        is_refuel_enabled: false,
    },
    BridgeTokenSpec {
        asset: "LUX",
        name: "Lux (Testnet)",
        decimals: 18,
        network: "LUX_TESTNET",
        chain_id: "96368",
        contract_address: None,
        origin_chain_id: "96368",
        is_native: true,
        is_deposit_enabled: true,
        is_withdrawal_enabled: true,
        is_refuel_enabled: false,
    },
    BridgeTokenSpec {
        asset: "ZOO",
        name: "Zoo",
        decimals: 18,
        network: "ZOO_MAINNET",
        chain_id: "200200",
        contract_address: None,
        origin_chain_id: "200200",
        is_native: true,
        is_deposit_enabled: true,
        is_withdrawal_enabled: true,
        is_refuel_enabled: false,
    },
    BridgeTokenSpec {
        asset: "ZOO",
        name: "Zoo (Testnet)",
        decimals: 18,
        network: "ZOO_TESTNET",
        chain_id: "200201",
        contract_address: None,
        origin_chain_id: "200201",
        is_native: true,
        is_deposit_enabled: true,
        is_withdrawal_enabled: true,
        is_refuel_enabled: false,
    },
    BridgeTokenSpec {
        asset: "AI",
        name: "Hanzo AI",
        decimals: 18,
        network: "HANZO_MAINNET",
        chain_id: "36963",
        contract_address: None,
        origin_chain_id: "36963",
        is_native: true,
        is_deposit_enabled: true,
        is_withdrawal_enabled: true,
        is_refuel_enabled: false,
    },
    BridgeTokenSpec {
        asset: "WAI",
        name: "Wrapped AI",
        decimals: 18,
        network: "HANZO_MAINNET",
        chain_id: "36963",
        contract_address: Some("0x0167D15BA5fAfB7138047963aE17baDA3B4A0a06"),
        origin_chain_id: "36963",
        is_native: false,
        is_deposit_enabled: true,
        is_withdrawal_enabled: true,
        is_refuel_enabled: false,
    },
    BridgeTokenSpec {
        asset: "AI",
        name: "Hanzo AI (Testnet)",
        decimals: 18,
        network: "HANZO_TESTNET",
        chain_id: "36962",
        contract_address: None,
        origin_chain_id: "36962",
        is_native: true,
        is_deposit_enabled: true,
        is_withdrawal_enabled: true,
        is_refuel_enabled: false,
    },
    BridgeTokenSpec {
        asset: "PARS",
        name: "Pars",
        decimals: 18,
        network: "PARS_MAINNET",
        chain_id: "494949",
        contract_address: None,
        origin_chain_id: "494949",
        is_native: true,
        is_deposit_enabled: true,
        is_withdrawal_enabled: true,
        is_refuel_enabled: false,
    },
    // Bridged wrapped representations on counterparty Lux-family mainnets
    BridgeTokenSpec {
        asset: "WLUX",
        name: "Bridged Lux",
        decimals: 18,
        network: "ZOO_MAINNET",
        chain_id: "200200",
        contract_address: None,
        origin_chain_id: "96369",
        is_native: false,
        is_deposit_enabled: true,
        is_withdrawal_enabled: true,
        is_refuel_enabled: false,
    },
    BridgeTokenSpec {
        asset: "WLUX",
        name: "Bridged Lux",
        decimals: 18,
        network: "HANZO_MAINNET",
        chain_id: "36963",
        contract_address: None,
        origin_chain_id: "96369",
        is_native: false,
        is_deposit_enabled: true,
        is_withdrawal_enabled: true,
        is_refuel_enabled: false,
    },
    BridgeTokenSpec {
        asset: "WLUX",
        name: "Bridged Lux",
        decimals: 18,
        network: "PARS_MAINNET",
        chain_id: "494949",
        contract_address: None,
        origin_chain_id: "96369",
        is_native: false,
        is_deposit_enabled: true,
        is_withdrawal_enabled: true,
        is_refuel_enabled: false,
    },
    BridgeTokenSpec {
        asset: "WZOO",
        name: "Bridged Zoo",
        decimals: 18,
        network: "LUX_MAINNET",
        chain_id: "96369",
        contract_address: None,
        origin_chain_id: "200200",
        is_native: false,
        is_deposit_enabled: true,
        is_withdrawal_enabled: true,
        is_refuel_enabled: false,
    },
    BridgeTokenSpec {
        asset: "WAI",
        name: "Bridged Hanzo AI",
        decimals: 18,
        network: "LUX_MAINNET",
        chain_id: "96369",
        contract_address: None,
        origin_chain_id: "36963",
        is_native: false,
        is_deposit_enabled: true,
        is_withdrawal_enabled: true,
        is_refuel_enabled: false,
    },
    BridgeTokenSpec {
        asset: "WPARS",
        name: "Bridged Pars",
        decimals: 18,
        network: "LUX_MAINNET",
        chain_id: "96369",
        contract_address: None,
        origin_chain_id: "494949",
        is_native: false,
        is_deposit_enabled: true,
        is_withdrawal_enabled: true,
        is_refuel_enabled: false,
    },
];

pub fn find_network(chain_id_or_name: &str) -> Option<&'static BridgeNetworkSpec> {
    BRIDGE_NETWORKS.iter().find(|n| {
        n.chain_id == chain_id_or_name || n.internal_name.eq_ignore_ascii_case(chain_id_or_name)
    })
}

pub fn token_to_json(t: &BridgeTokenSpec) -> Value {
    json!({
        "asset": t.asset,
        "name": t.name,
        "decimals": t.decimals,
        "network": t.network,
        "chain_id": t.chain_id,
        "origin_chain_id": t.origin_chain_id,
        "contract_address": t.contract_address,
        "is_native": t.is_native,
        "status": "active",
        "is_deposit_enabled": t.is_deposit_enabled,
        "is_withdrawal_enabled": t.is_withdrawal_enabled,
        "is_refuel_enabled": t.is_refuel_enabled,
    })
}

pub fn network_to_json(cfg: &BridgePluginConfig, net: &BridgeNetworkSpec) -> Value {
    let currencies: Vec<Value> = BRIDGE_TOKENS
        .iter()
        .filter(|t| t.network == net.internal_name)
        .map(token_to_json)
        .collect();
    json!({
        "internal_name": net.internal_name,
        "display_name": net.display_name,
        "native_currency": net.native_currency,
        "is_testnet": net.is_testnet,
        "is_featured": net.is_featured,
        "chain_id": net.chain_id,
        "type": "evm",
        "status": "active",
        "average_completion_time": net.avg_completion_time,
        "transaction_explorer_template": net.tx_explorer_template,
        "account_explorer_template": net.addr_explorer_template,
        "rpc_url": cfg.rpc_url_for(net),
        "bridge_contracts": {
            "bridge": cfg.bridge_contract_for(net),
            "vault": cfg.vault_contract_for(net),
            "wrapped_native": net.wrapped_native,
        },
        "currencies": currencies,
    })
}

fn wrapped_symbol_for(native_currency: &'static str) -> &'static str {
    match native_currency {
        "LUX" => "WLUX",
        "ZOO" => "WZOO",
        "AI" => "WAI",
        "PARS" => "WPARS",
        other => other,
    }
}

/// Build the full mesh of supported cross-chain `lock_mint` and `burn_unlock`
/// routes across Lux, Zoo, Hanzo, and Pars (mainnet ↔ mainnet, testnet ↔ testnet).
pub fn build_routes() -> Vec<BridgeRoute> {
    let mut routes = Vec::new();
    for src in BRIDGE_NETWORKS {
        for dst in BRIDGE_NETWORKS {
            if src.chain_id == dst.chain_id || src.is_testnet != dst.is_testnet {
                continue;
            }
            let wrapped = wrapped_symbol_for(src.native_currency);
            // Lock native asset on origin chain → mint wrapped representation on destination chain.
            routes.push(BridgeRoute {
                id: format!(
                    "{}:{}->{}:{}",
                    src.internal_name, src.native_currency, dst.internal_name, wrapped
                ),
                source_network: src.internal_name,
                source_chain_id: src.chain_id,
                source_asset: src.native_currency,
                destination_network: dst.internal_name,
                destination_chain_id: dst.chain_id,
                destination_asset: wrapped,
                mechanism: "lock_mint",
                settlement: "native-bmq-mpc",
                is_testnet: src.is_testnet,
                average_completion_time: src.avg_completion_time,
            });
            // Burn wrapped asset on counterparty chain → unlock native asset on origin chain.
            routes.push(BridgeRoute {
                id: format!(
                    "{}:{}->{}:{}",
                    dst.internal_name, wrapped, src.internal_name, src.native_currency
                ),
                source_network: dst.internal_name,
                source_chain_id: dst.chain_id,
                source_asset: wrapped,
                destination_network: src.internal_name,
                destination_chain_id: src.chain_id,
                destination_asset: src.native_currency,
                mechanism: "burn_unlock",
                settlement: "native-bmq-mpc",
                is_testnet: src.is_testnet,
                average_completion_time: dst.avg_completion_time,
            });
        }
    }
    routes
}

pub fn route_to_json(r: &BridgeRoute) -> Value {
    json!({
        "id": r.id,
        "source_network": r.source_network,
        "source_chain_id": r.source_chain_id,
        "source_asset": r.source_asset,
        "destination_network": r.destination_network,
        "destination_chain_id": r.destination_chain_id,
        "destination_asset": r.destination_asset,
        "mechanism": r.mechanism,
        "settlement": r.settlement,
        "custody": "decentralized-mpc",
        "is_testnet": r.is_testnet,
        "average_completion_time": r.average_completion_time,
        "enabled": true,
    })
}

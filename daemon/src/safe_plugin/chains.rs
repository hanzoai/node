// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Static chain configurations, canonical Safe v1.5.0 contract registries,
//! and post-quantum precompile metadata for Lux-family networks.

use serde_json::{json, Value};

pub const ZERO_ADDR: &str = "0x0000000000000000000000000000000000000000";

/// Post-quantum precompile addresses (Lux LP-4200 / QuantumSafe).
pub const PRECOMPILE_MLDSA: &str = "0x0000000000000000000000000000000000012202";
pub const PRECOMPILE_SLHDSA: &str = "0x0000000000000000000000000000000000012203";
pub const PRECOMPILE_P3Q: &str = "0x0000000000000000000000000000000000012205";

pub const EIP1271_MAGIC: &str = "0x1626ba7e";

pub const PQ_SCHEME_MLDSA: u8 = 0;
pub const PQ_SCHEME_SLHDSA: u8 = 1;
pub const PQ_SCHEME_PULSAR: u8 = 2;

pub const PQ_CTX_MLDSA: &str = "lux-evm-precompile-mldsa-v1";
pub const PQ_CTX_SLHDSA: &str = "lux-evm-precompile-slhdsa-v1";
pub const PQ_CTX_P3Q: &str = "lux-evm-precompile-p3q-v1";

#[derive(Clone, Copy, Debug)]
pub struct NativeCurrency {
    pub name: &'static str,
    pub symbol: &'static str,
    pub decimals: u8,
    pub logo_uri: &'static str,
}

#[derive(Clone, Copy, Debug)]
pub struct SafeContracts {
    pub version: &'static str,
    pub safe_l2: &'static str,
    pub safe_proxy_factory: Option<&'static str>,
    pub compatibility_fallback_handler: Option<&'static str>,
    pub multi_send_call_only: Option<&'static str>,
    pub genesis_safe: Option<&'static str>,
    pub timelock: Option<&'static str>,
    pub governor: Option<&'static str>,
    pub wrapped_native: Option<&'static str>,
    pub quantum_safe_precompile: Option<&'static str>,
}

#[derive(Clone, Copy, Debug)]
pub struct ChainSpec {
    pub chain_id: &'static str,
    pub chain_name: &'static str,
    pub short_name: &'static str,
    pub description: &'static str,
    pub chain_logo_uri: &'static str,
    pub is_testnet: bool,
    pub native_currency: NativeCurrency,
    pub explorer_address: &'static str,
    pub explorer_tx_hash: &'static str,
    pub explorer_api: &'static str,
    pub default_rpc_url: &'static str,
    pub recommended_master_copy_version: &'static str,
    pub contracts: SafeContracts,
    pub default_safes: &'static [&'static str],
    pub default_collections: &'static [&'static str],
}

#[derive(Clone, Debug)]
pub struct KnownContract {
    pub address: &'static str,
    pub name: &'static str,
    pub display_name: String,
    pub trusted_for_delegate_call: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct PqSchemeMeta {
    pub scheme_name: &'static str,
    pub mode_name: &'static str,
    pub precompile: &'static str,
    pub context: &'static str,
}

const LUX_MAINNET_CONTRACTS: SafeContracts = SafeContracts {
    version: "1.5.0",
    safe_l2: "0x8158C4589f41387CAeeA2b81a7f50b5Cba917166",
    safe_proxy_factory: Some("0xa2E5891bdbC076E695aac77f36B31416CC04AFaa"),
    compatibility_fallback_handler: Some("0x01D864147998Ca4A070737dE1cAf740373fDD8a3"),
    multi_send_call_only: Some("0x3e2FCDc7d93cD9d1ED8de01b04d9A7Ff611AD47B"),
    genesis_safe: None,
    timelock: None,
    governor: None,
    wrapped_native: None,
    quantum_safe_precompile: None,
};

const ZOO_AND_TESTNET_CONTRACTS: SafeContracts = SafeContracts {
    version: "1.5.0",
    safe_l2: "0x9D6b9dBEcB1805a276a489cB50d21c80929902eA",
    safe_proxy_factory: Some("0x6FaeF279fED6AE637f6Cd29EdaEf3f7D027EfB11"),
    compatibility_fallback_handler: Some("0xbfA56D50919b441c69dEf174A8DCFBAAe0c391E8"),
    multi_send_call_only: Some("0x1DB2F34007eA200ac05eDE765D5085456680fA9a"),
    genesis_safe: None,
    timelock: None,
    governor: None,
    wrapped_native: None,
    quantum_safe_precompile: None,
};

const HANZO_MAINNET_CONTRACTS: SafeContracts = SafeContracts {
    version: "1.5.0",
    safe_l2: "0xEdd160fEBBD92E350D4D398fb636302fccd67C7e",
    safe_proxy_factory: Some("0x14F2982D601c9458F93bd70B218933A6f8165e7b"),
    compatibility_fallback_handler: Some("0x3EfCBb83A4A7AfcB4F68D501E2c2203a38be77f4"),
    multi_send_call_only: None,
    genesis_safe: Some("0xf20a4A55C634F793CB69173768Dd948B15A65915"),
    timelock: Some("0x940fDFaEF5707529f868C777352917850A5F7339"),
    governor: Some("0x97a6462572afbe1EfB95E1Ba45475b7417301621"),
    wrapped_native: Some("0x0167D15BA5fAfB7138047963aE17baDA3B4A0a06"),
    quantum_safe_precompile: Some(PRECOMPILE_MLDSA),
};

const PARS_MAINNET_CONTRACTS: SafeContracts = SafeContracts {
    version: "1.5.0",
    safe_l2: "0xc65ea8882020af7cda7854d590c6fcd34bf364ec",
    safe_proxy_factory: None,
    compatibility_fallback_handler: None,
    multi_send_call_only: None,
    genesis_safe: None,
    timelock: None,
    governor: None,
    wrapped_native: None,
    quantum_safe_precompile: None,
};

pub static CHAINS: &[ChainSpec] = &[
    ChainSpec {
        chain_id: "96369",
        chain_name: "Lux",
        short_name: "lux",
        description: "Lux Network C-Chain",
        chain_logo_uri: "https://safe.lux.network/brand/lux/mark.svg",
        is_testnet: false,
        native_currency: NativeCurrency {
            name: "Lux",
            symbol: "LUX",
            decimals: 18,
            logo_uri: "https://safe.lux.network/brand/lux/mark.svg",
        },
        explorer_address: "https://explore.lux.network/address/{{address}}",
        explorer_tx_hash: "https://explore.lux.network/tx/{{txHash}}",
        explorer_api: "https://api-explore.lux.network/v1/indexer/cchain?module={{module}}&action={{action}}&address={{address}}&apiKey={{apiKey}}",
        default_rpc_url: "https://api.lux.network/v1/chain/C/rpc",
        recommended_master_copy_version: "1.5.0",
        contracts: LUX_MAINNET_CONTRACTS,
        default_safes: &["0xF0D19cCCB8e33663e9bDEe6e40474F1E3fD1f2BD"],
        default_collections: &["0x7a4C48B9dae0b7c396569b34042fcA604150Ee28"],
    },
    ChainSpec {
        chain_id: "200200",
        chain_name: "Zoo",
        short_name: "zoo",
        description: "Zoo Network C-Chain",
        chain_logo_uri: "https://safe.lux.network/brand/zoo/mark.svg",
        is_testnet: false,
        native_currency: NativeCurrency {
            name: "Zoo",
            symbol: "ZOO",
            decimals: 18,
            logo_uri: "https://safe.lux.network/brand/zoo/mark.svg",
        },
        explorer_address: "https://explore.zoo.network/address/{{address}}",
        explorer_tx_hash: "https://explore.zoo.network/tx/{{txHash}}",
        explorer_api: "https://api-explore.zoo.network/v1/indexer/zoo?module={{module}}&action={{action}}&address={{address}}&apiKey={{apiKey}}",
        default_rpc_url: "https://api.zoo.network/v1/chain/C/rpc",
        recommended_master_copy_version: "1.5.0",
        contracts: ZOO_AND_TESTNET_CONTRACTS,
        default_safes: &[],
        default_collections: &[],
    },
    ChainSpec {
        chain_id: "494949",
        chain_name: "Pars",
        short_name: "pars",
        description: "Pars Network C-Chain",
        chain_logo_uri: "https://safe.lux.network/brand/pars/mark.svg",
        is_testnet: false,
        native_currency: NativeCurrency {
            name: "Pars",
            symbol: "PARS",
            decimals: 18,
            logo_uri: "https://safe.lux.network/brand/pars/mark.svg",
        },
        explorer_address: "https://explore.pars.network/address/{{address}}",
        explorer_tx_hash: "https://explore.pars.network/tx/{{txHash}}",
        explorer_api: "https://explore.pars.network/v1/indexer/pars?module={{module}}&action={{action}}&address={{address}}&apiKey={{apiKey}}",
        default_rpc_url: "https://api.pars.network/v1/chain/C/rpc",
        recommended_master_copy_version: "1.5.0",
        contracts: PARS_MAINNET_CONTRACTS,
        default_safes: &[],
        default_collections: &[],
    },
    ChainSpec {
        chain_id: "36963",
        chain_name: "Hanzo",
        short_name: "hanzo",
        description: "Hanzo L1 Mainnet",
        chain_logo_uri: "https://safe.lux.network/brand/hanzo/mark.svg",
        is_testnet: false,
        native_currency: NativeCurrency {
            name: "AI",
            symbol: "AI",
            decimals: 18,
            logo_uri: "https://safe.lux.network/brand/hanzo/mark.svg",
        },
        explorer_address: "https://explore.hanzo.network/address/{{address}}",
        explorer_tx_hash: "https://explore.hanzo.network/tx/{{txHash}}",
        explorer_api: "https://api-explore.hanzo.network/v1/indexer/hanzo?module={{module}}&action={{action}}&address={{address}}&apiKey={{apiKey}}",
        default_rpc_url: "https://api.hanzo.network/v1/bc/C/rpc",
        recommended_master_copy_version: "1.5.0",
        contracts: HANZO_MAINNET_CONTRACTS,
        default_safes: &["0xf20a4A55C634F793CB69173768Dd948B15A65915"],
        default_collections: &[],
    },
    ChainSpec {
        chain_id: "96368",
        chain_name: "Lux Testnet",
        short_name: "lux-test",
        description: "Lux Network Testnet C-Chain",
        chain_logo_uri: "https://safe.lux.network/brand/lux/mark.svg",
        is_testnet: true,
        native_currency: NativeCurrency {
            name: "Lux",
            symbol: "LUX",
            decimals: 18,
            logo_uri: "https://safe.lux.network/brand/lux/mark.svg",
        },
        explorer_address: "https://explore.lux-test.network/address/{{address}}",
        explorer_tx_hash: "https://explore.lux-test.network/tx/{{txHash}}",
        explorer_api: "https://api-explore.lux.network/v1/indexer/cchain?module={{module}}&action={{action}}&address={{address}}&apiKey={{apiKey}}",
        default_rpc_url: "https://api-testnet.lux.network/v1/chain/C/rpc",
        recommended_master_copy_version: "1.5.0",
        contracts: ZOO_AND_TESTNET_CONTRACTS,
        default_safes: &[],
        default_collections: &[],
    },
    ChainSpec {
        chain_id: "200201",
        chain_name: "Zoo Testnet",
        short_name: "zoo-test",
        description: "Zoo Network Testnet C-Chain",
        chain_logo_uri: "https://safe.lux.network/brand/zoo/mark.svg",
        is_testnet: true,
        native_currency: NativeCurrency {
            name: "Zoo",
            symbol: "ZOO",
            decimals: 18,
            logo_uri: "https://safe.lux.network/brand/zoo/mark.svg",
        },
        explorer_address: "https://explore.zoo.network/address/{{address}}",
        explorer_tx_hash: "https://explore.zoo.network/tx/{{txHash}}",
        explorer_api: "https://api-explore.zoo.network/v1/indexer/zoo?module={{module}}&action={{action}}&address={{address}}&apiKey={{apiKey}}",
        default_rpc_url: "https://api.zoo-test.network/v1/chain/zoo",
        recommended_master_copy_version: "1.5.0",
        contracts: ZOO_AND_TESTNET_CONTRACTS,
        default_safes: &[],
        default_collections: &[],
    },
    ChainSpec {
        chain_id: "36962",
        chain_name: "Hanzo Testnet",
        short_name: "hanzo-test",
        description: "Hanzo Network Testnet C-Chain",
        chain_logo_uri: "https://safe.lux.network/brand/hanzo/mark.svg",
        is_testnet: true,
        native_currency: NativeCurrency {
            name: "Hanzo",
            symbol: "HANZO",
            decimals: 18,
            logo_uri: "https://safe.lux.network/brand/hanzo/mark.svg",
        },
        explorer_address: "https://explore.hanzo.network/address/{{address}}",
        explorer_tx_hash: "https://explore.hanzo.network/tx/{{txHash}}",
        explorer_api: "https://api-explore.hanzo.network/v1/indexer/hanzo?module={{module}}&action={{action}}&address={{address}}&apiKey={{apiKey}}",
        default_rpc_url: "https://rpc.hanzo-test.network/v1/chain/hanzo/rpc",
        recommended_master_copy_version: "1.5.0",
        contracts: LUX_MAINNET_CONTRACTS,
        default_safes: &[],
        default_collections: &[],
    },
];

pub fn find_chain(chain_id: &str) -> Option<&'static ChainSpec> {
    CHAINS.iter().find(|c| c.chain_id == chain_id)
}

pub fn chain_to_json(c: &ChainSpec, rpc_url: &str, tx_service_base: &str) -> Value {
    json!({
        "chainId": c.chain_id,
        "chainName": c.chain_name,
        "shortName": c.short_name,
        "description": c.description,
        "chainLogoUri": c.chain_logo_uri,
        "l2": true,
        "isTestnet": c.is_testnet,
        "zk": false,
        "nativeCurrency": {
            "name": c.native_currency.name,
            "symbol": c.native_currency.symbol,
            "decimals": c.native_currency.decimals,
            "logoUri": c.native_currency.logo_uri
        },
        "transactionService": tx_service_base,
        "blockExplorerUriTemplate": {
            "address": c.explorer_address,
            "txHash": c.explorer_tx_hash,
            "api": c.explorer_api
        },
        "beaconChainExplorerUriTemplate": {},
        "disabledWallets": [],
        "ensRegistryAddress": Value::Null,
        "balancesProvider": { "chainName": Value::Null, "enabled": false },
        "features": [
            "EIP1559",
            "SAFE_TX_GAS_OPTIONAL",
            "CONTRACT_INTERACTION",
            "SPENDING_LIMIT",
            "SAFE_APPS",
            "ERC721",
            "DEFAULT_TOKENLIST",
            "MY_ACCOUNTS"
        ],
        "gasPrice": [{
            "type": "fixed1559",
            "maxFeePerGas": "30000000000",
            "maxPriorityFeePerGas": "1000000000"
        }],
        "publicRpcUri": { "authentication": "NO_AUTHENTICATION", "value": rpc_url },
        "rpcUri": { "authentication": "NO_AUTHENTICATION", "value": rpc_url },
        "safeAppsRpcUri": { "authentication": "NO_AUTHENTICATION", "value": rpc_url },
        "theme": { "backgroundColor": "#0F1B2D", "textColor": "#FFFFFF" },
        "recommendedMasterCopyVersion": c.recommended_master_copy_version
    })
}

pub fn lookup_known_contract(chain: &ChainSpec, addr: &str) -> Option<KnownContract> {
    let c = &chain.contracts;
    if addr.eq_ignore_ascii_case(c.safe_l2) {
        return Some(KnownContract {
            address: c.safe_l2,
            name: "SafeL2",
            display_name: format!("SafeL2 {}", c.version),
            trusted_for_delegate_call: true,
        });
    }
    if let Some(a) = c.safe_proxy_factory.filter(|a| addr.eq_ignore_ascii_case(a)) {
        return Some(KnownContract {
            address: a,
            name: "SafeProxyFactory",
            display_name: format!("SafeProxyFactory {}", c.version),
            trusted_for_delegate_call: false,
        });
    }
    if let Some(a) = c
        .compatibility_fallback_handler
        .filter(|a| addr.eq_ignore_ascii_case(a))
    {
        return Some(KnownContract {
            address: a,
            name: "CompatibilityFallbackHandler",
            display_name: format!("CompatibilityFallbackHandler {}", c.version),
            trusted_for_delegate_call: false,
        });
    }
    if let Some(a) = c
        .multi_send_call_only
        .filter(|a| addr.eq_ignore_ascii_case(a))
    {
        return Some(KnownContract {
            address: a,
            name: "MultiSendCallOnly",
            display_name: format!("MultiSendCallOnly {}", c.version),
            trusted_for_delegate_call: true,
        });
    }
    if let Some(a) = c.genesis_safe.filter(|a| addr.eq_ignore_ascii_case(a)) {
        return Some(KnownContract {
            address: a,
            name: "HanzoGenesisSafe",
            display_name: "HanzoGenesis PQ Safe".into(),
            trusted_for_delegate_call: false,
        });
    }
    if let Some(a) = c.timelock.filter(|a| addr.eq_ignore_ascii_case(a)) {
        return Some(KnownContract {
            address: a,
            name: "HanzoTimelock",
            display_name: "HanzoTimelock".into(),
            trusted_for_delegate_call: false,
        });
    }
    if let Some(a) = c.governor.filter(|a| addr.eq_ignore_ascii_case(a)) {
        return Some(KnownContract {
            address: a,
            name: "HanzoGovernor",
            display_name: "HanzoGovernor".into(),
            trusted_for_delegate_call: false,
        });
    }
    if let Some(a) = c.wrapped_native.filter(|a| addr.eq_ignore_ascii_case(a)) {
        return Some(KnownContract {
            address: a,
            name: "WAI",
            display_name: "WAI".into(),
            trusted_for_delegate_call: false,
        });
    }
    if addr.eq_ignore_ascii_case(PRECOMPILE_MLDSA) {
        return Some(KnownContract {
            address: PRECOMPILE_MLDSA,
            name: "QuantumSafePrecompile",
            display_name: "QuantumSafe ML-DSA Precompile".into(),
            trusted_for_delegate_call: false,
        });
    }
    if addr.eq_ignore_ascii_case(PRECOMPILE_SLHDSA) {
        return Some(KnownContract {
            address: PRECOMPILE_SLHDSA,
            name: "SLHDSAPrecompile",
            display_name: "QuantumSafe SLH-DSA Precompile".into(),
            trusted_for_delegate_call: false,
        });
    }
    if addr.eq_ignore_ascii_case(PRECOMPILE_P3Q) {
        return Some(KnownContract {
            address: PRECOMPILE_P3Q,
            name: "PulsarP3QPrecompile",
            display_name: "Pulsar P3Q Threshold ML-DSA Precompile".into(),
            trusted_for_delegate_call: false,
        });
    }
    None
}

pub fn contract_label(chain: &ChainSpec, addr: &str) -> Option<String> {
    if addr.is_empty() || addr.eq_ignore_ascii_case(ZERO_ADDR) {
        return None;
    }
    lookup_known_contract(chain, addr).map(|k| k.display_name)
}

pub fn pq_scheme_meta(scheme: u8, mode: u8) -> Option<PqSchemeMeta> {
    match scheme {
        PQ_SCHEME_MLDSA => {
            let mode_name = match mode {
                0x44 => "ML-DSA-44",
                0x65 => "ML-DSA-65",
                0x87 => "ML-DSA-87",
                _ => return None,
            };
            Some(PqSchemeMeta {
                scheme_name: "ML_DSA",
                mode_name,
                precompile: PRECOMPILE_MLDSA,
                context: PQ_CTX_MLDSA,
            })
        }
        PQ_SCHEME_PULSAR => {
            let mode_name = match mode {
                0x44 => "PULSAR-ML-DSA-44",
                0x65 => "PULSAR-ML-DSA-65",
                0x87 => "PULSAR-ML-DSA-87",
                _ => return None,
            };
            Some(PqSchemeMeta {
                scheme_name: "PULSAR",
                mode_name,
                precompile: PRECOMPILE_P3Q,
                context: PQ_CTX_P3Q,
            })
        }
        PQ_SCHEME_SLHDSA => {
            let mode_name = match mode {
                0x00 => "SLH-DSA-SHA2-128s",
                0x01 => "SLH-DSA-SHA2-128f",
                0x02 => "SLH-DSA-SHA2-192s",
                0x03 => "SLH-DSA-SHA2-192f",
                0x04 => "SLH-DSA-SHA2-256s",
                0x05 => "SLH-DSA-SHA2-256f",
                0x10 => "SLH-DSA-SHAKE-128s",
                0x11 => "SLH-DSA-SHAKE-128f",
                0x12 => "SLH-DSA-SHAKE-192s",
                0x13 => "SLH-DSA-SHAKE-192f",
                0x14 => "SLH-DSA-SHAKE-256s",
                0x15 => "SLH-DSA-SHAKE-256f",
                _ => return None,
            };
            Some(PqSchemeMeta {
                scheme_name: "SLH_DSA",
                mode_name,
                precompile: PRECOMPILE_SLHDSA,
                context: PQ_CTX_SLHDSA,
            })
        }
        _ => None,
    }
}

pub fn pq_info_json(chain: &ChainSpec) -> Value {
    let qs = chain
        .contracts
        .quantum_safe_precompile
        .unwrap_or(PRECOMPILE_MLDSA);
    json!({
        "chainId": chain.chain_id,
        "erc1271Magic": EIP1271_MAGIC,
        "genesisSafe": chain.contracts.genesis_safe.unwrap_or(""),
        "precompiles": {
            "mldsa": PRECOMPILE_MLDSA,
            "quantumSafe": qs,
            "slhdsa": PRECOMPILE_SLHDSA,
            "p3q": PRECOMPILE_P3Q
        },
        "schemes": [
            {
                "id": PQ_SCHEME_MLDSA,
                "name": "ML_DSA",
                "precompile": PRECOMPILE_MLDSA,
                "context": PQ_CTX_MLDSA,
                "modes": ["0x44", "0x65", "0x87"]
            },
            {
                "id": PQ_SCHEME_SLHDSA,
                "name": "SLH_DSA",
                "precompile": PRECOMPILE_SLHDSA,
                "context": PQ_CTX_SLHDSA
            },
            {
                "id": PQ_SCHEME_PULSAR,
                "name": "PULSAR",
                "precompile": PRECOMPILE_P3Q,
                "context": PQ_CTX_P3Q,
                "modes": ["0x44", "0x65", "0x87"]
            }
        ]
    })
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Stateless, permissionless, DB-free `/v1/bridge/*` plugin embedded directly
//! inside `hanzod` (Wave 2 of the Lux Centralized-Backend Collapse).
//!
//! Serves network/token/route registries, read-only native B/M/Q + EVM chain
//! status probes, and stateless `eth_getTransactionReceipt` swap status
//! decoding with native Cloudflare/Edge `Cache-Control` + `CDN-Cache-Control`
//! headers. Zero databases, zero gRPC, zero polling loops, and zero centralized
//! signing keys (settlement remains decentralized MPC / B-Chain / M-Chain).

pub mod handlers;
pub mod logs;
pub mod registry;

use crate::safe_plugin::handlers::error_response;
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use registry::{BridgeNetworkSpec, NativeChainSpec, BRIDGE_NETWORKS, NATIVE_CHAINS};
use std::collections::HashMap;
use std::io;
use std::time::Duration;

const DEFAULT_NATIVE_BASE: &str = "https://api.lux.network";
const DEFAULT_RPC_TIMEOUT_SECS: u64 = 8;

/// Runtime configuration for [`BridgePlugin`].
#[derive(Clone, Debug)]
pub struct BridgePluginConfig {
    pub rpc_overrides: HashMap<String, String>,
    pub default_rpc_override: Option<String>,
    pub native_rpc_overrides: HashMap<String, String>,
    pub native_base_url: String,
    pub bridge_contract_overrides: HashMap<String, String>,
    pub vault_contract_overrides: HashMap<String, String>,
    pub rpc_timeout: Duration,
}

impl Default for BridgePluginConfig {
    fn default() -> Self {
        Self {
            rpc_overrides: HashMap::new(),
            default_rpc_override: None,
            native_rpc_overrides: HashMap::new(),
            native_base_url: DEFAULT_NATIVE_BASE.to_string(),
            bridge_contract_overrides: HashMap::new(),
            vault_contract_overrides: HashMap::new(),
            rpc_timeout: Duration::from_secs(DEFAULT_RPC_TIMEOUT_SECS),
        }
    }
}

impl BridgePluginConfig {
    /// Load configuration from environment variables:
    /// - `HANZO_BRIDGE_RPC_<CHAIN_ID>`, `HANZO_BRIDGE_RPC_DEFAULT`
    /// - `HANZO_BRIDGE_NATIVE_RPC_<Q|B|M>`, `HANZO_BRIDGE_NATIVE_BASE`
    /// - `HANZO_BRIDGE_CONTRACT_<CHAIN_ID>`, `HANZO_BRIDGE_VAULT_<CHAIN_ID>`
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(val) = std::env::var("HANZO_BRIDGE_RPC_DEFAULT") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.default_rpc_override = Some(trimmed.to_string());
            }
        }
        if let Ok(val) = std::env::var("HANZO_BRIDGE_NATIVE_BASE") {
            let trimmed = val.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                cfg.native_base_url = trimmed.to_string();
            }
        }
        for net in BRIDGE_NETWORKS {
            let rpc_key = format!("HANZO_BRIDGE_RPC_{}", net.chain_id);
            if let Ok(val) = std::env::var(&rpc_key) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    cfg.rpc_overrides
                        .insert(net.chain_id.to_string(), trimmed.to_string());
                }
            }
            let bridge_key = format!("HANZO_BRIDGE_CONTRACT_{}", net.chain_id);
            if let Ok(val) = std::env::var(&bridge_key) {
                if let Some(norm) = crate::safe_plugin::abi::normalize_address(val.trim()) {
                    cfg.bridge_contract_overrides
                        .insert(net.chain_id.to_string(), norm);
                }
            }
            let vault_key = format!("HANZO_BRIDGE_VAULT_{}", net.chain_id);
            if let Ok(val) = std::env::var(&vault_key) {
                if let Some(norm) = crate::safe_plugin::abi::normalize_address(val.trim()) {
                    cfg.vault_contract_overrides
                        .insert(net.chain_id.to_string(), norm);
                }
            }
        }
        for native in NATIVE_CHAINS {
            let key = format!("HANZO_BRIDGE_NATIVE_RPC_{}", native.id);
            if let Ok(val) = std::env::var(&key) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    cfg.native_rpc_overrides
                        .insert(native.id.to_string(), trimmed.to_string());
                }
            }
        }
        cfg
    }

    pub fn rpc_url_for(&self, net: &BridgeNetworkSpec) -> String {
        if let Some(u) = self.rpc_overrides.get(net.chain_id) {
            return u.clone();
        }
        if let Some(ref u) = self.default_rpc_override {
            return u.clone();
        }
        net.default_rpc_url.to_string()
    }

    pub fn native_rpc_url_for(&self, chain: &NativeChainSpec) -> String {
        if let Some(u) = self.native_rpc_overrides.get(chain.id) {
            return u.clone();
        }
        format!(
            "{}{}",
            self.native_base_url.trim_end_matches('/'),
            chain.rpc_path
        )
    }

    pub fn bridge_contract_for(&self, net: &BridgeNetworkSpec) -> Option<String> {
        self.bridge_contract_overrides
            .get(net.chain_id)
            .cloned()
            .or_else(|| net.bridge_contract.map(str::to_string))
    }

    pub fn vault_contract_for(&self, net: &BridgeNetworkSpec) -> Option<String> {
        self.vault_contract_overrides
            .get(net.chain_id)
            .cloned()
            .or_else(|| net.vault_contract.map(str::to_string))
    }
}

/// Extract a single query parameter value from a request target (`path?k=v&...`).
pub(crate) fn query_param<'a>(target: &'a str, key: &str) -> Option<&'a str> {
    let (_, query) = target.split_once('?')?;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key && !v.is_empty() {
            return Some(v);
        }
    }
    None
}

/// Resident, stateless `/v1/bridge` subsystem mounted inside `hanzod`.
pub struct BridgePlugin {
    config: BridgePluginConfig,
}

impl BridgePlugin {
    pub fn new(config: BridgePluginConfig) -> Self {
        Self { config }
    }

    pub fn from_env() -> Self {
        Self::new(BridgePluginConfig::from_env())
    }

    async fn dispatch(&self, req: &Request) -> Response {
        let path = req.path().trim_end_matches('/');
        let Some(rest) = path.strip_prefix("/v1/bridge") else {
            return error_response(404, "not found");
        };
        let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        let method = req.method.as_str();

        match (method, segs.as_slice()) {
            ("GET", ["health"]) => handlers::handle_health(),
            ("GET", ["networks"]) => handlers::handle_networks(&self.config, req),
            ("GET", ["tokens"]) => handlers::handle_tokens(req),
            ("GET", ["routes"]) => handlers::handle_routes(req),
            ("GET", ["native-status"]) => handlers::handle_native_status(&self.config).await,
            ("GET", ["swaps", tx_hash]) => {
                handlers::handle_swap(&self.config, tx_hash, req).await
            }
            (
                _,
                ["health"]
                | ["networks"]
                | ["tokens"]
                | ["routes"]
                | ["native-status"]
                | ["swaps", _],
            ) => error_response(405, "method not allowed"),
            _ => error_response(404, "not found"),
        }
    }
}

impl Subsystem for BridgePlugin {
    fn name(&self) -> &'static str {
        "bridge"
    }

    fn prefix(&self) -> &'static str {
        "/v1/bridge"
    }

    fn resident(&self) -> bool {
        true
    }

    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn frame<'a>(&'a self, _who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { Ok(Reply::Whole(self.dispatch(&req).await)) })
    }

    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

#[cfg(test)]
mod tests;

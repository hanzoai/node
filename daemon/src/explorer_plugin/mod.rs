// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Stateless, permissionless, DB-free `/v1/explorer/*` plugin embedded directly
//! inside `hanzod` (Wave 3 of the Lux Centralized-Backend Collapse).
//!
//! Serves on-demand EVM + native (`Q/B/M/F/Z/A`) JSON-RPC read projections for
//! chains, stats (with 2s single-flight coalescing), blocks, transactions, and
//! addresses (with a bounded positive `is_contract` cache so confirmed contracts
//! never flake `false` under burst RPC load). Zero databases, zero gRPC, zero
//! background polling loops.

pub mod cache;
pub mod chains;
pub mod handlers;
pub mod handlers_tx;

use crate::safe_plugin::handlers::error_response;
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use cache::{PositiveContractCache, StatsCoalescer};
use chains::{ChainKind, ExplorerChainSpec, EXPLORER_CHAINS};
use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_NATIVE_BASE: &str = "https://api.lux.network";
const DEFAULT_RPC_TIMEOUT_SECS: u64 = 8;
const DEFAULT_STATS_TTL_SECS: u64 = 2;
const DEFAULT_CONTRACT_CACHE_MAX: usize = 4096;
const DEFAULT_CONTRACT_POS_TTL_SECS: u64 = 300;

/// Runtime configuration for [`ExplorerPlugin`].
#[derive(Clone, Debug)]
pub struct ExplorerPluginConfig {
    pub rpc_overrides: HashMap<String, String>,
    pub default_evm_rpc_override: Option<String>,
    pub native_base_url: String,
    pub rpc_timeout: Duration,
    pub stats_ttl: Duration,
    pub contract_cache_max: usize,
    pub contract_pos_ttl: Duration,
}

impl Default for ExplorerPluginConfig {
    fn default() -> Self {
        Self {
            rpc_overrides: HashMap::new(),
            default_evm_rpc_override: None,
            native_base_url: DEFAULT_NATIVE_BASE.to_string(),
            rpc_timeout: Duration::from_secs(DEFAULT_RPC_TIMEOUT_SECS),
            stats_ttl: Duration::from_secs(DEFAULT_STATS_TTL_SECS),
            contract_cache_max: DEFAULT_CONTRACT_CACHE_MAX,
            contract_pos_ttl: Duration::from_secs(DEFAULT_CONTRACT_POS_TTL_SECS),
        }
    }
}

impl ExplorerPluginConfig {
    /// Load configuration from environment variables:
    /// - `HANZO_EXPLORER_RPC_<CHAIN_ID>`, `HANZO_EXPLORER_RPC_<SLUG_UPPER>`
    /// - `HANZO_EXPLORER_RPC_DEFAULT`, `HANZO_EXPLORER_NATIVE_BASE`
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(val) = std::env::var("HANZO_EXPLORER_RPC_DEFAULT") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.default_evm_rpc_override = Some(trimmed.to_string());
            }
        }
        if let Ok(val) = std::env::var("HANZO_EXPLORER_NATIVE_BASE") {
            let trimmed = val.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                cfg.native_base_url = trimmed.to_string();
            }
        }
        for c in EXPLORER_CHAINS {
            let by_id = format!("HANZO_EXPLORER_RPC_{}", c.chain_id.to_ascii_uppercase());
            let by_slug = format!(
                "HANZO_EXPLORER_RPC_{}",
                c.slug.replace('-', "_").to_ascii_uppercase()
            );
            if let Ok(val) = std::env::var(&by_id).or_else(|_| std::env::var(&by_slug)) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    cfg.rpc_overrides
                        .insert(c.chain_id.to_string(), trimmed.to_string());
                }
            }
        }
        cfg
    }

    pub fn rpc_url_for(&self, chain: &ExplorerChainSpec) -> String {
        if let Some(u) = self
            .rpc_overrides
            .get(chain.chain_id)
            .or_else(|| self.rpc_overrides.get(chain.slug))
        {
            return u.clone();
        }
        match chain.kind {
            ChainKind::Evm => self
                .default_evm_rpc_override
                .clone()
                .unwrap_or_else(|| chain.default_rpc_url.to_string()),
            ChainKind::Native => {
                if let Some(path) = chain.native_rpc_path {
                    format!("{}{}", self.native_base_url.trim_end_matches('/'), path)
                } else {
                    chain.default_rpc_url.to_string()
                }
            }
        }
    }
}

/// Shared bounded in-memory read-projection state (zero DB, zero polling loops).
pub struct ExplorerState {
    pub stats: StatsCoalescer,
    pub contracts: PositiveContractCache,
}

impl ExplorerState {
    pub fn new(cfg: &ExplorerPluginConfig) -> Self {
        Self {
            stats: StatsCoalescer::new(cfg.stats_ttl),
            contracts: PositiveContractCache::new(cfg.contract_cache_max, cfg.contract_pos_ttl),
        }
    }
}

/// Resident, stateless `/v1/explorer` subsystem mounted inside `hanzod`.
pub struct ExplorerPlugin {
    config: ExplorerPluginConfig,
    state: Arc<ExplorerState>,
}

impl ExplorerPlugin {
    pub fn new(config: ExplorerPluginConfig) -> Self {
        let state = Arc::new(ExplorerState::new(&config));
        Self { config, state }
    }

    pub fn from_env() -> Self {
        Self::new(ExplorerPluginConfig::from_env())
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> &Arc<ExplorerState> {
        &self.state
    }

    async fn dispatch(&self, req: &Request) -> Response {
        let path = req.path().trim_end_matches('/');
        let Some(rest) = path.strip_prefix("/v1/explorer") else {
            return error_response(404, "not found");
        };
        let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        let method = req.method.as_str();

        match (method, segs.as_slice()) {
            ("GET", ["health"]) => handlers::handle_health(),
            ("GET", ["chains"]) => handlers::handle_chains(&self.config),
            ("GET", ["chains", chain_id, "stats"]) => {
                handlers::handle_stats(&self.config, &self.state, chain_id).await
            }
            ("GET", ["chains", chain_id, "blocks", block_ref]) => {
                handlers::handle_block(&self.config, chain_id, block_ref).await
            }
            ("GET", ["chains", chain_id, "txs", tx_hash]) => {
                handlers_tx::handle_tx(&self.config, chain_id, tx_hash).await
            }
            ("GET", ["chains", chain_id, "addresses", address]) => {
                handlers_tx::handle_address(&self.config, &self.state, chain_id, address).await
            }
            (
                _,
                ["health"]
                | ["chains"]
                | ["chains", _, "stats"]
                | ["chains", _, "blocks", _]
                | ["chains", _, "txs", _]
                | ["chains", _, "addresses", _],
            ) => error_response(405, "method not allowed"),
            _ => error_response(404, "not found"),
        }
    }
}

impl Subsystem for ExplorerPlugin {
    fn name(&self) -> &'static str {
        "explorer"
    }

    fn prefix(&self) -> &'static str {
        "/v1/explorer"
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
#[cfg(test)]
mod tests_http;

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Stateless, permissionless, DB-free `/v1/safe/*` Safe Client Gateway plugin
//! embedded directly inside `hanzod`.
//!
//! Subsumes the Lux-family Safe Client Gateway read surface directly onto
//! `hanzod` with native Cloudflare/Edge `Cache-Control` + `CDN-Cache-Control`
//! headers, zero databases, zero background polling loops, and zero gRPC.

pub mod abi;
pub mod chains;
pub mod handlers;
pub mod handlers_tx;
pub mod rpc;

use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use chains::ChainSpec;
use std::collections::HashMap;
use std::io;

pub const CACHE_CONTROL_IMMUTABLE: &str =
    "public, max-age=300, s-maxage=86400, stale-while-revalidate=604800";
pub const CDN_CACHE_CONTROL_IMMUTABLE: &str =
    "public, max-age=86400, stale-while-revalidate=604800";

pub const CACHE_CONTROL_SHORT_STATE: &str =
    "public, max-age=2, s-maxage=5, stale-while-revalidate=30";
pub const CDN_CACHE_CONTROL_SHORT_STATE: &str =
    "public, max-age=5, stale-while-revalidate=30";

pub const CACHE_CONTROL_FRESH: &str = "no-store";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheTier {
    /// Immutable metadata (`master-copies`, `contracts/:addr`, `pq`).
    Immutable,
    /// Short-TTL chain state (`chains`, `indexing`, `safes/:addr`, `balances`,
    /// `transactions/*`, `collectibles`, `messages`, `owners/*`).
    ShortState,
    /// Dynamic / fresh endpoints (`nonces`, `POST data-decoder`, `health`, errors).
    Fresh,
}

impl CacheTier {
    pub fn apply(self, headers: &mut Vec<(String, String)>) {
        match self {
            CacheTier::Immutable => {
                headers.push(("Cache-Control".into(), CACHE_CONTROL_IMMUTABLE.into()));
                headers.push((
                    "CDN-Cache-Control".into(),
                    CDN_CACHE_CONTROL_IMMUTABLE.into(),
                ));
            }
            CacheTier::ShortState => {
                headers.push(("Cache-Control".into(), CACHE_CONTROL_SHORT_STATE.into()));
                headers.push((
                    "CDN-Cache-Control".into(),
                    CDN_CACHE_CONTROL_SHORT_STATE.into(),
                ));
            }
            CacheTier::Fresh => {
                headers.push(("Cache-Control".into(), CACHE_CONTROL_FRESH.into()));
            }
        }
    }
}

/// Configuration for [`SafePlugin`].
#[derive(Clone, Debug)]
pub struct SafePluginConfig {
    pub rpc_overrides: HashMap<String, String>,
    pub default_rpc_override: Option<String>,
    pub tokens_by_chain: HashMap<String, Vec<String>>,
    pub safes_by_chain: HashMap<String, Vec<String>>,
    pub collections_by_chain: HashMap<String, Vec<String>>,
    pub transaction_service_base: String,
}

impl Default for SafePluginConfig {
    fn default() -> Self {
        Self {
            rpc_overrides: HashMap::new(),
            default_rpc_override: None,
            tokens_by_chain: HashMap::new(),
            safes_by_chain: HashMap::new(),
            collections_by_chain: HashMap::new(),
            transaction_service_base: "https://safe-cgw.lux.network".to_string(),
        }
    }
}

impl SafePluginConfig {
    /// Load configuration from environment variables (`HANZO_SAFE_RPC_<CHAIN_ID>`,
    /// `HANZO_SAFE_RPC_DEFAULT`, `HANZO_SAFE_TOKENS_<CHAIN_ID>`, `HANZO_SAFE_PUBLIC_URL`).
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(base) = std::env::var("HANZO_SAFE_PUBLIC_URL") {
            let trimmed = base.trim();
            if !trimmed.is_empty() {
                cfg.transaction_service_base = trimmed.to_string();
            }
        }
        if let Ok(def) = std::env::var("HANZO_SAFE_RPC_DEFAULT") {
            let trimmed = def.trim();
            if !trimmed.is_empty() {
                cfg.default_rpc_override = Some(trimmed.to_string());
            }
        }
        for chain in chains::CHAINS {
            let rpc_key = format!("HANZO_SAFE_RPC_{}", chain.chain_id);
            if let Ok(val) = std::env::var(&rpc_key) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    cfg.rpc_overrides
                        .insert(chain.chain_id.to_string(), trimmed.to_string());
                }
            }
            let tok_key = format!("HANZO_SAFE_TOKENS_{}", chain.chain_id);
            if let Ok(val) = std::env::var(&tok_key) {
                let addrs: Vec<String> = val
                    .split(',')
                    .filter_map(|s| abi::normalize_address(s.trim()))
                    .collect();
                if !addrs.is_empty() {
                    cfg.tokens_by_chain
                        .insert(chain.chain_id.to_string(), addrs);
                }
            }
        }
        cfg
    }

    pub fn rpc_url_for(&self, chain: &ChainSpec) -> String {
        if let Some(u) = self.rpc_overrides.get(chain.chain_id) {
            return u.clone();
        }
        if let Some(ref u) = self.default_rpc_override {
            return u.clone();
        }
        chain.default_rpc_url.to_string()
    }

    pub fn tokens_for(&self, chain: &ChainSpec) -> Vec<String> {
        let mut out = self
            .tokens_by_chain
            .get(chain.chain_id)
            .cloned()
            .unwrap_or_default();
        if let Some(wn) = chain.contracts.wrapped_native {
            if let Some(norm) = abi::normalize_address(wn) {
                if !out.iter().any(|a| a.eq_ignore_ascii_case(&norm)) {
                    out.push(norm);
                }
            }
        }
        out
    }

    pub fn safes_for(&self, chain: &ChainSpec) -> Vec<String> {
        if let Some(list) = self.safes_by_chain.get(chain.chain_id) {
            return list.clone();
        }
        chain.default_safes.iter().map(|s| (*s).to_string()).collect()
    }

    pub fn collections_for(&self, chain: &ChainSpec) -> Vec<String> {
        if let Some(list) = self.collections_by_chain.get(chain.chain_id) {
            return list.clone();
        }
        chain
            .default_collections
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    }
}

/// Resident, stateless `/v1/safe` subsystem mounted inside `hanzod`.
pub struct SafePlugin {
    config: SafePluginConfig,
}

impl SafePlugin {
    pub fn new(config: SafePluginConfig) -> Self {
        Self { config }
    }

    pub fn from_env() -> Self {
        Self::new(SafePluginConfig::from_env())
    }

    async fn dispatch(&self, req: &Request) -> Response {
        let path = req.path().trim_end_matches('/');
        let Some(rest) = path.strip_prefix("/v1/safe") else {
            return handlers::error_response(404, "not found");
        };
        let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        let method = req.method.as_str();

        match (method, segs.as_slice()) {
            ("GET", ["health"]) => handlers::handle_health(),
            ("GET", ["chains"]) => handlers::handle_chains(&self.config),
            ("GET", ["chains", chain_id]) => handlers::handle_chain(&self.config, chain_id),
            ("GET", ["chains", chain_id, "master-copies"]) => {
                handlers::handle_master_copies(chain_id)
            }
            ("GET", ["chains", chain_id, "contracts", address]) => {
                handlers::handle_contract(&self.config, chain_id, address).await
            }
            ("GET", ["chains", chain_id, "indexing"]) => {
                handlers::handle_indexing(&self.config, chain_id).await
            }
            ("GET", ["chains", chain_id, "pq"]) => handlers::handle_pq(chain_id),
            ("GET", ["chains", chain_id, "safes", address]) => {
                handlers::handle_safe(&self.config, chain_id, address).await
            }
            ("GET", ["chains", chain_id, "safes", address, "nonces"]) => {
                handlers::handle_nonces(&self.config, chain_id, address).await
            }
            ("GET", ["chains", chain_id, "safes", address, "balances", currency]) => {
                handlers::handle_balances(&self.config, chain_id, address, currency).await
            }
            ("GET", ["chains", chain_id, "safes", address, "multisig-transactions"])
            | ("GET", ["chains", chain_id, "safes", address, "transactions", "history"])
            | ("GET", ["chains", chain_id, "safes", address, "transactions", "queued"])
            | ("GET", ["chains", chain_id, "safes", address, "messages"]) => {
                handlers_tx::handle_empty_safe_page(chain_id, address)
            }
            ("GET", ["chains", chain_id, "safes", address, "transactions", "summary"]) => {
                handlers_tx::handle_tx_summary(&self.config, chain_id, address).await
            }
            ("GET", ["chains", chain_id, "safes", address, "collectibles"]) => {
                handlers_tx::handle_collectibles(&self.config, chain_id, address).await
            }
            ("GET", ["chains", chain_id, "transactions", id]) => {
                handlers_tx::handle_transaction(&self.config, chain_id, id).await
            }
            ("GET", ["chains", chain_id, "owners", address, "safes"]) => {
                handlers_tx::handle_owner_safes(&self.config, chain_id, address).await
            }
            ("POST", ["chains", chain_id, "data-decoder"]) => {
                handlers_tx::handle_data_decoder(chain_id, req)
            }
            (_, ["chains", _, "data-decoder"]) => {
                handlers::error_response(405, "POST /v1/safe/chains/:chain_id/data-decoder")
            }
            (
                _,
                ["health"]
                | ["chains"]
                | ["chains", _]
                | ["chains", _, "master-copies"]
                | ["chains", _, "contracts", _]
                | ["chains", _, "indexing"]
                | ["chains", _, "pq"]
                | ["chains", _, "safes", _]
                | ["chains", _, "safes", _, "nonces"]
                | ["chains", _, "safes", _, "balances", _]
                | ["chains", _, "safes", _, "multisig-transactions"]
                | ["chains", _, "safes", _, "transactions", "history" | "queued" | "summary"]
                | ["chains", _, "safes", _, "collectibles"]
                | ["chains", _, "safes", _, "messages"]
                | ["chains", _, "transactions", _]
                | ["chains", _, "owners", _, "safes"],
            ) => handlers::error_response(405, "method not allowed"),
            _ => handlers::error_response(404, "not found"),
        }
    }
}

impl Subsystem for SafePlugin {
    fn name(&self) -> &'static str {
        "safe"
    }

    fn prefix(&self) -> &'static str {
        "/v1/safe"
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

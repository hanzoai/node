// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A validator inside a running node: its chain and its peers over the node's
//! JSON-RPC.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alloy_primitives::{Address, B256, U256};
use lux_node::{Identity, Keys};
use serde_json::{json, Value};

use crate::evidence::Policy;
use crate::settle::Peer;
use crate::state::Chain;
use crate::Validator;

fn call(url: &str, method: &str, params: Value) -> Result<Value, String> {
    let request = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let answer: Value = ureq::post(url)
        .timeout(Duration::from_secs(30))
        .send_string(&request.to_string())
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))?;
    match answer.get("error") {
        Some(e) if !e.is_null() => Err(e["message"].as_str().unwrap_or("refused").to_string()),
        _ => Ok(answer["result"].clone()),
    }
}

/// The node's own chain, at `http://127.0.0.1:<port>/v1/chain/<alias>/rpc`.
pub struct Local(pub String);

impl Local {
    fn word_of(v: Value) -> Result<String, String> {
        v.as_str()
            .map(|s| s.trim_start_matches("0x").to_string())
            .ok_or_else(|| "not a hex answer".into())
    }
}

impl Chain for Local {
    fn word(&self, who: Address, key: B256) -> Result<B256, String> {
        let v = call(&self.0, "eth_getStorageAt", json!([who, key, "latest"]))?;
        Self::word_of(v)?.parse().map_err(|_| "not a word".into())
    }

    fn nonce(&self, who: Address) -> Result<u64, String> {
        let v = call(&self.0, "eth_getTransactionCount", json!([who, "pending"]))?;
        u64::from_str_radix(&Self::word_of(v)?, 16).map_err(|e| e.to_string())
    }

    fn send(&self, raw: &[u8]) -> Result<(), String> {
        let raw = format!("0x{}", hex::encode(raw));
        call(&self.0, "eth_sendRawTransaction", json!([raw])).map(drop)
    }

    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

struct Remote(String);

impl Peer for Remote {
    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        call(&self.0, method, json!([params]))
    }
}

/// The native supply `<brand>/<network>` starts with.
pub fn genesis_supply(brand: &str, network: &str) -> Result<U256, String> {
    let entry = lux_node::NetworkRegistry::resolve(brand, network)?;
    let genesis = lux_node::genesis::parse(entry.network.genesis)?;
    Ok(genesis.alloc.iter().map(|(_, a)| a.balance).sum())
}

/// Resolve peer chain RPC URLs for `poai_*` calls. Honors optional
/// `HANZO_POAI_RPC_PEERS` (comma-separated `host:port` or full `http://` URLs,
/// e.g. ZT loopback `chain-rpc-<node>` proxies), falling back to the LAN mesh
/// peers' IPs on `rpc_port`.
pub fn peer_rpc_urls(peers: &[SocketAddr], rpc_port: u16, route: &str) -> Vec<String> {
    if let Ok(raw) = std::env::var("HANZO_POAI_RPC_PEERS") {
        let custom: Vec<String> = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|entry| {
                if entry.starts_with("http://") || entry.starts_with("https://") {
                    if entry.contains("/v1/chain/") {
                        entry.to_string()
                    } else {
                        format!("{}{route}", entry.trim_end_matches('/'))
                    }
                } else {
                    format!("http://{entry}{route}")
                }
            })
            .collect();
        if !custom.is_empty() {
            return custom;
        }
    }
    peers
        .iter()
        .map(|p| {
            let at = SocketAddr::new(p.ip(), rpc_port);
            format!("http://{at}{route}")
        })
        .collect()
}

/// Open this node's validator on `<brand>/<network>`, serve its `poai_*`
/// methods on that chain's RPC and settle until `running` clears. `Ok(None)`
/// when `<data>/<brand>/<network>` holds no `poai.json`: without a pinned policy
/// nothing is signed.
pub fn start(
    data: &Path,
    brand: &str,
    network: &str,
    chain_id: u32,
    rpc_port: u16,
    peers: &[SocketAddr],
    running: Arc<AtomicBool>,
) -> Result<Option<Arc<Validator>>, String> {
    let home = data.join(brand).join(network);
    let file = home.join("poai.json");
    if !file.exists() {
        return Ok(None);
    }
    let policy: Policy = serde_json::from_slice(&std::fs::read(&file).map_err(|e| e.to_string())?)
        .map_err(|e| format!("{}: {e}", file.display()))?;
    // Keys are the node's own; settlement never makes one.
    for key in ["identity.key", "pq_consensus.key"] {
        if !data.join(key).exists() {
            return Err(format!("{key} is not in {}", data.display()));
        }
    }
    let consensus = Keys::open(data)?.pq_consensus;
    let identity = Identity::open(data.join("identity.key")).map_err(|e| e.to_string())?;
    let alias = match network {
        "mainnet" => brand.to_string(),
        other => format!("{brand}-{other}"),
    };
    let route = format!("/v1/chain/{alias}/rpc");
    let validator = Arc::new(Validator::open(
        home.join("poai"),
        Arc::new(identity),
        consensus,
        &policy,
        chain_id,
        genesis_supply(brand, network)?,
        Arc::new(Local(format!("http://127.0.0.1:{rpc_port}{route}"))),
    )?);

    let served = validator.clone();
    lux_node::rpc::register_method_provider(
        &alias,
        "poai_",
        Arc::new(move |method, params| served.handle(method, params)),
    );

    let urls = peer_rpc_urls(peers, rpc_port, &route);
    let remotes: Vec<Remote> = urls.iter().cloned().map(Remote).collect();
    if let Err(e) = crate::issuer::start(
        data,
        brand,
        network,
        chain_id,
        urls,
        running.clone(),
    ) {
        eprintln!("poai-issuer {alias}: not started: {e}");
    }
    let settling = validator.clone();
    std::thread::Builder::new()
        .name("poai".into())
        .stack_size(8 << 20)
        .spawn(move || {
            let mut last = String::new();
            while running.load(Ordering::SeqCst) {
                // This node is among its own peers; it signs once either way,
                // since a cert set is keyed by attester index.
                let peers: Vec<&dyn Peer> = remotes.iter().map(|r| r as &dyn Peer).collect();
                let now = match settling.settle(&peers) {
                    Ok((0, held)) => held.join("; "),
                    Ok((sent, held)) => format!("sent {sent} mint(s); {}", held.join("; ")),
                    Err(e) => e,
                };
                if now != last && !now.is_empty() {
                    eprintln!("poai {alias}: {now}");
                }
                last = now;
                for _ in 0..60 {
                    if !running.load(Ordering::SeqCst) {
                        return;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(Some(validator))
}

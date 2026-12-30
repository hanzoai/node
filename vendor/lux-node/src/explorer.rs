// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#![deny(warnings)]

//! Pure-Rust, zero-JS native blockchain explorer embedded directly inside
//! `lux-node` / `hanzo-chain` / `hanzod`.
//!
//! Renders `<1ms` SSR HTML + inline monochrome `@hanzo/gui` CSS (dark/light
//! via `prefers-color-scheme`, zero `.js`, zero `<script>`, zero client JS
//! required) alongside clean JSON endpoints (`/v1/explore/chains`,
//! `/v1/explore/chain/{id}/blocks`, `/v1/explore/chain/{id}/block/{ref}`).
//!
//! Strict white-label brand isolation by `Host` / `X-Forwarded-Host` header:
//! - `*.lux.network` -> Lux (`C`, `C-TESTNET`, `C-DEVNET`, `Q`, `A`, `B`,
//!   `M`/`T`, `F`, `Z`, plus `P`/`X`/`D`/`G`/`K`/`O` when registered)
//! - `*.hanzo.ai` / `*.hanzo.network` -> Hanzo (`36963`, `36962`, `36964`)
//! - `*.zoo.network` / `*.zoo.ngo` -> Zoo (`200200`, `200201`, `200202`)
//! Brands never cross-show on each other's hostnames.

use std::fmt::Write as _;
use std::sync::Arc;

use serde_json::{json, Value};

use crate::rpc::{sanitize_public_value, ChainMeta, Rpc, RpcResponse};
use crate::vm::Vm;

/// Strict zero-JS Content-Security-Policy attached to every SSR HTML page.
pub const HTML_CSP: &str =
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Default number of blocks/vertices displayed per page on `/chain/{id}` and
/// `/v1/explore/chain/{id}/blocks`.
const DEFAULT_PAGE_LIMIT: usize = 20;

/// Maximum blocks/vertices returned in a single page.
const MAX_PAGE_LIMIT: usize = 100;

/// White-label explorer brand resolved from `Host` / `X-Forwarded-Host`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExplorerBrand {
    Lux,
    Hanzo,
    Zoo,
}

impl ExplorerBrand {
    /// Resolve brand strictly from a `Host` or `X-Forwarded-Host` header value.
    ///
    /// Returns `None` for loopback, raw IPs, unknown, or spoofed hostnames so
    /// untrusted suffixes (e.g. `lux.network.evil.com` or `evil-lux.network`)
    /// never match a brand.
    pub fn from_host(host: Option<&str>) -> Option<Self> {
        let h = host.and_then(normalize_host)?;
        if host_matches_domain(&h, "lux.network") || host_matches_domain(&h, "lux-test.network") {
            Some(Self::Lux)
        } else if host_matches_domain(&h, "hanzo.ai")
            || host_matches_domain(&h, "hanzo.network")
            || host_matches_domain(&h, "hanzo-test.network")
        {
            Some(Self::Hanzo)
        } else if host_matches_domain(&h, "zoo.network")
            || host_matches_domain(&h, "zoo.ngo")
            || host_matches_domain(&h, "zoo-test.network")
        {
            Some(Self::Zoo)
        } else {
            None
        }
    }

    pub const fn id(self) -> &'static str {
        match self {
            Self::Lux => "lux",
            Self::Hanzo => "hanzo",
            Self::Zoo => "zoo",
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::Lux => "Lux Explorer",
            Self::Hanzo => "Hanzo Explorer",
            Self::Zoo => "Zoo Explorer",
        }
    }

    pub const fn wordmark(self) -> &'static str {
        match self {
            Self::Lux => "LUX",
            Self::Hanzo => "HANZO",
            Self::Zoo => "ZOO",
        }
    }

    pub const fn subtitle(self) -> &'static str {
        match self {
            Self::Lux => "Multi-Chain Post-Quantum Explorer",
            Self::Hanzo => "Sovereign AI Layer-1 Explorer",
            Self::Zoo => "Open DeAI & DeSci Explorer",
        }
    }

    pub const fn footer_org(self) -> &'static str {
        match self {
            Self::Lux => "Lux Network",
            Self::Hanzo => "Hanzo AI, Inc.",
            Self::Zoo => "Zoo Labs Foundation",
        }
    }

    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Lux => "LUX",
            Self::Hanzo => "AI",
            Self::Zoo => "ZOO",
        }
    }

    pub const fn evm_vm_label(self) -> &'static str {
        match self {
            Self::Lux => "lux-evm",
            Self::Hanzo => "hanzo-evm",
            Self::Zoo => "zoo-evm",
        }
    }
}

/// Normalize a `Host` or `X-Forwarded-Host` header (first entry, lowercase, no
/// port, no trailing dot). Returns `None` on malformed or control characters.
pub fn normalize_host(raw: &str) -> Option<String> {
    let first = raw.split(',').next()?.trim();
    if first.is_empty()
        || first.contains(['/', '?', '#', '@', '\\'])
        || first.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }
    let without_port = if first.starts_with('[') {
        let close = first.find(']')?;
        let tail = &first[close + 1..];
        if !tail.is_empty()
            && !tail
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return None;
        }
        &first[..=close]
    } else {
        match first.rsplit_once(':') {
            Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
            Some(_) => return None,
            None => first,
        }
    };
    let clean = without_port.trim_end_matches('.').to_ascii_lowercase();
    (!clean.is_empty()).then_some(clean)
}

fn host_matches_domain(normalized_host: &str, domain: &str) -> bool {
    if normalized_host == domain {
        return true;
    }
    normalized_host
        .strip_suffix(domain)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

/// Returns `true` when the normalized `Host` starts with `explore.` or
/// `explorer.`, indicating `/` should serve SSR HTML instead of the JSON RPC
/// directory.
pub fn is_explorer_host(host: Option<&str>) -> bool {
    let Some(h) = host.and_then(normalize_host) else {
        return false;
    };
    h.starts_with("explore.") || h.starts_with("explorer.")
}

/// Determine which brand owns a registered chain.
pub fn chain_brand(meta: &ChainMeta) -> ExplorerBrand {
    if let Some(ref b) = meta.brand {
        match b.trim().to_ascii_lowercase().as_str() {
            "hanzo" => return ExplorerBrand::Hanzo,
            "zoo" => return ExplorerBrand::Zoo,
            "lux" => return ExplorerBrand::Lux,
            _ => {}
        }
    }
    if let Some(cid) = meta.chain_id {
        match cid {
            36962 | 36963 | 36964 => return ExplorerBrand::Hanzo,
            200200 | 200201 | 200202 => return ExplorerBrand::Zoo,
            96367 | 96368 | 96369 => return ExplorerBrand::Lux,
            _ => {}
        }
    }
    let id_low = meta.id.to_ascii_lowercase();
    let name_low = meta.name.to_ascii_lowercase();
    if id_low.starts_with("hanzo") || name_low.starts_with("hanzo") {
        return ExplorerBrand::Hanzo;
    }
    if id_low.starts_with("zoo") || name_low.starts_with("zoo") {
        return ExplorerBrand::Zoo;
    }
    ExplorerBrand::Lux
}

/// Resolved explorer scope for a request:
/// - `filter = Some(b)` when `Host` names a brand domain (strict isolation).
/// - `filter = None` on unbranded loopback / local hosts (all hosted chains).
#[derive(Clone, Copy, Debug)]
struct BrandScope {
    chrome: ExplorerBrand,
    filter: Option<ExplorerBrand>,
}

fn resolve_scope(rpc: &Rpc, host: Option<&str>) -> BrandScope {
    if let Some(brand) = ExplorerBrand::from_host(host) {
        return BrandScope { chrome: brand, filter: Some(brand) };
    }
    let chrome = match rpc.network_id() {
        36962 | 36963 | 36964 => ExplorerBrand::Hanzo,
        200200 | 200201 | 200202 => ExplorerBrand::Zoo,
        96367 | 96368 | 96369 => ExplorerBrand::Lux,
        _ => {
            let chains = rpc.canonical_chains();
            if !chains.is_empty() && chains.iter().all(|(_, m, _)| chain_brand(m) == ExplorerBrand::Hanzo)
            {
                ExplorerBrand::Hanzo
            } else if !chains.is_empty()
                && chains.iter().all(|(_, m, _)| chain_brand(m) == ExplorerBrand::Zoo)
            {
                ExplorerBrand::Zoo
            } else if chains.iter().any(|(_, m, _)| chain_brand(m) == ExplorerBrand::Lux) {
                ExplorerBrand::Lux
            } else {
                ExplorerBrand::Hanzo
            }
        }
    };
    BrandScope { chrome, filter: None }
}

/// All supported chain VM kinds across Lux, Hanzo, and Zoo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExplorerChainKind {
    Evm,
    Quasar,
    Ai,
    Bridge,
    Mpc,
    Fhe,
    Zk,
    Platform,
    Exchange,
    Dex,
    Graph,
    Kms,
    Oracle,
}

impl ExplorerChainKind {
    pub fn classify(meta: &ChainMeta, vm_version: &str) -> Self {
        let kind = meta.kind.to_ascii_lowercase();
        let id = meta.id.to_ascii_uppercase();
        let ver = vm_version.to_ascii_lowercase();
        match kind.as_str() {
            "quasar" | "qchain" => Self::Quasar,
            "ai" | "poai" | "achain" => Self::Ai,
            "bridge" | "warp" | "bchain" => Self::Bridge,
            "mpc" | "threshold" | "mchain" | "tchain" => Self::Mpc,
            "fhe" | "fchain" => Self::Fhe,
            "zk" | "privacy" | "zchain" => Self::Zk,
            "platform" | "pchain" | "linear" => Self::Platform,
            "exchange" | "xchain" | "utxo" => Self::Exchange,
            "dex" | "dchain" => Self::Dex,
            "graph" | "gchain" => Self::Graph,
            "kms" | "kchain" => Self::Kms,
            "oracle" | "ochain" => Self::Oracle,
            "evm" => Self::Evm,
            _ => match id.as_str() {
                "Q" => Self::Quasar,
                "A" => Self::Ai,
                "B" => Self::Bridge,
                "M" | "T" => Self::Mpc,
                "F" => Self::Fhe,
                "Z" => Self::Zk,
                "P" => Self::Platform,
                "X" => Self::Exchange,
                "D" => Self::Dex,
                "G" => Self::Graph,
                "K" => Self::Kms,
                "O" => Self::Oracle,
                _ if ver.contains("qchain") => Self::Quasar,
                _ if ver.contains("achain") => Self::Ai,
                _ if ver.contains("bchain") => Self::Bridge,
                _ if ver.contains("mchain") || ver.contains("tchain") => Self::Mpc,
                _ if ver.contains("fchain") => Self::Fhe,
                _ if ver.contains("zchain") => Self::Zk,
                _ if ver.contains("pchain") || ver.contains("platform") => Self::Platform,
                _ if ver.contains("xchain") || ver.contains("exchange") => Self::Exchange,
                _ if ver.contains("dchain") => Self::Dex,
                _ if ver.contains("gchain") => Self::Graph,
                _ if ver.contains("kchain") => Self::Kms,
                _ if ver.contains("ochain") => Self::Oracle,
                _ => Self::Evm,
            },
        }
    }

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Evm => "evm",
            Self::Quasar => "quasar",
            Self::Ai => "ai",
            Self::Bridge => "bridge",
            Self::Mpc => "mpc",
            Self::Fhe => "fhe",
            Self::Zk => "zk",
            Self::Platform => "platform",
            Self::Exchange => "exchange",
            Self::Dex => "dex",
            Self::Graph => "graph",
            Self::Kms => "kms",
            Self::Oracle => "oracle",
        }
    }

    pub const fn badge(self) -> &'static str {
        match self {
            Self::Evm => "EVM",
            Self::Quasar => "QUASAR-Q-BLOCK-V1",
            Self::Ai => "POAI",
            Self::Bridge => "WARP BRIDGE",
            Self::Mpc => "MPC / THRESHOLD",
            Self::Fhe => "FHE",
            Self::Zk => "ZK STARK-PQ",
            Self::Platform => "LINEAR / P-CHAIN",
            Self::Exchange => "UTXO / X-CHAIN",
            Self::Dex => "DEX / D-CHAIN",
            Self::Graph => "GRAPH / G-CHAIN",
            Self::Kms => "KMS / K-CHAIN",
            Self::Oracle => "ORACLE / O-CHAIN",
        }
    }

    pub const fn unit_label(self) -> &'static str {
        match self {
            Self::Evm | Self::Platform => "Block",
            Self::Quasar => "Q-Block",
            Self::Ai | Self::Exchange => "Vertex",
            Self::Bridge | Self::Mpc | Self::Fhe | Self::Zk | Self::Dex | Self::Graph | Self::Kms | Self::Oracle => {
                "Block"
            }
        }
    }

    pub const fn rpc_prefix(self) -> Option<&'static str> {
        match self {
            Self::Evm => None,
            Self::Quasar => Some("qvm"),
            Self::Ai => Some("avm"),
            Self::Bridge => Some("bvm"),
            Self::Mpc => Some("mvm"),
            Self::Fhe => Some("fvm"),
            Self::Zk => Some("zvm"),
            Self::Platform => Some("platform"),
            Self::Exchange => Some("xvm"),
            Self::Dex => Some("dvm"),
            Self::Graph => Some("gvm"),
            Self::Kms => Some("kvm"),
            Self::Oracle => Some("ovm"),
        }
    }

    pub const fn secondary_rpc_prefix(self) -> Option<&'static str> {
        match self {
            Self::Platform => Some("pvm"),
            Self::Mpc => Some("tvm"),
            _ => None,
        }
    }
}

/// Escape HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent XSS.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Format a Unix timestamp in seconds as `YYYY-MM-DD HH:MM:SS UTC` (pure Rust,
/// Howard Hinnant civil-from-days algorithm, zero external dependencies).
pub fn format_unix_utc(secs: u64) -> String {
    if secs == 0 {
        return "Genesis".to_string();
    }
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02} UTC")
}

fn short_hash(h: &str) -> String {
    if h.len() <= 18 {
        return h.to_string();
    }
    let start: String = h.chars().take(10).collect();
    let end: String = h.chars().rev().take(6).collect::<String>().chars().rev().collect();
    format!("{start}...{end}")
}

fn parse_hex_u64(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex.is_empty() {
            return Some(0);
        }
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

fn value_as_u64(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str().and_then(parse_hex_u64))
}

fn value_as_hex(v: &Value) -> Option<String> {
    if let Some(s) = v.as_str() {
        let t = s.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    if let Some(arr) = v.as_array() {
        if !arr.is_empty() && arr.iter().all(|x| x.as_u64().is_some_and(|n| n <= 255)) {
            let bytes: Vec<u8> = arr.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect();
            return Some(format!("0x{}", alloy_primitives::hex::encode(&bytes)));
        }
    }
    None
}

fn get_str_any(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if let Some(s) = v.as_str() {
                let t = s.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

fn get_hex_any(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if let Some(h) = value_as_hex(v) {
                return Some(h);
            }
        }
    }
    None
}

fn get_u64_any(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<u64> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            if let Some(n) = value_as_u64(v) {
                return Some(n);
            }
        }
    }
    None
}

fn format_evm_tx_type_badge(tx: &Value) -> (&'static str, bool) {
    let tx_type = tx.get("type").and_then(value_as_u64).unwrap_or(0);
    if tx_type == 0x50 {
        let scheme = tx.get("sigScheme").or_else(|| tx.get("sig_scheme")).and_then(value_as_u64);
        let label = match scheme {
            Some(1) => "0x50 PQ · ML-DSA-65",
            Some(2) => "0x50 PQ · ML-DSA-87",
            Some(3) => "0x50 PQ · SLH-DSA",
            _ => "0x50 PQ · ML-DSA / SLH-DSA",
        };
        return (label, true);
    }
    let label = match tx_type {
        0 => "0x0 Legacy",
        1 => "0x1 EIP-2930",
        2 => "0x2 EIP-1559",
        3 => "0x3 EIP-4844",
        _ => "EVM Tx",
    };
    (label, false)
}

fn parse_query_params(query: Option<&str>) -> (Option<u64>, usize) {
    let mut before: Option<u64> = None;
    let mut limit: usize = DEFAULT_PAGE_LIMIT;
    let Some(q) = query else {
        return (before, limit);
    };
    for pair in q.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        match k {
            "before" | "from" => {
                if let Some(n) = parse_hex_u64(v) {
                    before = Some(n);
                }
            }
            "limit" | "count" => {
                if let Ok(n) = v.parse::<usize>() {
                    limit = n.clamp(1, MAX_PAGE_LIMIT);
                }
            }
            _ => {}
        }
    }
    (before, limit)
}

/// Live snapshot of one chain registered in `Rpc`.
#[derive(Clone, Debug)]
struct LiveChain {
    meta: ChainMeta,
    kind: ExplorerChainKind,
    display_name: String,
    vm_label: String,
    height: u64,
    tip_hash: String,
    healthy: bool,
    vm: Arc<dyn Vm>,
}

/// Normalized block or vertex view across EVM and all native chain kinds.
#[derive(Clone, Debug)]
struct BlockView {
    height: u64,
    hash: String,
    parent_hash: String,
    timestamp: u64,
    kind_label: String,
    badge: String,
    tx_count: usize,
    pq_tx_count: usize,
    gas_used: Option<u64>,
    gas_limit: Option<u64>,
    epoch: Option<u64>,
    qchain_height: Option<u64>,
    raw: Value,
}

fn display_chain_name(meta: &ChainMeta) -> String {
    match meta.id.to_ascii_uppercase().as_str() {
        "C" => "Lux C-Chain".to_string(),
        "C-TESTNET" => "Lux C-Chain Testnet".to_string(),
        "C-DEVNET" => "Lux C-Chain Devnet".to_string(),
        "HANZO" => "Hanzo Mainnet".to_string(),
        "HANZO-TESTNET" => "Hanzo Testnet".to_string(),
        "HANZO-DEVNET" => "Hanzo Devnet".to_string(),
        "ZOO" => "Zoo Mainnet".to_string(),
        "ZOO-TESTNET" => "Zoo Testnet".to_string(),
        "ZOO-DEVNET" => "Zoo Devnet".to_string(),
        "Q" => "Q-Chain (Quasar)".to_string(),
        "A" => "A-Chain (PoAI)".to_string(),
        "B" => "B-Chain (Warp Bridge)".to_string(),
        "M" | "T" => "M-Chain / T-Chain (MPC)".to_string(),
        "F" => "F-Chain (FHE Compute)".to_string(),
        "Z" => "Z-Chain (ZK Privacy)".to_string(),
        "P" => "P-Chain (Platform)".to_string(),
        "X" => "X-Chain (Exchange)".to_string(),
        "D" => "D-Chain (DEX)".to_string(),
        "G" => "G-Chain (Graph)".to_string(),
        "K" => "K-Chain (KMS)".to_string(),
        "O" => "O-Chain (Oracle)".to_string(),
        _ => meta.name.clone(),
    }
}

fn brand_safe_vm_label(kind: ExplorerChainKind, vm_version: &str, scope: BrandScope) -> String {
    if kind == ExplorerChainKind::Evm {
        return scope.chrome.evm_vm_label().to_string();
    }
    if let Some(brand) = scope.filter {
        let low = vm_version.to_ascii_lowercase();
        let leaks_other = (brand != ExplorerBrand::Lux && low.contains("lux"))
            || (brand != ExplorerBrand::Hanzo && low.contains("hanzo"))
            || (brand != ExplorerBrand::Zoo && low.contains("zoo"));
        if leaks_other {
            return kind.slug().to_string();
        }
    }
    vm_version.to_string()
}

fn chain_tip_height(vm: &dyn Vm, kind: ExplorerChainKind) -> u64 {
    let tip = vm.last_accepted();
    if let Ok(b) = vm.get(&tip) {
        return b.height();
    }
    if kind == ExplorerChainKind::Evm {
        if let Ok(v) = vm.call("eth_blockNumber", &json!([])) {
            if let Some(h) = value_as_u64(&v) {
                return h;
            }
        }
    } else if let Some(prefix) = kind.rpc_prefix() {
        if let Ok(v) = vm.call(&format!("{prefix}.getHeight"), &json!([])) {
            if let Some(h) = v.get("height").and_then(value_as_u64) {
                return h;
            }
        }
        if let Some(alt) = kind.secondary_rpc_prefix() {
            if let Ok(v) = vm.call(&format!("{alt}.getHeight"), &json!([])) {
                if let Some(h) = v.get("height").and_then(value_as_u64) {
                    return h;
                }
            }
        }
    }
    0
}

fn collect_live_chains(rpc: &Rpc, scope: BrandScope) -> Vec<LiveChain> {
    let mut out = Vec::new();
    for (_key, meta, vm) in rpc.canonical_chains() {
        if let Some(required) = scope.filter {
            if chain_brand(&meta) != required {
                continue;
            }
        }
        let ver = vm.version();
        let kind = ExplorerChainKind::classify(&meta, &ver);
        let tip_id = vm.last_accepted();
        let height = chain_tip_height(vm.as_ref(), kind);
        let tip_hash = format!("0x{}", alloy_primitives::hex::encode(tip_id));
        let healthy = vm.health().is_ok();
        let display_name = display_chain_name(&meta);
        let vm_label = brand_safe_vm_label(kind, &ver, scope);
        out.push(LiveChain {
            meta,
            kind,
            display_name,
            vm_label,
            height,
            tip_hash,
            healthy,
            vm,
        });
    }
    // Sort deterministically: EVM mainnet first, then testnet/devnet, then Q/A/B/M/F/Z/P/X/D/G/K/O.
    out.sort_by_key(|c| chain_sort_rank(c));
    out
}

fn chain_sort_rank(c: &LiveChain) -> (u8, String) {
    let rank = match c.meta.id.to_ascii_uppercase().as_str() {
        "C" | "HANZO" | "ZOO" => 0,
        "C-TESTNET" | "HANZO-TESTNET" | "ZOO-TESTNET" => 1,
        "C-DEVNET" | "HANZO-DEVNET" | "ZOO-DEVNET" => 2,
        "Q" => 10,
        "A" => 11,
        "B" => 12,
        "M" | "T" => 13,
        "F" => 14,
        "Z" => 15,
        "P" => 16,
        "X" => 17,
        "D" => 18,
        "G" => 19,
        "K" => 20,
        "O" => 21,
        _ => 30,
    };
    (rank, c.meta.id.clone())
}

fn resolve_live_chain(rpc: &Rpc, scope: BrandScope, id_or_alias: &str) -> Option<LiveChain> {
    let (meta, vm) = rpc.resolve_chain_entry(id_or_alias)?;
    if let Some(required) = scope.filter {
        if chain_brand(&meta) != required {
            return None;
        }
    }
    let ver = vm.version();
    let kind = ExplorerChainKind::classify(&meta, &ver);
    let tip_id = vm.last_accepted();
    let height = chain_tip_height(vm.as_ref(), kind);
    let tip_hash = format!("0x{}", alloy_primitives::hex::encode(tip_id));
    let healthy = vm.health().is_ok();
    let display_name = display_chain_name(&meta);
    let vm_label = brand_safe_vm_label(kind, &ver, scope);
    Some(LiveChain {
        meta,
        kind,
        display_name,
        vm_label,
        height,
        tip_hash,
        healthy,
        vm,
    })
}

fn block_view_from_trait(vm: &dyn Vm, id: &[u8; 32], kind: ExplorerChainKind) -> Option<BlockView> {
    let blk = vm.get(id).ok()?;
    let height = blk.height();
    let hash = format!("0x{}", alloy_primitives::hex::encode(blk.id()));
    let parent_hash = format!("0x{}", alloy_primitives::hex::encode(blk.parent()));
    let timestamp = blk.timestamp();
    let state_root = format!("0x{}", alloy_primitives::hex::encode(blk.state_root()));
    let payload_root = format!("0x{}", alloy_primitives::hex::encode(blk.payload_root()));
    let wire_bytes = blk.bytes().len();
    let raw = json!({
        "height": height,
        "hash": hash,
        "parentHash": parent_hash,
        "timestamp": timestamp,
        "stateRoot": state_root,
        "payloadRoot": payload_root,
        "sizeBytes": wire_bytes,
        "kind": kind.slug(),
    });
    Some(BlockView {
        height,
        hash,
        parent_hash,
        timestamp,
        kind_label: kind.slug().to_string(),
        badge: kind.badge().to_string(),
        tx_count: 0,
        pq_tx_count: 0,
        gas_used: None,
        gas_limit: None,
        epoch: None,
        qchain_height: None,
        raw,
    })
}

fn block_view_from_json(kind: ExplorerChainKind, mut raw: Value) -> Option<BlockView> {
    if !raw.is_object() {
        return None;
    }
    sanitize_public_value(&mut raw);
    let obj = raw.as_object()?;

    if kind == ExplorerChainKind::Evm {
        let height = get_u64_any(obj, &["number", "height"]).unwrap_or(0);
        let hash = get_hex_any(obj, &["hash", "blockHash"]).unwrap_or_default();
        let parent_hash = get_hex_any(obj, &["parentHash", "parent_hash"]).unwrap_or_default();
        let timestamp = get_u64_any(obj, &["timestamp"]).unwrap_or(0);
        let gas_used = get_u64_any(obj, &["gasUsed", "gas_used"]);
        let gas_limit = get_u64_any(obj, &["gasLimit", "gas_limit"]);
        let txs = obj.get("transactions").and_then(Value::as_array);
        let tx_count = txs.map_or(0, Vec::len);
        let pq_tx_count = txs.map_or(0, |arr| {
            arr.iter()
                .filter(|t| t.get("type").and_then(value_as_u64) == Some(0x50))
                .count()
        });
        let badge = if pq_tx_count > 0 {
            "EVM · 0x50 PQ".to_string()
        } else {
            "EVM".to_string()
        };
        return Some(BlockView {
            height,
            hash,
            parent_hash,
            timestamp,
            kind_label: "evm_block".to_string(),
            badge,
            tx_count,
            pq_tx_count,
            gas_used,
            gas_limit,
            epoch: None,
            qchain_height: None,
            raw,
        });
    }

    let height = get_u64_any(obj, &["height", "number"]).unwrap_or(0);
    let hash = get_hex_any(obj, &["hash", "qblockHash", "blockHash", "vertexId", "id"])
        .unwrap_or_default();
    let parent_hash = get_hex_any(obj, &["parentHash", "parentQBlockHash", "parent_hash"])
        .or_else(|| {
            obj.get("parents")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(value_as_hex)
        })
        .unwrap_or_default();
    let timestamp = get_u64_any(obj, &["timestamp"]).unwrap_or(0);
    let kind_label = get_str_any(obj, &["kind", "type"]).unwrap_or_else(|| {
        if kind == ExplorerChainKind::Quasar {
            "QUASAR-Q-BLOCK-V1".to_string()
        } else {
            kind.slug().to_string()
        }
    });
    let epoch = get_u64_any(obj, &["epoch", "qchainEpoch", "qchain_epoch"]);
    let qchain_height = get_u64_any(obj, &["qchainHeight", "qchain_height"]);
    let tx_count = obj
        .get("transactions")
        .or_else(|| obj.get("txs"))
        .and_then(Value::as_array)
        .map_or_else(
            || usize::from(obj.get("payload").is_some_and(|p| !p.is_null())),
            Vec::len,
        );

    Some(BlockView {
        height,
        hash,
        parent_hash,
        timestamp,
        kind_label,
        badge: kind.badge().to_string(),
        tx_count,
        pq_tx_count: 0,
        gas_used: None,
        gas_limit: None,
        epoch,
        qchain_height,
        raw,
    })
}

fn fetch_block_by_height(chain: &LiveChain, height: u64, full_txs: bool) -> Option<BlockView> {
    if chain.kind == ExplorerChainKind::Evm {
        if let Ok(v) = chain
            .vm
            .call("eth_getBlockByNumber", &json!([format!("0x{height:x}"), full_txs]))
        {
            if v.is_object() {
                return block_view_from_json(chain.kind, v);
            }
        }
    } else {
        if let Some(prefix) = chain.kind.rpc_prefix() {
            if let Ok(v) = chain
                .vm
                .call(&format!("{prefix}.getBlockByHeight"), &json!([height]))
            {
                if v.is_object() {
                    return block_view_from_json(chain.kind, v);
                }
            }
        }
        if let Some(alt) = chain.kind.secondary_rpc_prefix() {
            if let Ok(v) = chain
                .vm
                .call(&format!("{alt}.getBlockByHeight"), &json!([height]))
            {
                if v.is_object() {
                    return block_view_from_json(chain.kind, v);
                }
            }
        }
    }
    if let Ok(id) = chain.vm.block_id_at(height) {
        if let Some(view) = block_view_from_trait(chain.vm.as_ref(), &id, chain.kind) {
            return Some(view);
        }
        if height == 0 {
            let hash = format!("0x{}", alloy_primitives::hex::encode(id));
            let zero = format!("0x{}", alloy_primitives::hex::encode([0u8; 32]));
            return Some(BlockView {
                height: 0,
                hash: hash.clone(),
                parent_hash: zero.clone(),
                timestamp: 0,
                kind_label: "genesis".to_string(),
                badge: chain.kind.badge().to_string(),
                tx_count: 0,
                pq_tx_count: 0,
                gas_used: None,
                gas_limit: None,
                epoch: Some(0),
                qchain_height: Some(0),
                raw: json!({
                    "height": 0,
                    "hash": hash,
                    "parentHash": zero,
                    "kind": "genesis",
                }),
            });
        }
    }
    None
}

fn fetch_block_by_selector(chain: &LiveChain, selector: &str) -> Option<BlockView> {
    let trimmed = selector.trim();
    if trimmed.eq_ignore_ascii_case("latest") {
        return fetch_block_by_height(chain, chain.height, true);
    }

    let hex_body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"));
    let is_hash32 = hex_body
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        || (trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()));

    if is_hash32 {
        let normalized = format!(
            "0x{}",
            hex_body.unwrap_or(trimmed).to_ascii_lowercase()
        );
        if chain.kind == ExplorerChainKind::Evm {
            if let Ok(v) = chain
                .vm
                .call("eth_getBlockByHash", &json!([normalized, true]))
            {
                if v.is_object() {
                    return block_view_from_json(chain.kind, v);
                }
            }
        } else {
            if let Some(prefix) = chain.kind.rpc_prefix() {
                if let Ok(v) = chain.vm.call(&format!("{prefix}.getBlock"), &json!([normalized])) {
                    if v.is_object() {
                        return block_view_from_json(chain.kind, v);
                    }
                }
            }
            if let Some(alt) = chain.kind.secondary_rpc_prefix() {
                if let Ok(v) = chain.vm.call(&format!("{alt}.getBlock"), &json!([normalized])) {
                    if v.is_object() {
                        return block_view_from_json(chain.kind, v);
                    }
                }
            }
        }
        if let Ok(raw_bytes) = alloy_primitives::hex::decode(normalized.trim_start_matches("0x")) {
            if let Ok(id) = <[u8; 32]>::try_from(raw_bytes) {
                return block_view_from_trait(chain.vm.as_ref(), &id, chain.kind);
            }
        }
        return None;
    }

    let height = parse_hex_u64(trimmed)?;
    fetch_block_by_height(chain, height, true)
}

fn fetch_recent_blocks(
    chain: &LiveChain,
    before: Option<u64>,
    limit: usize,
    full_txs: bool,
) -> Vec<BlockView> {
    let tip = chain.height;
    let start = match before {
        Some(b) => b.min(tip),
        None => tip,
    };
    let count = limit.clamp(1, MAX_PAGE_LIMIT);
    let mut out = Vec::with_capacity(count.min((start as usize).saturating_add(1)));
    let mut h = start;
    for _ in 0..count {
        if let Some(blk) = fetch_block_by_height(chain, h, full_txs) {
            out.push(blk);
        }
        if h == 0 {
            break;
        }
        h -= 1;
    }
    out
}

fn fetch_chain_status(chain: &LiveChain) -> Option<Value> {
    let prefix = chain.kind.rpc_prefix()?;
    if let Ok(mut v) = chain.vm.call(&format!("{prefix}.getStatus"), &json!([])) {
        if v.is_object() {
            sanitize_public_value(&mut v);
            return Some(v);
        }
    }
    if let Some(alt) = chain.kind.secondary_rpc_prefix() {
        if let Ok(mut v) = chain.vm.call(&format!("{alt}.getStatus"), &json!([])) {
            if v.is_object() {
                sanitize_public_value(&mut v);
                return Some(v);
            }
        }
    }
    None
}

// ============================================================================
// Public HTTP / ZAP Entry Points (called by `rpc.rs`)
// ============================================================================

/// Render `GET /` (on `explore.*` / `explorer.*` hosts) or `GET /explore`.
pub fn handle_overview(rpc: &Rpc, host: Option<&str>) -> RpcResponse {
    let scope = resolve_scope(rpc, host);
    let chains = collect_live_chains(rpc, scope);
    let html = render_overview_html(scope.chrome, &chains);
    RpcResponse::html(200, html.into_bytes())
}

/// Render `GET /chain/{id}` (HTML SSR table of latest blocks/vertices).
pub fn handle_chain_page(
    rpc: &Rpc,
    host: Option<&str>,
    chain_id: &str,
    query: Option<&str>,
) -> RpcResponse {
    let scope = resolve_scope(rpc, host);
    let Some(chain) = resolve_live_chain(rpc, scope, chain_id) else {
        let html = render_not_found_html(scope.chrome, "Chain not found");
        return RpcResponse::html(404, html.into_bytes());
    };
    let (before, limit) = parse_query_params(query);
    let blocks = fetch_recent_blocks(&chain, before, limit, true);
    let status = fetch_chain_status(&chain);
    let html = render_chain_html(scope.chrome, &chain, &blocks, status.as_ref(), before, limit);
    RpcResponse::html(200, html.into_bytes())
}

/// Render `GET /chain/{id}/block/{height_or_hash}` (HTML SSR block/vertex detail).
pub fn handle_block_page(
    rpc: &Rpc,
    host: Option<&str>,
    chain_id: &str,
    selector: &str,
) -> RpcResponse {
    let scope = resolve_scope(rpc, host);
    let Some(chain) = resolve_live_chain(rpc, scope, chain_id) else {
        let html = render_not_found_html(scope.chrome, "Chain not found");
        return RpcResponse::html(404, html.into_bytes());
    };
    let Some(block) = fetch_block_by_selector(&chain, selector) else {
        let html = render_not_found_html(scope.chrome, "Block or vertex not found");
        return RpcResponse::html(404, html.into_bytes());
    };
    let status = fetch_chain_status(&chain);
    let html = render_block_html(scope.chrome, &chain, &block, status.as_ref());
    RpcResponse::html(200, html.into_bytes())
}

/// Serve `GET /v1/explore/chains` (clean brand-isolated JSON).
pub fn handle_api_chains(rpc: &Rpc, host: Option<&str>) -> RpcResponse {
    let scope = resolve_scope(rpc, host);
    let chains = collect_live_chains(rpc, scope);
    let evm_count = chains.iter().filter(|c| c.kind == ExplorerChainKind::Evm).count();
    let native_count = chains.len() - evm_count;

    let items: Vec<Value> = chains
        .iter()
        .map(|c| {
            let mut entry = json!({
                "id": c.meta.id,
                "name": c.display_name,
                "aliases": c.meta.aliases,
                "type": c.meta.chain_type,
                "kind": c.kind.slug(),
                "kindBadge": c.kind.badge(),
                "unit": c.kind.unit_label(),
                "vm": c.vm_label,
                "height": c.height,
                "tipHash": c.tip_hash,
                "healthy": c.healthy,
                "rpcPath": format!("/v1/chain/{}/rpc", c.meta.id),
                "explorerPath": format!("/chain/{}", c.meta.id),
                "blocksPath": format!("/v1/explore/chain/{}/blocks", c.meta.id),
            });
            if let Some(ref net) = c.meta.network {
                entry["network"] = json!(net);
            }
            if let Some(nid) = c.meta.network_id {
                entry["networkId"] = json!(nid);
            }
            if let Some(cid) = c.meta.chain_id {
                entry["chainId"] = json!(cid);
            }
            entry
        })
        .collect();

    let mut payload = json!({
        "brand": scope.chrome.id(),
        "title": scope.chrome.title(),
        "count": items.len(),
        "evmCount": evm_count,
        "nativeCount": native_count,
        "strictPq": true,
        "chains": items,
    });
    sanitize_public_value(&mut payload);
    RpcResponse::json_value(200, &payload)
}

/// Serve `GET /v1/explore/chain/{id}/blocks` (clean brand-isolated JSON).
pub fn handle_api_chain_blocks(
    rpc: &Rpc,
    host: Option<&str>,
    chain_id: &str,
    query: Option<&str>,
) -> RpcResponse {
    let scope = resolve_scope(rpc, host);
    let Some(chain) = resolve_live_chain(rpc, scope, chain_id) else {
        return RpcResponse::json_value(404, &json!({ "error": "chain not found" }));
    };
    let (before, limit) = parse_query_params(query);
    let blocks = fetch_recent_blocks(&chain, before, limit, true);
    let next_before = blocks
        .last()
        .and_then(|b| b.height.checked_sub(1));

    let items: Vec<Value> = blocks
        .iter()
        .map(|b| block_summary_json(&chain, b))
        .collect();

    let mut payload = json!({
        "brand": scope.chrome.id(),
        "chain": {
            "id": chain.meta.id,
            "name": chain.display_name,
            "type": chain.meta.chain_type,
            "kind": chain.kind.slug(),
            "kindBadge": chain.kind.badge(),
            "vm": chain.vm_label,
            "height": chain.height,
            "tipHash": chain.tip_hash,
            "healthy": chain.healthy,
            "chainId": chain.meta.chain_id,
        },
        "count": items.len(),
        "limit": limit,
        "nextBefore": next_before,
        "blocks": items,
    });
    sanitize_public_value(&mut payload);
    RpcResponse::json_value(200, &payload)
}

/// Serve `GET /v1/explore/chain/{id}/block/{height_or_hash}` (single block JSON).
pub fn handle_api_chain_block(
    rpc: &Rpc,
    host: Option<&str>,
    chain_id: &str,
    selector: &str,
) -> RpcResponse {
    let scope = resolve_scope(rpc, host);
    let Some(chain) = resolve_live_chain(rpc, scope, chain_id) else {
        return RpcResponse::json_value(404, &json!({ "error": "chain not found" }));
    };
    let Some(block) = fetch_block_by_selector(&chain, selector) else {
        return RpcResponse::json_value(404, &json!({ "error": "block not found" }));
    };
    let mut payload = json!({
        "brand": scope.chrome.id(),
        "chainId": chain.meta.id,
        "chainName": chain.display_name,
        "kind": chain.kind.slug(),
        "kindBadge": chain.kind.badge(),
        "summary": block_summary_json(&chain, &block),
        "block": block.raw,
    });
    sanitize_public_value(&mut payload);
    RpcResponse::json_value(200, &payload)
}

fn block_summary_json(chain: &LiveChain, b: &BlockView) -> Value {
    let mut out = json!({
        "height": b.height,
        "hash": b.hash,
        "parentHash": b.parent_hash,
        "timestamp": b.timestamp,
        "timestampUtc": format_unix_utc(b.timestamp),
        "kind": b.kind_label,
        "badge": b.badge,
        "txCount": b.tx_count,
        "pqTxCount": b.pq_tx_count,
        "detailPath": format!("/chain/{}/block/{}", chain.meta.id, b.height),
    });
    if let Some(gu) = b.gas_used {
        out["gasUsed"] = json!(gu);
    }
    if let Some(gl) = b.gas_limit {
        out["gasLimit"] = json!(gl);
    }
    if let Some(ep) = b.epoch {
        out["epoch"] = json!(ep);
    }
    if let Some(qh) = b.qchain_height {
        out["qchainHeight"] = json!(qh);
    }
    out
}

// ============================================================================
// Pure-Rust SSR HTML + Inline Monochrome `@hanzo/gui` CSS (ZERO JS!)
// ============================================================================

const INLINE_CSS: &str = r#":root{--bg:#09090b;--surface:#111113;--card:#18181b;--border:#27272a;--border-strong:#3f3f46;--ink:#fafafa;--muted:#a1a1aa;--dim:#71717a;--ok:#22c55e;--err:#ef4444;--badge-bg:#27272a;--badge-ink:#f4f4f5;--pq-bg:#fafafa;--pq-ink:#09090b}
@media(prefers-color-scheme:light){:root{--bg:#ffffff;--surface:#fafafa;--card:#f4f4f5;--border:#e4e4e7;--border-strong:#d4d4d8;--ink:#09090b;--muted:#52525b;--dim:#71717a;--ok:#16a34a;--err:#dc2626;--badge-bg:#e4e4e7;--badge-ink:#18181b;--pq-bg:#09090b;--pq-ink:#fafafa}}
*{box-sizing:border-box;margin:0;padding:0}
html,body{background:var(--bg);color:var(--ink);font:14px/1.5 ui-sans-serif,-apple-system,BlinkMacSystemFont,"Inter","Segoe UI",sans-serif;-webkit-font-smoothing:antialiased}
a{color:var(--ink);text-decoration:none}
a:hover{text-decoration:underline}
.wrap{max-width:1180px;margin:0 auto;padding:0 20px}
header{border-bottom:1px solid var(--border);background:var(--surface)}
.nav{display:flex;align-items:center;justify-content:space-between;gap:16px;min-height:58px;flex-wrap:wrap;padding:10px 0}
.brand{display:flex;align-items:center;gap:10px;font-weight:600;letter-spacing:.02em}
.mark{display:inline-flex;align-items:center;justify-content:center;width:24px;height:24px;border:1px solid var(--border-strong);border-radius:4px;font:700 12px/1 ui-monospace,SFMono-Regular,Menlo,monospace}
.sub{color:var(--muted);font-size:12px;font-weight:400}
.links{display:flex;align-items:center;gap:14px;font-size:13px;color:var(--muted)}
.links a{color:var(--muted)}
.links a:hover{color:var(--ink)}
main{padding:28px 0 48px}
.crumbs{font-size:12px;color:var(--muted);margin-bottom:12px;display:flex;gap:8px;flex-wrap:wrap}
h1{font-size:22px;font-weight:600;letter-spacing:-.02em;margin-bottom:6px;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
h2{font-size:13px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:26px 0 12px}
.lead{color:var(--muted);font-size:13px;margin-bottom:20px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:18px 0 24px}
.stat{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:14px 16px}
.stat .k{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted)}
.stat .v{font:600 20px/1.25 ui-monospace,SFMono-Regular,Menlo,monospace;margin-top:4px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:8px;overflow:hidden;margin-bottom:18px}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:10px 14px;border-bottom:1px solid var(--border);white-space:nowrap}
tr:last-child td{border-bottom:none}
th{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);background:var(--card)}
tbody tr:hover{background:var(--card)}
.mono{font-family:ui-monospace,"SFMono-Regular","JetBrains Mono",Menlo,monospace;font-size:12px}
.wrap-break{white-space:normal;word-break:break-all}
.badge{display:inline-block;padding:2px 7px;border-radius:4px;font:600 11px/1.35 ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--badge-bg);color:var(--badge-ink);border:1px solid var(--border-strong)}
.badge-pq{background:var(--pq-bg);color:var(--pq-ink);border-color:var(--pq-bg)}
.dot{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:6px;vertical-align:middle}
.dot-ok{background:var(--ok)}
.dot-err{background:var(--err)}
.kv{display:grid;grid-template-columns:220px 1fr;border-top:1px solid var(--border)}
.kv-row{display:contents}
.kv dt{padding:10px 14px;border-bottom:1px solid var(--border);color:var(--muted);font-size:12px;background:var(--card)}
.kv dd{padding:10px 14px;border-bottom:1px solid var(--border);word-break:break-all;font-size:13px}
.pager{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-top:14px}
.btn{display:inline-block;padding:6px 12px;border:1px solid var(--border-strong);border-radius:6px;background:var(--surface);font-size:12px;font-weight:500}
.btn:hover{background:var(--card);text-decoration:none}
.bar{height:6px;background:var(--card);border:1px solid var(--border);border-radius:3px;overflow:hidden;max-width:220px;margin-top:4px}
.bar-fill{height:100%;background:var(--ink)}
pre.json{padding:14px;overflow-x:auto;font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--muted);background:var(--surface)}
footer{border-top:1px solid var(--border);padding:18px 0;color:var(--dim);font-size:12px}
.foot{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}
@media(max-width:720px){.kv{grid-template-columns:1fr}.kv dt{border-bottom:none;padding-bottom:2px}.kv dd{padding-top:2px}}"#;

fn html_shell(brand: ExplorerBrand, page_title: &str, body: &str) -> String {
    let mut out = String::with_capacity(INLINE_CSS.len() + body.len() + 1024);
    let _ = write!(
        out,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{title} — {brand_title}</title>\
         <style>{css}</style></head><body>\
         <header><div class=\"wrap nav\">\
         <a class=\"brand\" href=\"/\"><span class=\"mark\">{mark}</span>\
         <span>{brand_title}</span><span class=\"sub\">{sub}</span></a>\
         <nav class=\"links\">\
         <a href=\"/\">Chains</a>\
         <a href=\"/v1/explore/chains\">API</a>\
         <a href=\"/v1/health\">Health</a>\
         <span class=\"badge badge-pq\">Strict PQ · ML-DSA-65</span>\
         </nav></div></header>\
         <main class=\"wrap\">{body}</main>\
         <footer><div class=\"wrap foot\">\
         <span>{org} · Native Pure-Rust Explorer</span>\
         <span class=\"mono\">ML-KEM-1024 · ML-DSA-65 · Pulsar-65 · Zero-JS SSR</span>\
         </div></footer></body></html>",
        title = escape_html(page_title),
        brand_title = escape_html(brand.title()),
        css = INLINE_CSS,
        mark = escape_html(&brand.wordmark()[..1]),
        sub = escape_html(brand.subtitle()),
        body = body,
        org = escape_html(brand.footer_org()),
    );
    out
}

fn render_overview_html(brand: ExplorerBrand, chains: &[LiveChain]) -> String {
    let mut body = String::with_capacity(4096);
    let evm_count = chains.iter().filter(|c| c.kind == ExplorerChainKind::Evm).count();
    let native_count = chains.len() - evm_count;
    let healthy_count = chains.iter().filter(|c| c.healthy).count();
    let total_height: u64 = chains.iter().map(|c| c.height).sum();

    let _ = write!(
        body,
        "<h1>{title}</h1>\
         <p class=\"lead\">Live embedded chain registry for {org}. All heights, tips, blocks, and DAG vertices rendered directly from validator state.</p>\
         <div class=\"stats\">\
         <div class=\"stat\"><div class=\"k\">Active Chains</div><div class=\"v\">{total}</div></div>\
         <div class=\"stat\"><div class=\"k\">EVM / Native</div><div class=\"v\">{evm} / {native}</div></div>\
         <div class=\"stat\"><div class=\"k\">Healthy</div><div class=\"v\">{healthy}/{total}</div></div>\
         <div class=\"stat\"><div class=\"k\">Cumulative Height</div><div class=\"v\">{cum}</div></div>\
         </div>",
        title = escape_html(brand.title()),
        org = escape_html(brand.footer_org()),
        total = chains.len(),
        evm = evm_count,
        native = native_count,
        healthy = healthy_count,
        cum = total_height,
    );

    body.push_str("<h2>Live Chains</h2><div class=\"card\"><div class=\"table-wrap\"><table><thead><tr>\
        <th>Chain</th><th>ID / Aliases</th><th>VM / Kind</th><th>Height</th><th>Tip Hash</th><th>Status</th>\
        </tr></thead><tbody>");

    if chains.is_empty() {
        body.push_str("<tr><td colspan=\"6\" class=\"muted\">No chains registered for this brand.</td></tr>");
    } else {
        for c in chains {
            let id_esc = escape_html(&c.meta.id);
            let aliases = if c.meta.aliases.is_empty() {
                c.meta.id.clone()
            } else {
                c.meta.aliases.join(", ")
            };
            let cid_str = c
                .meta
                .chain_id
                .map(|id| format!(" · {id}"))
                .unwrap_or_default();
            let (dot_cls, status_txt) = if c.healthy {
                ("dot dot-ok", "Healthy")
            } else {
                ("dot dot-err", "Degraded")
            };
            let badge_cls = if matches!(
                c.kind,
                ExplorerChainKind::Quasar | ExplorerChainKind::Zk | ExplorerChainKind::Fhe
            ) {
                "badge badge-pq"
            } else {
                "badge"
            };
            let _ = write!(
                body,
                "<tr>\
                 <td><a href=\"/chain/{id_esc}\"><strong>{name}</strong></a></td>\
                 <td class=\"mono\">{aliases}{cid}</td>\
                 <td><span class=\"{badge_cls}\">{badge}</span></td>\
                 <td class=\"mono\"><a href=\"/chain/{id_esc}/block/{h}\">#{h}</a></td>\
                 <td class=\"mono\"><a href=\"/chain/{id_esc}/block/{h}\">{tip}</a></td>\
                 <td><span class=\"{dot_cls}\"></span>{status_txt}</td>\
                 </tr>",
                name = escape_html(&c.display_name),
                aliases = escape_html(&aliases),
                cid = escape_html(&cid_str),
                badge = escape_html(c.kind.badge()),
                h = c.height,
                tip = escape_html(&short_hash(&c.tip_hash)),
            );
        }
    }
    body.push_str("</tbody></table></div></div>");

    // Recent blocks / vertices feed across active chains.
    body.push_str("<h2>Recent Blocks &amp; Vertices</h2><div class=\"card\"><div class=\"table-wrap\"><table><thead><tr>\
        <th>Chain</th><th>Height</th><th>Kind</th><th>Hash</th><th>Activity</th><th>Timestamp</th>\
        </tr></thead><tbody>");

    let mut recent_rows = 0usize;
    for c in chains {
        if let Some(blk) = fetch_block_by_height(c, c.height, true) {
            let id_esc = escape_html(&c.meta.id);
            let activity = if c.kind == ExplorerChainKind::Evm {
                if blk.pq_tx_count > 0 {
                    format!("{} txs ({} PQ 0x50)", blk.tx_count, blk.pq_tx_count)
                } else {
                    format!("{} txs", blk.tx_count)
                }
            } else if let Some(ep) = blk.epoch {
                format!("epoch {ep} · {}", blk.kind_label)
            } else {
                blk.kind_label.clone()
            };
            let badge_cls = if blk.pq_tx_count > 0
                || matches!(c.kind, ExplorerChainKind::Quasar | ExplorerChainKind::Zk)
            {
                "badge badge-pq"
            } else {
                "badge"
            };
            let _ = write!(
                body,
                "<tr>\
                 <td><a href=\"/chain/{id_esc}\">{cname}</a></td>\
                 <td class=\"mono\"><a href=\"/chain/{id_esc}/block/{h}\">#{h}</a></td>\
                 <td><span class=\"{badge_cls}\">{badge}</span></td>\
                 <td class=\"mono\"><a href=\"/chain/{id_esc}/block/{h}\">{hash}</a></td>\
                 <td class=\"mono\">{act}</td>\
                 <td class=\"mono\">{ts}</td>\
                 </tr>",
                cname = escape_html(&c.display_name),
                h = blk.height,
                badge = escape_html(&blk.badge),
                hash = escape_html(&short_hash(&blk.hash)),
                act = escape_html(&activity),
                ts = escape_html(&format_unix_utc(blk.timestamp)),
            );
            recent_rows += 1;
        }
    }
    if recent_rows == 0 {
        body.push_str("<tr><td colspan=\"6\">No blocks or vertices available yet.</td></tr>");
    }
    body.push_str("</tbody></table></div></div>");

    html_shell(brand, "Overview", &body)
}

fn render_chain_html(
    brand: ExplorerBrand,
    chain: &LiveChain,
    blocks: &[BlockView],
    status: Option<&Value>,
    before: Option<u64>,
    limit: usize,
) -> String {
    let mut body = String::with_capacity(4096);
    let id_esc = escape_html(&chain.meta.id);
    let (dot_cls, status_txt) = if chain.healthy {
        ("dot dot-ok", "Healthy")
    } else {
        ("dot dot-err", "Degraded")
    };

    let _ = write!(
        body,
        "<div class=\"crumbs\"><a href=\"/\">Overview</a><span>/</span><span>{name}</span></div>\
         <h1>{name} <span class=\"badge badge-pq\">{badge}</span></h1>\
         <p class=\"lead\"><span class=\"{dot_cls}\"></span>{status_txt} · VM <span class=\"mono\">{vm}</span> · RPC <span class=\"mono\">/v1/chain/{id_esc}/rpc</span> · <a href=\"/v1/explore/chain/{id_esc}/blocks\">JSON API</a></p>\
         <div class=\"stats\">\
         <div class=\"stat\"><div class=\"k\">Tip Height</div><div class=\"v\">#{h}</div></div>\
         <div class=\"stat\"><div class=\"k\">Chain ID</div><div class=\"v\">{cid}</div></div>\
         <div class=\"stat\"><div class=\"k\">Kind</div><div class=\"v\">{kind}</div></div>\
         <div class=\"stat\"><div class=\"k\">Tip Hash</div><div class=\"v\" style=\"font-size:13px\">{tip}</div></div>\
         </div>",
        name = escape_html(&chain.display_name),
        badge = escape_html(chain.kind.badge()),
        vm = escape_html(&chain.vm_label),
        h = chain.height,
        cid = chain
            .meta
            .chain_id
            .map(|c| c.to_string())
            .unwrap_or_else(|| escape_html(&chain.meta.id)),
        kind = escape_html(chain.kind.slug()),
        tip = escape_html(&short_hash(&chain.tip_hash)),
    );

    if let Some(st_obj) = status.and_then(Value::as_object) {
        let mut extras: Vec<(&str, String)> = Vec::new();
        for (label, keys) in [
            ("Epoch", &["epoch", "qchainEpoch"][..]),
            ("Proof Policy", &["proofPolicy"][..]),
            ("Finality Scheme", &["finalityScheme"][..]),
            ("Attestations", &["attestationCount"][..]),
            ("Models", &["modelCount"][..]),
            ("Transfers", &["totalTransfers", "transferCount"][..]),
            ("Committee Threshold", &["threshold"][..]),
            ("Committee Size", &["committeeSize"][..]),
            ("FHE Tasks", &["totalTasks", "taskCount"][..]),
            ("Verified Proofs", &["verifiedProofs"][..]),
            ("Shielded Notes", &["noteCount"][..]),
        ] {
            for k in keys {
                if let Some(v) = st_obj.get(*k) {
                    if !v.is_null() {
                        let rendered = match v {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        extras.push((label, rendered));
                        break;
                    }
                }
            }
        }
        if !extras.is_empty() {
            body.push_str("<div class=\"stats\">");
            for (k, v) in extras.into_iter().take(6) {
                let _ = write!(
                    body,
                    "<div class=\"stat\"><div class=\"k\">{}</div><div class=\"v\" style=\"font-size:15px\">{}</div></div>",
                    escape_html(k),
                    escape_html(&v)
                );
            }
            body.push_str("</div>");
        }
    }

    let _ = write!(
        body,
        "<h2>Latest {unit}s</h2><div class=\"card\"><div class=\"table-wrap\"><table><thead><tr>\
         <th>Height</th><th>Badge</th><th>Hash</th><th>Parent</th><th>Activity</th><th>Detail</th><th>Timestamp</th>\
         </tr></thead><tbody>",
        unit = escape_html(chain.kind.unit_label()),
    );

    if blocks.is_empty() {
        body.push_str("<tr><td colspan=\"7\">No blocks or vertices recorded yet.</td></tr>");
    } else {
        for blk in blocks {
            let act = if chain.kind == ExplorerChainKind::Evm {
                if blk.pq_tx_count > 0 {
                    format!("{} txs ({} 0x50 PQ)", blk.tx_count, blk.pq_tx_count)
                } else {
                    format!("{} txs", blk.tx_count)
                }
            } else {
                blk.kind_label.clone()
            };
            let detail = if chain.kind == ExplorerChainKind::Evm {
                match (blk.gas_used, blk.gas_limit) {
                    (Some(u), Some(l)) => format!("{u} / {l} gas"),
                    _ => "-".to_string(),
                }
            } else if let Some(ep) = blk.epoch {
                format!("epoch {ep}")
            } else if let Some(qh) = blk.qchain_height {
                format!("Q#{qh}")
            } else {
                "-".to_string()
            };
            let badge_cls = if blk.pq_tx_count > 0
                || matches!(chain.kind, ExplorerChainKind::Quasar | ExplorerChainKind::Zk)
            {
                "badge badge-pq"
            } else {
                "badge"
            };
            let _ = write!(
                body,
                "<tr>\
                 <td class=\"mono\"><a href=\"/chain/{id_esc}/block/{h}\"><strong>#{h}</strong></a></td>\
                 <td><span class=\"{badge_cls}\">{badge}</span></td>\
                 <td class=\"mono\"><a href=\"/chain/{id_esc}/block/{h}\">{hash}</a></td>\
                 <td class=\"mono\">{parent}</td>\
                 <td class=\"mono\">{act}</td>\
                 <td class=\"mono\">{detail}</td>\
                 <td class=\"mono\">{ts}</td>\
                 </tr>",
                h = blk.height,
                badge = escape_html(&blk.badge),
                hash = escape_html(&short_hash(&blk.hash)),
                parent = escape_html(&short_hash(&blk.parent_hash)),
                act = escape_html(&act),
                detail = escape_html(&detail),
                ts = escape_html(&format_unix_utc(blk.timestamp)),
            );
        }
    }
    body.push_str("</tbody></table></div></div>");

    // Pure HTML link pagination (zero JS).
    body.push_str("<div class=\"pager\">");
    if before.is_some() {
        let _ = write!(
            body,
            "<a class=\"btn\" href=\"/chain/{id_esc}?limit={limit}\">&larr; Latest</a>"
        );
    } else {
        body.push_str("<span></span>");
    }
    if let Some(oldest) = blocks.last().and_then(|b| b.height.checked_sub(1)) {
        let _ = write!(
            body,
            "<a class=\"btn\" href=\"/chain/{id_esc}?before={oldest}&amp;limit={limit}\">Older &rarr;</a>"
        );
    }
    body.push_str("</div>");

    html_shell(brand, &chain.display_name, &body)
}

fn push_kv(out: &mut String, key: &str, val_html: &str) {
    let _ = write!(
        out,
        "<div class=\"kv-row\"><dt>{}</dt><dd>{}</dd></div>",
        escape_html(key),
        val_html
    );
}

fn push_kv_mono(out: &mut String, key: &str, val: &str) {
    let _ = write!(
        out,
        "<div class=\"kv-row\"><dt>{}</dt><dd class=\"mono\">{}</dd></div>",
        escape_html(key),
        escape_html(val)
    );
}

fn render_block_html(
    brand: ExplorerBrand,
    chain: &LiveChain,
    block: &BlockView,
    status: Option<&Value>,
) -> String {
    let mut body = String::with_capacity(8192);
    let id_esc = escape_html(&chain.meta.id);
    let unit = chain.kind.unit_label();

    let _ = write!(
        body,
        "<div class=\"crumbs\">\
         <a href=\"/\">Overview</a><span>/</span>\
         <a href=\"/chain/{id_esc}\">{cname}</a><span>/</span>\
         <span>{unit} #{h}</span>\
         </div>\
         <h1>{cname} {unit} #{h} <span class=\"badge badge-pq\">{badge}</span>",
        cname = escape_html(&chain.display_name),
        unit = escape_html(unit),
        h = block.height,
        badge = escape_html(&block.badge),
    );
    if block.pq_tx_count > 0 {
        let _ = write!(
            body,
            " <span class=\"badge badge-pq\">0x50 PQ · {} tx{}</span>",
            block.pq_tx_count,
            if block.pq_tx_count == 1 { "" } else { "s" }
        );
    }
    body.push_str("</h1>");

    // Top height navigation & JSON link.
    body.push_str("<div class=\"pager\" style=\"margin:0 0 18px\"><div>");
    if let Some(prev) = block.height.checked_sub(1) {
        let _ = write!(
            body,
            "<a class=\"btn\" href=\"/chain/{id_esc}/block/{prev}\">&larr; #{prev}</a> "
        );
    }
    if block.height < chain.height {
        let next = block.height + 1;
        let _ = write!(
            body,
            "<a class=\"btn\" href=\"/chain/{id_esc}/block/{next}\">#{next} &rarr;</a>"
        );
    }
    let _ = write!(
        body,
        "</div><a class=\"btn\" href=\"/v1/explore/chain/{id_esc}/block/{h}\">JSON</a></div>",
        h = block.height
    );

    // Core block/vertex header card.
    body.push_str("<div class=\"card\"><dl class=\"kv\">");
    push_kv_mono(&mut body, "Height", &block.height.to_string());
    push_kv_mono(&mut body, "Hash", &block.hash);
    if !block.parent_hash.is_empty() {
        let parent_esc = escape_html(&block.parent_hash);
        if block.height > 0 {
            let link = format!(
                "<a class=\"mono\" href=\"/chain/{id_esc}/block/{parent_esc}\">{parent_esc}</a>"
            );
            push_kv(&mut body, "Parent Hash", &link);
        } else {
            push_kv_mono(&mut body, "Parent Hash", &block.parent_hash);
        }
    }
    push_kv_mono(
        &mut body,
        "Timestamp",
        &format!("{} ({})", format_unix_utc(block.timestamp), block.timestamp),
    );
    push_kv(
        &mut body,
        "Kind",
        &format!("<span class=\"badge\">{}</span>", escape_html(&block.kind_label)),
    );

    if let Some(obj) = block.raw.as_object() {
        if let Some(sr) = get_hex_any(obj, &["stateRoot", "state_root"]) {
            push_kv_mono(&mut body, "State Root", &sr);
        }
        if let Some(pr) = get_hex_any(obj, &["payloadRoot", "transactionsRoot", "payload_root"]) {
            push_kv_mono(&mut body, "Payload / Tx Root", &pr);
        }
        if let Some(rr) = get_hex_any(obj, &["receiptsRoot"]) {
            push_kv_mono(&mut body, "Receipts Root", &rr);
        }
        if let Some(qh) = get_u64_any(obj, &["qchainHeight", "qchain_height"]) {
            let qtip = get_hex_any(obj, &["qchainTipHash", "qchain_tip_hash"]).unwrap_or_default();
            let qep = get_u64_any(obj, &["qchainEpoch", "qchain_epoch"]).unwrap_or(0);
            push_kv_mono(
                &mut body,
                "Quasar Finality Anchor",
                &format!("Q#{qh} · epoch {qep} · {}", short_hash(&qtip)),
            );
        }
    }
    body.push_str("</dl></div>");

    // Chain-kind-specific metadata & payload rendering.
    match chain.kind {
        ExplorerChainKind::Evm => render_evm_detail(&mut body, brand, block),
        ExplorerChainKind::Quasar => render_quasar_detail(&mut body, block, status),
        ExplorerChainKind::Ai => render_achain_detail(&mut body, block),
        ExplorerChainKind::Bridge => render_bchain_detail(&mut body, block),
        ExplorerChainKind::Mpc => render_mchain_detail(&mut body, block, status),
        ExplorerChainKind::Fhe => render_fchain_detail(&mut body, block),
        ExplorerChainKind::Zk => render_zchain_detail(&mut body, block, status),
        ExplorerChainKind::Platform => render_pchain_detail(&mut body, block),
        ExplorerChainKind::Exchange => render_xchain_detail(&mut body, block),
        ExplorerChainKind::Dex
        | ExplorerChainKind::Graph
        | ExplorerChainKind::Kms
        | ExplorerChainKind::Oracle => render_generic_native_detail(&mut body, chain.kind, block),
    }

    html_shell(
        brand,
        &format!("{} #{}", chain.display_name, block.height),
        &body,
    )
}

fn render_evm_detail(body: &mut String, brand: ExplorerBrand, block: &BlockView) {
    let Some(obj) = block.raw.as_object() else {
        return;
    };
    body.push_str("<h2>Execution &amp; Gas</h2><div class=\"card\"><dl class=\"kv\">");
    if let Some(miner) = get_hex_any(obj, &["miner"]) {
        push_kv_mono(body, "Coinbase / Proposer", &miner);
    }
    if let (Some(used), Some(limit)) = (block.gas_used, block.gas_limit) {
        let pct = if limit > 0 {
            ((used as u128 * 100) / limit as u128).min(100)
        } else {
            0
        };
        let gas_html = format!(
            "<span class=\"mono\">{used} / {limit} ({pct}%)</span>\
             <div class=\"bar\"><div class=\"bar-fill\" style=\"width:{pct}%\"></div></div>"
        );
        push_kv(body, "Gas Used / Limit", &gas_html);
    }
    if let Some(bf) = get_u64_any(obj, &["baseFeePerGas"]) {
        push_kv_mono(body, "Base Fee Per Gas", &format!("{bf} wei"));
    }
    if let Some(cost) = get_u64_any(obj, &["blockGasCost"]) {
        push_kv_mono(body, "Block Gas Cost", &cost.to_string());
    }
    if let Some(sz) = get_u64_any(obj, &["size"]) {
        push_kv_mono(body, "Encoded Size", &format!("{sz} bytes"));
    }
    body.push_str("</dl></div>");

    let txs = obj
        .get("transactions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let _ = write!(
        body,
        "<h2>Transactions ({})</h2><div class=\"card\"><div class=\"table-wrap\"><table><thead><tr>\
         <th>Tx Hash</th><th>Type / PQ Scheme</th><th>From</th><th>To</th><th>Value ({})</th><th>Gas</th><th>Nonce</th>\
         </tr></thead><tbody>",
        txs.len(),
        escape_html(brand.symbol()),
    );
    if txs.is_empty() {
        body.push_str("<tr><td colspan=\"7\">No transactions in this block.</td></tr>");
    } else {
        for tx in &txs {
            if let Some(t_obj) = tx.as_object() {
                let hash = get_hex_any(t_obj, &["hash"]).unwrap_or_default();
                let (type_label, is_pq) = format_evm_tx_type_badge(tx);
                let from = get_hex_any(t_obj, &["from"]).unwrap_or_else(|| "-".into());
                let to = get_hex_any(t_obj, &["to"]).unwrap_or_else(|| "Contract Create".into());
                let value = get_hex_any(t_obj, &["value"]).unwrap_or_else(|| "0x0".into());
                let gas = get_u64_any(t_obj, &["gas"]).unwrap_or(0);
                let nonce = get_u64_any(t_obj, &["nonce"]).unwrap_or(0);
                let badge_cls = if is_pq { "badge badge-pq" } else { "badge" };
                let _ = write!(
                    body,
                    "<tr>\
                     <td class=\"mono\">{hash}</td>\
                     <td><span class=\"{badge_cls}\">{type_label}</span></td>\
                     <td class=\"mono\">{from}</td>\
                     <td class=\"mono\">{to}</td>\
                     <td class=\"mono\">{val}</td>\
                     <td class=\"mono\">{gas}</td>\
                     <td class=\"mono\">{nonce}</td>\
                     </tr>",
                    hash = escape_html(&short_hash(&hash)),
                    type_label = escape_html(type_label),
                    from = escape_html(&short_hash(&from)),
                    to = escape_html(&short_hash(&to)),
                    val = escape_html(&value),
                );
            } else if let Some(h) = tx.as_str() {
                let _ = write!(
                    body,
                    "<tr><td class=\"mono\" colspan=\"7\">{}</td></tr>",
                    escape_html(h)
                );
            }
        }
    }
    body.push_str("</tbody></table></div></div>");
}

fn render_quasar_detail(body: &mut String, block: &BlockView, status: Option<&Value>) {
    let Some(obj) = block.raw.as_object() else {
        return;
    };
    body.push_str("<h2>Quasar Finality (QUASAR-Q-BLOCK-V1)</h2><div class=\"card\"><dl class=\"kv\">");
    push_kv(
        body,
        "Transcript Customization",
        "<span class=\"badge badge-pq\">QUASAR-Q-BLOCK-V1</span>",
    );
    let epoch = get_u64_any(obj, &["epoch"])
        .or_else(|| status.and_then(|s| s.get("epoch")).and_then(value_as_u64))
        .unwrap_or(0);
    push_kv_mono(body, "Epoch", &epoch.to_string());
    if let Some(round) = get_u64_any(obj, &["roundOrView", "round_or_view"]) {
        push_kv_mono(body, "Round / View", &round.to_string());
    }
    if let Some(parents) = obj.get("parents").and_then(Value::as_array) {
        let joined: Vec<String> = parents.iter().filter_map(value_as_hex).collect();
        if !joined.is_empty() {
            push_kv_mono(body, "DAG Parents", &joined.join(", "));
        }
    }
    if let Some(th) = get_hex_any(obj, &["transcriptHash"]) {
        push_kv_mono(body, "TupleHash256 Transcript", &th);
    }
    if let Some(sb) = get_hex_any(obj, &["signerBitmapCommitment"]) {
        push_kv_mono(body, "Quorum Signer Bitmap Commitment", &sb);
    }
    if let Some(zr) = get_hex_any(obj, &["zchainStateRoot"]) {
        push_kv_mono(body, "Z-Chain State Root", &zr);
    }
    if let Some(vr) = get_hex_any(obj, &["validatorSetRoot"]) {
        push_kv_mono(body, "Validator Set Root", &vr);
    }
    if let Some(cr) = get_hex_any(obj, &["committeeRoot"]) {
        push_kv_mono(body, "Committee Root", &cr);
    }
    if let Some(dkg) = get_hex_any(obj, &["dkgTranscriptRoot"]) {
        push_kv_mono(body, "DKG Transcript Root", &dkg);
    }
    if let Some(gpk) = get_hex_any(obj, &["groupPublicKeyHash"]) {
        push_kv_mono(body, "Group Public Key Hash (SHA3-384)", &gpk);
    }
    if let Some(da) = get_hex_any(obj, &["daRoot"]) {
        push_kv_mono(body, "DA Root", &da);
    }
    let fin_scheme = match get_u64_any(obj, &["finalitySchemeId"]) {
        Some(0x52) => "Pulsar-65 (0x52 · FIPS 204 ML-DSA-65)",
        Some(0x53) => "Pulsar-87 (0x53 · FIPS 204 ML-DSA-87)",
        _ => "Pulsar-65 Strict PQ",
    };
    push_kv_mono(body, "Finality Scheme", fin_scheme);
    let proof_policy = match get_u64_any(obj, &["proofPolicyId"]) {
        Some(0x10) => "STARK-FRI-SHA3-PQ (0x10)",
        _ => "STARK-FRI-SHA3-PQ",
    };
    push_kv_mono(body, "Proof Policy", proof_policy);
    if let Some(sig) = get_hex_any(obj, &["pulsarThresholdSignature"]) {
        let byte_len = sig.trim_start_matches("0x").len() / 2;
        push_kv_mono(
            body,
            "Pulsar Threshold Signature",
            &format!("{} ({byte_len} bytes)", short_hash(&sig)),
        );
    }
    body.push_str("</dl></div>");
}

fn render_achain_detail(body: &mut String, block: &BlockView) {
    body.push_str("<h2>PoAI Attestation &amp; Compute Vertex</h2><div class=\"card\"><dl class=\"kv\">");
    push_kv(body, "Subsystem", "<span class=\"badge badge-pq\">POAI · A-Chain</span>");
    if let Some(payload) = block.raw.get("payload").and_then(Value::as_object) {
        if let Some(op) = get_str_any(payload, &["op"]) {
            push_kv_mono(body, "Operation", &op);
        }
        let inner = payload
            .get("attestation")
            .or_else(|| payload.get("model"))
            .and_then(Value::as_object)
            .unwrap_or(payload);
        for (label, keys) in [
            ("Attestation ID", &["attestation_id", "attestationId"][..]),
            ("Model ID", &["model_id", "modelId"][..]),
            ("Worker ID", &["worker_id", "workerId"][..]),
            ("Input Hash", &["input_hash", "inputHash"][..]),
            ("Output Hash", &["output_hash", "outputHash"][..]),
            ("TEE Quote Hash", &["tee_quote_hash", "teeQuoteHash"][..]),
            ("Weights Hash", &["weights_hash", "weightsHash"][..]),
            ("Publisher", &["publisher"][..]),
            ("License", &["license"][..]),
            ("Signature Scheme", &["sig_scheme", "sigScheme"][..]),
        ] {
            if let Some(v) = get_hex_any(inner, keys).or_else(|| get_str_any(inner, keys)) {
                push_kv_mono(body, label, &v);
            }
        }
        if let Some(cu) = get_u64_any(inner, &["compute_units", "computeUnits"]) {
            push_kv_mono(body, "Compute Units", &cu.to_string());
        }
        if let Some(ep) = get_u64_any(inner, &["epoch"]) {
            push_kv_mono(body, "PoAI Epoch", &ep.to_string());
        }
        if let Some(ver) = inner.get("verified").and_then(Value::as_bool) {
            push_kv_mono(
                body,
                "ML-DSA-65 Verified",
                if ver { "true" } else { "false" },
            );
        }
    } else {
        push_kv_mono(body, "Vertex State", "Genesis / No payload");
    }
    body.push_str("</dl></div>");
}

fn render_bchain_detail(body: &mut String, block: &BlockView) {
    body.push_str("<h2>Warp / Cross-Chain Bridge Message</h2><div class=\"card\"><dl class=\"kv\">");
    push_kv(body, "Subsystem", "<span class=\"badge badge-pq\">WARP BRIDGE · B-Chain</span>");
    if let Some(payload) = block.raw.get("payload").and_then(Value::as_object) {
        if let Some(op) = get_str_any(payload, &["op"]) {
            push_kv_mono(body, "Bridge Op", &op);
        }
        let inner = payload
            .get("transfer")
            .and_then(Value::as_object)
            .unwrap_or(payload);
        for (label, keys) in [
            ("Transfer ID", &["transfer_id", "transferId"][..]),
            ("Token", &["token"][..]),
            ("Sender", &["sender"][..]),
            ("Recipient", &["recipient"][..]),
            ("Amount", &["amount"][..]),
            ("Status", &["status"][..]),
            ("Lock Tx Hash", &["lock_tx_hash", "lockTxHash"][..]),
            ("Warp Proof Hash", &["warp_proof_hash", "warpProofHash"][..]),
            ("Mint Tx Hash", &["mint_tx_hash", "mintTxHash"][..]),
        ] {
            if let Some(v) = get_hex_any(inner, keys).or_else(|| get_str_any(inner, keys)) {
                push_kv_mono(body, label, &v);
            }
        }
        if let Some(src) = get_u64_any(inner, &["source_chain_id", "sourceChainId"]) {
            push_kv_mono(body, "Source Chain ID", &src.to_string());
        }
        if let Some(dst) = get_u64_any(inner, &["dest_chain_id", "destChainId"]) {
            push_kv_mono(body, "Destination Chain ID", &dst.to_string());
        }
        if let Some(atts) = inner.get("attestations").and_then(Value::as_array) {
            push_kv_mono(body, "Warp Attestations", &atts.len().to_string());
        }
    } else {
        push_kv_mono(body, "Bridge State", "Genesis / No payload");
    }
    body.push_str("</dl></div>");
}

fn render_mchain_detail(body: &mut String, block: &BlockView, status: Option<&Value>) {
    body.push_str("<h2>MPC / Threshold Ceremony</h2><div class=\"card\"><dl class=\"kv\">");
    push_kv(body, "Subsystem", "<span class=\"badge badge-pq\">MPC / THRESHOLD · M/T-Chain</span>");
    if let Some(payload) = block.raw.get("payload").and_then(Value::as_object) {
        if let Some(op) = get_str_any(payload, &["op"]) {
            push_kv_mono(body, "Ceremony Op", &op);
        }
        let inner = payload
            .get("request")
            .and_then(Value::as_object)
            .unwrap_or(payload);
        for (label, keys) in [
            ("Request ID", &["request_id", "requestId"][..]),
            ("Key Set ID", &["key_set_id", "keySetId"][..]),
            ("Protocol", &["protocol"][..]),
            ("Message Hash", &["message_hash", "messageHash"][..]),
            ("Requester", &["requester"][..]),
            ("Status", &["status"][..]),
        ] {
            if let Some(v) = get_hex_any(inner, keys).or_else(|| get_str_any(inner, keys)) {
                push_kv_mono(body, label, &v);
            }
        }
        if let (Some(t), Some(n)) = (
            get_u64_any(inner, &["threshold"]),
            get_u64_any(inner, &["committee_size", "committeeSize"]),
        ) {
            push_kv_mono(body, "Threshold / Committee", &format!("{t} of {n}"));
        }
    } else {
        push_kv_mono(body, "Ceremony State", "Genesis / No payload");
    }
    if let Some(st) = status.and_then(Value::as_object) {
        if let Some(prots) = st.get("supportedProtocols").and_then(Value::as_array) {
            let names: Vec<&str> = prots.iter().filter_map(Value::as_str).collect();
            if !names.is_empty() {
                push_kv_mono(body, "Supported Protocols", &names.join(", "));
            }
        }
    }
    body.push_str("</dl></div>");
}

fn render_fchain_detail(body: &mut String, block: &BlockView) {
    body.push_str("<h2>FHE Confidential Compute Ciphertext</h2><div class=\"card\"><dl class=\"kv\">");
    push_kv(body, "Subsystem", "<span class=\"badge badge-pq\">FHE · F-Chain</span>");
    if let Some(payload) = block.raw.get("payload").and_then(Value::as_object) {
        let inner = payload
            .get("task")
            .and_then(Value::as_object)
            .unwrap_or(payload);
        for (label, keys) in [
            ("Task ID", &["task_id", "taskId"][..]),
            ("FHE Scheme", &["scheme", "fheScheme"][..]),
            ("Operation", &["operation"][..]),
            ("Ciphertext Digest", &["ciphertext_digest", "ciphertextDigest"][..]),
            ("Eval Key ID", &["eval_key_id", "evalKeyId"][..]),
            ("Requester", &["requester"][..]),
            ("Status", &["status"][..]),
            ("Result Commitment", &["result_commitment", "resultCommitment"][..]),
        ] {
            if let Some(v) = get_hex_any(inner, keys).or_else(|| get_str_any(inner, keys)) {
                push_kv_mono(body, label, &v);
            }
        }
        if let Some(sz) = get_u64_any(inner, &["ciphertext_bytes", "ciphertextBytes"]) {
            push_kv_mono(body, "Ciphertext Size", &format!("{sz} bytes"));
        }
    } else {
        push_kv_mono(body, "FHE State", "Genesis / No ciphertext task");
    }
    body.push_str("</dl></div>");
}

fn render_zchain_detail(body: &mut String, block: &BlockView, status: Option<&Value>) {
    body.push_str("<h2>ZK STARK-PQ Shielded Proof Metadata</h2><div class=\"card\"><dl class=\"kv\">");
    push_kv(
        body,
        "Proof Policy",
        "<span class=\"badge badge-pq\">ZK STARK-PQ · STARK-FRI-SHA3-PQ (0x10)</span>",
    );
    if let Some(payload) = block.raw.get("payload").and_then(Value::as_object) {
        for (label, keys) in [
            ("Operation", &["op"][..]),
            ("Proof System", &["proof_system", "proofSystem"][..]),
            ("Proof Digest", &["proof_digest", "proofDigest"][..]),
            ("Note Commitment", &["note_commitment", "noteCommitment"][..]),
            ("Nullifier", &["nullifier"][..]),
            ("New Note Root", &["new_note_root", "newNoteRoot"][..]),
        ] {
            if let Some(v) = get_hex_any(payload, keys).or_else(|| get_str_any(payload, keys)) {
                push_kv_mono(body, label, &v);
            }
        }
    } else {
        push_kv_mono(body, "Shielded State", "Genesis / No proof payload");
    }
    if let Some(st) = status.and_then(Value::as_object) {
        if let Some(nr) = get_hex_any(st, &["noteRoot"]) {
            push_kv_mono(body, "Current Note Root", &nr);
        }
        if let Some(vp) = get_u64_any(st, &["verifiedProofs"]) {
            push_kv_mono(body, "Total Verified STARK-PQ Proofs", &vp.to_string());
        }
    }
    body.push_str("</dl></div>");
}

fn render_pchain_detail(body: &mut String, block: &BlockView) {
    body.push_str("<h2>P-Chain Linear Validator Metadata</h2><div class=\"card\"><dl class=\"kv\">");
    push_kv(body, "Consensus Model", "<span class=\"badge\">LINEAR / P-CHAIN</span>");
    if let Some(obj) = block.raw.as_object() {
        for (label, keys) in [
            ("Proposer", &["proposer", "validatorId", "nodeID"][..]),
            ("Epoch", &["epoch"][..]),
            ("Staked Amount", &["stakedAmount", "stake"][..]),
            ("Validator Count", &["validatorCount"][..]),
        ] {
            if let Some(v) = get_str_any(obj, keys)
                .or_else(|| get_u64_any(obj, keys).map(|n| n.to_string()))
            {
                push_kv_mono(body, label, &v);
            }
        }
        if let Some(txs) = obj
            .get("txs")
            .or_else(|| obj.get("transactions"))
            .and_then(Value::as_array)
        {
            push_kv_mono(body, "Linear Transactions", &txs.len().to_string());
        }
    }
    body.push_str("</dl></div>");
    render_raw_payload_if_present(body, block);
}

fn render_xchain_detail(body: &mut String, block: &BlockView) {
    body.push_str("<h2>X-Chain UTXO / Asset Vertex Metadata</h2><div class=\"card\"><dl class=\"kv\">");
    push_kv(body, "Consensus Model", "<span class=\"badge\">UTXO / X-CHAIN</span>");
    if let Some(obj) = block.raw.as_object() {
        if let Some(parents) = obj.get("parents").and_then(Value::as_array) {
            let ids: Vec<String> = parents.iter().filter_map(value_as_hex).collect();
            if !ids.is_empty() {
                push_kv_mono(body, "Vertex Parents", &ids.join(", "));
            }
        }
        for (label, keys) in [
            ("Asset ID", &["assetId", "asset_id"][..]),
            ("Inputs", &["inputCount"][..]),
            ("Outputs", &["outputCount"][..]),
        ] {
            if let Some(v) = get_str_any(obj, keys)
                .or_else(|| get_u64_any(obj, keys).map(|n| n.to_string()))
            {
                push_kv_mono(body, label, &v);
            }
        }
        if let Some(utxos) = obj.get("utxos").or_else(|| obj.get("outputs")).and_then(Value::as_array) {
            push_kv_mono(body, "UTXO Outputs", &utxos.len().to_string());
        }
        if let Some(txs) = obj
            .get("txs")
            .or_else(|| obj.get("transactions"))
            .and_then(Value::as_array)
        {
            push_kv_mono(body, "Vertex Transactions", &txs.len().to_string());
        }
    }
    body.push_str("</dl></div>");
    render_raw_payload_if_present(body, block);
}

fn render_generic_native_detail(body: &mut String, kind: ExplorerChainKind, block: &BlockView) {
    let _ = write!(
        body,
        "<h2>{} Metadata</h2><div class=\"card\"><dl class=\"kv\">",
        escape_html(kind.badge())
    );
    push_kv(
        body,
        "Chain Kind",
        &format!("<span class=\"badge\">{}</span>", escape_html(kind.badge())),
    );
    body.push_str("</dl></div>");
    render_raw_payload_if_present(body, block);
}

fn render_raw_payload_if_present(body: &mut String, block: &BlockView) {
    if let Some(payload) = block.raw.get("payload") {
        if !payload.is_null() {
            if let Ok(pretty) = serde_json::to_string_pretty(payload) {
                let _ = write!(
                    body,
                    "<h2>Payload</h2><div class=\"card\"><pre class=\"json\">{}</pre></div>",
                    escape_html(&pretty)
                );
            }
        }
    }
}

fn render_not_found_html(brand: ExplorerBrand, message: &str) -> String {
    let body = format!(
        "<h1>404 — {}</h1>\
         <p class=\"lead\">The requested resource was not found on {}.</p>\
         <p><a class=\"btn\" href=\"/\">&larr; Back to Overview</a></p>",
        escape_html(message),
        escape_html(brand.title()),
    );
    html_shell(brand, "Not Found", &body)
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evm::Evm;
    use crate::native_chains::{MpcCommitteeMember, MpcCommitteeSnapshot, NativeChainSuite};
    use crate::qchain::{
        group_public_key_hash, EpochCommitment, QBlock, QChainVm, FINALITY_SCHEME_PULSAR65,
        HASH_SUITE_SHA3_NIST, IDENTITY_SCHEME_MLDSA65, PROFILE_STRICT_PQ,
        PROOF_POLICY_STARK_FRI_SHA3_PQ,
    };
    use crate::vm::{Block as VmBlock, Error as VmError, Id};
    use ml_dsa::{ExpandedSigningKey, MlDsa65, Seed};

    /// Lightweight custom VM for testing P-Chain (linear), X-Chain (UTXO),
    /// D/G/K/O chains, synthetic EIP-2718 `0x50` PQ EVM blocks, and XSS payloads.
    struct SyntheticVm {
        name: &'static str,
        version: String,
        tip_id: Id,
        tip_height: u64,
        block_json: Value,
    }

    struct SyntheticBlock {
        id: Id,
        parent: Id,
        height: u64,
        ts: u64,
    }

    impl VmBlock for SyntheticBlock {
        fn id(&self) -> Id {
            self.id
        }
        fn parent(&self) -> Id {
            self.parent
        }
        fn height(&self) -> u64 {
            self.height
        }
        fn timestamp(&self) -> u64 {
            self.ts
        }
        fn bytes(&self) -> Vec<u8> {
            vec![1, 2, 3, 4]
        }
        fn state_root(&self) -> Id {
            [0xaa; 32]
        }
        fn payload_root(&self) -> Id {
            [0xbb; 32]
        }
    }

    impl Vm for SyntheticVm {
        fn name(&self) -> &'static str {
            self.name
        }
        fn version(&self) -> String {
            self.version.clone()
        }
        fn build(&self) -> Result<Box<dyn VmBlock>, VmError> {
            Err(VmError::Empty)
        }
        fn parse(&self, _: &[u8]) -> Result<Box<dyn VmBlock>, VmError> {
            Err(VmError::NotFound)
        }
        fn get(&self, id: &Id) -> Result<Box<dyn VmBlock>, VmError> {
            if *id == self.tip_id {
                Ok(Box::new(SyntheticBlock {
                    id: self.tip_id,
                    parent: [0x11; 32],
                    height: self.tip_height,
                    ts: 1_760_000_000,
                }))
            } else {
                Err(VmError::NotFound)
            }
        }
        fn verify(&self, _: &Id) -> Result<(), VmError> {
            Ok(())
        }
        fn accept(&self, _: &Id) -> Result<(), VmError> {
            Ok(())
        }
        fn reject(&self, _: &Id) -> Result<(), VmError> {
            Ok(())
        }
        fn set_preference(&self, _: &Id) -> Result<(), VmError> {
            Ok(())
        }
        fn last_accepted(&self) -> Id {
            self.tip_id
        }
        fn block_id_at(&self, height: u64) -> Result<Id, VmError> {
            if height == self.tip_height {
                Ok(self.tip_id)
            } else {
                Err(VmError::NotFound)
            }
        }
        fn call(&self, method: &str, _params: &Value) -> Result<Value, VmError> {
            if method == "eth_blockNumber" {
                return Ok(json!(format!("0x{:x}", self.tip_height)));
            }
            if method == "eth_getBlockByNumber"
                || method == "eth_getBlockByHash"
                || method.ends_with(".getBlockByHeight")
                || method.ends_with(".getBlock")
            {
                return Ok(self.block_json.clone());
            }
            if method.ends_with(".getHeight") {
                return Ok(json!({ "height": self.tip_height }));
            }
            Err(VmError::NoMethod(method.to_string()))
        }
    }

    fn build_full_multi_brand_rpc() -> Rpc {
        let mut rpc = Rpc::new(1, "hanzod/v0.6.24");

        // 9 EVM chains across Lux, Hanzo, Zoo (Mainnet / Testnet / Devnet).
        let evm_slots = [
            ("C", "lux/mainnet", "lux", "mainnet", 1u32, 96369u64, vec!["C", "C-MAINNET"]),
            ("C-TESTNET", "lux/testnet", "lux", "testnet", 2, 96368, vec!["C-TESTNET"]),
            ("C-DEVNET", "lux/devnet", "lux", "devnet", 3, 96367, vec!["C-DEVNET"]),
            ("HANZO", "hanzo/mainnet", "hanzo", "mainnet", 1, 36963, vec!["HANZO", "HANZO-MAINNET"]),
            ("HANZO-TESTNET", "hanzo/testnet", "hanzo", "testnet", 2, 36962, vec!["HANZO-TESTNET"]),
            ("HANZO-DEVNET", "hanzo/devnet", "hanzo", "devnet", 3, 36964, vec!["HANZO-DEVNET"]),
            ("ZOO", "zoo/mainnet", "zoo", "mainnet", 1, 200200, vec!["ZOO", "ZOO-MAINNET"]),
            ("ZOO-TESTNET", "zoo/testnet", "zoo", "testnet", 2, 200201, vec!["ZOO-TESTNET"]),
            ("ZOO-DEVNET", "zoo/devnet", "zoo", "devnet", 3, 200202, vec!["ZOO-DEVNET"]),
        ];
        for (id, name, brand, net, nid, cid, aliases) in evm_slots {
            let vm: Arc<dyn Vm> = Arc::new(Evm::new(lux_evm::genesis::localnet()));
            let meta = ChainMeta::evm(
                id,
                name,
                brand,
                net,
                nid,
                cid,
                aliases.iter().map(|s| (*s).to_string()).collect(),
            );
            rpc = rpc.with_meta(id, vm.clone(), meta);
            for alias in aliases.into_iter().skip(1) {
                rpc = rpc.with_alias(alias, id, vm.clone());
            }
        }

        // 6 real embedded native chains (Q, B, M/T, F, Z, A) with real committed blocks!
        let genesis_tip = [0x01u8; 32];
        let qchain = Arc::new(QChainVm::new_in_memory(genesis_tip));
        let seed = Seed::from([0x42u8; 32]);
        let sk = ExpandedSigningKey::<MlDsa65>::from_seed(&seed);
        let group_pk = sk.verifying_key().encode().to_vec();
        let gpk_hash = group_public_key_hash(&group_pk);
        let epoch_comm = EpochCommitment {
            epoch: 7,
            zchain_state_root: [0x11; 48],
            validator_set_root: [0x22; 48],
            committee_root: [0x33; 48],
            dkg_transcript_root: [0x44; 48],
            group_public_key_hash: gpk_hash,
            group_public_key: group_pk,
        };
        qchain.register_epoch_commitment(epoch_comm.clone()).unwrap();

        let mut qblk = QBlock {
            version: 1,
            profile_id: PROFILE_STRICT_PQ,
            network_id: 1,
            chain_id: 1,
            height: 1,
            round_or_view: 3,
            parent_qblock_hash: genesis_tip,
            state_root: [0x55; 48],
            zchain_state_root: epoch_comm.zchain_state_root,
            validator_set_root: epoch_comm.validator_set_root,
            committee_root: epoch_comm.committee_root,
            dkg_transcript_root: epoch_comm.dkg_transcript_root,
            group_public_key_hash: epoch_comm.group_public_key_hash,
            payload_root: [0x66; 48],
            da_root: [0x77; 48],
            signer_bitmap_commitment: [0x88; 48],
            hash_suite_id: HASH_SUITE_SHA3_NIST,
            identity_scheme_id: IDENTITY_SCHEME_MLDSA65,
            finality_scheme_id: FINALITY_SCHEME_PULSAR65,
            proof_policy_id: PROOF_POLICY_STARK_FRI_SHA3_PQ,
            proof_backend_id: 1,
            proof_format_id: 1,
            verifier_id: 1,
            pulsar_threshold_signature: Vec::new(),
        };
        let transcript = qblk.transcript_hash();
        let sig = sk.sign_deterministic(&transcript, &[]).unwrap();
        qblk.pulsar_threshold_signature = sig.encode().to_vec();
        qchain.accept_qblock(qblk).unwrap();

        let committee_provider: crate::native_chains::MpcCommitteeProvider =
            Arc::new(|| MpcCommitteeSnapshot {
            epoch: 7,
            threshold: 4,
            members: vec![
                MpcCommitteeMember { seat: 0, node_id: "node-0".into(), connected: true },
                MpcCommitteeMember { seat: 1, node_id: "node-1".into(), connected: true },
                MpcCommitteeMember { seat: 2, node_id: "node-2".into(), connected: true },
                MpcCommitteeMember { seat: 3, node_id: "node-3".into(), connected: true },
                MpcCommitteeMember { seat: 4, node_id: "node-4".into(), connected: true },
            ],
        });
        let suite = NativeChainSuite::new_in_memory(qchain, committee_provider);

        // Commit 1 real block on A, B, M, F, Z!
        suite
            .achain
            .call(
                "avm.submitAttestation",
                &json!({
                    "modelId": "zen7-35b-a3b",
                    "workerId": "worker-dgx-01",
                    "inputHash": format!("0x{}", "aa".repeat(32)),
                    "outputHash": format!("0x{}", "bb".repeat(32)),
                    "computeUnits": 4096,
                    "epoch": 7,
                    "nonce": 1
                }),
            )
            .unwrap();
        suite
            .bchain
            .call(
                "bvm.submitLockProof",
                &json!({
                    "sourceChainId": 96369,
                    "destChainId": 36963,
                    "token": "LUX",
                    "sender": "0x1111111111111111111111111111111111111111",
                    "recipient": "0x2222222222222222222222222222222222222222",
                    "amount": "1000000000000000000",
                    "lockTxHash": format!("0x{}", "cc".repeat(32)),
                    "nonce": 1
                }),
            )
            .unwrap();
        suite
            .mchain
            .call(
                "mvm.submitSignRequest",
                &json!({
                    "protocol": "pulsar65",
                    "messageHash": format!("0x{}", "dd".repeat(32)),
                    "requester": "0x3333333333333333333333333333333333333333",
                    "nonce": 1
                }),
            )
            .unwrap();
        suite
            .fchain
            .call(
                "fvm.submitCiphertextTask",
                &json!({
                    "scheme": "tfhe",
                    "operation": "encrypted_add",
                    "ciphertextDigest": format!("0x{}", "ee".repeat(32)),
                    "ciphertextBytes": 8192,
                    "requester": "0x4444444444444444444444444444444444444444",
                    "nonce": 1
                }),
            )
            .unwrap();
        suite
            .zchain
            .call(
                "zvm.verifyProof",
                &json!({
                    "proofSystem": "stark-fri-sha3",
                    "proof": format!("0x{}", "ab".repeat(64)),
                    "noteCommitment": format!("0x{}", "12".repeat(32)),
                    "nullifier": format!("0x{}", "34".repeat(32)),
                    "commit": true
                }),
            )
            .unwrap();

        rpc = suite.register_on_rpc(rpc);

        // Register P-Chain (linear) and X-Chain (UTXO) as additional Lux native chains.
        let p_vm: Arc<dyn Vm> = Arc::new(SyntheticVm {
            name: "P",
            version: "pchain/linear-v1".into(),
            tip_id: [0x91; 32],
            tip_height: 12,
            block_json: json!({
                "height": 12,
                "hash": format!("0x{}", "91".repeat(32)),
                "parentHash": format!("0x{}", "90".repeat(32)),
                "timestamp": 1760000100u64,
                "proposer": "NodeID-P1",
                "epoch": 7,
                "stakedAmount": "500000 LUX",
                "validatorCount": 5,
                "txs": [{"txId": "0xabc", "type": "AddValidatorTx"}]
            }),
        });
        rpc = rpc.with_meta(
            "p",
            p_vm,
            ChainMeta::native("P", "P-Chain", "platform", vec!["P".into()]),
        );

        let x_vm: Arc<dyn Vm> = Arc::new(SyntheticVm {
            name: "X",
            version: "xchain/utxo-v1".into(),
            tip_id: [0x92; 32],
            tip_height: 24,
            block_json: json!({
                "height": 24,
                "hash": format!("0x{}", "92".repeat(32)),
                "parentHash": format!("0x{}", "91".repeat(32)),
                "parents": [format!("0x{}", "91".repeat(32)), format!("0x{}", "90".repeat(32))],
                "timestamp": 1760000200u64,
                "assetId": "LUX-NATIVE-ASSET",
                "utxos": [{"output": "1000 LUX", "owner": "X-lux1abc"}],
                "txs": [{"txId": "0xdef", "type": "BaseTx"}]
            }),
        });
        rpc = rpc.with_meta(
            "x",
            x_vm,
            ChainMeta::native("X", "X-Chain", "exchange", vec!["X".into()]),
        );

        rpc
    }

    fn assert_zero_js(html: &str, context: &str) {
        let low = html.to_ascii_lowercase();
        assert!(!low.contains("<script"), "{context}: HTML must never contain <script>");
        assert!(!low.contains("javascript:"), "{context}: HTML must never contain javascript: URI");
        assert!(!low.contains(".js\""), "{context}: HTML must never reference .js assets");
        assert!(!low.contains(".mjs"), "{context}: HTML must never reference .mjs assets");
        assert!(!low.contains(".jsx"), "{context}: HTML must never reference .jsx assets");
        assert!(!low.contains("onerror="), "{context}: HTML must never contain inline event handlers");
        assert!(!low.contains("onclick="), "{context}: HTML must never contain inline onclick");
    }

    #[test]
    fn brand_resolution_and_strict_host_isolation() {
        assert_eq!(ExplorerBrand::from_host(Some("explore.lux.network")), Some(ExplorerBrand::Lux));
        assert_eq!(ExplorerBrand::from_host(Some("explorer.lux.network:443")), Some(ExplorerBrand::Lux));
        assert_eq!(ExplorerBrand::from_host(Some("explore.hanzo.ai")), Some(ExplorerBrand::Hanzo));
        assert_eq!(ExplorerBrand::from_host(Some("explore.hanzo.network")), Some(ExplorerBrand::Hanzo));
        assert_eq!(ExplorerBrand::from_host(Some("explore.zoo.network")), Some(ExplorerBrand::Zoo));
        assert_eq!(ExplorerBrand::from_host(Some("explorer.zoo.ngo")), Some(ExplorerBrand::Zoo));

        // Spoofed / lookalike hosts must never match a brand.
        assert_eq!(ExplorerBrand::from_host(Some("evil-lux.network")), None);
        assert_eq!(ExplorerBrand::from_host(Some("lux.network.evil.com")), None);
        assert_eq!(ExplorerBrand::from_host(Some("hanzo.ai.attacker.org")), None);
        assert_eq!(ExplorerBrand::from_host(Some("127.0.0.1:19630")), None);

        assert!(is_explorer_host(Some("explore.lux.network")));
        assert!(is_explorer_host(Some("explorer.hanzo.ai:8443")));
        assert!(!is_explorer_host(Some("api.lux.network")));
        assert!(!is_explorer_host(Some("127.0.0.1:19630")));

        let rpc = build_full_multi_brand_rpc();

        // 1. Lux host sees ONLY Lux chains (C, C-TESTNET, C-DEVNET, Q, A, B, M, F, Z, P, X) — NEVER Hanzo or Zoo.
        let lux_home = rpc.dispatch_http("GET", "/", Some("explore.lux.network"), b"");
        assert_eq!(lux_home.status, 200);
        assert_eq!(lux_home.content_type, "text/html; charset=utf-8");
        let lux_html = String::from_utf8(lux_home.body).unwrap();
        assert_zero_js(&lux_html, "lux home");
        assert!(lux_html.contains("Lux Explorer"));
        assert!(lux_html.contains("Lux C-Chain"));
        assert!(lux_html.contains("Q-Chain"));
        assert!(lux_html.contains("A-Chain"));
        assert!(lux_html.contains("B-Chain"));
        assert!(lux_html.contains("M-Chain"));
        assert!(lux_html.contains("F-Chain"));
        assert!(lux_html.contains("Z-Chain"));
        assert!(lux_html.contains("P-Chain"));
        assert!(lux_html.contains("X-Chain"));
        let lux_low = lux_html.to_ascii_lowercase();
        assert!(!lux_low.contains("hanzo"), "Lux explorer leaked Hanzo");
        assert!(!lux_low.contains("zoo"), "Lux explorer leaked Zoo");

        // Cross-brand chain routes must return 404 on Lux host.
        assert_eq!(rpc.dispatch_http("GET", "/chain/HANZO", Some("explore.lux.network"), b"").status, 404);
        assert_eq!(rpc.dispatch_http("GET", "/chain/ZOO", Some("explore.lux.network"), b"").status, 404);
        assert_eq!(
            rpc.dispatch_http("GET", "/v1/explore/chain/HANZO/blocks", Some("explore.lux.network"), b"").status,
            404
        );

        // 2. Hanzo host (.hanzo.ai and .hanzo.network) sees ONLY Hanzo (36963, 36962, 36964) — NEVER Lux or Zoo.
        for host in ["explore.hanzo.ai", "explorer.hanzo.network"] {
            let h_home = rpc.dispatch_http("GET", "/", Some(host), b"");
            assert_eq!(h_home.status, 200);
            assert_eq!(h_home.content_type, "text/html; charset=utf-8");
            let h_html = String::from_utf8(h_home.body).unwrap();
            assert_zero_js(&h_html, host);
            assert!(h_html.contains("Hanzo Explorer"));
            assert!(h_html.contains("36963"));
            assert!(h_html.contains("36962"));
            assert!(h_html.contains("36964"));
            let h_low = h_html.to_ascii_lowercase();
            assert!(!h_low.contains("lux"), "{host} leaked Lux");
            assert!(!h_low.contains("zoo"), "{host} leaked Zoo");

            let h_json_resp = rpc.dispatch_http("GET", "/v1/explore/chains", Some(host), b"");
            assert_eq!(h_json_resp.status, 200);
            let h_json_str = String::from_utf8(h_json_resp.body).unwrap();
            assert!(!h_json_str.to_ascii_lowercase().contains("lux"), "{host} JSON leaked Lux");
            assert!(!h_json_str.to_ascii_lowercase().contains("zoo"), "{host} JSON leaked Zoo");
            let parsed: Value = serde_json::from_str(&h_json_str).unwrap();
            assert_eq!(parsed["count"], 3);

            assert_eq!(rpc.dispatch_http("GET", "/chain/C", Some(host), b"").status, 404);
            assert_eq!(rpc.dispatch_http("GET", "/chain/Q", Some(host), b"").status, 404);
            assert_eq!(rpc.dispatch_http("GET", "/chain/ZOO", Some(host), b"").status, 404);
        }

        // 3. Zoo host (.zoo.network and .zoo.ngo) sees ONLY Zoo (200200, 200201, 200202) — NEVER Lux or Hanzo.
        for host in ["explore.zoo.network", "explore.zoo.ngo"] {
            let z_home = rpc.dispatch_http("GET", "/", Some(host), b"");
            assert_eq!(z_home.status, 200);
            assert_eq!(z_home.content_type, "text/html; charset=utf-8");
            let z_html = String::from_utf8(z_home.body).unwrap();
            assert_zero_js(&z_html, host);
            assert!(z_html.contains("Zoo Explorer"));
            assert!(z_html.contains("200200"));
            assert!(z_html.contains("200201"));
            assert!(z_html.contains("200202"));
            let z_low = z_html.to_ascii_lowercase();
            assert!(!z_low.contains("lux"), "{host} leaked Lux");
            assert!(!z_low.contains("hanzo"), "{host} leaked Hanzo");

            let z_json_resp = rpc.dispatch_http("GET", "/v1/explore/chains", Some(host), b"");
            assert_eq!(z_json_resp.status, 200);
            let z_json_str = String::from_utf8(z_json_resp.body).unwrap();
            assert!(!z_json_str.to_ascii_lowercase().contains("lux"), "{host} JSON leaked Lux");
            assert!(!z_json_str.to_ascii_lowercase().contains("hanzo"), "{host} JSON leaked Hanzo");
            let parsed: Value = serde_json::from_str(&z_json_str).unwrap();
            assert_eq!(parsed["count"], 3);

            assert_eq!(rpc.dispatch_http("GET", "/chain/C", Some(host), b"").status, 404);
            assert_eq!(rpc.dispatch_http("GET", "/chain/HANZO", Some(host), b"").status, 404);
        }
    }

    #[test]
    fn all_15_plus_chain_kinds_and_block_badges_render_cleanly() {
        let rpc = build_full_multi_brand_rpc();

        // Unscoped local host sees all 17 registered chains (9 EVM + Q/A/B/M/F/Z + P/X).
        let api_chains = rpc.dispatch_http("GET", "/v1/explore/chains", None, b"");
        assert_eq!(api_chains.status, 200);
        assert_eq!(api_chains.content_type, "application/json");
        let chains_val: Value = serde_json::from_slice(&api_chains.body).unwrap();
        assert_eq!(chains_val["count"], 17);
        assert_eq!(chains_val["evmCount"], 9);
        assert_eq!(chains_val["nativeCount"], 8);

        // Verify chain page + block detail + JSON blocks API across all 15+ chains.
        let checks = [
            ("C", "explore.lux.network", "0", "EVM"),
            ("C-TESTNET", "explore.lux.network", "0", "EVM"),
            ("C-DEVNET", "explore.lux.network", "0", "EVM"),
            ("HANZO", "explore.hanzo.ai", "0", "EVM"),
            ("HANZO-TESTNET", "explore.hanzo.ai", "0", "EVM"),
            ("HANZO-DEVNET", "explore.hanzo.ai", "0", "EVM"),
            ("ZOO", "explore.zoo.network", "0", "EVM"),
            ("ZOO-TESTNET", "explore.zoo.network", "0", "EVM"),
            ("ZOO-DEVNET", "explore.zoo.network", "0", "EVM"),
            ("Q", "explore.lux.network", "1", "QUASAR-Q-BLOCK-V1"),
            ("A", "explore.lux.network", "1", "POAI"),
            ("B", "explore.lux.network", "1", "WARP BRIDGE"),
            ("M", "explore.lux.network", "1", "MPC / THRESHOLD"),
            ("T", "explore.lux.network", "1", "MPC / THRESHOLD"),
            ("F", "explore.lux.network", "1", "FHE"),
            ("Z", "explore.lux.network", "1", "ZK STARK-PQ"),
            ("P", "explore.lux.network", "12", "LINEAR / P-CHAIN"),
            ("X", "explore.lux.network", "24", "UTXO / X-CHAIN"),
        ];

        for (cid, host, blk_h, expected_badge) in checks {
            let page = rpc.dispatch_http("GET", &format!("/chain/{cid}"), Some(host), b"");
            assert_eq!(page.status, 200, "chain page failed for {cid}");
            assert_eq!(page.content_type, "text/html; charset=utf-8");
            let page_html = String::from_utf8(page.body).unwrap();
            assert_zero_js(&page_html, cid);
            assert!(
                page_html.contains(expected_badge),
                "chain {cid} page missing badge {expected_badge}"
            );

            let detail = rpc.dispatch_http(
                "GET",
                &format!("/chain/{cid}/block/{blk_h}"),
                Some(host),
                b"",
            );
            assert_eq!(detail.status, 200, "block detail failed for {cid}#{blk_h}");
            let detail_html = String::from_utf8(detail.body).unwrap();
            assert_zero_js(&detail_html, &format!("{cid}#{blk_h}"));
            assert!(
                detail_html.contains(expected_badge),
                "block {cid}#{blk_h} missing badge {expected_badge}"
            );

            let api_blocks = rpc.dispatch_http(
                "GET",
                &format!("/v1/explore/chain/{cid}/blocks?limit=5"),
                Some(host),
                b"",
            );
            assert_eq!(api_blocks.status, 200, "JSON blocks failed for {cid}");
            assert_eq!(api_blocks.content_type, "application/json");
            let bval: Value = serde_json::from_slice(&api_blocks.body).unwrap();
            assert!(
                bval["blocks"].as_array().is_some_and(|a| !a.is_empty()),
                "JSON blocks empty for {cid}"
            );
        }

        // Verify chain-specific rich metadata rendered on each specialized native block detail.
        let q_html = String::from_utf8(
            rpc.dispatch_http("GET", "/chain/Q/block/1", Some("explore.lux.network"), b"").body,
        )
        .unwrap();
        assert!(q_html.contains("QUASAR-Q-BLOCK-V1"));
        assert!(q_html.contains("Pulsar-65"));
        assert!(q_html.contains("Quorum Signer Bitmap Commitment"));

        let a_html = String::from_utf8(
            rpc.dispatch_http("GET", "/chain/A/block/1", Some("explore.lux.network"), b"").body,
        )
        .unwrap();
        assert!(a_html.contains("zen7-35b-a3b"));
        assert!(a_html.contains("worker-dgx-01"));
        assert!(a_html.contains("4096"));

        let b_html = String::from_utf8(
            rpc.dispatch_http("GET", "/chain/B/block/1", Some("explore.lux.network"), b"").body,
        )
        .unwrap();
        assert!(b_html.contains("WARP BRIDGE"));
        assert!(b_html.contains("96369"));
        assert!(b_html.contains("36963"));

        let m_html = String::from_utf8(
            rpc.dispatch_http("GET", "/chain/T/block/1", Some("explore.lux.network"), b"").body,
        )
        .unwrap();
        assert!(m_html.contains("pulsar65"));
        assert!(m_html.contains("4 of 5"));

        let f_html = String::from_utf8(
            rpc.dispatch_http("GET", "/chain/F/block/1", Some("explore.lux.network"), b"").body,
        )
        .unwrap();
        assert!(f_html.contains("tfhe"));
        assert!(f_html.contains("encrypted_add"));
        assert!(f_html.contains("8192 bytes"));

        let z_html = String::from_utf8(
            rpc.dispatch_http("GET", "/chain/Z/block/1", Some("explore.lux.network"), b"").body,
        )
        .unwrap();
        assert!(z_html.contains("STARK-FRI-SHA3-PQ"));
        assert!(z_html.contains("stark-fri-sha3"));

        let p_html = String::from_utf8(
            rpc.dispatch_http("GET", "/chain/P/block/12", Some("explore.lux.network"), b"").body,
        )
        .unwrap();
        assert!(p_html.contains("LINEAR / P-CHAIN"));
        assert!(p_html.contains("500000 LUX"));

        let x_html = String::from_utf8(
            rpc.dispatch_http("GET", "/chain/X/block/24", Some("explore.lux.network"), b"").body,
        )
        .unwrap();
        assert!(x_html.contains("UTXO / X-CHAIN"));
        assert!(x_html.contains("LUX-NATIVE-ASSET"));
    }

    #[test]
    fn evm_block_renders_eip2718_0x50_mldsa_and_slhdsa_pq_badges() {
        let pq_vm: Arc<dyn Vm> = Arc::new(SyntheticVm {
            name: "HANZO",
            version: "lux-evm/v0.2.12".into(),
            tip_id: [0x50; 32],
            tip_height: 42,
            block_json: json!({
                "number": "0x2a",
                "hash": format!("0x{}", "50".repeat(32)),
                "parentHash": format!("0x{}", "49".repeat(32)),
                "timestamp": "0x68000000",
                "miner": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "gasLimit": "0x1c9c380",
                "gasUsed": "0x5208",
                "baseFeePerGas": "0x3b9aca00",
                "transactions": [
                    {
                        "hash": format!("0x{}", "a1".repeat(32)),
                        "type": "0x50",
                        "sigScheme": "0x1",
                        "from": "0x1111111111111111111111111111111111111111",
                        "to": "0x2222222222222222222222222222222222222222",
                        "value": "0xde0b6b3a7640000",
                        "gas": "0x5208",
                        "nonce": "0x1"
                    },
                    {
                        "hash": format!("0x{}", "b2".repeat(32)),
                        "type": "0x50",
                        "sigScheme": "0x3",
                        "from": "0x3333333333333333333333333333333333333333",
                        "to": "0x4444444444444444444444444444444444444444",
                        "value": "0x1",
                        "gas": "0x5208",
                        "nonce": "0x2"
                    }
                ]
            }),
        });
        let rpc = Rpc::new(1, "hanzod/v0.6.24").with_meta(
            "hanzo",
            pq_vm,
            ChainMeta::evm("HANZO", "hanzo/mainnet", "hanzo", "mainnet", 1, 36963, vec!["HANZO".into()]),
        );

        let detail = rpc.dispatch_http("GET", "/chain/HANZO/block/42", Some("explore.hanzo.ai"), b"");
        assert_eq!(detail.status, 200);
        let html = String::from_utf8(detail.body).unwrap();
        assert_zero_js(&html, "evm 0x50 block");
        assert!(html.contains("0x50 PQ · ML-DSA-65"));
        assert!(html.contains("0x50 PQ · SLH-DSA"));
        assert!(html.contains("0x50 PQ · 2 txs"));
        assert!(!html.to_ascii_lowercase().contains("lux"), "Hanzo EVM block leaked Lux");
    }

    #[test]
    fn html_escaping_prevents_xss_injection_in_chain_and_block_fields() {
        assert_eq!(
            escape_html("<script>alert(\"xss\" & '1')</script>"),
            "&lt;script&gt;alert(&quot;xss&quot; &amp; &#39;1&#39;)&lt;/script&gt;"
        );

        let xss_payload = "<script>alert('pwn')</script><img src=x onerror=alert(1)>";
        let xss_vm: Arc<dyn Vm> = Arc::new(SyntheticVm {
            name: "A",
            version: "achain/poai-v1".into(),
            tip_id: [0x77; 32],
            tip_height: 1,
            block_json: json!({
                "height": 1,
                "hash": format!("0x{}", "77".repeat(32)),
                "parentHash": format!("0x{}", "00".repeat(32)),
                "timestamp": 1760000000u64,
                "kind": xss_payload,
                "payload": {
                    "op": "attestation",
                    "attestation": {
                        "model_id": xss_payload,
                        "worker_id": "worker-\"quoted\"-<bad>"
                    }
                }
            }),
        });
        let rpc = Rpc::new(1, "luxd/test").with_meta(
            "a",
            xss_vm,
            ChainMeta::native("A", xss_payload, "ai", vec!["A".into()]),
        );

        let detail = rpc.dispatch_http("GET", "/chain/A/block/1", Some("explore.lux.network"), b"");
        assert_eq!(detail.status, 200);
        let html = String::from_utf8(detail.body).unwrap();
        let low = html.to_ascii_lowercase();
        assert!(!low.contains("<script"), "unescaped <script> leaked into HTML");
        assert!(!low.contains("<img"), "unescaped <img> tag leaked into HTML");
        assert!(!low.contains("javascript:"), "javascript: URI leaked into HTML");
        assert!(html.contains("&lt;script&gt;alert(&#39;pwn&#39;)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("worker-&quot;quoted&quot;-&lt;bad&gt;"));
    }

    #[test]
    fn http_socket_serves_ssr_html_for_explorer_host_and_json_for_rpc_host() {
        use std::io::{Read, Write};
        use std::net::TcpStream;

        let serving = build_full_multi_brand_rpc()
            .listen("127.0.0.1:0".parse().unwrap())
            .expect("listen");

        // 1. Host: explore.lux.network -> SSR HTML on `/` with zero-JS CSP.
        let mut s1 = TcpStream::connect(serving.addr()).unwrap();
        write!(
            s1,
            "GET / HTTP/1.1\r\nHost: explore.lux.network\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut resp1 = String::new();
        s1.read_to_string(&mut resp1).unwrap();
        assert!(resp1.starts_with("HTTP/1.1 200 "));
        let (head1, body1) = resp1.split_once("\r\n\r\n").unwrap();
        assert!(head1.contains("Content-Type: text/html; charset=utf-8"));
        assert!(head1.contains("Content-Security-Policy: default-src 'none'"));
        assert!(body1.contains("<!DOCTYPE html>"));
        assert!(body1.contains("Lux Explorer"));
        assert_zero_js(body1, "socket explore.lux.network");

        // 2. Host: api.lux.network -> JSON directory on `/` (existing RPC contract preserved).
        let mut s2 = TcpStream::connect(serving.addr()).unwrap();
        write!(
            s2,
            "GET / HTTP/1.1\r\nHost: api.lux.network\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 200 "));
        let (head2, body2) = resp2.split_once("\r\n\r\n").unwrap();
        assert!(head2.contains("Content-Type: application/json"));
        let v: Value = serde_json::from_str(body2).unwrap();
        assert_eq!(v["ready"], true);
    }
}

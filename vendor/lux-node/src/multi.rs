// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Unified multi-brand, multi-network validator runtime.
//!
//! Runs multiple EVM chains (e.g. `lux`, `hanzo`, `zoo` across `mainnet`,
//! `testnet`, `devnet`) inside ONE `luxd` process with:
//!
//! - ONE shared validator keypair (`Keys::open(&data)` — ML-DSA-65 identity +
//!   BLS12-381 consensus key) so each physical host has one identity;
//! - per-chain isolated durable state at `<data>/<brand>/<network>/`
//!   (`blocks`, `certs`, `votes`, `held`, `uncertified`);
//! - deterministic sorted slot order (`(brand, network)`) mapping each slot
//!   `i` to mesh port `base_port + i` and peer port `peer_base_port + i`;
//! - ONE shared bounded HTTP JSON-RPC server (`Rpc`) serving every enabled
//!   chain under canonical and/or `<chain>-<network>` routes;
//! - one lightweight consensus driver thread per chain sharing a single
//!   shutdown flag (`SIGTERM` / `SIGINT`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use lux_consensus::cert::NodeId;
use serde_json::{json, Value};

use crate::engine::{self, Committee, Engine, Event, Peers};
use crate::evm::Evm;
use crate::gate::Gate;
use crate::held::Held;
use crate::host::{Config, Host};
use crate::journal::Journal;
use crate::keys::Keys;
use crate::ledger::Ledger;
use crate::native_chains::{MpcCommitteeMember, MpcCommitteeSnapshot, NativeChainSuite};
use crate::qchain::QChainVm;
use crate::relay::Relay;
use crate::rpc::{ChainMeta, Rpc, Serving};
use crate::run::{Flags, L2, MESH, PRODUCE, RPC, WINDOWS};
use crate::spec::{self, Network, Spec};
use crate::vm::{Id, Vm};

/// Default brands enabled by `--multi` when `--brands` is omitted.
pub const DEFAULT_BRANDS: [&str; 3] = ["lux", "hanzo", "zoo"];

/// Default networks enabled by `--multi` when `--networks` is omitted.
pub const DEFAULT_NETWORKS: [&str; 3] = ["mainnet", "testnet", "devnet"];

/// Stack size for threads that perform ML-DSA-65 operations (key derivation /
/// handshake signing) so debug builds never overflow the default 2 MiB thread
/// stack.
const WORKER_STACK: usize = 4 << 20;

/// One `(brand, network)` slot to host inside a [`MultiNode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainConfig {
    pub brand: String,
    pub chain_alias: String,
    pub network: String,
    pub network_id: u32,
    pub chain_id: u64,
    pub genesis: String,
}

impl ChainConfig {
    /// Construct a slot config from a compiled-in brand [`Spec`] and [`Network`].
    pub fn from_spec(brand: &Spec, network: &Network) -> Self {
        Self {
            brand: brand.name().to_string(),
            chain_alias: brand.chain().to_string(),
            network: network.name.to_string(),
            network_id: network.id,
            chain_id: network.chain,
            genesis: network.genesis.to_string(),
        }
    }

    /// Structured slot key `<brand>/<network>` used in `--publish`, `--committee`,
    /// data subdirectories, and log prefixes.
    pub fn key(&self) -> String {
        format!("{}/{}", self.brand, self.network)
    }

    /// RPC route aliases for this slot.
    ///
    /// - When only one environment is enabled (`!multi_env`), each brand is
    ///   served under its canonical chain alias (`c`, `hanzo`, `zoo`).
    /// - When multiple environments are enabled (`multi_env`), `mainnet` is
    ///   served under BOTH its canonical alias (`c`, `hanzo`, `zoo`) AND its
    ///   explicit `<alias>-mainnet` alias, while non-mainnet environments are
    ///   served under `<alias>-<network>` (`c-testnet`, `hanzo-devnet`, ...).
    pub fn aliases(&self, multi_env: bool) -> Vec<String> {
        if !multi_env {
            vec![self.chain_alias.clone()]
        } else if self.network == "mainnet" {
            vec![self.chain_alias.clone(), format!("{}-mainnet", self.chain_alias)]
        } else {
            vec![format!("{}-{}", self.chain_alias, self.network)]
        }
    }
}

/// Resolve `--brands` and `--networks` into a deterministic sorted list of
/// [`ChainConfig`] slots.
pub fn resolve_slots(brands: &[String], networks: &[String]) -> Result<Vec<ChainConfig>, String> {
    resolve_slots_for_spec(&spec::HANZO, brands, networks)
}

/// Resolve `--brands` and `--networks` for a node started with `default_spec`.
///
/// A brand matching `default_spec.name()` uses the caller's passed [`Spec`]
/// (its `Network` genesis bytes) rather than re-looking up global `spec::brand`,
/// so a caller-supplied spec never splits block-0 genesis from slot genesis.
pub fn resolve_slots_for_spec(
    default_spec: &Spec,
    brands: &[String],
    networks: &[String],
) -> Result<Vec<ChainConfig>, String> {
    let brand_names: Vec<&str> = if brands.is_empty() {
        if DEFAULT_BRANDS.contains(&default_spec.name()) {
            DEFAULT_BRANDS.to_vec()
        } else {
            vec![default_spec.name()]
        }
    } else {
        brands.iter().map(String::as_str).collect()
    };
    let net_names: Vec<&str> = if networks.is_empty() {
        if !DEFAULT_BRANDS.contains(&default_spec.name()) {
            default_spec.networks().iter().map(|n| n.name).collect()
        } else {
            DEFAULT_NETWORKS.to_vec()
        }
    } else {
        networks.iter().map(String::as_str).collect()
    };

    let mut seen_brands = BTreeSet::new();
    let mut specs = Vec::with_capacity(brand_names.len());
    for name in brand_names {
        if !seen_brands.insert(name) {
            return Err(format!("--brands lists {name:?} twice"));
        }
        let s: &Spec = if name == default_spec.name() {
            default_spec
        } else {
            spec::brand(name).ok_or_else(|| {
                let known = spec::BRANDS.iter().map(|b| b.name()).collect::<Vec<_>>().join(" | ");
                format!("{name} is not a known brand; try {known}")
            })?
        };
        s.check()?;
        specs.push(s);
    }

    let mut seen_nets = BTreeSet::new();
    for name in &net_names {
        if !seen_nets.insert(*name) {
            return Err(format!("--networks lists {name:?} twice"));
        }
    }

    let mut slots = Vec::with_capacity(specs.len() * net_names.len());
    for s in specs {
        for net_name in &net_names {
            let net = s.network(net_name).ok_or_else(|| {
                format!("{net_name} is not a {} network; try {}", s.name(), s.names())
            })?;
            slots.push(ChainConfig::from_spec(s, net));
        }
    }
    slots.sort_by(|a, b| a.brand.cmp(&b.brand).then_with(|| a.network.cmp(&b.network)));
    Ok(slots)
}

/// Compute the deterministic mesh address for slot `slot` from `base`.
///
/// Port `0` stays `0` (ephemeral OS-assigned port per slot). Non-zero ports
/// advance by `slot`, failing cleanly on overflow.
pub fn slot_addr(base: SocketAddr, slot: usize) -> Result<SocketAddr, String> {
    if base.port() == 0 {
        return Ok(base);
    }
    let offset =
        u16::try_from(slot).map_err(|_| format!("slot index {slot} overflows TCP port range"))?;
    let port = base
        .port()
        .checked_add(offset)
        .ok_or_else(|| format!("mesh port {base} + {slot} overflows 65535"))?;
    Ok(SocketAddr::new(base.ip(), port))
}

/// Reject single-chain-only flags that cannot be applied ambiguously across
/// multiple chains.
fn reject_single_chain_flags(flags: &Flags) -> Result<(), String> {
    if flags.network.is_some() {
        return Err("--network cannot be combined with --multi; use --networks".into());
    }
    if flags.genesis.is_some() {
        return Err("--genesis cannot be combined with --multi".into());
    }
    if flags.upgrade.is_some() && flags.upgrade_dir.is_some() {
        return Err("--upgrade and --upgrade-dir are two sources; give one".into());
    }
    if flags.chain.is_some() {
        return Err("--chain cannot be combined with --multi".into());
    }
    if flags.plugin.is_some() || flags.plugin_id.is_some() {
        return Err("--plugin / --plugin-id cannot be combined with --multi".into());
    }
    if flags.import.is_some() {
        return Err("--import-chain-data cannot be combined with --multi".into());
    }
    Ok(())
}

/// Parse a multi-chain upgrade file passed via `--upgrade <file>`.
///
/// Accepts either:
/// - a per-chain JSON map keyed by `<brand>/<network>` (e.g.
///   `{"hanzo/devnet": {"precompileUpgrades": [...]}, "lux/devnet": {...}}`), or
/// - a standard single `UpgradeConfig` object (`{"precompileUpgrades": [...]}`)
///   applied uniformly to every enabled slot.
pub fn parse_upgrade_map(
    text: &str,
    slots: &[ChainConfig],
    source: &str,
) -> Result<BTreeMap<String, String>, String> {
    let doc: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("{source}: invalid JSON: {e}"))?;
    let Some(obj) = doc.as_object() else {
        return Err(format!("{source}: upgrade document must be a JSON object"));
    };

    const SINGLE_KEYS: [&str; 5] = [
        "precompileUpgrades",
        "stateUpgrades",
        "networkUpgradeOverrides",
        "pqOnlyTimestamp",
        "disableEcrecover",
    ];
    let is_single = obj.is_empty()
        || obj.keys().any(|k| SINGLE_KEYS.iter().any(|s| k.eq_ignore_ascii_case(s)));

    let mut out = BTreeMap::new();
    if is_single {
        for slot in slots {
            out.insert(slot.key(), text.to_string());
        }
        return Ok(out);
    }

    let enabled: BTreeSet<String> = slots.iter().map(ChainConfig::key).collect();
    for (key, val) in obj {
        let Some((brand, env)) = key.split_once('/') else {
            return Err(format!(
                "{source}: key {key:?} is neither a single upgrade field nor '<brand>/<network>'"
            ));
        };
        if brand.is_empty() || env.is_empty() || env.contains('/') {
            return Err(format!("{source}: malformed chain key {key:?}; expected '<brand>/<network>'"));
        }
        if !val.is_object() {
            return Err(format!("{source}: upgrade entry for {key} must be a JSON object"));
        }
        if enabled.contains(key) {
            let serialized = serde_json::to_string(val)
                .map_err(|e| format!("{source} ({key}): serialize error: {e}"))?;
            out.insert(key.clone(), serialized);
        }
    }
    Ok(out)
}

/// Read per-chain upgrade JSON files from `--upgrade-dir <dir>`, checking
/// `<dir>/<brand>/<network>.json` then `<dir>/<brand>-<network>.json`.
///
/// Slots without a matching file in `dir` are omitted from the returned map so
/// they fall back to the built-in default schedule.
pub fn read_upgrade_dir(
    dir: &Path,
    slots: &[ChainConfig],
) -> Result<BTreeMap<String, String>, String> {
    if !dir.is_dir() {
        return Err(format!("--upgrade-dir {}: not a directory", dir.display()));
    }
    let mut out = BTreeMap::new();
    for slot in slots {
        let nested = dir.join(&slot.brand).join(format!("{}.json", slot.network));
        let flat = dir.join(format!("{}-{}.json", slot.brand, slot.network));
        if let Some(path) = [nested, flat].into_iter().find(|p| p.is_file()) {
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            out.insert(slot.key(), text);
        }
    }
    Ok(out)
}

/// Load per-chain upgrade overrides from `--upgrade <file>` or
/// `--upgrade-dir <dir>`. Returns an empty map when neither flag is set.
pub fn load_upgrades(
    flags: &Flags,
    slots: &[ChainConfig],
) -> Result<BTreeMap<String, String>, String> {
    match (&flags.upgrade, &flags.upgrade_dir) {
        (Some(_), Some(_)) => Err("--upgrade and --upgrade-dir are two sources; give one".into()),
        (Some(path), None) => {
            let at = path.display().to_string();
            let text =
                std::fs::read_to_string(path).map_err(|e| format!("cannot read {at}: {e}"))?;
            parse_upgrade_map(&text, slots, &at)
        }
        (None, Some(dir)) => read_upgrade_dir(dir, slots),
        (None, None) => Ok(BTreeMap::new()),
    }
}

/// Parse `cfg.genesis`, apply either an explicit per-chain `upgrade_override`
/// or the built-in default per-chain PQ upgrade schedule, and verify the
/// resulting genesis.
pub fn prepare_slot_genesis(
    cfg: &ChainConfig,
    upgrade_override: Option<&str>,
) -> Result<lux_evm::genesis::Genesis, String> {
    let key = cfg.key();
    let mut genesis = crate::genesis::parse(&cfg.genesis).map_err(|e| format!("{key}: {e}"))?;
    if let Some(doc) = upgrade_override {
        crate::genesis::upgrade(&mut genesis, doc).map_err(|e| format!("{key} upgrade: {e}"))?;
    } else {
        crate::genesis::apply_default_pq_upgrade(&mut genesis)
            .map_err(|e| format!("{key} default PQ upgrade: {e}"))?;
    }
    genesis.verify().map_err(|e| format!("{key}: {e}"))?;
    Ok(genesis)
}

/// Print one structured `<brand>/<network> <published-line>` entry per enabled
/// chain using the single shared validator keypair in `--data`.
pub fn publish(spec: &Spec, flags: &Flags) -> Result<String, String> {
    reject_single_chain_flags(flags)?;
    let slots = resolve_slots_for_spec(spec, &flags.brands, &flags.networks)?;
    let upgrades = load_upgrades(flags, &slots)?;
    let data = data_dir(spec, flags)?;
    publish_slots_with_upgrades(&data, &slots, &upgrades)
}

/// Print one 5-column BLS+ML-DSA-65 upgrade committee entry per enabled chain.
pub fn publish_upgrade(spec: &Spec, flags: &Flags) -> Result<String, String> {
    reject_single_chain_flags(flags)?;
    let slots = resolve_slots_for_spec(spec, &flags.brands, &flags.networks)?;
    let upgrades = load_upgrades(flags, &slots)?;
    let data = data_dir(spec, flags)?;
    publish_upgrade_slots_with_upgrades(&data, &slots, &upgrades)
}

/// Publish `<brand>/<network> <line>` entries for `slots` using the shared
/// keypair at `data`.
pub fn publish_slots(data: &Path, slots: &[ChainConfig]) -> Result<String, String> {
    publish_slots_with_upgrades(data, slots, &BTreeMap::new())
}

/// Publish `<brand>/<network> <line>` entries for `slots` with optional
/// per-chain upgrade overrides.
pub fn publish_slots_with_upgrades(
    data: &Path,
    slots: &[ChainConfig],
    upgrades: &BTreeMap<String, String>,
) -> Result<String, String> {
    let keys = Keys::open(data)?;
    let mut sorted = slots.to_vec();
    sorted.sort_by(|a, b| a.brand.cmp(&b.brand).then_with(|| a.network.cmp(&b.network)));

    let mut lines = Vec::with_capacity(sorted.len());
    for slot in &sorted {
        let genesis = prepare_slot_genesis(slot, upgrades.get(&slot.key()).map(String::as_str))?;
        let chain = engine::stand_in(genesis.hash().0);
        lines.push(format!("{} {}", slot.key(), keys.publish(&chain)));
    }
    Ok(lines.join("\n"))
}

/// Publish 5-column `<brand>/<network> <id_pk> <bls_pk> <bls_pop> <pq_pk> <pq_pop>`
/// upgrade entries for `slots` using the shared validator keys at `data`.
pub fn publish_upgrade_slots_with_upgrades(
    data: &Path,
    slots: &[ChainConfig],
    upgrades: &BTreeMap<String, String>,
) -> Result<String, String> {
    let keys = Keys::open(data)?;
    let mut sorted = slots.to_vec();
    sorted.sort_by(|a, b| a.brand.cmp(&b.brand).then_with(|| a.network.cmp(&b.network)));

    let mut lines = Vec::with_capacity(sorted.len());
    for slot in &sorted {
        let genesis = prepare_slot_genesis(slot, upgrades.get(&slot.key()).map(String::as_str))?;
        let chain = engine::stand_in(genesis.hash().0);
        lines.push(format!("{} {}", slot.key(), keys.publish_upgrade(&chain)));
    }
    Ok(lines.join("\n"))
}

/// Parse a multi-chain committee file whose lines are `<brand>/<network> <published-line>`.
pub fn parse_committee_file(
    text: &str,
    slots: &[(String, Id)],
    source: &str,
) -> Result<BTreeMap<String, Committee>, String> {
    let mut grouped: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((slot_key, rest)) = line.split_once(char::is_whitespace) else {
            return Err(format!(
                "{source}:{}: expected '<brand>/<network> <published-line>'",
                lineno + 1
            ));
        };
        let rest = rest.trim();
        if !slot_key.contains('/') || rest.is_empty() {
            return Err(format!(
                "{source}:{}: expected '<brand>/<network> <published-line>'",
                lineno + 1
            ));
        }
        grouped.entry(slot_key.to_string()).or_default().push(rest);
    }

    let mut out = BTreeMap::new();
    for (key, chain_id) in slots {
        let entries = grouped
            .get(key)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{source}: no committee entries for {key}"))?;
        let joined = entries.join("\n");
        let c =
            Committee::read(&joined, *chain_id).map_err(|e| format!("{source} ({key}): {e}"))?;
        out.insert(key.clone(), c);
    }
    Ok(out)
}

/// Read per-slot committees from `--committee-dir <dir>`, checking
/// `<dir>/<brand>/<network>.txt` or `<dir>/<brand>-<network>.txt`.
fn read_committee_dir(
    dir: &Path,
    slots: &[(String, Id)],
) -> Result<BTreeMap<String, Committee>, String> {
    let mut out = BTreeMap::new();
    for (key, chain_id) in slots {
        let (brand, network) =
            key.split_once('/').ok_or_else(|| format!("malformed slot key {key:?}"))?;
        let nested = dir.join(brand).join(format!("{network}.txt"));
        let flat = dir.join(format!("{brand}-{network}.txt"));
        let path = if nested.exists() {
            nested
        } else if flat.exists() {
            flat
        } else {
            return Err(format!(
                "{}: missing committee file for {key} (checked {} and {})",
                dir.display(),
                nested.display(),
                flat.display()
            ));
        };
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let c = Committee::read(&text, *chain_id)
            .map_err(|e| format!("{} ({key}): {e}", path.display()))?;
        out.insert(key.clone(), c);
    }
    Ok(out)
}

/// Read committees from `--committee <file>` or `--committee-dir <dir>`.
fn load_committees(
    flags: &Flags,
    slots: &[(String, Id)],
) -> Result<(BTreeMap<String, Committee>, String), String> {
    match (&flags.committee, &flags.committee_dir, flags.pchain) {
        (_, _, Some(at)) => Err(format!("--pchain {at}: {L2}")),
        (Some(_), Some(_), None) => {
            Err("--committee and --committee-dir are two sources; give one".into())
        }
        (Some(path), None, None) => {
            let at = path.display().to_string();
            let text =
                std::fs::read_to_string(path).map_err(|e| format!("cannot read {at}: {e}"))?;
            let map = parse_committee_file(&text, slots, &at)?;
            Ok((map, at))
        }
        (None, Some(dir), None) => {
            let at = dir.display().to_string();
            let map = read_committee_dir(dir, slots)?;
            Ok((map, at))
        }
        (None, None, None) => {
            Err("no validators: pass --committee <file> (with '<brand>/<network> <line>' entries) \
             or --committee-dir <dir>"
                .into())
        }
    }
}

fn data_dir(spec: &Spec, flags: &Flags) -> Result<PathBuf, String> {
    match &flags.data {
        Some(dir) => Ok(dir.clone()),
        None => std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(|h| PathBuf::from(h).join(format!(".{}", spec.client())))
            .ok_or_else(|| "HOME is not set, so --data has no default; pass it".into()),
    }
}

/// Metadata reported for each chain slot running inside a [`MultiNode`].
#[derive(Clone, Debug)]
pub struct SlotInfo {
    pub key: String,
    pub brand: String,
    pub network: String,
    pub network_id: u32,
    pub chain_id: u64,
    pub genesis_hash: B256,
    pub mesh: SocketAddr,
    pub aliases: Vec<String>,
    pub quorum: usize,
    pub committee_len: usize,
    pub peers_connected: usize,
}

/// Live lock-free metrics for one chain slot running inside a [`MultiNode`].
#[derive(Debug)]
pub struct SlotMetrics {
    pub key: String,
    pub brand: String,
    pub network: String,
    pub network_id: u32,
    pub chain_id: u64,
    pub genesis_hash: B256,
    pub mesh: SocketAddr,
    pub aliases: Vec<String>,
    pub quorum: usize,
    pub committee_len: usize,
    pub committee_members: Vec<NodeId>,
    peers_connected: AtomicUsize,
    connected_peer_ids: RwLock<Vec<NodeId>>,
    height: AtomicU64,
}

impl SlotMetrics {
    pub fn peers_connected(&self) -> usize {
        self.peers_connected.load(Ordering::Relaxed)
    }

    pub fn connected_peer_ids(&self) -> Vec<NodeId> {
        self.connected_peer_ids.read().map(|g| g.clone()).unwrap_or_default()
    }

    fn set_connected_peers(&self, ids: Vec<NodeId>) {
        self.peers_connected.store(ids.len(), Ordering::Relaxed);
        if let Ok(mut w) = self.connected_peer_ids.write() {
            *w = ids;
        }
    }

    pub fn height(&self) -> u64 {
        self.height.load(Ordering::Relaxed)
    }
}

/// Live lock-free snapshot handle for an active [`MultiNode`].
#[derive(Debug)]
pub struct MultiMetrics {
    pub node_id: NodeId,
    pub rpc: SocketAddr,
    pub slots: Vec<Arc<SlotMetrics>>,
}

impl MultiMetrics {
    pub fn total_peers_connected(&self) -> usize {
        self.slots.iter().map(|s| s.peers_connected()).sum()
    }

    pub fn total_peers_expected(&self) -> usize {
        self.slots.iter().map(|s| s.committee_len.saturating_sub(1)).sum()
    }

    /// Public, IP-free committee snapshot across all hosted chains.
    /// Contains ONLY public logical identities (ML-DSA-65 `nodeID` hex, seat
    /// index, chain IDs, genesis hash, heights, quorum thresholds).
    pub fn public_committee_json(&self) -> Value {
        let local_hex = alloy_primitives::hex::encode(self.node_id);
        let chains: Vec<Value> = self
            .slots
            .iter()
            .map(|s| {
                let connected: BTreeSet<NodeId> = s.connected_peer_ids().into_iter().collect();
                let members: Vec<Value> = s
                    .committee_members
                    .iter()
                    .enumerate()
                    .map(|(seat, id)| {
                        let is_self = *id == self.node_id;
                        json!({
                            "seat": seat,
                            "nodeID": alloy_primitives::hex::encode(id),
                            "self": is_self,
                            "connected": is_self || connected.contains(id),
                        })
                    })
                    .collect();
                json!({
                    "key": s.key,
                    "brand": s.brand,
                    "network": s.network,
                    "networkId": s.network_id,
                    "chainId": s.chain_id,
                    "genesisHash": format!("{:#x}", s.genesis_hash),
                    "aliases": s.aliases,
                    "height": s.height(),
                    "quorum": s.quorum,
                    "committeeSize": s.committee_len,
                    "peersConnected": s.peers_connected(),
                    "peersExpected": s.committee_len.saturating_sub(1),
                    "hasQuorum": s.peers_connected() + 1 >= s.quorum,
                    "members": members,
                })
            })
            .collect();
        json!({
            "nodeID": local_hex,
            "chainCount": self.slots.len(),
            "peersConnected": self.total_peers_connected(),
            "peersExpected": self.total_peers_expected(),
            "chains": chains,
        })
    }

    /// Public, IP-free peer gossip connectivity snapshot (`info.peers`).
    pub fn public_peers_json(&self) -> Value {
        let mut by_peer: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut chains = Vec::with_capacity(self.slots.len());
        for s in &self.slots {
            let peers = s.connected_peer_ids();
            for p in &peers {
                by_peer
                    .entry(alloy_primitives::hex::encode(p))
                    .or_default()
                    .push(s.key.clone());
            }
            chains.push(json!({
                "key": s.key,
                "chainId": s.chain_id,
                "networkId": s.network_id,
                "peersConnected": peers.len(),
                "peersExpected": s.committee_len.saturating_sub(1),
                "quorum": s.quorum,
                "committeeSize": s.committee_len,
                "height": s.height(),
            }));
        }
        let peers: Vec<Value> = by_peer
            .into_iter()
            .map(|(node_id, chain_keys)| {
                json!({
                    "nodeID": node_id,
                    "chains": chain_keys,
                })
            })
            .collect();
        json!({
            "nodeID": alloy_primitives::hex::encode(self.node_id),
            "numPeers": peers.len(),
            "peers": peers,
            "chains": chains,
        })
    }
}

/// Runtime state for a single chain hosted inside [`MultiNode`].
struct Slot {
    config: ChainConfig,
    key: String,
    aliases: Vec<String>,
    genesis_hash: B256,
    chain: Arc<dyn Vm>,
    engine: Engine,
    host: Host,
    votes: Journal,
    peers: Peers,
    committee_members: Vec<NodeId>,
    window: Duration,
    metrics: Arc<SlotMetrics>,
}

/// A unified multi-brand, multi-network validator running `K` chains on one
/// shared identity and one shared HTTP JSON-RPC server.
pub struct MultiNode {
    node_id: NodeId,
    slots: Vec<Slot>,
    serving: Serving,
    metrics: Arc<MultiMetrics>,
}

impl MultiNode {
    /// Start a unified multi-chain node from CLI flags, bind all `K` mesh
    /// listeners and the single shared RPC server, and connect to peers in
    /// parallel across all chains.
    pub fn start(spec: &Spec, flags: Flags) -> Result<MultiNode, String> {
        spec.check()?;
        reject_single_chain_flags(&flags)?;
        let slots = resolve_slots_for_spec(spec, &flags.brands, &flags.networks)?;
        let upgrades = load_upgrades(&flags, &slots)?;
        let data = data_dir(spec, &flags)?;
        let rpc_at = flags.rpc.unwrap_or_else(|| RPC.parse().expect("literal address"));
        let mesh_base = flags.mesh.unwrap_or_else(|| MESH.parse().expect("literal address"));
        let window = flags.produce.unwrap_or(Duration::from_millis(PRODUCE)) * WINDOWS;

        let mut prepared = Vec::with_capacity(slots.len());
        let mut slot_ids = Vec::with_capacity(slots.len());
        for (i, cfg) in slots.iter().enumerate() {
            let bind = slot_addr(mesh_base, i)?;
            if rpc_at.port() != 0 && bind == rpc_at {
                return Err(format!(
                    "--rpc ({rpc_at}) collides with mesh slot {i} ({} at {bind})",
                    cfg.key()
                ));
            }
            let genesis =
                prepare_slot_genesis(cfg, upgrades.get(&cfg.key()).map(String::as_str))?;
            let chain_id = engine::stand_in(genesis.hash().0);
            slot_ids.push((cfg.key(), chain_id));
            prepared.push((cfg.clone(), genesis, chain_id, bind));
        }

        let (committees, source) = load_committees(&flags, &slot_ids)?;
        let mut node = Self::bind_prepared(
            spec.agent(),
            &data,
            rpc_at,
            window,
            flags.archive.as_deref(),
            prepared,
            committees,
            &source,
            &flags.peers,
            flags.pq_finality_height,
            &flags.pq_finality_heights,
            flags.strict_sealed,
        )?;

        node.connect_all(Duration::from_secs(10));
        node.print_banner(spec, &data, &source, window);
        Ok(node)
    }

    /// Bind a custom set of [`ChainConfig`] slots with ephemeral or explicit
    /// mesh addresses without immediately dialing peers. Useful for in-process
    /// multi-node clusters that bind `:0` ports first and exchange addresses
    /// before calling [`MultiNode::connect_per_slot`].
    pub fn bind_custom(
        agent: impl Into<String>,
        data: &Path,
        slots: Vec<ChainConfig>,
        committees: BTreeMap<String, Committee>,
        rpc_at: SocketAddr,
        mesh_base: SocketAddr,
        produce: Duration,
    ) -> Result<MultiNode, String> {
        let mut sorted = slots;
        sorted.sort_by(|a, b| a.brand.cmp(&b.brand).then_with(|| a.network.cmp(&b.network)));
        let window = produce * WINDOWS;

        let mut prepared = Vec::with_capacity(sorted.len());
        for (i, cfg) in sorted.into_iter().enumerate() {
            let bind = slot_addr(mesh_base, i)?;
            let genesis = prepare_slot_genesis(&cfg, None)?;
            let chain_id = engine::stand_in(genesis.hash().0);
            prepared.push((cfg, genesis, chain_id, bind));
        }

        Self::bind_prepared(
            agent.into(),
            data,
            rpc_at,
            window,
            None,
            prepared,
            committees,
            "committee",
            &[],
            None,
            &BTreeMap::new(),
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_prepared(
        agent: String,
        data: &Path,
        rpc_at: SocketAddr,
        window: Duration,
        archive: Option<&str>,
        prepared: Vec<(ChainConfig, lux_evm::genesis::Genesis, Id, SocketAddr)>,
        committees: BTreeMap<String, Committee>,
        source: &str,
        peer_bases: &[SocketAddr],
        pq_finality_height: Option<u64>,
        pq_finality_heights: &BTreeMap<String, u64>,
        strict_sealed: bool,
    ) -> Result<MultiNode, String> {
        if prepared.is_empty() {
            return Err("multi-chain mode requires at least one chain".into());
        }

        // Open ONE shared validator keypair for this physical host.
        let keys = Keys::open(data)?;
        let identity = Arc::new(keys.identity);
        let me = identity.node();

        let distinct_envs: BTreeSet<&str> =
            prepared.iter().map(|(c, _, _, _)| c.network.as_str()).collect();
        let multi_env = distinct_envs.len() > 1;

        // Pick the RPC server's reported network ID: mainnet (1) when present
        // in multi-env mode, otherwise the single enabled environment's id.
        let rpc_network_id = if multi_env && distinct_envs.contains("mainnet") {
            1u64
        } else {
            u64::from(prepared[0].0.network_id)
        };

        // Validate committees & peer layouts first, then open all chain
        // ledgers in parallel before binding any mesh socket. Sequential open
        // previously bound early slots (19640..19643) and left them deaf in
        // LISTEN backlog for minutes while large chains (e.g. lux/mainnet)
        // replayed their block ledger on a single thread.
        let mut validated = Vec::with_capacity(prepared.len());
        for (slot_idx, (cfg, genesis, chain_id, mesh_bind)) in prepared.into_iter().enumerate() {
            let key = cfg.key();
            let genesis_hash = genesis.hash();
            let committee = committees
                .get(&key)
                .ok_or_else(|| format!("{source}: missing committee for {key}"))?;
            let _seat = committee.seat(&me).ok_or_else(|| {
                format!(
                    "this validator ({}) is not in {source} for {key}; add the line --publish prints",
                    alloy_primitives::hex::encode(me)
                )
            })?;

            // Derive slot-specific peer addresses: peer_base_port + slot_idx.
            let slot_peers = if peer_bases.is_empty() {
                Peers::new()
            } else {
                if peer_bases.len() > committee.len() {
                    return Err(format!(
                        "--peers has more addresses ({}) than {key}'s committee ({})",
                        peer_bases.len(),
                        committee.len()
                    ));
                }
                let mut map = Peers::new();
                for (m, base) in committee.members().iter().zip(peer_bases.iter()) {
                    map.insert(m.node, slot_addr(*base, slot_idx)?);
                }
                map
            };

            let chain_dir = data.join(&cfg.brand).join(&cfg.network);
            std::fs::create_dir_all(&chain_dir)
                .map_err(|e| format!("cannot create {}: {e}", chain_dir.display()))?;
            validated.push((cfg, key, genesis, genesis_hash, chain_id, mesh_bind, committee, slot_peers, chain_dir));
        }

        let opened: Vec<Result<(Arc<dyn Vm>, Arc<Ledger>, u64, Arc<Gate>, Held, Journal), String>> =
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(validated.len());
                for (_, key, genesis, _, _, _, _, _, chain_dir) in &mut validated {
                    let key_ref = key.as_str();
                    let dir_ref = chain_dir.as_path();
                    let genesis_clone = genesis.clone();
                    let h = std::thread::Builder::new()
                        .name(format!("open-{key_ref}"))
                        .stack_size(WORKER_STACK)
                        .spawn_scoped(scope, move || {
                            let chain: Arc<dyn Vm> = Arc::new(Evm::open(genesis_clone, dir_ref)?);
                            let ledger = Arc::new(
                                Ledger::open(dir_ref.join("certs"))
                                    .map_err(|e| format!("{key_ref}: cannot open certificate ledger: {e}"))?,
                            );
                            let tip = chain.get(&chain.last_accepted()).map(|b| b.height()).unwrap_or(0);
                            let gate = Arc::new(
                                Gate::open(dir_ref.join("uncertified"), tip)
                                    .map_err(|e| format!("{key_ref}: cannot read import gate: {e}"))?,
                            );
                            let held = Held::open(dir_ref.join("held"))
                                .map_err(|e| format!("{key_ref}: cannot read held block: {e}"))?;
                            let votes = Journal::open(dir_ref.join("votes"))
                                .map_err(|e| format!("{key_ref}: cannot open signing journal: {e}"))?;
                            Ok((chain, ledger, tip, gate, held, votes))
                        })
                        .expect("spawn chain open thread");
                    handles.push(h);
                }
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap_or_else(|_| Err("chain open thread panicked".into())))
                    .collect()
            });

        let mut slots = Vec::with_capacity(validated.len());
        for ((cfg, key, _genesis, genesis_hash, chain_id, mesh_bind, committee, slot_peers, _chain_dir), open_res) in
            validated.into_iter().zip(opened.into_iter())
        {
            let (chain, ledger, tip, gate, held, votes) = open_res?;
            let slot_pq_height = pq_finality_heights.get(&key).copied().or(pq_finality_height);
            let engine = if !committee.has_bls_keys() && committee.has_pq_keys() {
                Engine::new_pq(me, keys.pq_consensus.clone(), committee, 1, chain_id)?
            } else {
                let eng = Engine::new(me, keys.consensus.clone(), committee, 1, chain_id)?;
                if let Some(h) = slot_pq_height {
                    eng.with_pq_activation(
                        keys.pq_consensus.clone(),
                        lux_consensus::pq::PqActivationPolicy::upgrade_at(h),
                    )?
                } else {
                    eng
                }
            }
            .with_ledger(ledger.clone())
            .with_gate(gate)
            .with_held(held)
            .with_window(window);

            let host = if strict_sealed {
                Host::bind_strict_pq(
                    Config { identity: identity.clone(), bind: mesh_bind },
                    chain_id,
                )
            } else {
                Host::bind(Config { identity: identity.clone(), bind: mesh_bind })
            }
            .map_err(|e| format!("{key}: cannot bind validator mesh at {mesh_bind}: {e}"))?;
            let chain: Arc<dyn Vm> = Relay::attach(chain, ledger, &host);

            let aliases = cfg.aliases(multi_env);
            let committee_members: Vec<NodeId> =
                committee.members().iter().map(|m| m.node).collect();
            let slot_metrics = Arc::new(SlotMetrics {
                key: key.clone(),
                brand: cfg.brand.clone(),
                network: cfg.network.clone(),
                network_id: cfg.network_id,
                chain_id: cfg.chain_id,
                genesis_hash,
                mesh: host.addr(),
                aliases: aliases.clone(),
                quorum: engine.quorum(),
                committee_len: committee_members.len(),
                committee_members: committee_members.clone(),
                peers_connected: AtomicUsize::new(host.peer_count()),
                connected_peer_ids: RwLock::new(host.mesh().members()),
                height: AtomicU64::new(tip),
            });
            slots.push(Slot {
                config: cfg,
                key,
                aliases,
                genesis_hash,
                chain,
                engine,
                host,
                votes,
                peers: slot_peers,
                committee_members,
                window,
                metrics: slot_metrics,
            });
        }

        // Register all enabled EVM chains on ONE shared HTTP JSON-RPC server.
        // Register Lux's canonical `c` first when present so `/` advertises it
        // as primary.
        let mut rpc = Rpc::new(rpc_network_id, agent);
        let register_evm_slot = |mut rpc: Rpc, slot: &Slot| -> Rpc {
            let Some(primary_alias) = slot.aliases.first() else {
                return rpc;
            };
            let upper_aliases: Vec<String> =
                slot.aliases.iter().map(|a| a.to_ascii_uppercase()).collect();
            let meta = ChainMeta::evm(
                primary_alias.to_ascii_uppercase(),
                slot.key.clone(),
                slot.config.brand.clone(),
                slot.config.network.clone(),
                slot.config.network_id,
                slot.config.chain_id,
                upper_aliases,
            );
            rpc = rpc.with_meta(primary_alias, slot.chain.clone(), meta);
            for secondary in slot.aliases.iter().skip(1) {
                rpc = rpc.with_alias(secondary, primary_alias, slot.chain.clone());
            }
            rpc
        };
        if let Some(lux_primary) = slots.iter().find(|s| s.aliases.iter().any(|a| a == "c")) {
            rpc = register_evm_slot(rpc, lux_primary);
        }
        for slot in &slots {
            if slot.aliases.first().is_some_and(|a| a == "c") {
                continue;
            }
            rpc = register_evm_slot(rpc, slot);
        }

        let pre_metrics = Arc::new(MultiMetrics {
            node_id: me,
            rpc: rpc_at,
            slots: slots.iter().map(|s| s.metrics.clone()).collect(),
        });

        // Mount all 6 embedded native chain VMs:
        // Q-Chain (LP-4015 finality), B-Chain (bridge), M-Chain / T-Chain (MPC),
        // F-Chain (FHE), Z-Chain (ZK), and A-Chain (AI / PoAI).
        let qchain_dir = data.join("qchain");
        std::fs::create_dir_all(&qchain_dir)
            .map_err(|e| format!("cannot create {}: {e}", qchain_dir.display()))?;
        let qchain = Arc::new(
            QChainVm::open(&qchain_dir, [0u8; 32])
                .map_err(|e| format!("cannot open Q-Chain ledger at {}: {e}", qchain_dir.display()))?,
        );
        let committee_provider = {
            let m = pre_metrics.clone();
            Arc::new(move || {
                // Anchor M-Chain / T-Chain to the primary mainnet validator committee
                // (or first active slot if running a single environment).
                let primary_slot = m
                    .slots
                    .iter()
                    .find(|s| s.brand == "lux" && s.network == "mainnet")
                    .or_else(|| m.slots.iter().find(|s| s.network == "mainnet"))
                    .or_else(|| m.slots.first());
                let Some(slot) = primary_slot else {
                    return MpcCommitteeSnapshot { epoch: 1, threshold: 1, members: Vec::new() };
                };
                let connected: BTreeSet<NodeId> = slot.connected_peer_ids().into_iter().collect();
                let members = slot
                    .committee_members
                    .iter()
                    .enumerate()
                    .map(|(seat, id)| MpcCommitteeMember {
                        seat,
                        node_id: alloy_primitives::hex::encode(id),
                        connected: *id == m.node_id || connected.contains(id),
                    })
                    .collect();
                MpcCommitteeSnapshot {
                    epoch: 1,
                    threshold: slot.quorum,
                    members,
                }
            })
        };
        let native_suite = NativeChainSuite::open(data, qchain.clone(), committee_provider)?;
        rpc = native_suite.register_on_rpc(rpc);
        {
            let m = pre_metrics.clone();
            rpc = rpc.with_info_handler(Arc::new(move |method, _params| match method {
                "info.getNodeID" => Some(Ok(json!({
                    "nodeID": alloy_primitives::hex::encode(m.node_id),
                }))),
                "info.peers" => Some(Ok(m.public_peers_json())),
                "info.getCommittee" => Some(Ok(m.public_committee_json())),
                _ => None,
            }));
        }
        {
            let m = pre_metrics.clone();
            rpc = rpc.with_committee_provider(Arc::new(move || m.public_committee_json()));
        }
        {
            let m = pre_metrics.clone();
            let q = qchain.clone();
            let b = native_suite.bchain.clone();
            let mc = native_suite.mchain.clone();
            let f = native_suite.fchain.clone();
            let z = native_suite.zchain.clone();
            let a = native_suite.achain.clone();
            rpc = rpc.with_cloud_state_provider(Arc::new(move || {
                let qchain_tip = json!({
                    "height": q.height(),
                    "tipHash": format!("0x{}", alloy_primitives::hex::encode(q.last_accepted())),
                    "epoch": q.latest_epoch_commitment().map(|e| e.epoch).unwrap_or(0),
                    "epochCommitmentRoot": q
                        .latest_epoch_commitment()
                        .map(|e| format!("0x{}", alloy_primitives::hex::encode(e.commitment_root()))),
                });
                let native_chains = json!({
                    "Q": {"height": q.height(), "tipHash": format!("0x{}", alloy_primitives::hex::encode(q.last_accepted()))},
                    "B": {"height": b.height(), "tipHash": format!("0x{}", alloy_primitives::hex::encode(b.last_accepted()))},
                    "M": {"height": mc.height(), "tipHash": format!("0x{}", alloy_primitives::hex::encode(mc.last_accepted()))},
                    "F": {"height": f.height(), "tipHash": format!("0x{}", alloy_primitives::hex::encode(f.last_accepted()))},
                    "Z": {"height": z.height(), "tipHash": format!("0x{}", alloy_primitives::hex::encode(z.last_accepted()))},
                    "A": {"height": a.height(), "tipHash": format!("0x{}", alloy_primitives::hex::encode(a.last_accepted()))},
                });
                let ha = crate::rpc::current_cloud_state().unwrap_or_else(|| json!(null));
                json!({
                    "nodeID": alloy_primitives::hex::encode(m.node_id),
                    "qchain": qchain_tip,
                    "nativeChains": native_chains,
                    "ha": ha,
                    "committee": m.public_committee_json(),
                })
            }));
        }
        if let Some(url) = archive {
            rpc = rpc.with_archive(url).map_err(|e| format!("--archive {e}"))?;
        }
        let serving =
            rpc.listen(rpc_at).map_err(|e| format!("cannot serve JSON-RPC at {rpc_at}: {e}"))?;
        let metrics = Arc::new(MultiMetrics {
            node_id: me,
            rpc: serving.addr(),
            slots: pre_metrics.slots.clone(),
        });

        Ok(MultiNode { node_id: me, slots, serving, metrics })
    }

    /// Shared lock-free live metrics handle for this running multi-chain node.
    pub fn metrics(&self) -> Arc<MultiMetrics> {
        self.metrics.clone()
    }

    /// This validator's shared ML-DSA-65 node ID.
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Address where the single shared HTTP JSON-RPC server listens.
    pub fn rpc(&self) -> SocketAddr {
        self.serving.addr()
    }

    /// Bound mesh address for each slot, keyed by `<brand>/<network>`.
    pub fn mesh_addrs(&self) -> BTreeMap<String, SocketAddr> {
        self.slots.iter().map(|s| (s.key.clone(), s.host.addr())).collect()
    }

    /// Snapshot metadata for every chain hosted in this node.
    pub fn slots(&self) -> Vec<SlotInfo> {
        self.slots
            .iter()
            .map(|s| SlotInfo {
                key: s.key.clone(),
                brand: s.config.brand.clone(),
                network: s.config.network.clone(),
                network_id: s.config.network_id,
                chain_id: s.config.chain_id,
                genesis_hash: s.genesis_hash,
                mesh: s.host.addr(),
                aliases: s.aliases.clone(),
                quorum: s.engine.quorum(),
                committee_len: s.committee_members.len(),
                peers_connected: s.host.peer_count(),
            })
            .collect()
    }

    /// Supply explicit per-slot peer maps (`slot_key -> (node_id -> mesh_addr)`)
    /// and connect all chains concurrently within `deadline`.
    pub fn connect_per_slot(
        &mut self,
        peers_by_slot: &BTreeMap<String, Peers>,
        deadline: Duration,
    ) {
        for slot in &mut self.slots {
            if let Some(peers) = peers_by_slot.get(&slot.key) {
                slot.peers = peers.clone();
            }
        }
        self.connect_all(deadline);
    }

    /// Connect all chain meshes concurrently within `deadline`.
    pub fn connect_all(&mut self, deadline: Duration) {
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(self.slots.len());
            for slot in &mut self.slots {
                if slot.peers.is_empty() {
                    continue;
                }
                let host = &mut slot.host;
                let peers = &slot.peers;
                let name = format!("connect-{}", slot.key);
                let h = std::thread::Builder::new()
                    .name(name)
                    .stack_size(WORKER_STACK)
                    .spawn_scoped(scope, move || host.connect(peers, deadline))
                    .expect("spawn connect thread");
                handles.push(h);
            }
            for h in handles {
                let _ = h.join();
            }
        });
        for slot in &self.slots {
            slot.metrics.set_connected_peers(slot.host.mesh().members());
        }
    }

    fn print_banner(&self, spec: &Spec, data: &Path, source: &str, window: Duration) {
        println!("{} {} (multi-chain: {} chains)", spec.client(), spec.version(), self.slots.len());
        println!("  validator     id {}", alloy_primitives::hex::encode(self.node_id));
        println!("  identity      ML-DSA-65, shared across all chains");
        println!("  data          {}", data.display());
        println!("  committee     {source}");
        println!("  window        {} ms a proposer", window.as_millis());
        println!("  rpc           http://{}", self.serving.addr());
        for slot in &self.slots {
            let routes: Vec<String> =
                slot.aliases.iter().map(|a| format!("/v1/chain/{a}/rpc")).collect();
            println!(
                "  chain         {:<15} net={} chainId={} mesh={} peers={}/{} quorum={}/{} routes=[{}]",
                slot.key,
                slot.config.network_id,
                slot.config.chain_id,
                slot.host.addr(),
                slot.host.peer_count(),
                slot.committee_members.len().saturating_sub(1),
                slot.engine.quorum(),
                slot.committee_members.len(),
                routes.join(", "),
            );
        }
        println!(
            "  native        Q (/v1/chain/Q/rpc), B (/v1/chain/B/rpc), M/T (/v1/chain/M/rpc, /v1/chain/T/rpc), F (/v1/chain/F/rpc), Z (/v1/chain/Z/rpc), A (/v1/chain/A/rpc)"
        );
        println!("  discovery     http://{}/v1/chains", self.serving.addr());
    }

    /// Drive all chains on lightweight per-chain threads until `running` is
    /// cleared, then cleanly stop the shared RPC server and close all meshes.
    pub fn run(self, running: &AtomicBool) -> Result<(), String> {
        let MultiNode { slots, serving, .. } = self;
        let active = AtomicUsize::new(slots.len());
        let first_err: Result<(), String> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(slots.len());
            for slot in slots {
                let active_ref = &active;
                let name = format!("chain-{}", slot.key);
                let handle = std::thread::Builder::new()
                    .name(name)
                    .stack_size(WORKER_STACK)
                    .spawn_scoped(scope, move || {
                        let res = drive_slot(slot, running);
                        active_ref.fetch_sub(1, Ordering::SeqCst);
                        res
                    })
                    .expect("spawn chain driver thread");
                handles.push(handle);
            }

            while running.load(Ordering::SeqCst) && active.load(Ordering::SeqCst) > 0 {
                std::thread::sleep(Duration::from_millis(10));
            }
            println!("stopping");
            serving.stop();

            let mut error = None;
            for h in handles {
                match h.join() {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        if error.is_none() {
                            error = Some(e);
                        }
                    }
                    Err(_) => {
                        if error.is_none() {
                            error = Some("a chain driver thread panicked".into());
                        }
                    }
                }
            }
            match error {
                Some(e) => Err(e),
                None => Ok(()),
            }
        });
        first_err
    }
}

/// Exponentially back off idle polling between consensus rounds so 9 embedded
/// chain threads do not wake 9,000 times/sec when quiet, while keeping active
/// voting rounds at 1ms responsiveness and scaling cleanly for short test windows.
fn next_idle_sleep(current: Duration, window: Duration) -> Duration {
    let max_sleep = (window / 20).clamp(Duration::from_millis(1), Duration::from_millis(20));
    current.saturating_mul(2).min(max_sleep)
}

/// Consensus driver loop for one chain slot.
fn drive_slot(mut slot: Slot, running: &AtomicBool) -> Result<(), String> {
    while running.load(Ordering::SeqCst) {
        match slot.engine.catch_up(slot.chain.as_ref(), &slot.host, slot.window * 2) {
            Ok(c) if c.accepted > 0 => {
                say_slot(&slot.key, &Event::Caught(c), slot.chain.as_ref());
            }
            Ok(c) => {
                say_slot(&slot.key, &Event::Caught(c), slot.chain.as_ref());
                break;
            }
            Err(e) => {
                eprintln!("[{}] catching up: {e}", slot.key);
                break;
            }
        }
    }

    let mut met = Instant::now();
    let mut last_ckpt = Instant::now();
    let mut why: Option<String> = None;
    let mut idle_sleep = Duration::from_millis(1);
    const CHECKPOINT_INTERVAL: Duration = Duration::from_secs(30 * 60);
    let tip = slot.chain.get(&slot.chain.last_accepted()).map(|b| b.height()).unwrap_or(0);
    slot.metrics.height.store(tip, Ordering::Relaxed);
    slot.metrics.set_connected_peers(slot.host.mesh().members());
    while running.load(Ordering::SeqCst) {
        if !slot.peers.is_empty() && met.elapsed() >= slot.window * 2 {
            slot.host.sweep(&slot.peers);
            slot.metrics.set_connected_peers(slot.host.mesh().members());
            met = Instant::now();
        }
        let step = slot.engine.step(slot.chain.as_ref(), &slot.host, &mut slot.votes);
        for e in &step.events {
            if let Event::Decided { height, .. } = e {
                slot.metrics.height.store(*height, Ordering::Relaxed);
            }
            say_slot(&slot.key, e, slot.chain.as_ref());
        }
        if slot.votes.broken() {
            why = Some(format!(
                "[{}] the signing journal could not undo a failed write; restart to reopen it",
                slot.key
            ));
            break;
        }
        if step.quiet && step.events.is_empty() {
            if last_ckpt.elapsed() >= CHECKPOINT_INTERVAL {
                if let Err(e) = slot.chain.checkpoint() {
                    eprintln!("[{}] periodic checkpoint failed: {e}", slot.key);
                }
                last_ckpt = Instant::now();
            }
            std::thread::sleep(idle_sleep);
            idle_sleep = next_idle_sleep(idle_sleep, slot.window);
        } else {
            idle_sleep = Duration::from_millis(1);
        }
    }
    if let Err(e) = slot.chain.checkpoint() {
        eprintln!("[{}] shutdown checkpoint failed: {e}", slot.key);
    }
    slot.host.mesh().close();
    match why {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn say_slot(tag: &str, event: &Event, vm: &dyn Vm) {
    match event {
        Event::Decided { height, slot, cert, built } => {
            let root = vm
                .get(&vm.last_accepted())
                .map(|b| B256::from(b.state_root()).to_string())
                .unwrap_or_default();
            let what = if *built { "produced" } else { "accepted" };
            let slot = slot.map(|s| format!("  slot {s}")).unwrap_or_default();
            println!(
                "[{tag}] {what}  height {height}  state {root}  {} votes{slot}",
                cert.votes.len()
            );
        }
        Event::Waiting { height, slot, most, need, blocks } => eprintln!(
            "[{tag}] height {height} slot {slot}: {most} of {need} votes on {blocks} blocks, asking again"
        ),
        Event::Caught(c) => {
            if c.accepted > 0 {
                println!(
                    "[{tag}] caught up  {} blocks  peers report height {}",
                    c.accepted, c.reported
                );
            }
            for (peer, why) in &c.refused {
                eprintln!(
                    "[{tag}] catching up: {} not believed: {why}",
                    alloy_primitives::hex::encode(peer)
                );
            }
        }
        Event::Refused(why) => eprintln!("[{tag}] {why}"),
    }
}

/// Entrypoint from [`run::command`] when multi-chain flags are active.
pub(crate) fn run_command(spec: &Spec, flags: Flags, running: &AtomicBool) -> Result<(), String> {
    MultiNode::start(spec, flags)?.run(running)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lux-multi-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    #[test]
    fn resolve_slots_defaults_and_sorts_deterministically() {
        let a = resolve_slots(&[], &[]).expect("defaults");
        assert_eq!(a.len(), 9, "3 brands x 3 networks");
        let keys: Vec<String> = a.iter().map(ChainConfig::key).collect();
        assert_eq!(
            keys,
            vec![
                "hanzo/devnet",
                "hanzo/mainnet",
                "hanzo/testnet",
                "lux/devnet",
                "lux/mainnet",
                "lux/testnet",
                "zoo/devnet",
                "zoo/mainnet",
                "zoo/testnet",
            ]
        );

        // Input order must not change deterministic slot ordering.
        let b = resolve_slots(
            &["zoo".into(), "lux".into(), "hanzo".into()],
            &["testnet".into(), "devnet".into(), "mainnet".into()],
        )
        .expect("reordered");
        assert_eq!(a, b);
    }

    #[test]
    fn resolve_slots_rejects_unknown_or_duplicate_entries() {
        assert!(resolve_slots(&["unknown".into()], &["mainnet".into()]).is_err());
        assert!(resolve_slots(&["lux".into(), "lux".into()], &["mainnet".into()]).is_err());
        assert!(resolve_slots(&["lux".into()], &["mainnet".into(), "mainnet".into()]).is_err());
        assert!(resolve_slots(&["hanzo".into()], &["localnet".into()]).is_err());
    }

    #[test]
    fn aliases_follow_single_env_and_multi_env_rules() {
        let single = resolve_slots(&[], &["mainnet".into()]).expect("single env");
        let aliases: BTreeMap<String, Vec<String>> =
            single.iter().map(|s| (s.key(), s.aliases(false))).collect();
        assert_eq!(aliases["lux/mainnet"], vec!["c"]);
        assert_eq!(aliases["hanzo/mainnet"], vec!["hanzo"]);
        assert_eq!(aliases["zoo/mainnet"], vec!["zoo"]);

        let multi = resolve_slots(&[], &[]).expect("multi env");
        let aliases: BTreeMap<String, Vec<String>> =
            multi.iter().map(|s| (s.key(), s.aliases(true))).collect();
        assert_eq!(aliases["lux/mainnet"], vec!["c", "c-mainnet"]);
        assert_eq!(aliases["hanzo/mainnet"], vec!["hanzo", "hanzo-mainnet"]);
        assert_eq!(aliases["zoo/mainnet"], vec!["zoo", "zoo-mainnet"]);
        assert_eq!(aliases["lux/testnet"], vec!["c-testnet"]);
        assert_eq!(aliases["hanzo/testnet"], vec!["hanzo-testnet"]);
        assert_eq!(aliases["zoo/testnet"], vec!["zoo-testnet"]);
        assert_eq!(aliases["lux/devnet"], vec!["c-devnet"]);
        assert_eq!(aliases["hanzo/devnet"], vec!["hanzo-devnet"]);
        assert_eq!(aliases["zoo/devnet"], vec!["zoo-devnet"]);
    }

    #[test]
    fn slot_addr_offsets_ports_and_preserves_ephemeral_zero() {
        let base: SocketAddr = "127.0.0.1:9651".parse().unwrap();
        assert_eq!(slot_addr(base, 0).unwrap().port(), 9651);
        assert_eq!(slot_addr(base, 8).unwrap().port(), 9659);

        let eph: SocketAddr = "127.0.0.1:0".parse().unwrap();
        assert_eq!(slot_addr(eph, 5).unwrap().port(), 0);

        let high: SocketAddr = "127.0.0.1:65535".parse().unwrap();
        assert!(slot_addr(high, 1).is_err());
    }

    #[test]
    fn publish_and_parse_multi_committee_round_trips_all_nine_chains() {
        std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn(|| {
                let dir = scratch("publish");
                let slots = resolve_slots(&[], &[]).expect("9 slots");
                let published = publish_slots(&dir, &slots).expect("publish");
                let lines: Vec<&str> = published.lines().collect();
                assert_eq!(lines.len(), 9, "one structured line per chain");

                let slot_ids: Vec<(String, Id)> = slots
                    .iter()
                    .map(|s| {
                        let g = prepare_slot_genesis(s, None).expect("prepare");
                        (s.key(), engine::stand_in(g.hash().0))
                    })
                    .collect();

                let committees =
                    parse_committee_file(&published, &slot_ids, "committee.txt").expect("parse");
                assert_eq!(committees.len(), 9);
                let me = Keys::open(&dir).expect("keys").identity.node();
                for (key, c) in &committees {
                    assert_eq!(c.len(), 1, "{key}");
                    assert_eq!(c.seat(&me), Some(0), "{key}");
                    c.set().unwrap_or_else(|e| panic!("{key} pop failed: {e}"));
                }
                let _ = std::fs::remove_dir_all(&dir);
            })
            .expect("spawn")
            .join()
            .expect("join");
    }

    #[test]
    fn multi_supports_per_chain_upgrade_dir_and_upgrade_map_across_all_nine_chains() {
        let dir = scratch("upgrades");
        let slots = resolve_slots(&[], &[]).expect("9 slots");

        // 1. Default multi schedule: hanzo/mainnet (36963) launches 0-premine PoAI + Full Strict-PQ
        //    from genesis (t=0); all other 8 chains keep block-0 hashes 100% identical with
        //    strict-PQ precompiles at PQ_UPGRADE_TIMESTAMP (and pqOnlyTimestamp on devnets).
        for slot in &slots {
            let raw_hash = crate::genesis::parse(&slot.genesis).expect("parse").hash();
            let prepared = prepare_slot_genesis(slot, None).expect("default prepare");
            assert!(
                !prepared.activations.iter().any(|a| a.address == lux_evm::xwing::ADDRESS),
                "{}: xwingConfig must be excluded from strict-PQ",
                slot.key()
            );
            if slot.key() == "hanzo/mainnet" {
                let treasury_safe: alloy_primitives::Address =
                    "0xf20a4A55C634F793CB69173768Dd948B15A65915".parse().unwrap();
                let replay_wei = alloy_primitives::U256::from(81_314u64)
                    * alloy_primitives::U256::from(10u64).pow(alloy_primitives::U256::from(18));
                let safe_entry = prepared
                    .alloc
                    .iter()
                    .find(|(addr, _)| *addr == treasury_safe)
                    .expect("hanzo/mainnet must include canonical treasury Safe");
                assert_eq!(
                    safe_entry.1.balance, replay_wei,
                    "hanzo/mainnet treasury Safe must hold exactly 81,314 AI historic replay"
                );
                assert!(
                    prepared
                        .alloc
                        .iter()
                        .all(|(addr, a)| *addr == treasury_safe || a.balance.is_zero()),
                    "hanzo/mainnet must have strictly 0 premine outside the historic replay Safe"
                );
                assert!(
                    prepared
                        .activations
                        .iter()
                        .any(|a| a.address == lux_evm::poai::ADDRESS && a.at == 0),
                    "hanzo/mainnet: aiMiningConfig must be active at genesis (t=0)"
                );
                assert!(prepared.poai.is_some(), "hanzo/mainnet: PoAI config must be populated");
                for (_, hex) in crate::precompile::STRICT_PQ {
                    let addr: alloy_primitives::Address = hex.parse().unwrap();
                    assert!(
                        prepared.activations.iter().any(|a| a.address == addr && a.at == 0),
                        "hanzo/mainnet: strict-PQ precompile {hex} not active at t=0"
                    );
                }
                assert_eq!(
                    prepared.chain.pq_only_timestamp,
                    Some(0),
                    "hanzo/mainnet must enforce pqOnlyTimestamp from genesis"
                );
                continue;
            }
            if slot.brand == "hanzo" {
                // hanzo/testnet and hanzo/devnet carry the same block-0 PoAI +
                // anchoring genesis as single-chain hanzo_chain::HANZO; strict-PQ
                // upgrades stay at PQ_UPGRADE_TIMESTAMP and do not alter block 0.
                assert_eq!(prepared.hash(), raw_hash);
                assert!(prepared.poai.is_some(), "{}: PoAI config present", slot.key());
                assert!(
                    prepared
                        .activations
                        .iter()
                        .any(|a| a.address == lux_evm::poai::ADDRESS && a.at == 0),
                    "{}: aiMiningConfig active at genesis",
                    slot.key()
                );
                for (_, hex) in crate::precompile::STRICT_PQ {
                    let addr: alloy_primitives::Address = hex.parse().unwrap();
                    assert!(
                        prepared
                            .activations
                            .iter()
                            .any(|a| a.address == addr && a.at == crate::genesis::PQ_UPGRADE_TIMESTAMP),
                        "{}: strict-PQ precompile {hex} scheduled at {}",
                        slot.key(),
                        crate::genesis::PQ_UPGRADE_TIMESTAMP
                    );
                }
                if slot.network == "devnet" {
                    assert_eq!(
                        prepared.chain.pq_only_timestamp,
                        Some(crate::genesis::PQ_UPGRADE_TIMESTAMP)
                    );
                } else {
                    assert_eq!(prepared.chain.pq_only_timestamp, None);
                }
                continue;
            }
            assert_eq!(
                prepared.hash(),
                raw_hash,
                "{}: default PQ schedule must not alter block 0",
                slot.key()
            );
            assert!(
                !prepared.activations.iter().any(|a| a.address == lux_evm::poai::ADDRESS),
                "{}: aiMiningConfig stays on its separate track",
                slot.key()
            );
            for (_, hex) in crate::precompile::STRICT_PQ {
                let addr: alloy_primitives::Address = hex.parse().unwrap();
                assert!(
                    prepared
                        .activations
                        .iter()
                        .any(|a| a.address == addr && a.at == crate::genesis::PQ_UPGRADE_TIMESTAMP),
                    "{}: strict-PQ precompile {hex} not scheduled at {}",
                    slot.key(),
                    crate::genesis::PQ_UPGRADE_TIMESTAMP
                );
            }
            if slot.network == "devnet" {
                assert_eq!(
                    prepared.chain.pq_only_timestamp,
                    Some(crate::genesis::PQ_UPGRADE_TIMESTAMP),
                    "{}: devnet must enforce pqOnlyTimestamp",
                    slot.key()
                );
            } else {
                assert_eq!(
                    prepared.chain.pq_only_timestamp, None,
                    "{}: prod {} keeps pqOnlyTimestamp unset",
                    slot.key(),
                    slot.network
                );
            }
        }

        // 2. `--upgrade-dir`: per-chain files in nested (`<brand>/<network>.json`) and flat
        //    (`<brand>-<network>.json`) layouts apply distinct timestamps per chain.
        let upg_dir = dir.join("upgrades");
        std::fs::create_dir_all(upg_dir.join("hanzo")).expect("mkdir");
        let custom_hanzo_ts = 1_800_000_001u64;
        let custom_lux_ts = 1_800_000_002u64;
        std::fs::write(
            upg_dir.join("hanzo/devnet.json"),
            crate::genesis::strict_pq_upgrade_document(custom_hanzo_ts),
        )
        .expect("write nested");
        std::fs::write(
            upg_dir.join("lux-devnet.json"),
            crate::genesis::strict_pq_upgrade_document(custom_lux_ts),
        )
        .expect("write flat");

        let mut flags = Flags { multi: true, upgrade_dir: Some(upg_dir.clone()), ..Default::default() };
        reject_single_chain_flags(&flags).expect("--upgrade-dir allowed with --multi");
        let dir_map = load_upgrades(&flags, &slots).expect("load_upgrades dir");
        assert_eq!(dir_map.len(), 2);

        let hanzo_dev = slots.iter().find(|s| s.key() == "hanzo/devnet").unwrap();
        let g_hanzo = prepare_slot_genesis(hanzo_dev, dir_map.get("hanzo/devnet").map(String::as_str))
            .expect("hanzo/devnet");
        assert!(g_hanzo
            .activations
            .iter()
            .any(|a| a.address == lux_evm::slhdsa::ADDRESS && a.at == custom_hanzo_ts));

        let lux_dev = slots.iter().find(|s| s.key() == "lux/devnet").unwrap();
        let g_lux = prepare_slot_genesis(lux_dev, dir_map.get("lux/devnet").map(String::as_str))
            .expect("lux/devnet");
        assert!(g_lux
            .activations
            .iter()
            .any(|a| a.address == lux_evm::slhdsa::ADDRESS && a.at == custom_lux_ts));

        // 3. `--upgrade <map.json>`: per-chain JSON map keyed by `<brand>/<network>` works with `--multi`.
        let map_file = dir.join("per-chain-upgrades.json");
        let map_json = format!(
            r#"{{"zoo/devnet":{},"hanzo/mainnet":{{"precompileUpgrades":[]}}}}"#,
            crate::genesis::strict_pq_upgrade_document(1_800_000_003)
        );
        std::fs::write(&map_file, map_json).expect("write map");

        flags.upgrade_dir = None;
        flags.upgrade = Some(map_file.clone());
        reject_single_chain_flags(&flags).expect("--upgrade allowed with --multi");
        let file_map = load_upgrades(&flags, &slots).expect("load_upgrades map");
        assert!(file_map.contains_key("zoo/devnet"));
        assert!(file_map.contains_key("hanzo/mainnet"));
        let zoo_dev = slots.iter().find(|s| s.key() == "zoo/devnet").unwrap();
        let g_zoo = prepare_slot_genesis(zoo_dev, file_map.get("zoo/devnet").map(String::as_str))
            .expect("zoo/devnet");
        assert!(g_zoo
            .activations
            .iter()
            .any(|a| a.address == lux_evm::slhdsa::ADDRESS && a.at == 1_800_000_003));

        // 4. Combining BOTH `--upgrade` and `--upgrade-dir` fails closed.
        flags.upgrade_dir = Some(upg_dir);
        assert!(reject_single_chain_flags(&flags).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn idle_sleep_backs_off_smoothly_and_caps_by_window() {
        let mut d = Duration::from_millis(1);
        let prod_window = Duration::from_millis(1000);
        let mut seq = Vec::new();
        for _ in 0..6 {
            d = next_idle_sleep(d, prod_window);
            seq.push(d.as_millis());
        }
        assert_eq!(seq, vec![2, 4, 8, 16, 20, 20]);

        // Short test windows stay snappy (window / 20, floored at 1ms).
        assert_eq!(
            next_idle_sleep(Duration::from_millis(1), Duration::from_millis(50)),
            Duration::from_millis(2)
        );
        assert_eq!(
            next_idle_sleep(Duration::from_millis(1), Duration::from_millis(10)),
            Duration::from_millis(1)
        );
    }
}

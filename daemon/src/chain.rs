// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/chain`: validator custody — in-process unified 9-chain
//! [`EmbeddedMultiChain`] (when configured via `HANZO_CHAIN_*`) or opt-in
//! `steward` custody.
//!
//! Also re-exports the opt-in on-chain Stake-for-SI & Byzantine slashing
//! settlement relay client (`SettlementClient`) for Hanzo L1 (`36963`) / Lux (`96369`).

#[allow(unused_imports)]
pub use crate::network_worker::{
    SettlementClient, SettlementConfig, SettlementCycleReport, SettlementKind, SettlementRecord,
    SettlementRpcPayload,
};

use crate::brand::Brand;
use crate::ledger::Ledger;
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

/// Default RPC bind address for the embedded unified 9-chain validator.
/// Loopback-only by default so remote access routes over the ZT fabric;
/// set `HANZO_CHAIN_RPC=0.0.0.0:19630` to explicitly expose on LAN.
pub const DEFAULT_MULTI_RPC: &str = "127.0.0.1:19630";

/// Default base mesh bind address for the embedded unified 9-chain validator
/// (occupies `base..base+9`, i.e. `19640..19648` for all 9 chains).
/// Loopback-only by default; set `HANZO_CHAIN_MESH=0.0.0.0:19640` for LAN.
pub const DEFAULT_MULTI_MESH: &str = "127.0.0.1:19640";

/// Stack size for the embedded multi-chain coordinator thread (ML-DSA-65
/// key/handshake operations exceed default 2 MiB stacks in debug builds).
const CHAIN_THREAD_STACK: usize = 8 << 20;

/// Configuration parsed from `HANZO_CHAIN_*` environment variables for the
/// in-process unified 9-chain validator runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmbeddedMultiConfig {
    pub data: PathBuf,
    pub committee: Option<PathBuf>,
    pub committee_dir: Option<PathBuf>,
    pub peers: Vec<SocketAddr>,
    pub rpc: SocketAddr,
    pub mesh: SocketAddr,
    pub brands: Vec<String>,
    pub networks: Vec<String>,
    pub produce_ms: Option<u64>,
    pub archive: Option<String>,
    pub upgrade: Option<PathBuf>,
    pub upgrade_dir: Option<PathBuf>,
    pub pq_finality_height: Option<u64>,
    pub pq_finality_heights: BTreeMap<String, u64>,
    pub strict_sealed: bool,
    /// When `HANZO_ZAP_ONLY=1`, skips binding the legacy plaintext HTTP `:19630`
    /// listener and serves chain RPCs exclusively over Pure-PQ binary ZAP (`:9999` / `:19653`).
    pub zap_only: bool,
}

impl EmbeddedMultiConfig {
    /// Parse embedded multi-chain configuration from the current process env.
    /// Returns `Ok(None)` when multi-chain validation is not requested.
    pub fn from_env() -> Result<Option<Self>, String> {
        let map: HashMap<String, String> = std::env::vars().collect();
        let home = dirs::home_dir();
        Self::from_map(&map, home)
    }

    /// Pure parser for unit testing without mutating process environment.
    pub fn from_map(
        env: &HashMap<String, String>,
        home: Option<PathBuf>,
    ) -> Result<Option<Self>, String> {
        let get = |k: &str| -> Option<String> {
            env.get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };

        if let Some(flag) = get("HANZO_CHAIN_MULTI") {
            let low = flag.to_ascii_lowercase();
            if matches!(low.as_str(), "0" | "false" | "no" | "off") {
                return Ok(None);
            }
        }

        let multi_flag = get("HANZO_CHAIN_MULTI")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
            .unwrap_or(false);
        let data_env = get("HANZO_CHAIN_DATA");
        let committee_env = get("HANZO_CHAIN_COMMITTEE");
        let committee_dir_env = get("HANZO_CHAIN_COMMITTEE_DIR");
        let peers_env = get("HANZO_CHAIN_PEERS");

        let auto_data = if !multi_flag
            && data_env.is_none()
            && committee_env.is_none()
            && committee_dir_env.is_none()
            && peers_env.is_none()
        {
            home.as_ref().and_then(|h| {
                [h.join(".luxd-fleet"), h.join(".hanzo/chain")]
                    .into_iter()
                    .find(|dir| dir.join("committee.txt").is_file())
            })
        } else {
            None
        };

        if !multi_flag
            && data_env.is_none()
            && committee_env.is_none()
            && committee_dir_env.is_none()
            && peers_env.is_none()
            && auto_data.is_none()
        {
            return Ok(None);
        }

        let auto_discovered = auto_data.is_some();
        let data = match (data_env, auto_data) {
            (Some(d), _) => PathBuf::from(d),
            (None, Some(d)) => d,
            (None, None) => home
                .map(|h| h.join(".luxd-fleet"))
                .ok_or_else(|| "HANZO_CHAIN_DATA not set and HOME could not be resolved".to_string())?,
        };

        let committee_dir = committee_dir_env.map(PathBuf::from);
        let committee = match (committee_env, &committee_dir) {
            (Some(p), _) => Some(PathBuf::from(p)),
            (None, None) => Some(data.join("committee.txt")),
            (None, Some(_)) => None,
        };

        let zt_consensus_peers = crate::zt::parse_consensus_peers(
            get("HANZOD_ZT_CONSENSUS_PEERS").as_deref(),
            None,
        );
        let zt_self = get("HANZOD_ZT_NODE")
            .or_else(|| get("HANZO_HA_NODE_ID"))
            .or_else(|| get("HANZOD_WORKER_ID"))
            .or_else(|| get("HOSTNAME"));

        // ZT peer bases resolve against the configured mesh port; the bind
        // address is finalized below once peers are known.
        let mesh_for_peers = get("HANZO_CHAIN_MESH")
            .unwrap_or_else(|| DEFAULT_MULTI_MESH.to_string())
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid HANZO_CHAIN_MESH: {e}"))?;

        let peers = match peers_env {
            Some(ref raw) if raw.eq_ignore_ascii_case("zt") => {
                if zt_consensus_peers.is_empty() {
                    return Err(
                        "HANZO_CHAIN_PEERS=zt requires HANZOD_ZT_CONSENSUS_PEERS to be set"
                            .to_string(),
                    );
                }
                crate::zt::consensus_chain_peer_bases(
                    &zt_consensus_peers,
                    zt_self.as_deref(),
                    mesh_for_peers,
                )
            }
            Some(raw) => raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    s.parse::<SocketAddr>()
                        .map_err(|e| format!("invalid HANZO_CHAIN_PEERS entry {s:?}: {e}"))
                })
                .collect::<Result<Vec<_>, _>>()?,
            None if !zt_consensus_peers.is_empty() => crate::zt::consensus_chain_peer_bases(
                &zt_consensus_peers,
                zt_self.as_deref(),
                mesh_for_peers,
            ),
            None => {
                let peers_file = data.join("peers.txt");
                if let Ok(raw) = std::fs::read_to_string(&peers_file) {
                    let mut parsed = Vec::new();
                    for line in raw.lines() {
                        let line = line.split('#').next().unwrap_or("").trim();
                        for tok in line.split([',', ' ', '\t']) {
                            let s = tok.trim();
                            if !s.is_empty() {
                                if let Ok(addr) = s.parse::<SocketAddr>() {
                                    if !parsed.contains(&addr) {
                                        parsed.push(addr);
                                    }
                                }
                            }
                        }
                    }
                    parsed
                } else {
                    Vec::new()
                }
            }
        };

        let rpc_str = get("HANZO_CHAIN_RPC").unwrap_or_else(|| DEFAULT_MULTI_RPC.to_string());
        let rpc = rpc_str
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid HANZO_CHAIN_RPC {rpc_str:?}: {e}"))?;

        let mesh_str = get("HANZO_CHAIN_MESH").unwrap_or_else(|| {
            if auto_discovered && !peers.is_empty() {
                "0.0.0.0:19640".to_string()
            } else {
                DEFAULT_MULTI_MESH.to_string()
            }
        });
        let mesh = mesh_str
            .parse::<SocketAddr>()
            .map_err(|e| format!("invalid HANZO_CHAIN_MESH {mesh_str:?}: {e}"))?;

        let brands = get("CHAIN_BRANDS")
            .or_else(|| get("HANZO_CHAIN_BRANDS"))
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let networks = get("CHAIN_NETWORKS")
            .or_else(|| get("HANZO_CHAIN_NETWORKS"))
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let produce_ms = match get("HANZO_CHAIN_PRODUCE_MS") {
            Some(raw) => Some(
                raw.parse::<u64>()
                    .map_err(|e| format!("invalid HANZO_CHAIN_PRODUCE_MS {raw:?}: {e}"))?,
            ),
            None => None,
        };

        let archive = get("HANZO_CHAIN_ARCHIVE");
        let upgrade = get("HANZO_CHAIN_UPGRADE").map(PathBuf::from);
        let upgrade_dir = get("HANZO_CHAIN_UPGRADE_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                let d = data.join("upgrades");
                (auto_discovered && d.is_dir()).then_some(d)
            });

        let mut pq_finality_height = None;
        let mut pq_finality_heights = BTreeMap::new();
        let pq_raw = get("HANZO_CHAIN_PQ_FINALITY_HEIGHT").or_else(|| {
            if auto_discovered {
                std::fs::read_to_string(data.join("pq-finality.txt"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            } else {
                None
            }
        });
        if let Some(raw) = pq_raw {
            if raw.contains('=') {
                for entry in raw
                    .split([',', '\n'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.starts_with('#'))
                {
                    let (k, h_str) = entry.split_once('=').ok_or_else(|| {
                        format!(
                            "invalid HANZO_CHAIN_PQ_FINALITY_HEIGHT entry {entry:?}: expected '<brand>/<network>=<height>'"
                        )
                    })?;
                    let h = h_str.trim().parse::<u64>().map_err(|e| {
                        format!("invalid HANZO_CHAIN_PQ_FINALITY_HEIGHT height {h_str:?}: {e}")
                    })?;
                    pq_finality_heights.insert(k.trim().to_ascii_lowercase(), h);
                }
            } else {
                pq_finality_height = Some(raw.parse::<u64>().map_err(|e| {
                    format!("invalid HANZO_CHAIN_PQ_FINALITY_HEIGHT {raw:?}: {e}")
                })?);
            }
        }

        let strict_sealed = get("HANZO_CHAIN_STRICT_SEALED")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
            .unwrap_or(auto_discovered);

        let zap_only = get("HANZO_ZAP_ONLY")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
            .unwrap_or(false);

        Ok(Some(Self {
            data,
            committee,
            committee_dir,
            peers,
            rpc,
            mesh,
            brands,
            networks,
            produce_ms,
            archive,
            upgrade,
            upgrade_dir,
            pq_finality_height,
            pq_finality_heights,
            strict_sealed,
            zap_only,
        }))
    }
}

#[derive(Debug)]
enum EmbeddedState {
    Starting,
    Running(Arc<hanzo_chain::MultiMetrics>),
    Stopped,
    Error(String),
}

/// Handle to the in-process unified 9-chain validator thread.
pub struct EmbeddedMultiChain {
    brand: Brand,
    config: EmbeddedMultiConfig,
    running: Arc<AtomicBool>,
    state: Arc<RwLock<EmbeddedState>>,
    rpc_slot: Arc<RwLock<Option<Arc<hanzo_chain::Rpc>>>>,
    native_zap: Mutex<Option<crate::chain_native_zap::ChainNativeZapHandle>>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

static ACTIVE_EMBEDDED: OnceLock<RwLock<Option<Arc<EmbeddedMultiChain>>>> = OnceLock::new();
// Keep startup intent even when configuration parsing or spawning fails before
// an active handle exists. A deliberately disabled validator has no dependency.
static EMBEDDED_REQUIRED: AtomicBool = AtomicBool::new(false);

fn validator_ready(required: bool, worker_live: bool, running_slots: usize) -> bool {
    !required || (worker_live && running_slots > 0)
}

/// Local startup readiness only. Quorum and ledger agreement need fleet probes.
pub(crate) fn embedded_ready() -> bool {
    let required = EMBEDDED_REQUIRED.load(Ordering::Acquire);
    let Some(embedded) = active_embedded() else {
        return validator_ready(required, false, 0);
    };
    let worker_live = embedded.running.load(Ordering::Acquire)
        && embedded.thread.try_lock().is_ok_and(|guard| {
            guard.as_ref().is_some_and(|thread| !thread.is_finished())
        });
    let slots = match embedded.state.read().as_deref() {
        Ok(EmbeddedState::Running(metrics)) => metrics.slots.len(),
        _ => 0,
    };
    validator_ready(true, worker_live, slots)
}


fn active_cell() -> &'static RwLock<Option<Arc<EmbeddedMultiChain>>> {
    ACTIVE_EMBEDDED.get_or_init(|| RwLock::new(None))
}

/// Returns the currently active in-process multi-chain validator, if any.
pub fn active_embedded() -> Option<Arc<EmbeddedMultiChain>> {
    active_cell().read().ok().and_then(|g| g.clone())
}

impl EmbeddedMultiChain {
    /// If `HANZO_CHAIN_*` env vars request embedded multi-chain validation,
    /// spawns the unified 9-chain `MultiNode` directly in-process on a
    /// background thread sharing `running`.
    pub fn spawn_from_env(brand: Brand, running: Arc<AtomicBool>) -> Option<Arc<Self>> {
        EMBEDDED_REQUIRED.store(true, Ordering::Release);
        let cfg = match EmbeddedMultiConfig::from_env() {
            Ok(Some(c)) => c,
            Ok(None) => {
                EMBEDDED_REQUIRED.store(false, Ordering::Release);
                return None;
            }
            Err(e) => {
                eprintln!("{}: embedded multi-chain config error: {e}", brand.daemon_name());
                return None;
            }
        };

        let state = Arc::new(RwLock::new(EmbeddedState::Starting));
        let rpc_slot: Arc<RwLock<Option<Arc<hanzo_chain::Rpc>>>> = Arc::new(RwLock::new(None));
        let bg_state = state.clone();
        let bg_rpc_slot = rpc_slot.clone();
        let bg_running = running.clone();
        let bg_cfg = cfg.clone();

        let spawn_res = std::thread::Builder::new()
            .name("embedded-9chain".into())
            .stack_size(CHAIN_THREAD_STACK)
            .spawn(move || {
                let spec = match brand {
                    Brand::Hanzo => &hanzo_chain::HANZO,
                    Brand::Zoo => &hanzo_chain::ZOO,
                    Brand::Lux => &hanzo_chain::LUX,
                };
                let mut flags = hanzo_chain::Flags::default();
                flags.multi = true;
                flags.brands = bg_cfg.brands.clone();
                flags.networks = bg_cfg.networks.clone();
                flags.data = Some(bg_cfg.data.clone());
                flags.committee = bg_cfg.committee.clone();
                flags.committee_dir = bg_cfg.committee_dir.clone();
                flags.peers = bg_cfg.peers.clone();
                flags.rpc = Some(bg_cfg.rpc);
                flags.mesh = Some(bg_cfg.mesh);
                flags.produce = bg_cfg.produce_ms.map(Duration::from_millis);
                flags.archive = bg_cfg.archive.clone();
                flags.upgrade = bg_cfg.upgrade.clone();
                flags.upgrade_dir = bg_cfg.upgrade_dir.clone();
                flags.pq_finality_height = bg_cfg.pq_finality_height;
                flags.pq_finality_heights = bg_cfg.pq_finality_heights.clone();
                flags.strict_sealed = bg_cfg.strict_sealed;
                flags.disable_http_rpc = bg_cfg.zap_only;

                let rpc_label = if bg_cfg.zap_only {
                    "disabled(zap-only)".to_string()
                } else {
                    bg_cfg.rpc.to_string()
                };
                eprintln!(
                    "{}: starting embedded multi-chain validator (data={} rpc={} mesh={} peers={} networks={:?} strict_sealed={} zap_only={} pq_finality={:?}/{:?})",
                    brand.daemon_name(),
                    bg_cfg.data.display(),
                    rpc_label,
                    bg_cfg.mesh,
                    bg_cfg.peers.len(),
                    bg_cfg.networks,
                    bg_cfg.strict_sealed,
                    bg_cfg.zap_only,
                    bg_cfg.pq_finality_height,
                    bg_cfg.pq_finality_heights.len()
                );

                match hanzo_chain::MultiNode::start(spec, flags) {
                    Ok(node) => {
                        let metrics = node.metrics();
                        let rpc_handler = node.rpc_handler();
                        if let Ok(mut w) = bg_rpc_slot.write() {
                            *w = Some(rpc_handler);
                        }
                        if let Ok(mut w) = bg_state.write() {
                            *w = EmbeddedState::Running(metrics);
                        }
                        match node.run(&bg_running) {
                            Ok(()) => {
                                if let Ok(mut w) = bg_state.write() {
                                    *w = EmbeddedState::Stopped;
                                }
                            }
                            Err(e) => {
                                eprintln!(
                                    "{}: embedded 9-chain validator exited with error: {e}",
                                    brand.daemon_name()
                                );
                                if let Ok(mut w) = bg_state.write() {
                                    *w = EmbeddedState::Error(e);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "{}: embedded 9-chain validator failed to start: {e}",
                            brand.daemon_name()
                        );
                        if let Ok(mut w) = bg_state.write() {
                            *w = EmbeddedState::Error(e);
                        }
                    }
                }
            });

        let handle = match spawn_res {
            Ok(h) => h,
            Err(e) => {
                eprintln!(
                    "{}: failed to spawn embedded 9-chain thread: {e}",
                    brand.daemon_name()
                );
                return None;
            }
        };

        let native_zap = match crate::chain_native_zap::ChainNativeZapConfig::from_env() {
            Ok(Some(zap_cfg)) => {
                let dispatch = crate::chain_native_zap::dispatch_from_rpc_slot(rpc_slot.clone());
                match crate::chain_native_zap::ChainNativeZapServer::spawn_background(
                    zap_cfg,
                    dispatch,
                    running.clone(),
                ) {
                    Ok(zh) => {
                        eprintln!(
                            "{}: chain native Pure-PQ binary ZAP listening on {} (ML-KEM-1024 + ML-DSA-65 mTLS, zero-HTTP)",
                            brand.daemon_name(),
                            zh.listen_addr()
                        );
                        Some(zh)
                    }
                    Err(e) => {
                        eprintln!(
                            "{}: failed to start chain native Pure-PQ ZAP listener: {e}",
                            brand.daemon_name()
                        );
                        None
                    }
                }
            }
            Ok(None) => None,
            Err(e) => {
                eprintln!(
                    "{}: chain native Pure-PQ ZAP config error (fail-closed): {e}",
                    brand.daemon_name()
                );
                None
            }
        };

        let emb = Arc::new(Self {
            brand,
            config: cfg,
            running,
            state,
            rpc_slot,
            native_zap: Mutex::new(native_zap),
            thread: Mutex::new(Some(handle)),
        });
        if let Ok(mut g) = active_cell().write() {
            *g = Some(emb.clone());
        }
        Some(emb)
    }

    /// Signal clean shutdown and wait for the in-process validator thread to exit.
    pub fn shutdown(&self) {
        self.running.store(false, Ordering::SeqCst);
        if let Ok(mut g) = active_cell().write() {
            *g = None;
        }
        if let Ok(mut g) = self.rpc_slot.write() {
            *g = None;
        }
        if let Ok(mut guard) = self.native_zap.lock() {
            if let Some(zh) = guard.take() {
                zh.stop();
            }
        }
        if let Ok(mut guard) = self.thread.lock() {
            if let Some(h) = guard.take() {
                let _ = h.join();
            }
        }
    }

    /// Address of the active Pure-PQ native binary ZAP listener, if running.
    pub fn native_zap_addr(&self) -> Option<SocketAddr> {
        self.native_zap
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|h| h.listen_addr()))
    }

    /// In-process zero-HTTP chain RPC dispatcher for the unified Pure-PQ ZAP multiplexer (`:9999`).
    pub fn rpc_dispatch(&self) -> crate::chain_native_zap::ChainRpcDispatch {
        crate::chain_native_zap::dispatch_from_rpc_slot(self.rpc_slot.clone())
    }

    /// Zero-JSON chain summary counts for binary ZAP push frames:
    /// `(chain_running, chain_count, peers_connected, peers_expected)`.
    pub fn binary_counts(&self) -> (bool, u16, u16, u16) {
        let Ok(guard) = self.state.read() else {
            return (false, 0, 0, 0);
        };
        match &*guard {
            EmbeddedState::Running(m) => (
                true,
                m.slots.len().min(u16::MAX as usize) as u16,
                m.total_peers_connected().min(u16::MAX as usize) as u16,
                m.total_peers_expected().min(u16::MAX as usize) as u16,
            ),
            _ => (false, 0, 0, 0),
        }
    }

    /// Concise one-line status for tray menus and tooltips.
    pub fn summary_line(&self) -> String {
        let guard = match self.state.read() {
            Ok(g) => g,
            Err(_) => return "Validator: embedded (unavailable)".to_string(),
        };
        match &*guard {
            EmbeddedState::Starting => {
                if self.config.zap_only {
                    "Validator: starting (Pure-PQ ZAP-only)".to_string()
                } else {
                    format!("Validator: starting (RPC :{})", self.config.rpc.port())
                }
            }
            EmbeddedState::Running(m) => {
                let connected = m.total_peers_connected();
                let expected = m.total_peers_expected();
                let endpoint = if self.config.zap_only {
                    "ZAP-only".to_string()
                } else {
                    format!(":{}", m.rpc.port())
                };
                format!(
                    "Validator: {} chains · {}/{} mesh links · {}",
                    m.slots.len(),
                    connected,
                    expected,
                    endpoint
                )
            }
            EmbeddedState::Stopped => "Validator: stopped".to_string(),
            EmbeddedState::Error(e) => format!("Validator error: {e}"),
        }
    }

    /// Structured JSON status returned by `/v1/chain` and `/v1/node`.
    pub fn status_json(&self) -> Value {
        let guard = self.state.read().ok();
        match guard.as_deref() {
            Some(EmbeddedState::Starting) => json!({
                "mode": "embedded-multi",
                "status": "starting",
                "running": false,
                "brand": self.brand.id(),
                "rpc": (!self.config.zap_only).then(|| self.config.rpc.to_string()),
                "zap_only": self.config.zap_only,
                "mesh": self.config.mesh.to_string(),
                "data": self.config.data.display().to_string(),
            }),
            Some(EmbeddedState::Running(m)) => {
                let chains: Vec<Value> = m
                    .slots
                    .iter()
                    .map(|s| {
                        json!({
                            "key": s.key,
                            "brand": s.brand,
                            "network": s.network,
                            "network_id": s.network_id,
                            "chain_id": s.chain_id,
                            "mesh": s.mesh.to_string(),
                            "aliases": s.aliases,
                            "quorum": s.quorum,
                            "committee_len": s.committee_len,
                            "peers_connected": s.peers_connected(),
                            "height": s.height(),
                        })
                    })
                    .collect();
                json!({
                    "mode": "embedded-multi",
                    "status": "running",
                    "running": true,
                    "brand": self.brand.id(),
                    "node_id": hex::encode(m.node_id),
                    "rpc": (!self.config.zap_only).then(|| m.rpc.to_string()),
                    "zap_only": self.config.zap_only,
                    "native_zap": self.native_zap_addr().map(|a| a.to_string()),
                    "mesh": self.config.mesh.to_string(),
                    "chain_count": m.slots.len(),
                    "peers_connected": m.total_peers_connected(),
                    "peers_expected": m.total_peers_expected(),
                    "chains": chains,
                })
            }
            Some(EmbeddedState::Stopped) => json!({
                "mode": "embedded-multi",
                "status": "stopped",
                "running": false,
                "brand": self.brand.id(),
            }),
            Some(EmbeddedState::Error(e)) => json!({
                "mode": "embedded-multi",
                "status": "error",
                "running": false,
                "brand": self.brand.id(),
                "error": e,
            }),
            None => json!({
                "mode": "embedded-multi",
                "status": "unknown",
                "running": false,
            }),
        }
    }
}

pub struct Chain {
    pub steward: Arc<steward::Steward>,
    pub ledger: Arc<Ledger>,
    pub embedded: Option<Arc<EmbeddedMultiChain>>,
}

impl Subsystem for Chain {
    fn name(&self) -> &'static str {
        "chain"
    }
    fn prefix(&self) -> &'static str {
        "/v1/chain"
    }
    /// The steward owns its child's life: it starts on PUT and stops on DELETE.
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            if req.path() != "/v1/chain" {
                return Ok(Reply::Whole(Response::error(404, "GET, PUT or DELETE /v1/chain")));
            }
            if req.method == "GET" {
                if let Some(ref emb) = self.embedded {
                    return Ok(Reply::Whole(Response::json(200, &emb.status_json())));
                }
            }
            if req.method != "GET" {
                if self.embedded.is_some() {
                    return Ok(Reply::Whole(Response::error(
                        409,
                        "chain is running in embedded multi-chain mode (configured via HANZO_CHAIN_*)",
                    )));
                }
                self.ledger.record(who, &req.method, "chain");
            }
            let s = self.steward.clone();
            let r = tokio::task::spawn_blocking(move || s.handle(&req.method, &req.body))
                .await
                .map_err(io::Error::other)?;
            Ok(Reply::Whole(Response::json(r.status, &r.body)))
        })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validator_ready_requires_a_live_worker_with_running_slots() {
        assert!(validator_ready(false, false, 0));
        assert!(!validator_ready(true, false, 0)); // parse or spawn failure
        assert!(!validator_ready(true, true, 0)); // starting, error, or stopped
        assert!(!validator_ready(true, false, 9)); // stale metrics after panic
        assert!(validator_ready(true, true, 1));
        assert!(validator_ready(true, true, 9));
    }

    #[test]
    fn disabled_when_no_chain_env_set() {
        let env = HashMap::new();
        assert_eq!(EmbeddedMultiConfig::from_map(&env, Some(PathBuf::from("/tmp"))).unwrap(), None);
    }

    #[test]
    fn explicit_opt_out_overrides_other_vars() {
        let mut env = HashMap::new();
        env.insert("HANZO_CHAIN_MULTI".into(), "0".into());
        env.insert("HANZO_CHAIN_DATA".into(), "/home/z/.luxd-fleet".into());
        assert_eq!(EmbeddedMultiConfig::from_map(&env, Some(PathBuf::from("/home/z"))).unwrap(), None);
    }

    #[test]
    fn parses_full_multi_chain_env_with_defaults() {
        let mut env = HashMap::new();
        env.insert("HANZO_CHAIN_MULTI".into(), "1".into());
        env.insert(
            "HANZO_CHAIN_PEERS".into(),
            "10.0.0.57:19640, 10.0.0.19:19640,10.0.0.235:19640".into(),
        );
        let cfg = EmbeddedMultiConfig::from_map(&env, Some(PathBuf::from("/home/z")))
            .unwrap()
            .expect("enabled");
        assert_eq!(cfg.data, PathBuf::from("/home/z/.luxd-fleet"));
        assert_eq!(cfg.committee, Some(PathBuf::from("/home/z/.luxd-fleet/committee.txt")));
        assert_eq!(cfg.rpc, "127.0.0.1:19630".parse::<SocketAddr>().unwrap());
        assert_eq!(cfg.mesh, "127.0.0.1:19640".parse::<SocketAddr>().unwrap());
        assert_eq!(cfg.peers.len(), 3);
        assert!(cfg.brands.is_empty());
        assert!(cfg.networks.is_empty());
    }

    #[test]
    fn enables_when_committee_or_data_or_peers_set_without_explicit_flag() {
        let mut env = HashMap::new();
        env.insert("HANZO_CHAIN_COMMITTEE".into(), "/custom/committee.txt".into());
        env.insert("HANZO_CHAIN_DATA".into(), "/custom/data".into());
        env.insert("HANZO_CHAIN_RPC".into(), "127.0.0.1:29630".into());
        env.insert("HANZO_CHAIN_MESH".into(), "127.0.0.1:29640".into());
        let cfg = EmbeddedMultiConfig::from_map(&env, None).unwrap().expect("enabled");
        assert_eq!(cfg.data, PathBuf::from("/custom/data"));
        assert_eq!(cfg.committee, Some(PathBuf::from("/custom/committee.txt")));
        assert_eq!(cfg.rpc.port(), 29630);
        assert_eq!(cfg.mesh.port(), 29640);
        assert!(!cfg.strict_sealed);
        assert_eq!(cfg.pq_finality_height, None);
        assert!(cfg.pq_finality_heights.is_empty());
    }

    #[test]
    fn parses_pq_finality_height_global_and_per_chain_and_strict_sealed() {
        let mut env = HashMap::new();
        env.insert("HANZO_CHAIN_MULTI".into(), "1".into());
        env.insert("HANZO_CHAIN_PQ_FINALITY_HEIGHT".into(), "42".into());
        env.insert("HANZO_CHAIN_STRICT_SEALED".into(), "1".into());
        let cfg = EmbeddedMultiConfig::from_map(&env, Some(PathBuf::from("/home/z")))
            .unwrap()
            .expect("enabled");
        assert_eq!(cfg.pq_finality_height, Some(42));
        assert!(cfg.pq_finality_heights.is_empty());
        assert!(cfg.strict_sealed);

        env.insert(
            "HANZO_CHAIN_PQ_FINALITY_HEIGHT".into(),
            "lux/mainnet=1083850, zoo/mainnet=1850, hanzo/devnet=1120".into(),
        );
        let cfg2 = EmbeddedMultiConfig::from_map(&env, Some(PathBuf::from("/home/z")))
            .unwrap()
            .expect("enabled");
        assert_eq!(cfg2.pq_finality_height, None);
        assert_eq!(cfg2.pq_finality_heights.get("lux/mainnet"), Some(&1083850));
        assert_eq!(cfg2.pq_finality_heights.get("zoo/mainnet"), Some(&1850));
        assert_eq!(cfg2.pq_finality_heights.get("hanzo/devnet"), Some(&1120));
    }

    #[test]
    fn auto_discovers_validator_from_home_committee_without_env() {
        let tmp = tempfile::tempdir().unwrap();
        let fleet = tmp.path().join(".luxd-fleet");
        std::fs::create_dir_all(&fleet).unwrap();
        std::fs::write(fleet.join("committee.txt"), "node1\n").unwrap();
        std::fs::write(
            fleet.join("peers.txt"),
            "# 5-node lab committee\n10.0.0.57:19640\n10.0.0.19:19640,10.0.0.235:19640\n",
        )
        .unwrap();
        std::fs::write(fleet.join("pq-finality.txt"), "hanzo/mainnet=1,lux/mainnet=1083868\n")
            .unwrap();

        let env = HashMap::new();
        let cfg = EmbeddedMultiConfig::from_map(&env, Some(tmp.path().to_path_buf()))
            .unwrap()
            .expect("auto-enabled without any HANZO_CHAIN_* env");
        assert_eq!(cfg.data, fleet);
        assert_eq!(cfg.peers.len(), 3);
        assert_eq!(cfg.rpc, "127.0.0.1:19630".parse::<SocketAddr>().unwrap());
        assert_eq!(cfg.mesh, "0.0.0.0:19640".parse::<SocketAddr>().unwrap());
        assert!(cfg.strict_sealed);
        assert_eq!(cfg.pq_finality_heights.get("hanzo/mainnet"), Some(&1));
        assert_eq!(cfg.pq_finality_heights.get("lux/mainnet"), Some(&1083868));
    }

    #[test]
    fn derives_zt_loopback_chain_peers_from_consensus_peers() {
        let mut env = HashMap::new();
        env.insert("HANZO_CHAIN_MULTI".into(), "1".into());
        env.insert("HANZO_CHAIN_PEERS".into(), "zt".into());
        env.insert("HANZOD_ZT_CONSENSUS_PEERS".into(), "evo,dgx,van,isis,ra".into());
        env.insert("HANZOD_ZT_NODE".into(), "isis".into());
        let cfg = EmbeddedMultiConfig::from_map(&env, Some(PathBuf::from("/home/z")))
            .unwrap()
            .expect("enabled");
        assert_eq!(
            cfg.peers,
            vec![
                "127.0.0.1:29640".parse::<SocketAddr>().unwrap(),
                "127.0.0.1:29650".parse::<SocketAddr>().unwrap(),
                "127.0.0.1:29660".parse::<SocketAddr>().unwrap(),
                "127.0.0.1:19640".parse::<SocketAddr>().unwrap(),
                "127.0.0.1:29680".parse::<SocketAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn parses_flat_chain_networks_filter_with_legacy_fallback() {
        let mut env = HashMap::new();
        env.insert("HANZO_CHAIN_MULTI".into(), "1".into());
        env.insert("CHAIN_NETWORKS".into(), "Mainnet".into());
        let cfg = EmbeddedMultiConfig::from_map(&env, Some(PathBuf::from("/home/z")))
            .unwrap()
            .expect("enabled");
        assert_eq!(cfg.networks, vec!["mainnet"]);

        // Flat CHAIN_NETWORKS takes precedence over legacy HANZO_CHAIN_NETWORKS.
        env.insert("HANZO_CHAIN_NETWORKS".into(), "testnet,devnet".into());
        let cfg2 = EmbeddedMultiConfig::from_map(&env, Some(PathBuf::from("/home/z")))
            .unwrap()
            .expect("enabled");
        assert_eq!(cfg2.networks, vec!["mainnet"]);

        // Legacy fallback still works when CHAIN_NETWORKS is absent.
        env.remove("CHAIN_NETWORKS");
        let cfg3 = EmbeddedMultiConfig::from_map(&env, Some(PathBuf::from("/home/z")))
            .unwrap()
            .expect("enabled");
        assert_eq!(cfg3.networks, vec!["testnet", "devnet"]);
        assert!(!cfg3.zap_only);
    }

    #[test]
    fn zap_only_gates_legacy_http_rpc_cleanly() {
        let mut env = HashMap::new();
        env.insert("HANZO_CHAIN_MULTI".into(), "1".into());
        let cfg_default = EmbeddedMultiConfig::from_map(&env, Some(PathBuf::from("/home/z")))
            .unwrap()
            .expect("enabled");
        assert!(!cfg_default.zap_only, "legacy HTTP :19630 defaults on when HANZO_ZAP_ONLY is unset");

        for truthy in ["1", "true", "TRUE", "yes", "on"] {
            env.insert("HANZO_ZAP_ONLY".into(), truthy.into());
            let cfg = EmbeddedMultiConfig::from_map(&env, Some(PathBuf::from("/home/z")))
                .unwrap()
                .expect("enabled");
            assert!(cfg.zap_only, "HANZO_ZAP_ONLY={truthy} must disable legacy HTTP :19630");
        }

        for falsy in ["0", "false", "no", "off"] {
            env.insert("HANZO_ZAP_ONLY".into(), falsy.into());
            let cfg = EmbeddedMultiConfig::from_map(&env, Some(PathBuf::from("/home/z")))
                .unwrap()
                .expect("enabled");
            assert!(!cfg.zap_only, "HANZO_ZAP_ONLY={falsy} must keep legacy HTTP :19630 enabled");
        }
    }
}

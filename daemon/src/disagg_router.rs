// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Host NIC link-speed detection and HZHS (Hanzo Hybrid State) disaggregated
//! prefill/decode break-even router for `hanzod`.
//!
//! Models Zen 7/8 hybrid recurrent + KV state transfer physics:
//! - Fixed F32 GDN/Conv1D recurrent state: `62 MiB` (`65_011_712` bytes)
//! - Variable `F8E4M3` KV cache state: `53_760` bytes per prompt token
//! - Effective wire throughput: `effective_link_gbps * 125_000_000 * 0.80` bytes/s
//!
//! Routing enforces four ordered invariants:
//! 1. Local prefix-cache pin (`local_prefix_hit_ratio >= 0.25` stays local).
//! 2. Exact `(checkpoint_sha256, adapter_sha256, ple_sha256)` contract verification
//!    plus health and speedup checks (`peer_tps > local_tps * 1.35`).
//! 3. Break-even physics gate (`prompt_tokens >= 4096` and
//!    `prefill_saved_ms > transfer_ms + 250 ms`).
//! 4. Optional decode-isolation override (`protect_active_decode`) when local decode
//!    slots are busy (`active_decode_seqs >= 2`) on `>= 10 Gbps` links.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::path::Path;
use std::sync::OnceLock;

/// Fixed F32 GDN/Conv1D recurrent state payload (62 MiB) for Zen 7/8 hybrid models.
pub const DEFAULT_FIXED_STATE_BYTES: u64 = 62 * 1024 * 1024;
/// Default `F8E4M3` KV cache transfer size per prompt token (bytes/token).
pub const DEFAULT_KV_BYTES_PER_TOK: u64 = 53_760;
/// Effective wire utilization fraction (accounts for TCP/RDMA framing and congestion).
pub const DEFAULT_LINK_UTILIZATION: f64 = 0.80;
/// Fixed serialization + handshake overhead per disaggregated state transfer (ms).
pub const DEFAULT_SERIALIZATION_OVERHEAD_MS: f64 = 20.0;
/// Minimum local prefix-cache hit ratio that pins a request locally.
pub const DEFAULT_LOCAL_PREFIX_HIT_FLOOR: f64 = 0.25;
/// Minimum prompt length (tokens) eligible for prefill disaggregation.
pub const DEFAULT_MIN_PROMPT_TOKENS: u64 = 4_096;
/// Minimum peer-to-local prefill throughput multiplier for physics break-even routing.
pub const DEFAULT_MIN_PREFILL_SPEEDUP_RATIO: f64 = 1.35;
/// Minimum net latency improvement (ms) required above transfer overhead.
pub const DEFAULT_MIN_NET_GAIN_MS: f64 = 250.0;
/// Minimum active local decode sequences required to trigger decode-isolation offload.
pub const DEFAULT_DECODE_ISOLATION_MIN_ACTIVE_SEQS: u32 = 2;
/// Minimum effective link speed (Gbps) required for decode-isolation offload.
pub const DEFAULT_DECODE_ISOLATION_MIN_LINK_GBPS: f64 = 10.0;
/// Conservative fallback link speed (Gbps) when OS probing finds no active physical NIC.
pub const FALLBACK_LINK_GBPS: f64 = 1.0;

/// Reference local decode-node prefill throughput (tok/s) for summary break-even tables.
pub const DEFAULT_REFERENCE_LOCAL_PREFILL_TPS: f64 = 2_000.0;
/// Reference remote prefill-node throughput (tok/s) for summary break-even tables.
pub const DEFAULT_REFERENCE_PEER_PREFILL_TPS: f64 = 15_000.0;

/// Standard LAN/fabric link tiers reported in `disagg_routing_summary()`.
pub const STANDARD_LINK_SPEEDS_GBPS: [f64; 6] = [1.0, 2.5, 10.0, 25.0, 100.0, 200.0];

/// Operator override environment variable for host NIC link speed (Gbps).
pub const ENV_LINK_GBPS: &str = "HANZO_DISAGG_LINK_GBPS";
/// Operator toggle environment variable for decode-isolation offload mode.
pub const ENV_PROTECT_ACTIVE_DECODE: &str = "HANZO_DISAGG_PROTECT_DECODE";

/// Provenance of the detected host NIC link speed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkSpeedSource {
    EnvOverride,
    LinuxInfiniband,
    LinuxSysfs,
    MacosIfconfig,
    Fallback,
}

/// Detected host network link speed and provenance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectedLink {
    pub gbps: f64,
    pub source: LinkSpeedSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

/// Cryptographic model/state contract that must match identically between prefill and decode nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelContract {
    pub checkpoint_sha256: String,
    pub adapter_sha256: String,
    pub ple_sha256: String,
}

impl ModelContract {
    /// Returns `true` iff both contracts carry a non-empty checkpoint digest and match on
    /// `(checkpoint_sha256, adapter_sha256, ple_sha256)`.
    pub fn matches(&self, other: &Self) -> bool {
        let ckpt = self.checkpoint_sha256.trim();
        !ckpt.is_empty()
            && ckpt == other.checkpoint_sha256.trim()
            && self.adapter_sha256.trim() == other.adapter_sha256.trim()
            && self.ple_sha256.trim() == other.ple_sha256.trim()
    }
}

/// Physics and policy parameters for [`DisaggRouter`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DisaggRouterConfig {
    pub fixed_state_bytes: u64,
    pub kv_bytes_per_tok: u64,
    pub link_utilization: f64,
    pub serialization_overhead_ms: f64,
    pub local_prefix_hit_floor: f64,
    pub min_prompt_tokens: u64,
    pub min_prefill_speedup_ratio: f64,
    pub min_net_gain_ms: f64,
    pub protect_active_decode: bool,
    pub decode_isolation_min_active_seqs: u32,
    pub decode_isolation_min_link_gbps: f64,
}

impl Default for DisaggRouterConfig {
    fn default() -> Self {
        Self {
            fixed_state_bytes: DEFAULT_FIXED_STATE_BYTES,
            kv_bytes_per_tok: DEFAULT_KV_BYTES_PER_TOK,
            link_utilization: DEFAULT_LINK_UTILIZATION,
            serialization_overhead_ms: DEFAULT_SERIALIZATION_OVERHEAD_MS,
            local_prefix_hit_floor: DEFAULT_LOCAL_PREFIX_HIT_FLOOR,
            min_prompt_tokens: DEFAULT_MIN_PROMPT_TOKENS,
            min_prefill_speedup_ratio: DEFAULT_MIN_PREFILL_SPEEDUP_RATIO,
            min_net_gain_ms: DEFAULT_MIN_NET_GAIN_MS,
            protect_active_decode: false,
            decode_isolation_min_active_seqs: DEFAULT_DECODE_ISOLATION_MIN_ACTIVE_SEQS,
            decode_isolation_min_link_gbps: DEFAULT_DECODE_ISOLATION_MIN_LINK_GBPS,
        }
    }
}

impl DisaggRouterConfig {
    /// Builds a config applying supported environment overrides.
    pub fn from_env() -> Self {
        Self::from_env_lookup(|key| std::env::var(key).ok())
    }

    /// Pure env-lookup constructor used by both production code and deterministic tests.
    pub fn from_env_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = Self::default();
        if let Some(raw) = lookup(ENV_PROTECT_ACTIVE_DECODE) {
            cfg.protect_active_decode = parse_env_bool(&raw);
        }
        cfg
    }
}

/// Snapshot of the local decode-capable node participating in routing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocalNodeState {
    pub node_id: String,
    pub contract: ModelContract,
    pub prefill_tok_per_s: f64,
    pub nic_link_gbps: f64,
    pub active_decode_seqs: u32,
}

/// Candidate remote prefill peer advertised on the LAN / fabric.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PrefillPeer {
    pub peer_id: String,
    pub endpoint: String,
    pub contract: ModelContract,
    pub healthy: bool,
    pub prefill_tok_per_s: f64,
    pub nic_link_gbps: f64,
}

/// Incoming inference request characteristics for prefill placement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteRequest {
    pub prompt_tokens: u64,
    pub local_prefix_hit_ratio: f64,
}

/// Why a request was kept on the local node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalReason {
    PrefixCacheHit,
    PromptBelowThreshold,
    NoPeersAvailable,
    ContractMismatch,
    InsufficientSpeedup,
    BelowBreakEven,
}

/// Why a request was dispatched to a remote prefill peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DisaggReason {
    BreakEvenGain,
    DecodeIsolation,
}

/// Computed HZHS state-transfer physics metrics for a `(local, peer)` pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteMetrics {
    pub state_bytes: u64,
    pub effective_link_gbps: f64,
    pub transfer_ms: f64,
    pub prefill_saved_ms: f64,
    pub net_gain_ms: f64,
}

/// Routing outcome produced by [`DisaggRouter::route_request`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "route", rename_all = "snake_case")]
pub enum RouteDecision {
    Local {
        reason: LocalReason,
        #[serde(skip_serializing_if = "Option::is_none")]
        best_candidate: Option<RouteMetrics>,
    },
    Disaggregate {
        peer_id: String,
        endpoint: String,
        reason: DisaggReason,
        metrics: RouteMetrics,
    },
}

/// Disaggregated prefill/decode break-even router.
#[derive(Debug, Clone)]
pub struct DisaggRouter {
    cfg: DisaggRouterConfig,
}

impl Default for DisaggRouter {
    fn default() -> Self {
        Self::new(DisaggRouterConfig::default())
    }
}

impl DisaggRouter {
    pub fn new(cfg: DisaggRouterConfig) -> Self {
        Self { cfg }
    }

    pub fn from_env() -> Self {
        Self::new(DisaggRouterConfig::from_env())
    }

    pub fn config(&self) -> &DisaggRouterConfig {
        &self.cfg
    }

    /// Total HZHS state payload size (bytes) for a prompt of `prompt_tokens`.
    pub fn state_bytes(&self, prompt_tokens: u64) -> u64 {
        self.cfg
            .fixed_state_bytes
            .saturating_add(self.cfg.kv_bytes_per_tok.saturating_mul(prompt_tokens))
    }

    /// Estimated HZHS transfer + serialization latency (ms) over `effective_link_gbps`.
    pub fn transfer_ms(&self, prompt_tokens: u64, effective_link_gbps: f64) -> f64 {
        let bytes_per_sec = effective_link_gbps * 125_000_000.0 * self.cfg.link_utilization;
        if !bytes_per_sec.is_finite() || bytes_per_sec <= 0.0 {
            return f64::INFINITY;
        }
        (self.state_bytes(prompt_tokens) as f64 / bytes_per_sec) * 1000.0
            + self.cfg.serialization_overhead_ms
    }

    /// Prefill compute time saved (ms) by running `prompt_tokens` on `peer_tps` instead of `local_tps`.
    pub fn prefill_saved_ms(&self, prompt_tokens: u64, local_tps: f64, peer_tps: f64) -> f64 {
        if !local_tps.is_finite() || !peer_tps.is_finite() || local_tps <= 0.0 || peer_tps <= 0.0 {
            return 0.0;
        }
        (prompt_tokens as f64) * ((1.0 / local_tps) - (1.0 / peer_tps)) * 1000.0
    }

    /// Effective bottleneck link speed (Gbps) between `local` and `peer`.
    pub fn effective_link_gbps(local: &LocalNodeState, peer: &PrefillPeer) -> f64 {
        if !local.nic_link_gbps.is_finite() || local.nic_link_gbps <= 0.0 {
            return 0.0;
        }
        if peer.nic_link_gbps.is_finite() && peer.nic_link_gbps > 0.0 {
            local.nic_link_gbps.min(peer.nic_link_gbps)
        } else {
            local.nic_link_gbps
        }
    }

    /// Pure physics break-even prompt length (smallest integer `prompt_tokens` where
    /// `prefill_saved_ms > transfer_ms + min_net_gain_ms`), before applying `min_prompt_tokens`.
    ///
    /// Returns `None` if per-token KV wire transfer time equals or exceeds per-token prefill
    /// savings (i.e. disaggregation can never break even at any prompt length on this link).
    pub fn raw_break_even_prompt_tokens(
        &self,
        effective_link_gbps: f64,
        local_tps: f64,
        peer_tps: f64,
    ) -> Option<u64> {
        if !effective_link_gbps.is_finite()
            || effective_link_gbps <= 0.0
            || !local_tps.is_finite()
            || !peer_tps.is_finite()
            || local_tps <= 0.0
            || peer_tps <= local_tps
        {
            return None;
        }
        let bytes_per_ms = effective_link_gbps * 125_000.0 * self.cfg.link_utilization;
        if !bytes_per_ms.is_finite() || bytes_per_ms <= 0.0 {
            return None;
        }
        let delta_ms_per_tok = ((1.0 / local_tps) - (1.0 / peer_tps)) * 1000.0;
        let kv_ms_per_tok = self.cfg.kv_bytes_per_tok as f64 / bytes_per_ms;
        let net_ms_per_tok = delta_ms_per_tok - kv_ms_per_tok;
        if !net_ms_per_tok.is_finite() || net_ms_per_tok <= 0.0 {
            return None;
        }
        let fixed_overhead_ms = (self.cfg.fixed_state_bytes as f64 / bytes_per_ms)
            + self.cfg.serialization_overhead_ms
            + self.cfg.min_net_gain_ms;
        let exact = fixed_overhead_ms / net_ms_per_tok;
        if !exact.is_finite() || exact < 0.0 {
            return None;
        }
        Some((exact.floor() as u64).saturating_add(1))
    }

    /// Policy-gated break-even prompt length (`>= min_prompt_tokens`, requiring
    /// `peer_tps > local_tps * min_prefill_speedup_ratio`).
    pub fn break_even_prompt_tokens(
        &self,
        effective_link_gbps: f64,
        local_tps: f64,
        peer_tps: f64,
    ) -> Option<u64> {
        if !local_tps.is_finite()
            || !peer_tps.is_finite()
            || local_tps <= 0.0
            || peer_tps <= local_tps * self.cfg.min_prefill_speedup_ratio
        {
            return None;
        }
        self.raw_break_even_prompt_tokens(effective_link_gbps, local_tps, peer_tps)
            .map(|n| n.max(self.cfg.min_prompt_tokens))
    }

    fn compute_metrics(
        &self,
        prompt_tokens: u64,
        local: &LocalNodeState,
        peer: &PrefillPeer,
    ) -> RouteMetrics {
        let state_bytes = self.state_bytes(prompt_tokens);
        let effective_link_gbps = Self::effective_link_gbps(local, peer);
        let transfer_ms = self.transfer_ms(prompt_tokens, effective_link_gbps);
        let prefill_saved_ms = self.prefill_saved_ms(
            prompt_tokens,
            local.prefill_tok_per_s,
            peer.prefill_tok_per_s,
        );
        let net_gain_ms = prefill_saved_ms - transfer_ms;
        RouteMetrics {
            state_bytes,
            effective_link_gbps,
            transfer_ms,
            prefill_saved_ms,
            net_gain_ms,
        }
    }

    /// Selects local execution or disaggregated prefill for `req` given `local` and `peers`.
    pub fn route_request(
        &self,
        req: &RouteRequest,
        local: &LocalNodeState,
        peers: &[PrefillPeer],
    ) -> RouteDecision {
        // (a) Same-model local prefix-cache pin: never ship a warm prompt across the LAN.
        if req.local_prefix_hit_ratio.is_finite()
            && req.local_prefix_hit_ratio >= self.cfg.local_prefix_hit_floor
        {
            return RouteDecision::Local {
                reason: LocalReason::PrefixCacheHit,
                best_candidate: None,
            };
        }

        // Minimum prompt length gate applies to both physics break-even and decode isolation.
        if req.prompt_tokens < self.cfg.min_prompt_tokens {
            return RouteDecision::Local {
                reason: LocalReason::PromptBelowThreshold,
                best_candidate: None,
            };
        }

        let healthy_peers: Vec<&PrefillPeer> = peers.iter().filter(|p| p.healthy).collect();
        if healthy_peers.is_empty() {
            return RouteDecision::Local {
                reason: LocalReason::NoPeersAvailable,
                best_candidate: None,
            };
        }

        // (b) Exact model contract verification.
        let matching_peers: Vec<&PrefillPeer> = healthy_peers
            .into_iter()
            .filter(|p| local.contract.matches(&p.contract))
            .collect();
        if matching_peers.is_empty() {
            return RouteDecision::Local {
                reason: LocalReason::ContractMismatch,
                best_candidate: None,
            };
        }

        // (b)+(c) Speedup filter + break-even physics gate.
        let local_tps_valid = local.prefill_tok_per_s.is_finite() && local.prefill_tok_per_s > 0.0;
        let min_peer_tps = local.prefill_tok_per_s * self.cfg.min_prefill_speedup_ratio;

        let mut any_speedup_ok = false;
        let mut best_gain: Option<(&PrefillPeer, RouteMetrics)> = None;
        let mut best_rejected: Option<RouteMetrics> = None;

        for peer in &matching_peers {
            if !local_tps_valid
                || !peer.prefill_tok_per_s.is_finite()
                || peer.prefill_tok_per_s <= min_peer_tps
            {
                continue;
            }
            any_speedup_ok = true;
            let metrics = self.compute_metrics(req.prompt_tokens, local, peer);
            if metrics.transfer_ms.is_finite()
                && metrics.prefill_saved_ms > metrics.transfer_ms + self.cfg.min_net_gain_ms
            {
                let replace = best_gain
                    .as_ref()
                    .is_none_or(|(_, cur)| metrics.net_gain_ms > cur.net_gain_ms);
                if replace {
                    best_gain = Some((*peer, metrics));
                }
            } else {
                let replace = best_rejected
                    .as_ref()
                    .is_none_or(|cur| metrics.net_gain_ms > cur.net_gain_ms);
                if replace {
                    best_rejected = Some(metrics);
                }
            }
        }

        if let Some((peer, metrics)) = best_gain {
            return RouteDecision::Disaggregate {
                peer_id: peer.peer_id.clone(),
                endpoint: peer.endpoint.clone(),
                reason: DisaggReason::BreakEvenGain,
                metrics,
            };
        }

        // (d) Optional decode-isolation override: protect active decode ITL on >= 10 Gbps links.
        if self.cfg.protect_active_decode
            && local.active_decode_seqs >= self.cfg.decode_isolation_min_active_seqs
            && req.prompt_tokens >= self.cfg.min_prompt_tokens
        {
            let mut best_iso: Option<(&PrefillPeer, RouteMetrics)> = None;
            for peer in &matching_peers {
                if !peer.prefill_tok_per_s.is_finite() || peer.prefill_tok_per_s <= 0.0 {
                    continue;
                }
                let metrics = self.compute_metrics(req.prompt_tokens, local, peer);
                if metrics.effective_link_gbps >= self.cfg.decode_isolation_min_link_gbps
                    && metrics.transfer_ms.is_finite()
                {
                    let replace = best_iso.as_ref().is_none_or(|(cur_peer, cur_m)| {
                        peer.prefill_tok_per_s > cur_peer.prefill_tok_per_s
                            || ((peer.prefill_tok_per_s - cur_peer.prefill_tok_per_s).abs()
                                < f64::EPSILON
                                && metrics.transfer_ms < cur_m.transfer_ms)
                    });
                    if replace {
                        best_iso = Some((*peer, metrics));
                    }
                }
            }
            if let Some((peer, metrics)) = best_iso {
                return RouteDecision::Disaggregate {
                    peer_id: peer.peer_id.clone(),
                    endpoint: peer.endpoint.clone(),
                    reason: DisaggReason::DecodeIsolation,
                    metrics,
                };
            }
        }

        if any_speedup_ok {
            RouteDecision::Local {
                reason: LocalReason::BelowBreakEven,
                best_candidate: best_rejected,
            }
        } else {
            RouteDecision::Local {
                reason: LocalReason::InsufficientSpeedup,
                best_candidate: None,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Host NIC link-speed detection (Linux sysfs + RoCE/IB, macOS ifconfig, env)
// ---------------------------------------------------------------------------

fn parse_env_bool(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Parses `HANZO_DISAGG_LINK_GBPS` override value into positive finite Gbps.
pub fn parse_env_link_gbps(raw: &str) -> Option<f64> {
    let v = raw.trim().parse::<f64>().ok()?;
    if v.is_finite() && v > 0.0 {
        Some(v)
    } else {
        None
    }
}

/// Returns `true` for loopback, container, CNI, overlay, and virtual Linux interfaces that
/// must not be treated as physical LAN/fabric NICs.
pub fn is_ignored_linux_iface(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() || lower == "lo" {
        return true;
    }
    const VIRTUAL_PREFIXES: &[&str] = &[
        "veth",
        "docker",
        "br-",
        "virbr",
        "tap",
        "tun",
        "flannel",
        "cni",
        "kube",
        "cali",
        "cilium",
        "tailscale",
        "wg",
        "zt",
        "hanzo-k3s",
        "hanzo-zt",
        "podman",
        "dummy",
        "sit",
        "gre",
        "ip6tnl",
    ];
    VIRTUAL_PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// Parses Linux `/sys/class/net/<iface>/speed` (integer Mbps, `-1` when unknown) into Gbps.
pub fn parse_sysfs_speed_mbps_to_gbps(raw: &str) -> Option<f64> {
    let mbps = raw.trim().parse::<f64>().ok()?;
    if mbps.is_finite() && mbps > 0.0 {
        Some(mbps / 1000.0)
    } else {
        None
    }
}

/// Parses Linux InfiniBand/RoCE `/sys/class/infiniband/*/ports/*/rate` strings such as
/// `"200 Gb/sec (4X HDR)"`, `"100 Gb/sec (4X EDR)"`, or `"10000 Mb/sec"` into Gbps.
pub fn parse_infiniband_rate_gbps(raw: &str) -> Option<f64> {
    let mut parts = raw.split_whitespace();
    let num = parts.next()?.parse::<f64>().ok()?;
    if !num.is_finite() || num <= 0.0 {
        return None;
    }
    let unit = parts.next()?.to_ascii_lowercase();
    if unit.starts_with("gb") {
        Some(num)
    } else if unit.starts_with("mb") {
        Some(num / 1000.0)
    } else if unit.starts_with("tb") {
        Some(num * 1000.0)
    } else {
        None
    }
}

/// Inspects Linux sysfs net and InfiniBand directory trees for the highest active link speed.
pub fn detect_linux_link_from(sys_net_root: &Path, sys_ib_root: &Path) -> Option<DetectedLink> {
    let mut best: Option<DetectedLink> = None;

    // 1. RoCE / InfiniBand fabric ports (`/sys/class/infiniband/<dev>/ports/<port>/rate`).
    if let Ok(devs) = std::fs::read_dir(sys_ib_root) {
        for dev_entry in devs.flatten() {
            let dev_name = dev_entry.file_name().to_string_lossy().into_owned();
            let ports_dir = dev_entry.path().join("ports");
            let Ok(ports) = std::fs::read_dir(ports_dir) else {
                continue;
            };
            for port_entry in ports.flatten() {
                let port_path = port_entry.path();
                if let Ok(state) = std::fs::read_to_string(port_path.join("state")) {
                    if !state.to_ascii_lowercase().contains("active") {
                        continue;
                    }
                }
                let Ok(rate_raw) = std::fs::read_to_string(port_path.join("rate")) else {
                    continue;
                };
                if let Some(gbps) = parse_infiniband_rate_gbps(&rate_raw) {
                    let replace = best.as_ref().is_none_or(|cur| gbps > cur.gbps);
                    if replace {
                        let port_name = port_entry.file_name().to_string_lossy().into_owned();
                        best = Some(DetectedLink {
                            gbps,
                            source: LinkSpeedSource::LinuxInfiniband,
                            interface: Some(format!("{dev_name}:{port_name}")),
                        });
                    }
                }
            }
        }
    }

    // 2. Physical Ethernet NICs (`/sys/class/net/<iface>/{operstate,speed}`).
    if let Ok(ifaces) = std::fs::read_dir(sys_net_root) {
        for entry in ifaces.flatten() {
            let iface = entry.file_name().to_string_lossy().into_owned();
            if is_ignored_linux_iface(&iface) {
                continue;
            }
            let dir = entry.path();
            let Ok(operstate) = std::fs::read_to_string(dir.join("operstate")) else {
                continue;
            };
            if !operstate.trim().eq_ignore_ascii_case("up") {
                continue;
            }
            let Ok(speed_raw) = std::fs::read_to_string(dir.join("speed")) else {
                continue;
            };
            if let Some(gbps) = parse_sysfs_speed_mbps_to_gbps(&speed_raw) {
                let replace = best.as_ref().is_none_or(|cur| gbps > cur.gbps);
                if replace {
                    best = Some(DetectedLink {
                        gbps,
                        source: LinkSpeedSource::LinuxSysfs,
                        interface: Some(iface),
                    });
                }
            }
        }
    }

    best
}

/// Returns `true` for loopback and virtual macOS interfaces ignored during link-speed probing.
pub fn is_ignored_macos_iface(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() || lower == "lo0" {
        return true;
    }
    const IGNORED_PREFIXES: &[&str] = &[
        "lo", "utun", "awdl", "llw", "anpi", "gif", "stf", "ap", "xhc", "pktap", "ipsec",
    ];
    IGNORED_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn parse_macos_media_line_gbps(media_lower: &str) -> Option<f64> {
    if media_lower.contains("200g") {
        Some(200.0)
    } else if media_lower.contains("100g") {
        Some(100.0)
    } else if media_lower.contains("40g") || media_lower.contains("thunderbolt") {
        Some(40.0)
    } else if media_lower.contains("25g") {
        Some(25.0)
    } else if media_lower.contains("10gbase")
        || media_lower.contains("10g-")
        || media_lower.contains("(10g")
    {
        Some(10.0)
    } else if media_lower.contains("5000base") || media_lower.contains("5gbase") {
        Some(5.0)
    } else if media_lower.contains("2500base") || media_lower.contains("2.5gbase") {
        Some(2.5)
    } else if media_lower.contains("1000base") {
        Some(1.0)
    } else if media_lower.contains("100base") {
        Some(0.1)
    } else {
        None
    }
}

/// Parses macOS `ifconfig` output and returns the fastest active physical/Thunderbolt link.
pub fn parse_macos_ifconfig_link(output: &str) -> Option<DetectedLink> {
    let mut best: Option<DetectedLink> = None;
    let mut cur_iface: Option<String> = None;
    let mut cur_active = false;
    let mut cur_media_gbps: Option<f64> = None;
    let mut cur_has_member = false;
    let mut cur_has_thunderbolt = false;

    let flush = |best: &mut Option<DetectedLink>,
                 iface: Option<String>,
                 active: bool,
                 media_gbps: Option<f64>,
                 has_member: bool,
                 has_tb: bool| {
        let Some(name) = iface else { return };
        if !active || is_ignored_macos_iface(&name) {
            return;
        }
        let gbps = media_gbps.or_else(|| {
            if has_tb || (name.to_ascii_lowercase().starts_with("bridge") && has_member) {
                Some(40.0)
            } else {
                None
            }
        });
        if let Some(speed) = gbps {
            let replace = best.as_ref().is_none_or(|cur| speed > cur.gbps);
            if replace {
                *best = Some(DetectedLink {
                    gbps: speed,
                    source: LinkSpeedSource::MacosIfconfig,
                    interface: Some(name),
                });
            }
        }
    };

    for line in output.lines() {
        let is_header = !line.starts_with(char::is_whitespace) && line.contains(':');
        if is_header {
            flush(
                &mut best,
                cur_iface.take(),
                cur_active,
                cur_media_gbps.take(),
                cur_has_member,
                cur_has_thunderbolt,
            );
            cur_active = false;
            cur_has_member = false;
            cur_has_thunderbolt = false;
            if let Some((iface, _)) = line.split_once(':') {
                cur_iface = Some(iface.trim().to_string());
            }
            continue;
        }
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("status:") {
            if rest.trim() == "active" {
                cur_active = true;
            }
        } else if let Some(rest) = lower.strip_prefix("media:") {
            if let Some(speed) = parse_macos_media_line_gbps(rest) {
                cur_media_gbps = Some(cur_media_gbps.map_or(speed, |prev| prev.max(speed)));
            }
        } else if lower.starts_with("member:") {
            cur_has_member = true;
        }
        if lower.contains("thunderbolt") {
            cur_has_thunderbolt = true;
        }
    }
    flush(
        &mut best,
        cur_iface.take(),
        cur_active,
        cur_media_gbps.take(),
        cur_has_member,
        cur_has_thunderbolt,
    );

    best
}

fn probe_os_nic_link() -> DetectedLink {
    #[cfg(target_os = "linux")]
    {
        if let Some(link) = detect_linux_link_from(
            Path::new("/sys/class/net"),
            Path::new("/sys/class/infiniband"),
        ) {
            return link;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = crate::proc::bg_std_cmd("ifconfig").output() {
            if out.status.success() {
                if let Some(link) = parse_macos_ifconfig_link(&String::from_utf8_lossy(&out.stdout))
                {
                    return link;
                }
            }
        }
    }
    DetectedLink {
        gbps: FALLBACK_LINK_GBPS,
        source: LinkSpeedSource::Fallback,
        interface: None,
    }
}

static CACHED_OS_LINK: OnceLock<DetectedLink> = OnceLock::new();

/// Detects the host NIC link speed, honoring `HANZO_DISAGG_LINK_GBPS` override first and
/// caching the OS hardware probe across status telemetry calls.
pub fn detect_host_nic_link() -> DetectedLink {
    if let Ok(raw) = std::env::var(ENV_LINK_GBPS) {
        if let Some(gbps) = parse_env_link_gbps(&raw) {
            return DetectedLink {
                gbps,
                source: LinkSpeedSource::EnvOverride,
                interface: None,
            };
        }
    }
    CACHED_OS_LINK.get_or_init(probe_os_nic_link).clone()
}

/// Convenience accessor returning only the detected host NIC link speed in Gbps.
pub fn detect_host_nic_link_gbps() -> f64 {
    detect_host_nic_link().gbps
}

fn format_gbps_key(gbps: f64) -> String {
    if (gbps - gbps.round()).abs() < 1e-6 {
        format!("{}", gbps.round() as u64)
    } else {
        format!("{gbps:.1}")
    }
}

/// Builds the JSON telemetry summary for an explicit router, detected link, and reference
/// `(local_tps, peer_tps)` throughput pair.
pub fn disagg_routing_summary_for(
    router: &DisaggRouter,
    link: &DetectedLink,
    reference_local_tps: f64,
    reference_peer_tps: f64,
) -> Value {
    let cfg = router.config();
    let mut by_link = Map::new();
    let mut raw_by_link = Map::new();
    for speed in STANDARD_LINK_SPEEDS_GBPS {
        let key = format_gbps_key(speed);
        let gated = router.break_even_prompt_tokens(speed, reference_local_tps, reference_peer_tps);
        let raw =
            router.raw_break_even_prompt_tokens(speed, reference_local_tps, reference_peer_tps);
        by_link.insert(key.clone(), json!(gated));
        raw_by_link.insert(key, json!(raw));
    }
    let local_threshold =
        router.break_even_prompt_tokens(link.gbps, reference_local_tps, reference_peer_tps);

    json!({
        "nic_link_gbps": link.gbps,
        "link_source": link.source,
        "link_interface": link.interface,
        "state_model": {
            "fixed_state_bytes": cfg.fixed_state_bytes,
            "fixed_state_mib": (cfg.fixed_state_bytes as f64) / (1024.0 * 1024.0),
            "kv_bytes_per_tok": cfg.kv_bytes_per_tok,
            "kv_dtype": "F8E4M3",
            "link_utilization": cfg.link_utilization,
            "serialization_overhead_ms": cfg.serialization_overhead_ms,
        },
        "policy": {
            "local_prefix_hit_floor": cfg.local_prefix_hit_floor,
            "min_prompt_tokens": cfg.min_prompt_tokens,
            "min_prefill_speedup_ratio": cfg.min_prefill_speedup_ratio,
            "min_net_gain_ms": cfg.min_net_gain_ms,
            "protect_active_decode": cfg.protect_active_decode,
            "decode_isolation_min_active_seqs": cfg.decode_isolation_min_active_seqs,
            "decode_isolation_min_link_gbps": cfg.decode_isolation_min_link_gbps,
        },
        "break_even_prompt_tokens": {
            "reference_local_prefill_tps": reference_local_tps,
            "reference_peer_prefill_tps": reference_peer_tps,
            "local_link": local_threshold,
            "by_link_gbps": by_link,
            "raw_by_link_gbps": raw_by_link,
        }
    })
}

/// Returns `hanzod`'s live disaggregated routing summary JSON (local `nic_link_gbps`,
/// break-even prompt thresholds across link tiers, and active routing policy).
pub fn disagg_routing_summary() -> Value {
    let router = DisaggRouter::from_env();
    let link = detect_host_nic_link();
    disagg_routing_summary_for(
        &router,
        &link,
        DEFAULT_REFERENCE_LOCAL_PREFILL_TPS,
        DEFAULT_REFERENCE_PEER_PREFILL_TPS,
    )
}

#[cfg(test)]
#[path = "disagg_router_tests.rs"]
mod tests;

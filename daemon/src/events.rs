// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Unified coalesced event bus and Server-Sent Events (`GET /v1/events`) for `hanzod`.
//!
//! One cached `NodeEventSnapshot` feeds:
//! - the native system tray (`tray.rs`),
//! - `hanzo console` & `hanzo monitor` (CLI),
//! - `hanzo.app` / `platform.hanzo.ai` (`LocalNodePanel` via browser `EventSource`).
//!
//! Zero per-client polling: N concurrent subscribers share one coalesced snapshot
//! producer that only emits when state materially changes (model load/unload,
//! mesh peer join/leave/update, service flip, or ≥ 0.1 GiB memory delta).

use crate::engine::Engine;
use crate::mesh::MeshFabric;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Notify};

/// Default canonical cloud web inbox URL linked from tray, CLI, and SSE snapshots.
pub const DEFAULT_CLOUD_URL: &str = "https://hanzo.app";

/// One actively loaded local inference model.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LoadedModelInfo {
    pub id: String,
    pub port: u16,
    pub source: String,
    pub managed: bool,
}

/// One model discovered on local disk.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DiskModelInfo {
    pub id: String,
    pub title: String,
    pub size_gib: f64,
}

/// One co-hosted local inference service unit.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LocalServiceInfo {
    pub unit: String,
    pub label: String,
    pub active: bool,
}

fn default_gpu_available() -> bool {
    true
}

/// Authoritative coalesced daemon state pushed over local binary ZAP (`0x61`),
/// `GET /v1/events` SSE, and consumed in-process by the native system tray.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeEventSnapshot {
    pub seq: u64,
    pub ts_ms: u64,
    pub node: String,
    pub version: String,
    pub http_addr: String,
    pub cloud_url: String,
    pub loaded: Vec<LoadedModelInfo>,
    pub disk_models: Vec<DiskModelInfo>,
    pub services: Vec<LocalServiceInfo>,
    pub gpu_mem_gib: Option<f64>,
    pub ram_used_gib: Option<f64>,
    pub ram_total_gib: Option<f64>,
    pub self_card: Option<serde_json::Value>,
    pub peers: Vec<serde_json::Value>,
    #[serde(default)]
    pub engine_running: bool,
    #[serde(default = "default_gpu_available")]
    pub gpu_available: bool,
    #[serde(default)]
    pub chain_running: bool,
    #[serde(default)]
    pub chain_count: u16,
    #[serde(default)]
    pub peers_connected: u16,
    #[serde(default)]
    pub peers_expected: u16,
    #[serde(default)]
    pub engine_rss_bytes: u64,
    #[serde(default)]
    pub avg_tps_milli: u32,
    #[serde(default)]
    pub cache_hit_bps: u16,
    #[serde(default)]
    pub cpu_model: String,
    #[serde(default)]
    pub active_model: String,
    #[serde(default)]
    pub ci_labels: Vec<String>,
    /// The agents this hanzod is running.
    #[serde(default)]
    pub agents: Vec<crate::dev_native::Agent>,
    /// Why this computer is not linked; absent while it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlinked: Option<String>,
    /// Live Hanzo Link (ZT) tunnel summary for the system tray & SSE consumers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zt: Option<crate::zt::ZtTraySummary>,
    #[serde(skip)]
    pub binary_peers: Vec<(String, String, String, String)>,
    #[serde(skip)]
    pub binary_active_models: Vec<(String, String)>,
}

impl NodeEventSnapshot {
    /// Compares material content only — ignores `seq`, `ts_ms`, and peer
    /// heartbeat timestamp / sub-millisecond RTT churn so SSE & ZAP push frames
    /// only fire when something meaningful actually changed.
    pub fn content_eq(&self, other: &Self) -> bool {
        self.node == other.node
            && self.version == other.version
            && self.http_addr == other.http_addr
            && self.cloud_url == other.cloud_url
            && self.loaded == other.loaded
            && self.disk_models == other.disk_models
            && self.services == other.services
            && self.gpu_mem_gib == other.gpu_mem_gib
            && self.ram_used_gib == other.ram_used_gib
            && self.ram_total_gib == other.ram_total_gib
            && self.engine_running == other.engine_running
            && self.gpu_available == other.gpu_available
            && self.chain_running == other.chain_running
            && self.chain_count == other.chain_count
            && self.peers_connected == other.peers_connected
            && self.peers_expected == other.peers_expected
            && self.engine_rss_bytes == other.engine_rss_bytes
            && self.avg_tps_milli == other.avg_tps_milli
            && self.cache_hit_bps == other.cache_hit_bps
            && self.cpu_model == other.cpu_model
            && self.active_model == other.active_model
            && self.ci_labels == other.ci_labels
            && self.agents == other.agents
            && self.unlinked == other.unlinked
            && self.zt == other.zt
            && self.binary_peers == other.binary_peers
            && self.binary_active_models == other.binary_active_models
            && stable_card(&self.self_card) == stable_card(&other.self_card)
            && stable_peers(&self.peers) == stable_peers(&other.peers)
    }

    /// Formats this snapshot as a canonical SSE frame.
    pub fn to_sse_frame(&self) -> String {
        let json = serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string());
        format!("id: {}\nevent: snapshot\ndata: {}\n\n", self.seq, json)
    }
}

fn stable_card(card: &Option<serde_json::Value>) -> Option<serde_json::Value> {
    card.as_ref().map(strip_volatile_peer_fields)
}

fn stable_peers(peers: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let mut out: Vec<serde_json::Value> = peers.iter().map(strip_volatile_peer_fields).collect();
    out.sort_by(|a, b| {
        let ka = a.get("hostname").and_then(|v| v.as_str()).unwrap_or("");
        let kb = b.get("hostname").and_then(|v| v.as_str()).unwrap_or("");
        ka.cmp(kb)
    });
    out
}

/// Deduplicates raw mesh peer cards to one canonical entry per physical hostname
/// (`1 device == 1 hanzod`), preferring the canonical `:3691` mesh daemon with
/// non-empty `gpu_model`, real memory telemetry, and freshest heartbeat over
/// ephemeral test sockets.
pub fn dedup_peers_by_host(
    raw: Vec<serde_json::Value>,
    self_host: &str,
) -> Vec<serde_json::Value> {
    let self_low = self_host.trim().to_ascii_lowercase();
    let mut best: std::collections::BTreeMap<
        String,
        ((bool, bool, bool, u64, u64), serde_json::Value),
    > = std::collections::BTreeMap::new();
    for card in raw {
        let host = card
            .get("hostname")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if host.is_empty() {
            continue;
        }
        let key = host.to_ascii_lowercase();
        if !self_low.is_empty() && key == self_low {
            continue;
        }
        let addr = card.get("mesh_addr").and_then(|v| v.as_str()).unwrap_or("");
        let healthy = matches!(
            card.get("state").and_then(|v| v.as_str()).unwrap_or(""),
            "healthy" | "online" | "active"
        );
        let has_gpu = card
            .get("gpu_model")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty());
        let mem = card
            .get("memory_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let seen = card
            .get("last_seen_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let score = (addr.contains(":3691"), has_gpu, healthy, mem, seen);
        if best.get(&key).is_none_or(|(prev, _)| score > *prev) {
            best.insert(key, (score, card));
        }
    }
    best.into_values().map(|(_, c)| c).collect()
}

fn strip_volatile_peer_fields(v: &serde_json::Value) -> serde_json::Value {
    let mut c = v.clone();
    if let Some(obj) = c.as_object_mut() {
        obj.remove("last_seen_ms");
        obj.remove("timestamp_ms");
        obj.remove("seq");
        obj.remove("auth_tag");
        obj.remove("rtt_ms");
        // Quantize free disk to nearest 1 GiB so normal log writes don't churn SSE.
        if let Some(free) = obj.get("free_disk_bytes").and_then(|x| x.as_u64()) {
            let gib = free / (1024 * 1024 * 1024);
            obj.insert("free_disk_bytes".into(), serde_json::json!(gib));
        }
    }
    c
}

fn round_tenth(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Parses an OpenAI-compatible `/v1/models` JSON payload into concrete model IDs.
/// Drops the synthetic `"default"` alias when real model IDs are present.
pub fn parse_models_json(body: &str) -> Vec<String> {
    let val: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let Some(arr) = val.get("data").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut ids: Vec<String> = arr
        .iter()
        .filter_map(|item| item.get("id").and_then(|v| v.as_str()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if ids.iter().any(|id| id != "default") {
        ids.retain(|id| id != "default");
    }
    ids.sort();
    ids.dedup();
    ids
}

/// Normalizes model display IDs to the canonical hyphenated `family-version`
/// convention (`zen-7`), while preserving backwards-compatible aliases on the
/// wire (`zen7`, `zen7-mini`).
pub fn canonical_model_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("zen7") {
        return "zen-7".to_string();
    }
    if let Some(rest) = trimmed
        .strip_prefix("zen7-")
        .or_else(|| trimmed.strip_prefix("Zen7-"))
    {
        return format!("zen-7-{rest}");
    }
    trimmed.to_string()
}

/// Normalizes endpoint model aliases for display: `"zen7"` / `"zen7-*"` become
/// `"zen-7"` / `"zen-7-*"`.
pub fn normalize_endpoint_models(_source: &str, mut ids: Vec<String>) -> Vec<String> {
    for id in &mut ids {
        *id = canonical_model_id(id);
    }
    ids.sort();
    ids.dedup();
    ids
}

/// Parses Linux `/proc/meminfo` text into `(used_gib, total_gib)` using
/// `MemTotal - MemAvailable`.
pub fn parse_meminfo_gib(text: &str) -> Option<(f64, f64)> {
    let mut total_kb: Option<u64> = None;
    let mut avail_kb: Option<u64> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok());
        }
        if total_kb.is_some() && avail_kb.is_some() {
            break;
        }
    }
    let total = total_kb?;
    let avail = avail_kb.unwrap_or(0).min(total);
    let kib_per_gib = 1024.0 * 1024.0;
    Some((
        (total - avail) as f64 / kib_per_gib,
        total as f64 / kib_per_gib,
    ))
}

/// Canonical machine hostname for display (1 device == 1 `hanzod`).
pub fn canonical_node_label() -> String {
    if let Ok(id) = std::env::var("HANZOD_WORKER_ID") {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    #[cfg(target_os = "linux")]
    if let Ok(s) = std::fs::read_to_string("/etc/hostname") {
        let t = s.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    std::process::Command::new("hostname")
        .arg("-s")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "hanzod".to_string())
}

fn probe_local_models(port: u16, source: &str) -> Vec<LoadedModelInfo> {
    let url = format!("http://127.0.0.1:{port}/v1/models");
    let resp = ureq::AgentBuilder::new()
        .timeout(Duration::from_millis(300))
        .build()
        .get(&url)
        .call();
    let Ok(r) = resp else {
        return Vec::new();
    };
    let Ok(body) = r.into_string() else {
        return Vec::new();
    };
    normalize_endpoint_models(source, parse_models_json(&body))
        .into_iter()
        .map(|id| LoadedModelInfo {
            id,
            port,
            source: source.to_string(),
            managed: false,
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn read_gpu_mem_gib() -> Option<f64> {
    let entries = std::fs::read_dir("/sys/class/drm").ok()?;
    let mut total_bytes: u64 = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if !s.starts_with("card") || s.contains('-') {
            continue;
        }
        let dev = entry.path().join("device");
        let gtt = std::fs::read_to_string(dev.join("mem_info_gtt_used"))
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let vram = std::fs::read_to_string(dev.join("mem_info_vram_used"))
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        total_bytes = total_bytes.saturating_add(gtt).saturating_add(vram);
    }
    if total_bytes > 0 {
        Some(round_tenth(total_bytes as f64 / (1024.0 * 1024.0 * 1024.0)))
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
fn read_gpu_mem_gib() -> Option<f64> {
    None
}

#[cfg(target_os = "linux")]
fn read_ram_gib() -> (Option<f64>, Option<f64>) {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| parse_meminfo_gib(&s))
        .map(|(u, t)| (Some(round_tenth(u)), Some(round_tenth(t))))
        .unwrap_or((None, None))
}

#[cfg(not(target_os = "linux"))]
fn read_ram_gib() -> (Option<f64>, Option<f64>) {
    (None, None)
}

#[cfg(target_os = "linux")]
fn probe_user_services() -> Vec<LocalServiceInfo> {
    const CANDIDATES: &[(&str, &str)] = &[
        ("hanzo-engine-zen7.service", "Zen 7 Engine (:36900)"),
        ("hanzo-local-zen.service", "Zen Router (:8081)"),
        ("hanzo-router.service", "Model Router (:1235)"),
    ];
    let mut out = Vec::new();
    for (unit, label) in CANDIDATES {
        let show = std::process::Command::new("systemctl")
            .args(["--user", "show", "-p", "LoadState,ActiveState", "--value", unit])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output();
        let Ok(o) = show else { continue };
        let text = String::from_utf8_lossy(&o.stdout);
        let mut lines = text.lines();
        let load = lines.next().unwrap_or("").trim();
        let active = lines.next().unwrap_or("").trim();
        if load == "loaded" {
            out.push(LocalServiceInfo {
                unit: (*unit).to_string(),
                label: (*label).to_string(),
                active: active == "active" || active == "activating",
            });
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn probe_user_services() -> Vec<LocalServiceInfo> {
    Vec::new()
}

fn discover_disk_models() -> Vec<DiskModelInfo> {
    let mut models: Vec<DiskModelInfo> = crate::local_models::discover()
        .into_iter()
        .filter(|m| !m.is_drafter && !m.id.starts_with("adapters/"))
        .map(|m| DiskModelInfo {
            id: m.id,
            title: canonical_model_id(&m.title),
            size_gib: round_tenth(m.size_bytes as f64 / (1024.0 * 1024.0 * 1024.0)),
        })
        .collect();
    models.sort_by(|a, b| {
        b.size_gib
            .partial_cmp(&a.size_gib)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.id.cmp(&b.id))
    });
    models.truncate(20);
    models
}

fn collect_snapshot(
    node: &str,
    http_addr: &str,
    engine: &Arc<Engine>,
    mesh: Option<&Arc<MeshFabric>>,
    prev_disk: &[DiskModelInfo],
    refresh_disk: bool,
) -> NodeEventSnapshot {
    let mut loaded: Vec<LoadedModelInfo> = Vec::new();

    if let Some(port) = engine.port() {
        let model_ids = engine.loaded_model_ids();
        for id in model_ids {
            let cid = canonical_model_id(&id);
            if !loaded.iter().any(|x| x.id == cid && x.port == port) {
                loaded.push(LoadedModelInfo {
                    id: cid,
                    port,
                    source: if engine.is_running_embedded() {
                        "hanzod-embedded".into()
                    } else {
                        "hanzod".into()
                    },
                    managed: true,
                });
            }
        }
    }

    for (port, src) in [(36900u16, "engine")] {
        for m in probe_local_models(port, src) {
            if !loaded.iter().any(|x| x.id == m.id && x.port == m.port) {
                loaded.push(m);
            }
        }
    }

    let disk_models = if refresh_disk || prev_disk.is_empty() {
        discover_disk_models()
    } else {
        prev_disk.to_vec()
    };

    let services = probe_user_services();
    let gpu_mem_gib = read_gpu_mem_gib();
    let (ram_used_gib, ram_total_gib) = read_ram_gib();

    let (self_card, peers) = match mesh {
        Some(m) => {
            let st = m.status_json();
            let self_card = st.get("self").cloned();
            let self_host = self_card
                .as_ref()
                .and_then(|c| c.get("hostname"))
                .and_then(|v| v.as_str())
                .unwrap_or(node);
            let raw_peers = st
                .get("peers")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let peers = dedup_peers_by_host(raw_peers, self_host);
            (self_card, peers)
        }
        None => (None, Vec::new()),
    };

    let engine_running = engine.port().is_some();
    let gpu_available = crate::capacity::gpu_allowed();
    let (chain_running, chain_count, peers_connected, peers_expected) =
        crate::chain::active_embedded()
            .map(|e| e.binary_counts())
            .unwrap_or((false, 0, 0, 0));
    let (engine_rss_bytes, avg_tps_milli, cache_hit_bps) = engine.binary_telemetry();
    let active_model = engine
        .active_model_id()
        .map(|id| canonical_model_id(&id))
        .or_else(|| loaded.first().map(|m| m.id.clone()))
        .unwrap_or_default();
    let binary_active_models: Vec<(String, String)> = loaded
        .iter()
        .map(|m| (m.id.clone(), m.source.clone()))
        .collect();
    let cpu_model = self_card
        .as_ref()
        .and_then(|c| c.get("cpu_model"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let ci_labels: Vec<String> = self_card
        .as_ref()
        .and_then(|c| c.get("ci_labels"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let binary_peers: Vec<(String, String, String, String)> = peers
        .iter()
        .map(|p| {
            let get = |k: &str| {
                p.get(k)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            (get("hostname"), get("os"), get("arch"), get("gpu_model"))
        })
        .collect();

    NodeEventSnapshot {
        seq: 0,
        ts_ms: now_ms(),
        node: node.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        http_addr: http_addr.to_string(),
        cloud_url: DEFAULT_CLOUD_URL.to_string(),
        loaded,
        disk_models,
        services,
        gpu_mem_gib,
        ram_used_gib,
        ram_total_gib,
        self_card,
        peers,
        engine_running,
        gpu_available,
        chain_running,
        chain_count,
        peers_connected,
        peers_expected,
        engine_rss_bytes,
        avg_tps_milli,
        cache_hit_bps,
        cpu_model,
        active_model,
        ci_labels,
        // Told by their runner through `follow`, not measured.
        agents: Vec::new(),
        unlinked: crate::sync::unlinked(),
        zt: Some(crate::zt::tray_summary()),
        binary_peers,
        binary_active_models,
    }
}

/// Drops one active subscriber count when an SSE client or tray listener disconnects.
pub struct SubscriberGuard {
    count: Arc<AtomicUsize>,
}

impl Drop for SubscriberGuard {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Coalesced in-process state bus backing `GET /v1/events` SSE and the native tray.
pub struct StateBus {
    tx: watch::Sender<Arc<NodeEventSnapshot>>,
    seq: AtomicU64,
    nudge: Arc<Notify>,
    subscribers: Arc<AtomicUsize>,
}

impl StateBus {
    /// Detached bus for unit tests (zero background tasks).
    pub fn detached() -> Arc<Self> {
        let initial = NodeEventSnapshot {
            seq: 1,
            ts_ms: now_ms(),
            node: "test-node".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            http_addr: crate::paths::HTTP_ADDR.into(),
            cloud_url: DEFAULT_CLOUD_URL.into(),
            gpu_available: true,
            ..Default::default()
        };
        let (tx, _rx) = watch::channel(Arc::new(initial));
        Arc::new(Self {
            tx,
            seq: AtomicU64::new(1),
            nudge: Arc::new(Notify::new()),
            subscribers: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Starts the live coalesced state bus and spawns its single producer task.
    pub fn start(
        http_addr: String,
        engine: Arc<Engine>,
        mesh: Option<Arc<MeshFabric>>,
    ) -> Arc<Self> {
        let node = canonical_node_label();
        let mut initial = collect_snapshot(&node, &http_addr, &engine, mesh.as_ref(), &[], true);
        initial.seq = 1;
        let (tx, _rx) = watch::channel(Arc::new(initial));
        let bus = Arc::new(Self {
            tx,
            seq: AtomicU64::new(1),
            nudge: Arc::new(Notify::new()),
            subscribers: Arc::new(AtomicUsize::new(0)),
        });

        // Wire mesh peer changes directly into the event bus so peer joins/updates
        // push over SSE immediately instead of waiting for a timer.
        if let Some(m) = &mesh {
            m.set_change_notify(bus.nudge.clone());
        }

        let producer = bus.clone();
        tokio::spawn(async move {
            loop {
                // Pure push-driven: zero polling timers. Sleep until an in-process
                // state-change notifier (mesh gossip, engine load/unload, capacity
                // toggle, first subscriber connect) wakes us.
                producer.nudge.notified().await;

                // Coalesce bursty notifications (e.g. multiple mesh gossip cards)
                // into a single snapshot update.
                tokio::time::sleep(Duration::from_millis(50)).await;

                let prev = producer.snapshot();
                let prev_disk = prev.disk_models.clone();
                let node_c = node.clone();
                let http_c = http_addr.clone();
                let eng_c = engine.clone();
                let mesh_c = mesh.clone();

                let mut next = match tokio::task::spawn_blocking(move || {
                    collect_snapshot(&node_c, &http_c, &eng_c, mesh_c.as_ref(), &prev_disk, true)
                })
                .await
                {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                next.agents = producer.snapshot().agents.clone();
                producer.publish_if_changed(next);
            }
        });

        bus
    }

    /// Publishes the running agents each time the list changes.
    pub async fn follow(self: Arc<Self>, mut agents: watch::Receiver<Vec<crate::dev_native::Agent>>) {
        while agents.changed().await.is_ok() {
            let mut next = (*self.snapshot()).clone();
            next.agents = agents.borrow_and_update().clone();
            self.publish_if_changed(next);
        }
    }

    /// Returns a handle that wakes the producer on state changes (model load/unload,
    /// mesh peer join/leave, tray action).
    pub fn notifier(&self) -> Arc<Notify> {
        self.nudge.clone()
    }

    /// Triggers an immediate coalesced refresh.
    pub fn notify(&self) {
        self.nudge.notify_one();
    }

    /// Current cached snapshot in O(1) — zero syscalls, zero probing.
    pub fn snapshot(&self) -> Arc<NodeEventSnapshot> {
        self.tx.borrow().clone()
    }

    /// Active SSE + tray subscriber count.
    pub fn subscriber_count(&self) -> usize {
        self.subscribers.load(Ordering::Relaxed)
    }

    /// Subscribes to state-change notifications. Dropping the returned guard
    /// decrements the active subscriber count.
    pub fn subscribe(&self) -> (watch::Receiver<Arc<NodeEventSnapshot>>, SubscriberGuard) {
        let prev = self.subscribers.fetch_add(1, Ordering::Relaxed);
        if prev == 0 {
            // Wake producer once when the first viewer connects so it has fresh state.
            self.nudge.notify_one();
        }
        (
            self.tx.subscribe(),
            SubscriberGuard {
                count: self.subscribers.clone(),
            },
        )
    }

    /// Immediately updates `gpu_available` on the cached snapshot and wakes all
    /// subscribers without waiting for a background probe. Returns `true` if the
    /// flag changed.
    pub fn set_gpu_available(&self, gpu_available: bool) -> bool {
        let mut next = (*self.snapshot()).clone();
        next.gpu_available = gpu_available;
        let changed = self.publish_if_changed(next);
        self.notify();
        changed
    }

    /// Publishes `next` only when its material content differs from the current
    /// snapshot. Returns `true` if a new revision was emitted.
    pub fn publish_if_changed(&self, mut next: NodeEventSnapshot) -> bool {
        let prev = self.tx.borrow().clone();
        if prev.content_eq(&next) {
            return false;
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        next.seq = seq;
        next.ts_ms = now_ms();
        self.tx.send_replace(Arc::new(next));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_if_changed_deduplicates_and_increments_seq() {
        let bus = StateBus::detached();
        let snap1 = (*bus.snapshot()).clone();
        assert_eq!(snap1.seq, 1);

        // Identical content (even with different ts_ms) must NOT emit or advance seq.
        let mut same = snap1.clone();
        same.ts_ms = snap1.ts_ms.saturating_add(9999);
        assert!(!bus.publish_if_changed(same));
        assert_eq!(bus.snapshot().seq, 1);

        // Material model change emits seq=2.
        let mut changed = snap1;
        changed.loaded.push(LoadedModelInfo {
            id: "zen-7".into(),
            port: 36900,
            source: "engine".into(),
            managed: false,
        });
        assert!(bus.publish_if_changed(changed));
        let cur = bus.snapshot();
        assert_eq!(cur.seq, 2);
        assert_eq!(cur.loaded.len(), 1);
        assert_eq!(cur.loaded[0].id, "zen-7");
    }

    #[test]
    fn content_eq_ignores_volatile_peer_heartbeat_fields() {
        let mut a = NodeEventSnapshot {
            node: "evo".into(),
            peers: vec![serde_json::json!({
                "hostname": "dbc",
                "os": "darwin",
                "arch": "arm64",
                "gpu_model": "Apple M4 Max",
                "last_seen_ms": 1000,
                "rtt_ms": 1.2,
                "free_disk_bytes": 962_465_648_640u64,
            })],
            ..Default::default()
        };
        let mut b = a.clone();
        b.peers = vec![serde_json::json!({
            "hostname": "dbc",
            "os": "darwin",
            "arch": "arm64",
            "gpu_model": "Apple M4 Max",
            "last_seen_ms": 9999,
            "rtt_ms": 14.8,
            "free_disk_bytes": 962_465_000_000u64,
        })];
        assert!(a.content_eq(&b), "heartbeat & rtt jitter must not churn SSE");

        // Adding a new peer or updating gpu_model MUST trigger SSE.
        b.peers[0]["gpu_model"] = serde_json::json!("Apple M4 Ultra");
        assert!(!a.content_eq(&b));
        a.peers.clear();
        assert!(!a.content_eq(&b));
    }

    #[test]
    fn sse_frame_format_is_spec_compliant() {
        let snap = NodeEventSnapshot {
            seq: 42,
            node: "evo".into(),
            cloud_url: DEFAULT_CLOUD_URL.into(),
            ..Default::default()
        };
        let frame = snap.to_sse_frame();
        assert!(frame.starts_with("id: 42\nevent: snapshot\ndata: {"));
        assert!(frame.ends_with("}\n\n"));
        let json_line = frame
            .lines()
            .find_map(|l| l.strip_prefix("data: "))
            .expect("data line");
        let parsed: NodeEventSnapshot = serde_json::from_str(json_line).expect("valid json");
        assert_eq!(parsed.seq, 42);
        assert_eq!(parsed.node, "evo");
        assert_eq!(parsed.cloud_url, "https://hanzo.app");
    }

    #[test]
    fn subscriber_guard_tracks_active_count() {
        let bus = StateBus::detached();
        assert_eq!(bus.subscriber_count(), 0);
        let (_rx1, g1) = bus.subscribe();
        assert_eq!(bus.subscriber_count(), 1);
        {
            let (_rx2, _g2) = bus.subscribe();
            assert_eq!(bus.subscriber_count(), 2);
        }
        assert_eq!(bus.subscriber_count(), 1);
        drop(g1);
        assert_eq!(bus.subscriber_count(), 0);
    }

    #[test]
    fn dedup_peers_picks_canonical_3691_gpu_card_over_ephemeral_sockets() {
        let raw = vec![
            serde_json::json!({"hostname": "evo", "mesh_addr": "10.0.0.10:3691", "gpu_model": "AMD", "memory_bytes": 128u64, "state": "healthy"}),
            serde_json::json!({"hostname": "dgx", "mesh_addr": "10.0.0.19:34627", "gpu_model": "", "memory_bytes": 130_000_000_000u64, "state": "healthy", "last_seen_ms": 9999}),
            serde_json::json!({"hostname": "dgx", "mesh_addr": "10.0.0.19:3691", "gpu_model": "NVIDIA GB10", "memory_bytes": 130_000_000_000u64, "state": "healthy", "last_seen_ms": 5000}),
            serde_json::json!({"hostname": "ra", "mesh_addr": "10.0.0.42:3691", "gpu_model": "", "memory_bytes": 0, "state": "healthy", "last_seen_ms": 9999}),
            serde_json::json!({"hostname": "ra", "mesh_addr": "10.0.0.42:3691", "gpu_model": "Apple M1 Max", "memory_bytes": 68_719_476_736u64, "state": "healthy", "last_seen_ms": 5000}),
        ];
        let peers = dedup_peers_by_host(raw, "evo");
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0]["hostname"], "dgx");
        assert_eq!(peers[0]["gpu_model"], "NVIDIA GB10");
        assert_eq!(peers[1]["hostname"], "ra");
        assert_eq!(peers[1]["gpu_model"], "Apple M1 Max");
    }
}

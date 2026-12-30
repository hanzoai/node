// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/mesh`: Decentralized peer-to-peer `hanzod` mesh fabric (HIP-0077 / HIP-1325).
//!
//! Discovers peer `hanzod` nodes across LAN (UDP beacon) and WAN/subnets (TCP
//! transitive gossip), tracks live RTT latency and per-node storage capacity,
//! and computes rack-diverse S3 replication & Raft quorum placement dynamically.

use crate::capacity::Capacity;
use crate::ledger::Ledger;
use crate::paths;
use crate::table::{Fut, Reply, Subsystem};
use crate::tasks_worker::{detect_hardware, sanitize_hostname};
use crate::zap::{Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;

pub const DEFAULT_MESH_PORT: u16 = 3691;
pub const MIN_WRITABLE_FREE_BYTES: u64 = 5 * 1024 * 1024 * 1024; // 5 GiB safety floor
const SUSPECT_AFTER_MS: u64 = 45_000;
const OFFLINE_AFTER_MS: u64 = 120_000;
const MAX_GOSSIP_PEERS: usize = 64;
const MAX_WIRE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StoragePressureTier {
    #[default]
    Normal = 0,
    Monitor = 1,
    Elevate = 2,
    Warning = 3,
    Critical = 4,
    Emergency = 5,
}

impl StoragePressureTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Monitor => "monitor",
            Self::Elevate => "elevate",
            Self::Warning => "warning",
            Self::Critical => "critical",
            Self::Emergency => "emergency",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StoragePolicy {
    pub monitor_used_pct: f64,
    pub elevate_used_pct: f64,
    pub warn_used_pct: f64,
    pub critical_used_pct: f64,
    pub emergency_used_pct: f64,
    pub hysteresis_pct: f64,
    pub warn_reserve_bytes: u64,
    pub emergency_reserve_bytes: u64,
    pub warn_tte_secs: f64,
    pub critical_tte_secs: f64,
    pub emergency_tte_secs: f64,
}

impl Default for StoragePolicy {
    fn default() -> Self {
        Self {
            monitor_used_pct: 85.0,
            elevate_used_pct: 90.0,
            warn_used_pct: 95.0,
            critical_used_pct: 97.0,
            emergency_used_pct: 99.0,
            hysteresis_pct: 2.0,
            warn_reserve_bytes: 50 * 1024 * 1024 * 1024,
            emergency_reserve_bytes: 20 * 1024 * 1024 * 1024,
            warn_tte_secs: 2.0 * 3600.0,
            critical_tte_secs: 30.0 * 60.0,
            emergency_tte_secs: 15.0 * 60.0,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct StorageGrowthTracker {
    initialized: bool,
    last_free: u64,
    last_time_secs: f64,
    bytes_per_sec: f64,
}

impl StorageGrowthTracker {
    pub fn update(&mut self, free_bytes: u64, now_secs: f64) -> f64 {
        if !self.initialized {
            self.initialized = true;
            self.last_free = free_bytes;
            self.last_time_secs = now_secs;
            return self.bytes_per_sec;
        }
        let dt = now_secs - self.last_time_secs;
        if dt <= 0.0 {
            return self.bytes_per_sec;
        }
        const ALPHA: f64 = 0.35;
        let sample = if free_bytes < self.last_free {
            (self.last_free - free_bytes) as f64 / dt
        } else {
            0.0
        };
        if self.bytes_per_sec == 0.0 {
            self.bytes_per_sec = sample;
        } else {
            self.bytes_per_sec = ALPHA * sample + (1.0 - ALPHA) * self.bytes_per_sec;
            if self.bytes_per_sec < 1.0 {
                self.bytes_per_sec = 0.0;
            }
        }
        self.last_free = free_bytes;
        self.last_time_secs = now_secs;
        self.bytes_per_sec
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StoragePressureAssessment {
    pub tier: StoragePressureTier,
    pub used_percent: f64,
    pub free_percent: f64,
    pub free_bytes: u64,
    pub total_bytes: u64,
    pub growth_bytes_per_sec: f64,
    pub tte_seconds: Option<f64>,
    pub restrict_new_alloc: bool,
    pub throttle_nonessential: bool,
    pub force_read_only: bool,
}

impl StoragePressureAssessment {
    pub fn existing_writes_allowed(&self) -> bool {
        self.tier < StoragePressureTier::Emergency
    }

    pub fn new_allocs_allowed(&self) -> bool {
        self.tier < StoragePressureTier::Warning
    }
}

impl StoragePolicy {
    fn reserves_for(&self, total_bytes: u64) -> (u64, u64) {
        let mut warn = self.warn_reserve_bytes;
        let mut emerg = self.emergency_reserve_bytes;
        const SMALL_VOL: u64 = 256 * 1024 * 1024 * 1024;
        if total_bytes > 0 && total_bytes <= SMALL_VOL {
            warn = warn.min(total_bytes / 20);
            emerg = emerg.min(total_bytes / 100);
        }
        (warn, emerg)
    }

    pub fn evaluate(
        &self,
        free_bytes: u64,
        total_bytes: u64,
        prev_tier: StoragePressureTier,
        tracker: Option<&mut StorageGrowthTracker>,
        now_secs: f64,
    ) -> StoragePressureAssessment {
        let free_pct = if total_bytes > 0 {
            ((free_bytes as f64 / total_bytes as f64) * 100.0).clamp(0.0, 100.0)
        } else {
            100.0
        };
        let used_pct = 100.0 - free_pct;
        let (warn_res, emerg_res) = self.reserves_for(total_bytes);
        let rate = tracker.map(|t| t.update(free_bytes, now_secs)).unwrap_or(0.0);
        let tte = if rate > 0.0 {
            Some(free_bytes as f64 / rate)
        } else {
            None
        };

        let mut raw = if used_pct >= self.emergency_used_pct
            || (emerg_res > 0 && free_bytes < emerg_res)
        {
            StoragePressureTier::Emergency
        } else if used_pct >= self.critical_used_pct {
            StoragePressureTier::Critical
        } else if used_pct >= self.warn_used_pct || (warn_res > 0 && free_bytes < warn_res) {
            StoragePressureTier::Warning
        } else if used_pct >= self.elevate_used_pct {
            StoragePressureTier::Elevate
        } else if used_pct >= self.monitor_used_pct {
            StoragePressureTier::Monitor
        } else {
            StoragePressureTier::Normal
        };

        if let Some(secs) = tte {
            if self.emergency_tte_secs > 0.0
                && secs <= self.emergency_tte_secs
                && raw < StoragePressureTier::Emergency
            {
                raw = StoragePressureTier::Emergency;
            } else if self.critical_tte_secs > 0.0
                && secs <= self.critical_tte_secs
                && raw < StoragePressureTier::Critical
            {
                raw = StoragePressureTier::Critical;
            } else if self.warn_tte_secs > 0.0
                && secs <= self.warn_tte_secs
                && raw < StoragePressureTier::Warning
            {
                raw = StoragePressureTier::Warning;
            }
        }

        let mut tier = raw;
        if prev_tier > raw {
            let h = self.hysteresis_pct;
            let emerg_rec = emerg_res.saturating_add(emerg_res / 20);
            let warn_rec = warn_res.saturating_add(warn_res / 20);
            let mut cur = prev_tier;
            while cur > raw {
                let cleared = match cur {
                    StoragePressureTier::Emergency => {
                        used_pct < (self.emergency_used_pct - h)
                            && (emerg_res == 0 || free_bytes >= emerg_rec)
                    }
                    StoragePressureTier::Critical => used_pct < (self.critical_used_pct - h),
                    StoragePressureTier::Warning => {
                        used_pct < (self.warn_used_pct - h)
                            && (warn_res == 0 || free_bytes >= warn_rec)
                    }
                    StoragePressureTier::Elevate => used_pct < (self.elevate_used_pct - h),
                    StoragePressureTier::Monitor => used_pct < (self.monitor_used_pct - h),
                    StoragePressureTier::Normal => true,
                };
                if !cleared {
                    break;
                }
                cur = match cur {
                    StoragePressureTier::Emergency => StoragePressureTier::Critical,
                    StoragePressureTier::Critical => StoragePressureTier::Warning,
                    StoragePressureTier::Warning => StoragePressureTier::Elevate,
                    StoragePressureTier::Elevate => StoragePressureTier::Monitor,
                    StoragePressureTier::Monitor | StoragePressureTier::Normal => {
                        StoragePressureTier::Normal
                    }
                };
            }
            tier = cur;
        }

        StoragePressureAssessment {
            tier,
            used_percent: used_pct,
            free_percent: free_pct,
            free_bytes,
            total_bytes,
            growth_bytes_per_sec: rate,
            tte_seconds: tte,
            restrict_new_alloc: tier >= StoragePressureTier::Warning,
            throttle_nonessential: tier >= StoragePressureTier::Critical,
            force_read_only: tier >= StoragePressureTier::Emergency,
        }
    }
}

#[derive(Default)]
struct StoragePressureState {
    tier: StoragePressureTier,
    tracker: StorageGrowthTracker,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Cross-platform disk capacity `(free_bytes, total_bytes)` for `path`.
pub fn disk_space(path: &Path) -> (u64, u64) {
    let target = if path.exists() {
        path.to_path_buf()
    } else {
        path.parent()
            .filter(|p| p.exists())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| Path::new(".").to_path_buf())
    };
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let Ok(cpath) = CString::new(target.as_os_str().as_bytes()) {
            unsafe {
                let mut st: libc::statvfs = std::mem::zeroed();
                if libc::statvfs(cpath.as_ptr(), &mut st) == 0 {
                    let frsize = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
                    let free = (st.f_bavail as u64).saturating_mul(frsize);
                    let total = (st.f_blocks as u64).saturating_mul(frsize);
                    return (free, total);
                }
            }
        }
        (0, 0)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetDiskFreeSpaceExW(
                lpDirectoryName: *const u16,
                lpFreeBytesAvailableToCaller: *mut u64,
                lpTotalNumberOfBytes: *mut u64,
                lpTotalNumberOfFreeBytes: *mut u64,
            ) -> i32;
        }
        let mut wide: Vec<u16> = target.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut avail: u64 = 0;
        let mut total: u64 = 0;
        let mut total_free: u64 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut total_free)
        };
        if ok != 0 {
            (avail, total)
        } else {
            (0, 0)
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = target;
        (0, 0)
    }
}

/// Public-route probe address used only when an explicit non-loopback mesh bind
/// needs an advertise IP. Never uses RFC 1918 / link-local addresses so macOS
/// Local Network Privacy is never triggered.
const OUTBOUND_IP_PROBE_ADDR: &str = "1.1.1.1:80";

/// Outbound interface IP discovery without transmitting packets.
pub fn detect_lan_ip() -> IpAddr {
    if let Ok(explicit) = std::env::var("HANZOD_ADVERTISE_IP") {
        if let Ok(ip) = explicit.trim().parse::<IpAddr>() {
            return ip;
        }
    }
    if let Ok(sock) = StdUdpSocket::bind("0.0.0.0:0") {
        if sock.connect(OUTBOUND_IP_PROBE_ADDR).is_ok() {
            if let Ok(local) = sock.local_addr() {
                if !local.ip().is_loopback() && !local.ip().is_unspecified() {
                    return local.ip();
                }
            }
        }
    }
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

fn load_or_init_node_id() -> String {
    let path = paths::data().join("machine-id");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let clean = existing.trim();
        if clean.len() >= 12 {
            return clean.to_string();
        }
    }
    let mut h = Sha256::new();
    h.update(b"hanzod-mesh-node:");
    h.update(now_ms().to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    if let Ok(host) = std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")) {
        h.update(host.as_bytes());
    }
    let hex_id = hex_encode(&h.finalize()[..16]);
    let _ = std::fs::create_dir_all(paths::data());
    let _ = std::fs::write(&path, &hex_id);
    hex_id
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn compute_auth_tag(secret: &str, node_id: &str, mesh_addr: &str, seq: u64, ts_ms: u64) -> String {
    let mut h = Sha256::new();
    h.update(b"hanzo-mesh-v1:");
    h.update(secret.as_bytes());
    h.update(b":");
    h.update(node_id.as_bytes());
    h.update(b":");
    h.update(mesh_addr.as_bytes());
    h.update(b":");
    h.update(seq.to_le_bytes());
    h.update(b":");
    h.update(ts_ms.to_le_bytes());
    hex_encode(&h.finalize())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct S3NodeAdvertise {
    pub gateway_addr: String,
    pub master_addr: Option<String>,
    pub filer_addr: Option<String>,
    pub volume_addr: Option<String>,
    pub writable: bool,
    pub free_bytes: u64,
    pub total_bytes: u64,
    pub recommended_volumes: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeCard {
    pub node_id: String,
    pub hostname: String,
    /// This host's `/v1/devices` record id, once linked; absent from a peer that
    /// predates it or has not linked. Display only: the card's auth tag covers
    /// node_id, mesh_addr, seq and timestamp, not this field, so it is never a
    /// join or trust key.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device_id: String,
    pub datacenter: String,
    pub rack: String,
    pub mesh_addr: String,
    pub os: String,
    pub arch: String,
    /// What the node capacity policy lets schedulers use now (`crate::capacity`).
    pub cpus: usize,
    pub memory_bytes: u64,
    pub gpus: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gpu_model: String,
    /// One product name per GPU (`NVIDIA GB10`, `Radeon 8060S`, `Apple M4 Max`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gpu_names: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cpu_model: String,
    /// The machine as detected; absent from a peer that predates it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub physical: Option<Capacity>,
    pub free_disk_bytes: u64,
    pub total_disk_bytes: u64,
    pub min_free_bytes: u64,
    pub s3: Option<S3NodeAdvertise>,
    pub ci_labels: Vec<String>,
    pub seq: u64,
    pub timestamp_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub auth_tag: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PeerEntry {
    pub card: NodeCard,
    pub rtt_ms: Option<f64>,
    pub last_seen_instant: Instant,
    pub last_seen_ms: u64,
}

impl PeerEntry {
    pub fn state(&self) -> &'static str {
        let elapsed = self.last_seen_instant.elapsed().as_millis() as u64;
        if elapsed <= SUSPECT_AFTER_MS {
            "healthy"
        } else if elapsed <= OFFLINE_AFTER_MS {
            "suspect"
        } else {
            "offline"
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "node_id": self.card.node_id,
            "hostname": self.card.hostname,
            "device_id": self.card.device_id,
            "datacenter": self.card.datacenter,
            "rack": self.card.rack,
            "mesh_addr": self.card.mesh_addr,
            "state": self.state(),
            "rtt_ms": self.rtt_ms,
            "os": self.card.os,
            "arch": self.card.arch,
            "cpus": self.card.cpus,
            "memory_bytes": self.card.memory_bytes,
            "gpus": self.card.gpus,
            "gpu_model": self.card.gpu_model,
            "gpu_names": self.card.gpu_names,
            "cpu_model": self.card.cpu_model,
            "physical": self.card.physical,
            "free_disk_bytes": self.card.free_disk_bytes,
            "total_disk_bytes": self.card.total_disk_bytes,
            "s3": self.card.s3,
            "ci_labels": self.card.ci_labels,
            "last_seen_ms": self.last_seen_ms,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GossipEnvelope {
    sender: NodeCard,
    peers: Vec<NodeCard>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlacementPlan {
    pub datacenter: String,
    pub self_rack: String,
    pub healthy_nodes: usize,
    pub writable_racks: usize,
    pub replication_policy: String,
    pub replication_copies: usize,
    pub master_peers: Vec<String>,
    pub read_endpoints: Vec<String>,
    pub write_endpoints: Vec<String>,
    pub cluster_free_bytes: u64,
    pub cluster_total_bytes: u64,
}

#[derive(Debug, Deserialize)]
struct AddPeersReq {
    peers: Vec<String>,
}

pub struct MeshConfig {
    pub bind_addr: SocketAddr,
    pub advertise_ip: IpAddr,
    pub datacenter: String,
    pub min_free_bytes: u64,
    pub secret: Option<String>,
    pub seed_peers: Vec<String>,
    pub udp_broadcast: bool,
}

impl MeshConfig {
    pub fn from_env_and_disk() -> Self {
        let file_cfg: Value = std::fs::read(paths::data().join("hanzod.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let m = file_cfg.get("mesh").cloned().unwrap_or_default();

        let port = std::env::var("HANZOD_MESH_PORT")
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .or_else(|| m.get("port").and_then(Value::as_u64).map(|p| p as u16))
            .unwrap_or(DEFAULT_MESH_PORT);
        let bind_ip = std::env::var("HANZOD_MESH_BIND")
            .ok()
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .or_else(|| {
                m.get("bind")
                    .and_then(Value::as_str)
                    .and_then(|s| s.trim().parse::<IpAddr>().ok())
            })
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let advertise_ip = if let Ok(explicit) = std::env::var("HANZOD_ADVERTISE_IP") {
            explicit
                .trim()
                .parse::<IpAddr>()
                .unwrap_or(bind_ip)
        } else if bind_ip.is_loopback() {
            // Dark-host default: stay on loopback (127.0.0.1) and route over the
            // ZT fabric rather than probing/advertising raw LAN IPs.
            bind_ip
        } else {
            detect_lan_ip()
        };
        let datacenter = std::env::var("HANZOD_DATACENTER")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| m.get("datacenter").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_else(|| "hanzo-mesh".into());
        let min_free_bytes = std::env::var("HANZOD_MIN_FREE_BYTES")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .or_else(|| m.get("min_free_bytes").and_then(Value::as_u64))
            .unwrap_or(MIN_WRITABLE_FREE_BYTES);
        let secret = std::env::var("HANZOD_MESH_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| m.get("secret").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned));

        let mut seeds = BTreeSet::new();
        if let Ok(env_peers) = std::env::var("HANZOD_MESH_PEERS") {
            for p in env_peers.split([',', ' ', ';']).map(str::trim).filter(|s| !s.is_empty()) {
                seeds.insert(normalize_peer_addr(p, port));
            }
        }
        if let Some(arr) = m.get("peers").and_then(Value::as_array) {
            for p in arr.iter().filter_map(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                seeds.insert(normalize_peer_addr(p, port));
            }
        }
        let lan_discovery = std::env::var("HANZOD_MESH_LAN_DISCOVERY")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"))
            .or_else(|| m.get("lan_discovery").and_then(Value::as_bool))
            .unwrap_or(false);
        if lan_discovery {
            for default_mdns in ["dgx.local", "van.local", "spark.local"] {
                seeds.insert(format!("{default_mdns}:{port}"));
            }
        }

        let udp_broadcast = std::env::var("HANZOD_MESH_UDP_BROADCAST")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "on" | "yes"))
            .or_else(|| m.get("udp_broadcast").and_then(Value::as_bool))
            .unwrap_or(false);

        Self {
            bind_addr: SocketAddr::new(bind_ip, port),
            advertise_ip,
            datacenter,
            min_free_bytes,
            secret,
            seed_peers: seeds.into_iter().collect(),
            udp_broadcast,
        }
    }
}

pub fn normalize_peer_addr(raw: &str, default_port: u16) -> String {
    let trimmed = raw
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    if trimmed.contains(':') {
        trimmed.to_string()
    } else {
        format!("{trimmed}:{default_port}")
    }
}

pub struct MeshFabric {
    node_id: String,
    hostname: String,
    rack: String,
    os: String,
    arch: String,
    physical: Capacity,
    gpu_model: String,
    gpu_names: Vec<String>,
    cpu_model: String,
    cfg: Mutex<MeshConfig>,
    bound_port: AtomicU64,
    seq: AtomicU64,
    local_s3: Mutex<Option<S3NodeAdvertise>>,
    ci_labels: Mutex<Vec<String>>,
    device_id: Mutex<String>,
    peers: Mutex<HashMap<String, PeerEntry>>,
    seeds: Mutex<BTreeSet<String>>,
    storage_pressure: Mutex<StoragePressureState>,
    ledger: Arc<Ledger>,
    rns_router: Mutex<Option<Arc<crate::mesh_rns::RnsRouter>>>,
    wake: Notify,
    on_change: Mutex<Option<Arc<Notify>>>,
    stopped: AtomicBool,
}

impl MeshFabric {
    pub fn new(cfg: MeshConfig, ledger: Arc<Ledger>) -> Arc<Self> {
        let hw = detect_hardware();
        let node_id = load_or_init_node_id();
        let hostname = sanitize_hostname(&hw.hostname);
        let short = &node_id[..node_id.len().min(8)];
        let rack = std::env::var("S3_RACK")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{hostname}-{short}"));

        let gpu_model = hw
            .gpus
            .first()
            .map(|g| g.name.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_default();

        // `<os>-<arch>`, the hostname and the `uname -m` spelling older runner configs select
        // by (`linux-x86_64`); a Mac also answers to `macos`, its arch and its Apple chip
        // (`m4-max`). One function owns the list so it is the same wherever it is read.
        let default_labels =
            crate::tasks_worker::ci_labels_for(&hw.os, &hw.arch, &hostname, &hw.cpu_model);
        let seeds: BTreeSet<String> = cfg.seed_peers.iter().cloned().collect();
        let port = cfg.bind_addr.port() as u64;

        Arc::new(Self {
            node_id,
            hostname,
            rack,
            physical: Capacity::of(&hw),
            os: hw.os,
            arch: hw.arch,
            gpu_model,
            gpu_names: hw.gpus.iter().map(|g| g.name.clone()).collect(),
            cpu_model: hw.cpu_model.clone(),
            cfg: Mutex::new(cfg),
            bound_port: AtomicU64::new(port),
            seq: AtomicU64::new(1),
            local_s3: Mutex::new(None),
            ci_labels: Mutex::new(default_labels),
            device_id: Mutex::new(String::new()),
            peers: Mutex::new(HashMap::new()),
            seeds: Mutex::new(seeds),
            storage_pressure: Mutex::new(StoragePressureState::default()),
            ledger,
            rns_router: Mutex::new(None),
            wake: Notify::new(),
            on_change: Mutex::new(None),
            stopped: AtomicBool::new(false),
        })
    }

    /// The `/v1/devices` record this host is, empty when unlinked.
    pub fn device_id(&self) -> String {
        self.device_id.lock().unwrap().clone()
    }

    /// Names the `/v1/devices` record this host is on its card; empty when unlinked.
    pub fn set_device_id(&self, id: &str) {
        *self.device_id.lock().unwrap() = id.to_string();
    }

    /// Registers an event-bus notifier woken whenever a peer card changes.
    pub fn set_change_notify(&self, n: Arc<Notify>) {
        *self.on_change.lock().unwrap() = Some(n);
    }

    fn fire_change(&self) {
        if let Some(n) = self.on_change.lock().unwrap().as_ref() {
            n.notify_one();
        }
    }

    pub fn rack(&self) -> &str {
        &self.rack
    }

    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    pub fn attach_rns_router(&self, router: Arc<crate::mesh_rns::RnsRouter>) {
        *self.rns_router.lock().unwrap() = Some(router);
    }

    pub fn rns_router(&self) -> Option<Arc<crate::mesh_rns::RnsRouter>> {
        self.rns_router.lock().unwrap().clone()
    }

    pub fn datacenter(&self) -> String {
        self.cfg.lock().unwrap().datacenter.clone()
    }

    pub fn advertise_ip(&self) -> IpAddr {
        self.cfg.lock().unwrap().advertise_ip
    }

    pub fn mesh_port(&self) -> u16 {
        self.bound_port.load(Ordering::Relaxed) as u16
    }

    pub fn min_free_bytes(&self) -> u64 {
        self.cfg.lock().unwrap().min_free_bytes
    }

    pub fn set_local_s3(&self, s3: Option<S3NodeAdvertise>) {
        *self.local_s3.lock().unwrap() = s3;
        self.wake.notify_waiters();
    }

    pub fn assess_storage_pressure(&self, free_bytes: u64, total_bytes: u64) -> StoragePressureAssessment {
        let now_secs = now_ms() as f64 / 1000.0;
        let mut st = self.storage_pressure.lock().unwrap();
        let prev = st.tier;
        let assessment = StoragePolicy::default().evaluate(
            free_bytes,
            total_bytes,
            prev,
            Some(&mut st.tracker),
            now_secs,
        );
        st.tier = assessment.tier;
        assessment
    }

    pub fn self_card(&self) -> NodeCard {
        let cap = crate::capacity::effective(self.physical);
        let cfg = self.cfg.lock().unwrap();
        let port = self.mesh_port();
        let mesh_addr = SocketAddr::new(cfg.advertise_ip, port).to_string();
        let s3_dir = paths::data().join("s3");
        let (free_disk, total_disk) = disk_space(&s3_dir);
        let pressure = self.assess_storage_pressure(free_disk, total_disk);
        let writable = free_disk >= cfg.min_free_bytes && pressure.existing_writes_allowed();
        let rec_vols = if writable && pressure.new_allocs_allowed() {
            ((free_disk.saturating_sub(cfg.min_free_bytes)) / (8 * 1024 * 1024 * 1024)).clamp(1, 64) as u32
        } else {
            0
        };

        let mut s3 = self.local_s3.lock().unwrap().clone();
        if let Some(ref mut adv) = s3 {
            adv.free_bytes = free_disk;
            adv.total_bytes = total_disk;
            adv.writable = adv.writable && writable;
            adv.recommended_volumes = rec_vols;
        }

        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let ts = now_ms();
        let auth_tag = cfg
            .secret
            .as_deref()
            .map(|sec| compute_auth_tag(sec, &self.node_id, &mesh_addr, seq, ts));

        NodeCard {
            node_id: self.node_id.clone(),
            hostname: self.hostname.clone(),
            device_id: self.device_id.lock().unwrap().clone(),
            datacenter: cfg.datacenter.clone(),
            rack: self.rack.clone(),
            mesh_addr,
            os: self.os.clone(),
            arch: self.arch.clone(),
            cpus: cap.cpus,
            memory_bytes: cap.memory_bytes,
            gpus: cap.gpus,
            gpu_model: self.gpu_model.clone(),
            gpu_names: self.gpu_names.clone(),
            cpu_model: self.cpu_model.clone(),
            physical: Some(self.physical),
            free_disk_bytes: free_disk,
            total_disk_bytes: total_disk,
            min_free_bytes: cfg.min_free_bytes,
            s3,
            ci_labels: self.ci_labels.lock().unwrap().clone(),
            seq,
            timestamp_ms: ts,
            auth_tag,
        }
    }

    fn verify_card(&self, card: &NodeCard) -> bool {
        if card.node_id.is_empty() || card.node_id == self.node_id || card.mesh_addr.is_empty() {
            return false;
        }
        let secret = self.cfg.lock().unwrap().secret.clone();
        if let Some(sec) = secret {
            let Some(ref tag) = card.auth_tag else {
                return false;
            };
            let want = compute_auth_tag(&sec, &card.node_id, &card.mesh_addr, card.seq, card.timestamp_ms);
            return constant_time_eq(tag.as_bytes(), want.as_bytes());
        }
        true
    }

    pub fn ingest_card(&self, card: NodeCard, rtt_ms: Option<f64>) -> bool {
        if !self.verify_card(&card) {
            return false;
        }
        self.seeds.lock().unwrap().insert(card.mesh_addr.clone());
        let mut peers = self.peers.lock().unwrap();
        let accept = peers
            .get(&card.node_id)
            .map(|old| card.seq >= old.card.seq || card.timestamp_ms >= old.card.timestamp_ms)
            .unwrap_or(true);
        if accept {
            let prev_rtt = peers.get(&card.node_id).and_then(|o| o.rtt_ms);
            peers.insert(
                card.node_id.clone(),
                PeerEntry {
                    card,
                    rtt_ms: rtt_ms.or(prev_rtt),
                    last_seen_instant: Instant::now(),
                    last_seen_ms: now_ms(),
                },
            );
            drop(peers);
            self.fire_change();
            return true;
        }
        false
    }

    fn gossip_envelope(&self) -> GossipEnvelope {
        let peers: Vec<NodeCard> = self
            .peers
            .lock()
            .unwrap()
            .values()
            .filter(|p| p.state() != "offline")
            .take(MAX_GOSSIP_PEERS)
            .map(|p| p.card.clone())
            .collect();
        GossipEnvelope {
            sender: self.self_card(),
            peers,
        }
    }

    /// Compute intelligent rack-diverse S3 placement & quorum plan across all live nodes.
    pub fn placement_plan(&self) -> PlacementPlan {
        let me = self.self_card();
        let peers_guard = self.peers.lock().unwrap();
        let mut live_cards: Vec<(NodeCard, f64)> = vec![(me.clone(), 0.0)];
        for p in peers_guard.values() {
            if p.state() == "healthy" {
                live_cards.push((p.card.clone(), p.rtt_ms.unwrap_or(50.0)));
            }
        }
        drop(peers_guard);

        let mut writable_racks = BTreeSet::new();
        let mut cluster_free = 0u64;
        let mut cluster_total = 0u64;

        for (c, _) in &live_cards {
            cluster_free = cluster_free.saturating_add(c.free_disk_bytes);
            cluster_total = cluster_total.saturating_add(c.total_disk_bytes);
            // Only count nodes actively advertising an S3 service as writable S3 racks.
            // Counting non-S3 mesh peers caused a standalone lab node to boot with
            // `-master.defaultReplication=020` when 0 other S3 peers existed.
            let node_writable = c
                .s3
                .as_ref()
                .map(|s| s.writable && s.free_bytes >= c.min_free_bytes)
                .unwrap_or(false);
            if node_writable {
                writable_racks.insert(c.rack.clone());
            }
        }

        let rack_count = writable_racks.len();
        let (replication_policy, copies) = if rack_count >= 3 {
            ("020".to_string(), 3)
        } else if rack_count == 2 {
            ("010".to_string(), 2)
        } else {
            ("000".to_string(), 1)
        };

        // Deterministic odd Raft master set (1 or 3) ordered by node_id.
        let mut master_candidates: Vec<(String, String)> = live_cards
            .iter()
            .filter_map(|(c, _)| {
                c.s3.as_ref()
                    .and_then(|s| s.master_addr.clone())
                    .map(|m| (c.node_id.clone(), m))
            })
            .collect();
        master_candidates.sort_by(|a, b| a.0.cmp(&b.0));
        let quorum_len = if master_candidates.len() >= 3 { 3 } else { master_candidates.len().min(1) };
        let master_peers: Vec<String> = master_candidates
            .into_iter()
            .take(quorum_len)
            .map(|(_, addr)| addr)
            .collect();

        // Read order: lowest RTT first (local 0.0 ms wins automatically).
        let mut read_sorted = live_cards.clone();
        read_sorted.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
        let read_endpoints: Vec<String> = read_sorted
            .iter()
            .filter_map(|(c, _)| c.s3.as_ref().map(|s| s.gateway_addr.clone()))
            .collect();

        // Write order: writable S3 gateways only, ordered by lowest RTT then largest free disk.
        let mut write_sorted: Vec<(String, f64, u64)> = live_cards
            .iter()
            .filter_map(|(c, rtt)| {
                let s = c.s3.as_ref()?;
                if s.writable && s.free_bytes >= c.min_free_bytes {
                    Some((s.gateway_addr.clone(), *rtt, s.free_bytes))
                } else {
                    None
                }
            })
            .collect();
        write_sorted.sort_by(|a, b| {
            a.1.partial_cmp(&b.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.2.cmp(&a.2))
        });
        let write_endpoints: Vec<String> = write_sorted.into_iter().map(|(ep, _, _)| ep).collect();

        PlacementPlan {
            datacenter: me.datacenter,
            self_rack: me.rack,
            healthy_nodes: live_cards.len(),
            writable_racks: rack_count,
            replication_policy,
            replication_copies: copies,
            master_peers,
            read_endpoints,
            write_endpoints,
            cluster_free_bytes: cluster_free,
            cluster_total_bytes: cluster_total,
        }
    }

    pub fn add_seed_peers(&self, raw_peers: &[String], persist: bool) -> Vec<String> {
        let port = self.mesh_port();
        let mut seeds = self.seeds.lock().unwrap();
        for p in raw_peers.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
            seeds.insert(normalize_peer_addr(p, port));
        }
        let all: Vec<String> = seeds.iter().cloned().collect();
        drop(seeds);
        if persist {
            if let Err(e) = crate::engine::persist_field("mesh", "peers", json!(all)) {
                eprintln!("hanzod mesh: keeping seed peers in hanzod.json: {e}");
            }
        }
        self.wake.notify_waiters();
        all
    }

    pub async fn probe_once(self: &Arc<Self>) -> usize {
        let targets: Vec<String> = self.seeds.lock().unwrap().iter().cloned().collect();
        let self_addr = self.self_card().mesh_addr;
        let mut reached = 0usize;
        for target in targets {
            if target == self_addr {
                continue;
            }
            if self.dial_gossip(&target).await.is_ok() {
                reached += 1;
            }
        }
        reached
    }

    async fn dial_gossip(self: &Arc<Self>, target: &str) -> io::Result<()> {
        let started = Instant::now();
        let mut stream = tokio::time::timeout(Duration::from_millis(900), TcpStream::connect(target))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))??;
        let _ = stream.set_nodelay(true);
        let payload = serde_json::to_vec(&self.gossip_envelope()).map_err(io::Error::other)?;
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload);
        stream.write_all(&frame).await?;
        stream.flush().await?;

        let mut rlen = [0u8; 4];
        tokio::time::timeout(Duration::from_millis(1200), stream.read_exact(&mut rlen))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "read timeout"))??;
        let n = u32::from_be_bytes(rlen) as usize;
        if n == 0 || n > MAX_WIRE_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "oversize gossip reply"));
        }
        let mut buf = vec![0u8; n];
        tokio::time::timeout(Duration::from_millis(1200), stream.read_exact(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "body timeout"))??;
        let rtt = started.elapsed().as_secs_f64() * 1000.0;

        let reply: GossipEnvelope = serde_json::from_slice(&buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.ingest_card(reply.sender, Some(rtt));
        for peer_card in reply.peers.into_iter().take(MAX_GOSSIP_PEERS) {
            self.ingest_card(peer_card, None);
        }
        Ok(())
    }

    pub async fn spawn_background(self: &Arc<Self>) -> io::Result<()> {
        let bind_addr = self.cfg.lock().unwrap().bind_addr;
        let tcp = match TcpListener::bind(bind_addr).await {
            Ok(l) => l,
            Err(_) => TcpListener::bind(SocketAddr::new(bind_addr.ip(), 0)).await?,
        };
        let actual_port = tcp.local_addr()?.port();
        self.bound_port.store(actual_port as u64, Ordering::SeqCst);

        let me_tcp = Arc::clone(self);
        tokio::spawn(async move {
            while !me_tcp.stopped.load(Ordering::Relaxed) {
                let Ok((mut conn, _)) = tcp.accept().await else { break };
                let _ = conn.set_nodelay(true);
                let fabric = Arc::clone(&me_tcp);
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 4];
                    if tokio::time::timeout(Duration::from_secs(2), conn.read_exact(&mut len_buf))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let n = u32::from_be_bytes(len_buf) as usize;
                    if n == 0 || n > MAX_WIRE_BYTES {
                        return;
                    }
                    let mut body = vec![0u8; n];
                    if tokio::time::timeout(Duration::from_secs(2), conn.read_exact(&mut body))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let Ok(incoming) = serde_json::from_slice::<GossipEnvelope>(&body) else {
                        return;
                    };
                    if !fabric.ingest_card(incoming.sender, None) {
                        return;
                    }
                    for p in incoming.peers.into_iter().take(MAX_GOSSIP_PEERS) {
                        fabric.ingest_card(p, None);
                    }
                    if let Ok(reply) = serde_json::to_vec(&fabric.gossip_envelope()) {
                        let _ = conn.write_all(&(reply.len() as u32).to_be_bytes()).await;
                        let _ = conn.write_all(&reply).await;
                    }
                });
            }
        });

        if self.cfg.lock().unwrap().udp_broadcast {
            if let Ok(udp) = UdpSocket::bind(SocketAddr::new(bind_addr.ip(), actual_port)).await {
                let _ = udp.set_broadcast(true);
                let udp = Arc::new(udp);
                let me_rx = Arc::clone(self);
                let udp_rx = Arc::clone(&udp);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    while !me_rx.stopped.load(Ordering::Relaxed) {
                        let Ok((n, _src)) = udp_rx.recv_from(&mut buf).await else { break };
                        if let Ok(card) = serde_json::from_slice::<NodeCard>(&buf[..n]) {
                            me_rx.ingest_card(card, None);
                        }
                    }
                });
                let me_tx = Arc::clone(self);
                tokio::spawn(async move {
                    let bcast: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), actual_port);
                    while !me_tx.stopped.load(Ordering::Relaxed) {
                        if let Ok(bytes) = serde_json::to_vec(&me_tx.self_card()) {
                            let _ = udp.send_to(&bytes, bcast).await;
                        }
                        tokio::time::sleep(Duration::from_secs(15)).await;
                    }
                });
            }
        }

        let me_gossip = Arc::clone(self);
        tokio::spawn(async move {
            while !me_gossip.stopped.load(Ordering::Relaxed) {
                let _ = me_gossip.probe_once().await;
                tokio::select! {
                    _ = me_gossip.wake.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(12)) => {}
                }
            }
        });
        crate::mesh_cloud::spawn_cloud_rendezvous(Arc::clone(self));
        Ok(())
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    pub fn shutdown(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.wake.notify_waiters();
    }

    pub fn status_json(&self) -> Value {
        let self_card = self.self_card();
        let plan = self.placement_plan();
        let mut peers: Vec<Value> = self
            .peers
            .lock()
            .unwrap()
            .values()
            .map(PeerEntry::to_json)
            .collect();
        peers.sort_by(|a, b| {
            a.get("hostname")
                .and_then(Value::as_str)
                .cmp(&b.get("hostname").and_then(Value::as_str))
        });
        let seeds: Vec<String> = self.seeds.lock().unwrap().iter().cloned().collect();
        let bind_addr = self.cfg.lock().unwrap().bind_addr;
        let transport = if bind_addr.ip().is_loopback() { "zt" } else { "lan" };
        let mut status = json!({
            "ok": true,
            "transport": transport,
            "bind_addr": bind_addr.to_string(),
            "self": self_card,
            "peers": peers,
            "seed_peers": seeds,
            "placement": plan,
        });
        if let Some(rns) = self.rns_router() {
            if let Some(obj) = status.as_object_mut() {
                obj.insert(
                    "rns".into(),
                    json!({
                        "dest_hash": rns.local_dest_hash().to_hex(),
                        "rns_fqdn": rns.identity().rns_fqdn(),
                        "route_count": rns.route_count(),
                    }),
                );
            }
        }
        status
    }

    async fn handle(self: &Arc<Self>, who: &str, req: Request) -> Response {
        let sub = req.path().strip_prefix("/v1/mesh").unwrap_or("").trim_matches('/');
        match (req.method.as_str(), sub) {
            ("GET", "" | "health" | "topology") => Response::json(200, &self.status_json()),
            ("GET", "rns") => match self.rns_router() {
                Some(rns) => Response::json(200, &rns.status_json()),
                None => Response::error(503, "RNS discovery router not initialized"),
            },
            ("GET", path) if path == "rns/resolve" || path.starts_with("rns/resolve/") => {
                let Some(rns) = self.rns_router() else {
                    return Response::error(503, "RNS discovery router not initialized");
                };
                let qname = path
                    .strip_prefix("rns/resolve/")
                    .map(str::to_string)
                    .or_else(|| {
                        req.target.split_once('?').and_then(|(_, qs)| {
                            qs.split('&').find_map(|pair| {
                                let (k, v) = pair.split_once('=')?;
                                if k == "q" || k == "name" || k == "qname" {
                                    Some(v.to_string())
                                } else {
                                    None
                                }
                            })
                        })
                    })
                    .unwrap_or_default();
                if qname.trim().is_empty() {
                    return Response::error(400, "missing query parameter ?q=<name>.zt");
                }
                let caller = req
                    .header("x-hanzo-org")
                    .map(|org| {
                        let owner = req.header("x-hanzo-owner").unwrap_or(org);
                        let subject = req.header("x-hanzo-subject").unwrap_or(who);
                        crate::mesh_rns::IamPrincipal::new(owner, org, subject)
                    });
                let resp = crate::mesh_rns::RnsResolveResponse {
                    ok: true,
                    qname: qname.clone(),
                    records: rns.resolve_zt_for_caller(&qname, caller.as_ref()),
                    err: String::new(),
                };
                Response::json(200, &serde_json::to_value(&resp).unwrap_or_default())
            }
            ("POST", "rns/announce") => {
                let Some(rns) = self.rns_router() else {
                    return Response::error(503, "RNS discovery router not initialized");
                };
                let ann = if req.body.starts_with(crate::mesh_rns::RNS_WIRE_MAGIC) {
                    crate::mesh_rns::RnsAnnounce::decode_wire(&req.body)
                        .map_err(|e| e.to_string())
                } else {
                    serde_json::from_slice::<crate::mesh_rns::RnsAnnounce>(&req.body)
                        .map_err(|e| format!("invalid RnsAnnounce JSON: {e}"))
                };
                let ann = match ann {
                    Ok(a) => a,
                    Err(e) => return Response::error(400, &e),
                };
                match rns.ingest_announce(ann, Some(format!("http:{who}")), None) {
                    Ok(res) => {
                        let ack = crate::mesh_rns::RnsAnnounceAck {
                            ok: true,
                            accepted: res.accepted,
                            dest_hash: res.dest_hash.to_hex(),
                            hops: res.hops,
                            should_rebroadcast: res.should_rebroadcast,
                            err: String::new(),
                        };
                        Response::json(200, &serde_json::to_value(&ack).unwrap_or_default())
                    }
                    Err(e) => Response::error(400, &e.to_string()),
                }
            }
            ("GET", "peers") => {
                let peers: Vec<Value> = self
                    .peers
                    .lock()
                    .unwrap()
                    .values()
                    .map(PeerEntry::to_json)
                    .collect();
                Response::json(200, &json!({ "ok": true, "peers": peers }))
            }
            ("POST", "peers") => {
                let body: AddPeersReq = match serde_json::from_slice(&req.body) {
                    Ok(b) => b,
                    Err(e) => return Response::error(400, &format!("invalid JSON: {e}")),
                };
                let seeds = self.add_seed_peers(&body.peers, true);
                let reached = self.probe_once().await;
                self.ledger.record(who, "mesh.peers.add", &format!("{} seeds ({reached} reached)", seeds.len()));
                Response::json(200, &self.status_json())
            }
            ("POST", "probe") => {
                let reached = self.probe_once().await;
                Response::json(200, &json!({ "ok": true, "reached": reached, "mesh": self.status_json() }))
            }
            _ => Response::error(
                404,
                "use GET /v1/mesh, GET /v1/mesh/rns, GET /v1/mesh/rns/resolve?q=<name>.zt, POST /v1/mesh/rns/announce, GET /v1/mesh/peers, POST /v1/mesh/peers, or POST /v1/mesh/probe",
            ),
        }
    }
}

pub struct MeshSub {
    pub fabric: Arc<MeshFabric>,
}

impl Subsystem for MeshSub {
    fn name(&self) -> &'static str {
        "mesh"
    }
    fn prefix(&self) -> &'static str {
        "/v1/mesh"
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { Ok(Reply::Whole(self.fabric.handle(who, req).await)) })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async move { self.fabric.shutdown() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_fabric(node_suffix: &str, secret: Option<String>, min_free: u64) -> Arc<MeshFabric> {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let cfg = MeshConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            advertise_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            datacenter: "test-dc".into(),
            min_free_bytes: min_free,
            secret,
            seed_peers: vec![],
            udp_broadcast: false,
        };
        let f = MeshFabric::new(cfg, ledger);
        // Ensure unique node_id/rack across same-machine test instances.
        let ptr = Arc::into_raw(f) as *mut MeshFabric;
        unsafe {
            (*ptr).node_id = format!("node-{node_suffix}-12345678");
            (*ptr).rack = format!("rack-{node_suffix}");
            Arc::from_raw(ptr)
        }
    }

    #[tokio::test]
    async fn three_nodes_gossip_transitively_and_upgrade_replication_000_010_020() {
        let n1 = test_fabric("dgx", Some("shared-pq-key".into()), 1024);
        let n2 = test_fabric("van", Some("shared-pq-key".into()), 1024);
        let n3 = test_fabric("evo", Some("shared-pq-key".into()), 1024);

        for (i, n) in [&n1, &n2, &n3].iter().enumerate() {
            n.set_local_s3(Some(S3NodeAdvertise {
                gateway_addr: format!("127.0.0.1:{}", 18330 + i),
                master_addr: Some(format!("127.0.0.1:{}", 19330 + i)),
                filer_addr: Some(format!("127.0.0.1:{}", 18880 + i)),
                volume_addr: Some(format!("127.0.0.1:{}", 19340 + i)),
                writable: true,
                free_bytes: 100 * 1024 * 1024 * 1024,
                total_bytes: 200 * 1024 * 1024 * 1024,
                recommended_volumes: 8,
            }));
            n.spawn_background().await.unwrap();
        }

        // Single-node starts at 000.
        assert_eq!(n1.placement_plan().replication_policy, "000");

        // n1 dials n2 -> 2 racks -> 010.
        n1.add_seed_peers(&[format!("127.0.0.1:{}", n2.mesh_port())], false);
        assert_eq!(n1.probe_once().await, 1);
        assert_eq!(n1.placement_plan().replication_policy, "010");

        // n2 dials n3 (and already learned n1 from inbound gossip!), then n1 gossips with n2 and learns n3 transitively -> 3 racks -> 020!
        n2.add_seed_peers(&[format!("127.0.0.1:{}", n3.mesh_port())], false);
        assert!(n2.probe_once().await >= 1);
        let _ = n1.probe_once().await;
        let plan = n1.placement_plan();
        assert_eq!(plan.writable_racks, 3);
        assert_eq!(plan.replication_policy, "020");
        assert_eq!(plan.master_peers.len(), 3);

        // Forged secret is rejected.
        let rogue = test_fabric("rogue", Some("wrong-key".into()), 1024);
        assert!(!n1.ingest_card(rogue.self_card(), Some(1.0)));

        n1.shutdown();
        n2.shutdown();
        n3.shutdown();
    }

    #[test]
    fn storage_pressure_tiers_85_to_99_and_reserves() {
        let pol = StoragePolicy::default();
        let total: u64 = 4 * 1024 * 1024 * 1024 * 1024; // 4 TiB
        let mut tracker = StorageGrowthTracker::default();
        let mut now = 1_700_000_000.0;

        for (pct_used, want_tier, want_write, want_alloc, want_throttle) in [
            (84u64, StoragePressureTier::Normal, true, true, false),
            (86, StoragePressureTier::Monitor, true, true, false),
            (92, StoragePressureTier::Elevate, true, true, false),
            (96, StoragePressureTier::Warning, true, false, false),
            (98, StoragePressureTier::Critical, true, false, true),
            (99, StoragePressureTier::Emergency, false, false, true),
        ] {
            let free = total * (100 - pct_used) / 100;
            now += 24.0 * 3600.0;
            let got = pol.evaluate(free, total, StoragePressureTier::Normal, Some(&mut tracker), now);
            assert_eq!(got.tier, want_tier, "pct_used={pct_used}");
            assert_eq!(got.existing_writes_allowed(), want_write, "pct_used={pct_used}");
            assert_eq!(got.new_allocs_allowed(), want_alloc, "pct_used={pct_used}");
            assert_eq!(got.throttle_nonessential, want_throttle, "pct_used={pct_used}");
        }
    }

    #[test]
    fn storage_pressure_growth_tte_escalation() {
        let pol = StoragePolicy::default();
        let total: u64 = 4 * 1024 * 1024 * 1024 * 1024; // 4 TiB
        let mut tracker = StorageGrowthTracker::default();
        let t0 = 1_700_000_000.0;
        // 80% used (~819.2 GiB free), losing 1 GiB/s -> TTE ~719s <= 15 min -> Emergency via TTE
        let f0 = total / 5;
        let f1 = f0 - 100 * 1024 * 1024 * 1024; // 100 GiB lost in 100s = 1 GiB/s
        let _ = pol.evaluate(f0, total, StoragePressureTier::Normal, Some(&mut tracker), t0);
        let got = pol.evaluate(f1, total, StoragePressureTier::Normal, Some(&mut tracker), t0 + 100.0);
        assert_eq!(got.tier, StoragePressureTier::Emergency);
        assert!(got.force_read_only);
    }

    #[test]
    fn storage_pressure_hysteresis_prevents_flapping() {
        let pol = StoragePolicy::default();
        let total: u64 = 4 * 1024 * 1024 * 1024 * 1024; // 4 TiB
        let now = 1_700_000_000.0;

        // 99.5% -> Emergency
        let a = pol.evaluate(total * 5 / 1000, total, StoragePressureTier::Normal, None, now);
        assert_eq!(a.tier, StoragePressureTier::Emergency);
        // 98.5% -> stays Emergency due to 2% hysteresis (exit <97%)
        let b = pol.evaluate(total * 15 / 1000, total, a.tier, None, now + 60.0);
        assert_eq!(b.tier, StoragePressureTier::Emergency);
        // 94.5% -> exits Emergency (<97%) and Critical (<95%), lands in Warning (exit <93%)
        let c = pol.evaluate(total * 55 / 1000, total, b.tier, None, now + 120.0);
        assert_eq!(c.tier, StoragePressureTier::Warning);
        // 92% -> exits Warning cleanly
        let d = pol.evaluate(total * 80 / 1000, total, c.tier, None, now + 180.0);
        assert_eq!(d.tier, StoragePressureTier::Elevate);
    }

    #[test]
    fn the_card_names_the_device_record_and_peers_list_it() {
        let isis = test_fabric("isis", Some("shared-pq-key".into()), 1024);
        let dbc = test_fabric("dbc", Some("shared-pq-key".into()), 1024);

        // Unlinked, the card names no record.
        let unlinked = serde_json::to_value(isis.self_card()).unwrap();
        assert!(unlinked.get("device_id").is_none(), "{unlinked}");

        isis.set_device_id("dev_isis");
        let card = isis.self_card();
        assert_eq!(card.device_id, "dev_isis");
        assert_eq!(isis.status_json()["self"]["device_id"], "dev_isis");

        // Over the wire to a peer, which lists it on its own row.
        let wire: NodeCard = serde_json::from_str(&serde_json::to_string(&card).unwrap()).unwrap();
        assert!(dbc.ingest_card(wire, Some(1.0)));
        let peers = dbc.status_json()["peers"].clone();
        assert_eq!(peers[0]["hostname"], card.hostname.as_str());
        assert_eq!(peers[0]["device_id"], "dev_isis");

        // A card from a peer that predates the field still reads, naming none.
        let mut old = serde_json::to_value(dbc.self_card()).unwrap();
        old.as_object_mut().unwrap().remove("device_id");
        let old: NodeCard = serde_json::from_value(old).unwrap();
        assert!(isis.ingest_card(old, Some(1.0)));
        assert_eq!(isis.status_json()["peers"][0]["device_id"], "");

        // Unlinking clears it.
        isis.set_device_id("");
        let unlinked = serde_json::to_value(isis.self_card()).unwrap();
        assert!(unlinked.get("device_id").is_none(), "{unlinked}");
    }

    #[tokio::test]
    async fn non_s3_mesh_peers_do_not_inflate_s3_replication_policy() {
        let lab = test_fabric("isis", Some("shared-pq-key".into()), 1024);
        let peer1 = test_fabric("dgx", Some("shared-pq-key".into()), 1024);
        let peer2 = test_fabric("evo", Some("shared-pq-key".into()), 1024);
        // Only `lab` advertises S3; peer1/peer2 are non-S3 mesh members.
        lab.set_local_s3(Some(S3NodeAdvertise {
            gateway_addr: "127.0.0.1:18333".into(),
            master_addr: Some("127.0.0.1:19333".into()),
            filer_addr: Some("127.0.0.1:18888".into()),
            volume_addr: Some("127.0.0.1:19334".into()),
            writable: true,
            free_bytes: 500 * 1024 * 1024 * 1024,
            total_bytes: 1000 * 1024 * 1024 * 1024,
            recommended_volumes: 32,
        }));
        assert!(lab.ingest_card(peer1.self_card(), Some(1.0)));
        assert!(lab.ingest_card(peer2.self_card(), Some(2.0)));
        let plan = lab.placement_plan();
        assert_eq!(plan.healthy_nodes, 3);
        assert_eq!(plan.writable_racks, 1);
        assert_eq!(plan.replication_policy, "000");
        assert_eq!(plan.replication_copies, 1);
    }

    #[test]
    fn default_mesh_config_stays_dark_on_loopback_for_zt_fabric() {
        let cfg = MeshConfig::from_env_and_disk();
        // Unless explicitly overridden via env/disk, never open 0.0.0.0, UDP broadcast, or LAN mDNS seeds.
        if std::env::var("HANZOD_MESH_BIND").is_err() {
            assert!(cfg.bind_addr.ip().is_loopback(), "expected loopback bind, got {}", cfg.bind_addr);
        }
        if std::env::var("HANZOD_MESH_UDP_BROADCAST").is_err() {
            assert!(!cfg.udp_broadcast, "UDP broadcast must be off by default");
        }
        if std::env::var("HANZOD_ADVERTISE_IP").is_err() && cfg.bind_addr.ip().is_loopback() {
            assert!(cfg.advertise_ip.is_loopback(), "expected loopback advertise_ip, got {}", cfg.advertise_ip);
        }
        if std::env::var("HANZOD_MESH_LAN_DISCOVERY").is_err() && std::env::var("HANZOD_MESH_PEERS").is_err() {
            assert!(
                !cfg.seed_peers.iter().any(|p| p.contains(".local:")),
                "unexpected LAN mDNS seed peers: {:?}",
                cfg.seed_peers
            );
        }
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Authoritative unified Hanzo HA coordinator (`hanzoai/ha@v1.0.0` wire format).
//!
//! Pure coordination (zero TCP proxy sockets, zero embedded proxy runtime threads):
//! maintains Quasar-backed writer leases and service descriptors in `StorageBackend`
//! for all Hanzo dataservices (SQL, KV, Datastore, S3, Base, plus extensible
//! `HANZO_HA_DATASERVICES`) so canonical `hanzoai/ingress` (`quasarha.Provider`)
//! owns all L4/L7 listeners, epoch fencing, and active stale-connection draining.

use crate::ha::backend::{BackendError, StorageBackend};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Notify;

pub const CANONICAL_PG_WRITER_KEY: &str = "/hanzo/ha/pg/writer";
pub const CANONICAL_KV_MASTER_KEY: &str = "/hanzo/ha/kv/master";
pub const CANONICAL_DATASTORE_WRITER_KEY: &str = "/hanzo/ha/datastore/writer";
pub const CANONICAL_S3_FILER_KEY: &str = "/hanzo/ha/s3/filer";
pub const CANONICAL_BASE_WRITER_KEY: &str = "/hanzo/ha/base/writer";
pub const CANONICAL_SERVICES_PREFIX: &str = "/hanzo/ha/services/";
pub const CANONICAL_HA_PREFIX: &str = "/hanzo/ha/";

pub const DEFAULT_LEASE_TTL_SECS: u64 = 15;
pub const DEFAULT_RENEW_INTERVAL_SECS: u64 = 4;
pub const DEFAULT_PEERS: &str = "evo=10.0.0.57,dgx=10.0.0.19,van=10.0.0.235:5433";
pub const DEFAULT_SENTINELS: &str = "10.0.0.57:26379,10.0.0.19:26379,10.0.0.235:26379";

const PROBE_TIMEOUT: Duration = Duration::from_millis(1200);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodePeer {
    pub name: String,
    pub ip: String,
    pub pg_port: u16,
}

impl NodePeer {
    pub fn pg_addr(&self) -> String {
        format!("{}:{}", self.ip, self.pg_port)
    }

    pub fn addr(&self) -> String {
        self.pg_addr()
    }
}

pub fn parse_peers(spec: &str) -> Vec<NodePeer> {
    parse_peers_with_default_port(spec, 5432)
}

pub fn parse_peers_with_default_port(spec: &str, default_port: u16) -> Vec<NodePeer> {
    let mut out = Vec::new();
    for raw in spec.split(',') {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let (name, target) = match raw.split_once('=') {
            Some((n, t)) => (n.trim().to_string(), t.trim()),
            None => (raw.to_string(), raw),
        };
        let (ip, pg_port) = if let Some((h, p)) = target.rsplit_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                (h.trim().to_string(), port)
            } else {
                (target.to_string(), default_port)
            }
        } else {
            (target.to_string(), default_port)
        };
        if !name.is_empty() && !ip.is_empty() {
            out.push(NodePeer { name, ip, pg_port });
        }
    }
    out
}

fn peers_with_port(base_peers: &[NodePeer], port: u16) -> Vec<NodePeer> {
    base_peers
        .iter()
        .map(|p| NodePeer {
            name: p.name.clone(),
            ip: p.ip.clone(),
            pg_port: port,
        })
        .collect()
}

pub fn system_time_to_rfc3339(t: SystemTime) -> String {
    let dur = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let nanos = dur.subsec_nanos();
    let days = secs.div_euclid(86_400);
    let sec_of_day = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = sec_of_day / 3600;
    let minute = (sec_of_day % 3600) / 60;
    let second = sec_of_day % 60;
    if nanos == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        let frac = format!("{nanos:09}");
        let trimmed = frac.trim_end_matches('0');
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{trimmed}Z")
    }
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn prefix_range_end(prefix: &str) -> String {
    let mut bytes = prefix.as_bytes().to_vec();
    for i in (0..bytes.len()).rev() {
        if bytes[i] < 0xff {
            bytes[i] += 1;
            bytes.truncate(i + 1);
            return String::from_utf8(bytes).unwrap_or_else(|_| format!("{prefix}\u{10ffff}"));
        }
    }
    format!("{prefix}\u{10ffff}")
}

/// Wire-compatible `github.com/hanzoai/ha@v1.0.0/lease.WriterLease` JSON record.
/// Emits both `addr` (`host:port`, required by `hanzoai/ingress` `quasarha.Provider`)
/// and `ip` (host-only, for backward compatibility during staged cutover).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HaWriterLease {
    #[serde(default)]
    pub key: String,
    pub node: String,
    #[serde(default)]
    pub addr: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub highest_epoch: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub ttl_seconds: u64,
    pub expires_at: String,
    pub updated_at: String,
}

impl HaWriterLease {
    pub fn effective_addr(&self, default_port: u16) -> String {
        if !self.addr.trim().is_empty() {
            return self.addr.trim().to_string();
        }
        if !self.ip.trim().is_empty() {
            return format!("{}:{}", self.ip.trim(), default_port);
        }
        String::new()
    }

    pub fn monotonic_floor(&self) -> u64 {
        self.highest_epoch.max(self.epoch).max(1)
    }

    pub fn is_expired(&self, now: SystemTime) -> bool {
        match parse_rfc3339_utc(&self.expires_at) {
            Some(exp) => now >= exp,
            None => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataServiceProbe {
    PgSsl,
    KvSentinelOrRole,
    DatastorePing,
    S3MasterQuorum,
    HttpHealth { path: String },
    Tcp,
}

impl DataServiceProbe {
    pub fn kind_name(&self) -> String {
        match self {
            Self::PgSsl => "pg_ssl".to_string(),
            Self::KvSentinelOrRole => "kv_sentinel_or_role".to_string(),
            Self::DatastorePing => "datastore_ping".to_string(),
            Self::S3MasterQuorum => "s3_master_quorum".to_string(),
            Self::HttpHealth { path } => format!("http:{path}"),
            Self::Tcp => "tcp".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataServiceSpec {
    pub name: String,
    pub domain: String,
    pub lease_key: String,
    pub mode: String,
    pub default_port: u16,
    pub ingress_port: u16,
    pub probe: DataServiceProbe,
    pub auto_elect: bool,
    pub pinned_writer: Option<String>,
    pub peers: Vec<NodePeer>,
}

impl DataServiceSpec {
    pub fn service_key(&self) -> String {
        format!("{CANONICAL_SERVICES_PREFIX}{}", self.name)
    }

    pub fn summary_json(&self) -> serde_json::Value {
        serde_json::json!({
            "name": self.name,
            "domain": self.domain,
            "lease_key": self.lease_key,
            "service_key": self.service_key(),
            "mode": self.mode,
            "default_port": self.default_port,
            "ingress_port": self.ingress_port,
            "probe": self.probe.kind_name(),
            "auto_elect": self.auto_elect,
            "pinned_writer": self.pinned_writer,
            "peers": self.peers.iter().map(|p| serde_json::json!({
                "node": p.name,
                "addr": p.addr(),
            })).collect::<Vec<_>>(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaServiceMember {
    pub node: String,
    pub addr: String,
    pub healthy: bool,
    #[serde(default)]
    pub reachable: bool,
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub replication_healthy: bool,
    #[serde(default)]
    pub writer_eligible: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub fencing_epoch: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub eligibility_reason: String,
    #[serde(default)]
    pub is_master: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaServiceDescriptor {
    pub name: String,
    pub domain: String,
    pub lease_key: String,
    pub mode: String,
    pub default_port: u16,
    pub ingress_port: u16,
    pub auto_elect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_writer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_writer: Option<HaWriterLease>,
    pub healthy_members: usize,
    pub members: Vec<HaServiceMember>,
    pub updated_at: String,
}

impl HaServiceDescriptor {
    fn same_state(&self, other: &Self) -> bool {
        self.name == other.name
            && self.domain == other.domain
            && self.lease_key == other.lease_key
            && self.mode == other.mode
            && self.default_port == other.default_port
            && self.ingress_port == other.ingress_port
            && self.auto_elect == other.auto_elect
            && self.pinned_writer == other.pinned_writer
            && self.healthy_members == other.healthy_members
            && self.members == other.members
            && self.active_writer.as_ref().map(|w| (&w.node, &w.addr, w.epoch))
                == other.active_writer.as_ref().map(|w| (&w.node, &w.addr, w.epoch))
    }
}

#[derive(Debug, Clone)]
pub struct LeaseCoordinatorConfig {
    pub node_id: String,
    pub peers: Vec<NodePeer>,
    pub sentinels: Vec<String>,
    pub sentinel_name: String,
    pub lease_ttl: Duration,
    pub renew_interval: Duration,
    pub dataservices: Vec<DataServiceSpec>,
}

fn parse_bool_str(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn non_empty(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn parse_probe_spec(raw: &str) -> DataServiceProbe {
    let t = raw.trim();
    if t.starts_with('/') {
        return DataServiceProbe::HttpHealth { path: t.to_string() };
    }
    match t.to_ascii_lowercase().as_str() {
        "pg" | "pg_ssl" | "postgres" => DataServiceProbe::PgSsl,
        "kv" | "redis" | "resp" => DataServiceProbe::KvSentinelOrRole,
        "datastore" | "datastore_ping" | "ping" => DataServiceProbe::DatastorePing,
        "s3" | "s3_master" | "s3_master_quorum" => DataServiceProbe::S3MasterQuorum,
        "http" => DataServiceProbe::HttpHealth {
            path: "/health".to_string(),
        },
        _ => DataServiceProbe::Tcp,
    }
}

pub fn default_dataservices_with<F>(base_peers: &[NodePeer], env_fn: &F) -> Vec<DataServiceSpec>
where
    F: Fn(&str) -> Option<String>,
{
    let kv_peers = non_empty(env_fn("HANZO_HA_PEERS_KV"))
        .map(|s| parse_peers_with_default_port(&s, 6380))
        .unwrap_or_else(|| peers_with_port(base_peers, 6380));

    let datastore_peers = non_empty(env_fn("HANZO_HA_PEERS_DATASTORE"))
        .map(|s| parse_peers_with_default_port(&s, 8123))
        .unwrap_or_else(|| peers_with_port(base_peers, 8123));

    let s3_peers = non_empty(env_fn("HANZO_HA_PEERS_S3"))
        .map(|s| parse_peers_with_default_port(&s, 9000))
        .unwrap_or_else(|| peers_with_port(base_peers, 9000));

    let base_svc_peers = non_empty(env_fn("HANZO_HA_PEERS_BASE"))
        .map(|s| parse_peers_with_default_port(&s, 8090))
        .unwrap_or_else(|| peers_with_port(base_peers, 8090));

    // Keep Datastore and Base fail-closed until native replication and writer fencing are active.
    let datastore_auto_elect = non_empty(env_fn("HANZO_HA_DATASTORE_AUTO_ELECT"))
        .map(|v| parse_bool_str(&v))
        .unwrap_or(false);
    let base_auto_elect = non_empty(env_fn("HANZO_HA_BASE_AUTO_ELECT"))
        .map(|v| parse_bool_str(&v))
        .unwrap_or(false);
    let s3_auto_elect = non_empty(env_fn("HANZO_HA_S3_AUTO_ELECT"))
        .map(|v| parse_bool_str(&v))
        .unwrap_or(true);

    let mut services = vec![
        DataServiceSpec {
            name: "sql".to_string(),
            domain: "data.sql".to_string(),
            lease_key: CANONICAL_PG_WRITER_KEY.to_string(),
            mode: "pinned_writer".to_string(),
            default_port: 5432,
            ingress_port: 5435,
            probe: DataServiceProbe::PgSsl,
            // Preserve fail-closed SQL writer ownership unless explicitly seeded.
            auto_elect: false,
            pinned_writer: non_empty(env_fn("HANZO_HA_SQL_WRITER")),
            peers: base_peers.to_vec(),
        },
        DataServiceSpec {
            name: "kv".to_string(),
            domain: "data.kv".to_string(),
            lease_key: CANONICAL_KV_MASTER_KEY.to_string(),
            mode: "pinned_writer".to_string(),
            default_port: 6380,
            ingress_port: 6381,
            probe: DataServiceProbe::KvSentinelOrRole,
            auto_elect: true,
            pinned_writer: non_empty(env_fn("HANZO_HA_KV_WRITER")),
            peers: kv_peers,
        },
        DataServiceSpec {
            name: "datastore".to_string(),
            domain: "data.datastore".to_string(),
            lease_key: CANONICAL_DATASTORE_WRITER_KEY.to_string(),
            mode: "pinned_writer".to_string(),
            default_port: 8123,
            ingress_port: 8125,
            probe: DataServiceProbe::DatastorePing,
            auto_elect: datastore_auto_elect,
            pinned_writer: non_empty(env_fn("HANZO_HA_DATASTORE_WRITER")),
            peers: datastore_peers,
        },
        DataServiceSpec {
            name: "s3".to_string(),
            domain: "data.s3".to_string(),
            lease_key: CANONICAL_S3_FILER_KEY.to_string(),
            mode: "pinned_writer".to_string(),
            default_port: 9000,
            ingress_port: 9005,
            probe: DataServiceProbe::S3MasterQuorum,
            auto_elect: s3_auto_elect,
            pinned_writer: non_empty(env_fn("HANZO_HA_S3_WRITER")),
            peers: s3_peers,
        },
        DataServiceSpec {
            name: "base".to_string(),
            domain: "data.base".to_string(),
            lease_key: CANONICAL_BASE_WRITER_KEY.to_string(),
            mode: "pinned_writer".to_string(),
            default_port: 8090,
            // :8095/:8096 are occupied by hanzo-status on DGX/EVO; :8097 is free fleet-wide.
            ingress_port: 8097,
            probe: DataServiceProbe::HttpHealth {
                path: "/api/health".to_string(),
            },
            auto_elect: base_auto_elect,
            pinned_writer: non_empty(env_fn("HANZO_HA_BASE_WRITER")),
            peers: base_svc_peers,
        },
    ];

    if let Some(custom_raw) = non_empty(env_fn("HANZO_HA_DATASERVICES")) {
        let mut seen: HashSet<String> = services.iter().map(|s| s.name.clone()).collect();
        for entry in custom_raw.split(',') {
            let parts: Vec<&str> = entry.split(':').map(str::trim).collect();
            if parts.len() < 2 {
                continue;
            }
            let name = parts[0].to_ascii_lowercase();
            if name.is_empty() || seen.contains(&name) {
                continue;
            }
            let Ok(port) = parts[1].parse::<u16>() else {
                continue;
            };
            let probe = parts
                .get(2)
                .map(|p| parse_probe_spec(p))
                .unwrap_or(DataServiceProbe::Tcp);
            let ingress_port = parts
                .get(3)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or_else(|| port.saturating_add(5));
            let upper = name.to_ascii_uppercase().replace('-', "_");
            let svc_peers = non_empty(env_fn(&format!("HANZO_HA_PEERS_{upper}")))
                .map(|s| parse_peers_with_default_port(&s, port))
                .unwrap_or_else(|| peers_with_port(base_peers, port));
            let pinned = non_empty(env_fn(&format!("HANZO_HA_{upper}_WRITER")));
            let auto_elect = matches!(
                probe,
                DataServiceProbe::KvSentinelOrRole | DataServiceProbe::S3MasterQuorum
            );
            seen.insert(name.clone());
            services.push(DataServiceSpec {
                domain: format!("data.{name}"),
                lease_key: format!("/hanzo/ha/{name}/writer"),
                mode: "pinned_writer".to_string(),
                default_port: port,
                ingress_port,
                probe,
                auto_elect,
                pinned_writer: pinned,
                peers: svc_peers,
                name,
            });
        }
    }

    services
}

impl LeaseCoordinatorConfig {
    pub fn from_env(node_id: &str) -> Self {
        Self::from_env_with(node_id, |k| std::env::var(k).ok())
    }

    pub fn from_env_with<F>(node_id: &str, env_fn: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let peers_raw = non_empty(env_fn("HANZO_HA_PEERS_PG"))
            .or_else(|| non_empty(env_fn("HANZO_HA_PROXY_PEERS")))
            .unwrap_or_else(|| DEFAULT_PEERS.to_string());
        let sentinels_raw = non_empty(env_fn("HANZO_KV_SENTINELS"))
            .or_else(|| non_empty(env_fn("HANZO_HA_PROXY_SENTINELS")))
            .unwrap_or_else(|| DEFAULT_SENTINELS.to_string());
        let sentinels = sentinels_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let sentinel_name = non_empty(env_fn("HANZO_KV_SENTINEL_NAME"))
            .or_else(|| non_empty(env_fn("HANZO_HA_PROXY_SENTINEL_NAME")))
            .unwrap_or_else(|| "hanzo-kv".to_string());
        let peers = parse_peers(&peers_raw);
        let dataservices = default_dataservices_with(&peers, &env_fn);
        Self {
            node_id: node_id.to_string(),
            peers,
            sentinels,
            sentinel_name,
            lease_ttl: Duration::from_secs(DEFAULT_LEASE_TTL_SECS),
            renew_interval: Duration::from_secs(DEFAULT_RENEW_INTERVAL_SECS),
            dataservices,
        }
    }

    pub fn dataservices_summary(&self) -> Vec<serde_json::Value> {
        self.dataservices.iter().map(DataServiceSpec::summary_json).collect()
    }
}

pub struct LeaseCoordinatorHandle {
    shutdown: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl LeaseCoordinatorHandle {
    pub fn start(
        cfg: LeaseCoordinatorConfig,
        backend: Arc<dyn StorageBackend>,
        ha_handle: &tokio::runtime::Handle,
    ) -> Self {
        let shutdown = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let s = Arc::clone(&shutdown);
        let n = Arc::clone(&notify);
        ha_handle.spawn(async move {
            run_loop(cfg, backend, s, n).await;
        });
        Self { shutdown, notify }
    }

    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
}

async fn run_loop(
    cfg: LeaseCoordinatorConfig,
    backend: Arc<dyn StorageBackend>,
    shutdown: Arc<AtomicBool>,
    notify: Arc<Notify>,
) {
    // Immediate initial tick so leases and service descriptors are fresh right after boot.
    reconcile_once(&cfg, &backend).await;
    while !shutdown.load(Ordering::Acquire) {
        tokio::select! {
            _ = tokio::time::sleep(cfg.renew_interval) => {}
            _ = notify.notified() => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
            }
        }
        if shutdown.load(Ordering::Acquire) {
            break;
        }
        reconcile_once(&cfg, &backend).await;
    }
}

pub async fn reconcile_once(cfg: &LeaseCoordinatorConfig, backend: &Arc<dyn StorageBackend>) {
    let now = SystemTime::now();
    if cfg.dataservices.is_empty() {
        let _ = reconcile_pg_writer(cfg, backend, now).await;
        let _ = reconcile_kv_master(cfg, backend, now).await;
        return;
    }
    for svc in &cfg.dataservices {
        if svc.name == "sql" {
            let _ = reconcile_sql_service(cfg, svc, backend, now).await;
        } else {
            let _ = reconcile_dataservice(cfg, svc, backend, now).await;
        }
    }
}

#[derive(Debug, Clone)]
struct PeerProbeOutcome {
    peer: NodePeer,
    healthy: bool,
    reachable: bool,
    ready: bool,
    replication_healthy: bool,
    writer_eligible: bool,
    eligibility_reason: String,
    is_master: bool,
}

async fn probe_peers(cfg: &LeaseCoordinatorConfig, svc: &DataServiceSpec) -> Vec<PeerProbeOutcome> {
    if matches!(svc.probe, DataServiceProbe::KvSentinelOrRole) {
        if let Some((master_ip, master_port)) = discover_kv_master(cfg).await {
            let sentinel_addr = format!("{master_ip}:{master_port}");
            let mut found_in_peers = false;
            let mut out = Vec::with_capacity(svc.peers.len() + 1);
            for p in &svc.peers {
                if p.ip == master_ip && p.pg_port == master_port {
                    found_in_peers = true;
                    out.push(PeerProbeOutcome {
                        peer: p.clone(),
                        healthy: true,
                        reachable: true,
                        ready: true,
                        replication_healthy: true,
                        writer_eligible: true,
                        eligibility_reason: "kv_sentinel_master".to_string(),
                        is_master: true,
                    });
                } else {
                    let h = probe_tcp(&p.addr()).await;
                    out.push(PeerProbeOutcome {
                        peer: p.clone(),
                        healthy: h,
                        reachable: h,
                        ready: h,
                        replication_healthy: h,
                        writer_eligible: false,
                        eligibility_reason: if h {
                            "kv_replica_not_master".to_string()
                        } else {
                            "kv_unreachable".to_string()
                        },
                        is_master: false,
                    });
                }
            }
            if !found_in_peers {
                let name = cfg
                    .peers
                    .iter()
                    .find(|p| p.ip == master_ip)
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| master_ip.clone());
                let (h, p_port) = sentinel_addr
                    .rsplit_once(':')
                    .and_then(|(ip, port)| port.parse::<u16>().ok().map(|pt| (ip.to_string(), pt)))
                    .unwrap_or((master_ip, svc.default_port));
                out.push(PeerProbeOutcome {
                    peer: NodePeer {
                        name,
                        ip: h,
                        pg_port: p_port,
                    },
                    healthy: true,
                    reachable: true,
                    ready: true,
                    replication_healthy: true,
                    writer_eligible: true,
                    eligibility_reason: "kv_sentinel_master".to_string(),
                    is_master: true,
                });
            }
            return out;
        }
    }

    let peer_count = svc.peers.len();
    let mut handles = Vec::with_capacity(peer_count);
    for peer in svc.peers.iter().cloned() {
        let probe = svc.probe.clone();
        handles.push(tokio::spawn(async move {
            let addr = peer.addr();
            match &probe {
                DataServiceProbe::PgSsl => {
                    let ok = probe_pg_ssl(&addr).await;
                    PeerProbeOutcome {
                        peer,
                        healthy: ok,
                        reachable: ok,
                        ready: ok,
                        replication_healthy: false,
                        writer_eligible: false,
                        eligibility_reason: if ok {
                            "sql_fail_closed_requires_seeded_replication_lease".to_string()
                        } else {
                            "sql_unreachable".to_string()
                        },
                        is_master: false,
                    }
                }
                DataServiceProbe::KvSentinelOrRole => match probe_kv_role(&addr).await {
                    KvRoleStatus::Master => PeerProbeOutcome {
                        peer,
                        healthy: true,
                        reachable: true,
                        ready: true,
                        replication_healthy: true,
                        writer_eligible: true,
                        eligibility_reason: "kv_role_master".to_string(),
                        is_master: true,
                    },
                    KvRoleStatus::Replica => PeerProbeOutcome {
                        peer,
                        healthy: true,
                        reachable: true,
                        ready: true,
                        replication_healthy: true,
                        writer_eligible: false,
                        eligibility_reason: "kv_replica_not_master".to_string(),
                        is_master: false,
                    },
                    KvRoleStatus::Down => PeerProbeOutcome {
                        peer,
                        healthy: false,
                        reachable: false,
                        ready: false,
                        replication_healthy: false,
                        writer_eligible: false,
                        eligibility_reason: "kv_unreachable".to_string(),
                        is_master: false,
                    },
                },
                DataServiceProbe::DatastorePing => {
                    let (reachable, ready) = probe_datastore_ping_status(&addr).await;
                    PeerProbeOutcome {
                        peer,
                        healthy: ready,
                        reachable,
                        ready,
                        replication_healthy: false,
                        // HTTP /ping verifies reachability only, never writer or replication safety.
                        writer_eligible: false,
                        eligibility_reason: if ready {
                            "datastore_ping_reachability_only_no_replication_fence".to_string()
                        } else if reachable {
                            "datastore_http_unhealthy".to_string()
                        } else {
                            "datastore_unreachable".to_string()
                        },
                        is_master: false,
                    }
                }
                DataServiceProbe::S3MasterQuorum => {
                    let s3 = probe_s3_master(&addr, peer_count).await;
                    PeerProbeOutcome {
                        peer,
                        healthy: s3.ready,
                        reachable: s3.reachable,
                        ready: s3.ready,
                        replication_healthy: s3.replication_healthy,
                        writer_eligible: s3.writer_eligible,
                        eligibility_reason: s3.reason,
                        is_master: s3.is_master,
                    }
                }
                DataServiceProbe::HttpHealth { path } => {
                    let (reachable, ready) = probe_http_status(&addr, path).await;
                    PeerProbeOutcome {
                        peer,
                        healthy: ready,
                        reachable,
                        ready,
                        replication_healthy: false,
                        writer_eligible: false,
                        eligibility_reason: if ready {
                            "http_health_reachability_only".to_string()
                        } else if reachable {
                            "http_health_unhealthy".to_string()
                        } else {
                            "http_unreachable".to_string()
                        },
                        is_master: false,
                    }
                }
                DataServiceProbe::Tcp => {
                    let ok = probe_tcp(&addr).await;
                    PeerProbeOutcome {
                        peer,
                        healthy: ok,
                        reachable: ok,
                        ready: ok,
                        replication_healthy: false,
                        writer_eligible: false,
                        eligibility_reason: if ok {
                            "tcp_reachability_only".to_string()
                        } else {
                            "tcp_unreachable".to_string()
                        },
                        is_master: false,
                    }
                }
            }
        }));
    }

    let mut outcomes = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(res) = h.await {
            outcomes.push(res);
        }
    }
    outcomes
}

fn select_candidate<'a>(
    cfg: &LeaseCoordinatorConfig,
    svc: &DataServiceSpec,
    outcomes: &'a [PeerProbeOutcome],
) -> Option<&'a PeerProbeOutcome> {
    if let Some(ref pin) = svc.pinned_writer {
        return outcomes
            .iter()
            .find(|o| o.reachable && o.ready && (o.peer.name == *pin || o.peer.ip == *pin || o.peer.addr() == *pin));
    }
    if let Some(self_peer) = outcomes
        .iter()
        .find(|o| o.writer_eligible && o.peer.name == cfg.node_id)
    {
        return Some(self_peer);
    }
    outcomes.iter().find(|o| o.writer_eligible)
}

pub async fn reconcile_dataservice(
    cfg: &LeaseCoordinatorConfig,
    svc: &DataServiceSpec,
    backend: &Arc<dyn StorageBackend>,
    now: SystemTime,
) -> Result<(), BackendError> {
    let outcomes = probe_peers(cfg, svc).await;
    let (_rev, cur_opt) = backend.get(&svc.lease_key, 0, false).await?;

    let mut latest_lease: Option<HaWriterLease> = cur_opt
        .as_ref()
        .and_then(|kv| serde_json::from_slice::<HaWriterLease>(&kv.value).ok());

    let candidate = select_candidate(cfg, svc, &outcomes);

    match cur_opt {
        None => {
            if svc.auto_elect {
                if let Some(cand) = candidate {
                    let lease = HaWriterLease {
                        key: svc.lease_key.clone(),
                        node: cand.peer.name.clone(),
                        addr: cand.peer.addr(),
                        ip: cand.peer.ip.clone(),
                        epoch: 1,
                        highest_epoch: 1,
                        ttl_seconds: cfg.lease_ttl.as_secs(),
                        updated_at: system_time_to_rfc3339(now),
                        expires_at: system_time_to_rfc3339(now + cfg.lease_ttl),
                    };
                    let payload = serde_json::to_vec(&lease).map_err(|e| {
                        BackendError::Internal(format!("marshal {} lease: {e}", svc.name))
                    })?;
                    match backend.create(&svc.lease_key, payload, 0).await {
                        Ok(_) => latest_lease = Some(lease),
                        Err(BackendError::KeyExists) => {
                            if let Ok((_, Some(existing))) = backend.get(&svc.lease_key, 0, false).await {
                                latest_lease = serde_json::from_slice::<HaWriterLease>(&existing.value).ok();
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Some(kv) => {
            if let Ok(cur) = serde_json::from_slice::<HaWriterLease>(&kv.value) {
                let expired = cur.is_expired(now);
                let needs_schema_upgrade = cur.addr.trim().is_empty() || cur.key.trim().is_empty();
                let is_owner = cur.node == cfg.node_id;

                let cur_outcome = outcomes.iter().find(|o| {
                    o.peer.name == cur.node
                        || o.peer.addr() == cur.effective_addr(svc.default_port)
                        || (!cur.ip.is_empty() && o.peer.ip == cur.ip)
                });
                let cur_healthy = cur_outcome
                    .map(|o| {
                        if matches!(svc.probe, DataServiceProbe::KvSentinelOrRole) {
                            o.healthy && (o.is_master || cfg.sentinels.is_empty() && !outcomes.iter().any(|x| x.is_master))
                        } else if matches!(svc.probe, DataServiceProbe::S3MasterQuorum) {
                            o.healthy && (o.is_master || !outcomes.iter().any(|x| x.is_master))
                        } else {
                            o.healthy
                        }
                    })
                    .unwrap_or(false);

                // Never preempt an unexpired lease held by another healthy node.
                // Take over only when expired, current holder is unhealthy (and cannot serve),
                // or Sentinel/ROLE reports a new authoritative master for KV/S3.
                let new_authoritative_master = matches!(
                    svc.probe,
                    DataServiceProbe::KvSentinelOrRole | DataServiceProbe::S3MasterQuorum
                ) && candidate
                    .map(|c| c.is_master && c.peer.addr() != cur.effective_addr(svc.default_port))
                    .unwrap_or(false);
                let holder_healthy_unexpired = !expired && cur_healthy && !new_authoritative_master;
                let floor = cur.monotonic_floor();

                if holder_healthy_unexpired {
                    if is_owner || needs_schema_upgrade {
                        let desired_addr = cur_outcome
                            .map(|o| o.peer.addr())
                            .unwrap_or_else(|| cur.effective_addr(svc.default_port));
                        if !desired_addr.is_empty() {
                            let updated = HaWriterLease {
                                key: svc.lease_key.clone(),
                                node: cur.node.clone(),
                                addr: desired_addr,
                                ip: cur.ip.clone(),
                                epoch: cur.epoch.max(floor),
                                highest_epoch: floor,
                                ttl_seconds: cfg.lease_ttl.as_secs(),
                                updated_at: system_time_to_rfc3339(now),
                                expires_at: system_time_to_rfc3339(now + cfg.lease_ttl),
                            };
                            let payload = serde_json::to_vec(&updated).map_err(|e| {
                                BackendError::Internal(format!("marshal {} lease: {e}", svc.name))
                            })?;
                            if let Ok((_, _, true)) =
                                backend.update(&svc.lease_key, payload, kv.mod_revision, 0).await
                            {
                                latest_lease = Some(updated);
                            }
                        }
                    }
                } else if svc.auto_elect {
                    if let Some(cand) = candidate {
                        let master_changed = cand.peer.name != cur.node
                            || cand.peer.addr() != cur.effective_addr(svc.default_port);
                        let next_epoch = if expired || master_changed {
                            floor.saturating_add(1)
                        } else {
                            floor
                        };
                        let updated = HaWriterLease {
                            key: svc.lease_key.clone(),
                            node: cand.peer.name.clone(),
                            addr: cand.peer.addr(),
                            ip: cand.peer.ip.clone(),
                            epoch: next_epoch,
                            highest_epoch: next_epoch.max(floor),
                            ttl_seconds: cfg.lease_ttl.as_secs(),
                            updated_at: system_time_to_rfc3339(now),
                            expires_at: system_time_to_rfc3339(now + cfg.lease_ttl),
                        };
                        let payload = serde_json::to_vec(&updated).map_err(|e| {
                            BackendError::Internal(format!("marshal {} lease: {e}", svc.name))
                        })?;
                        if let Ok((_, _, true)) =
                            backend.update(&svc.lease_key, payload, kv.mod_revision, 0).await
                        {
                            latest_lease = Some(updated);
                        }
                    }
                } else if expired && cur_healthy {
                    // auto_elect == false (fail-closed SQL/Datastore/Base semantics): renew only if current writer is healthy.
                    let desired_addr = cur_outcome
                        .map(|o| o.peer.addr())
                        .unwrap_or_else(|| cur.effective_addr(svc.default_port));
                    if !desired_addr.is_empty() {
                        let updated = HaWriterLease {
                            key: svc.lease_key.clone(),
                            node: cur.node.clone(),
                            addr: desired_addr,
                            ip: cur.ip.clone(),
                            epoch: cur.epoch.max(floor),
                            highest_epoch: floor,
                            ttl_seconds: cfg.lease_ttl.as_secs(),
                            updated_at: system_time_to_rfc3339(now),
                            expires_at: system_time_to_rfc3339(now + cfg.lease_ttl),
                        };
                        let payload = serde_json::to_vec(&updated).map_err(|e| {
                            BackendError::Internal(format!("marshal {} lease: {e}", svc.name))
                        })?;
                        if let Ok((_, _, true)) =
                            backend.update(&svc.lease_key, payload, kv.mod_revision, 0).await
                        {
                            latest_lease = Some(updated);
                        }
                    }
                }
            }
        }
    }

    publish_service_descriptor(svc, &outcomes, latest_lease, backend, now).await
}

async fn reconcile_sql_service(
    cfg: &LeaseCoordinatorConfig,
    svc: &DataServiceSpec,
    backend: &Arc<dyn StorageBackend>,
    now: SystemTime,
) -> Result<(), BackendError> {
    reconcile_pg_writer(cfg, backend, now).await?;
    let outcomes = probe_peers(cfg, svc).await;
    let (_rev, cur_opt) = backend.get(&svc.lease_key, 0, false).await?;
    let latest_lease = cur_opt.and_then(|kv| serde_json::from_slice::<HaWriterLease>(&kv.value).ok());
    publish_service_descriptor(svc, &outcomes, latest_lease, backend, now).await
}

async fn publish_service_descriptor(
    svc: &DataServiceSpec,
    outcomes: &[PeerProbeOutcome],
    active_writer: Option<HaWriterLease>,
    backend: &Arc<dyn StorageBackend>,
    now: SystemTime,
) -> Result<(), BackendError> {
    let fencing_epoch = active_writer
        .as_ref()
        .map(HaWriterLease::monotonic_floor)
        .unwrap_or(0);
    let members: Vec<HaServiceMember> = outcomes
        .iter()
        .map(|o| {
            let is_lease_holder = active_writer
                .as_ref()
                .map(|w| w.node == o.peer.name || w.addr == o.peer.addr())
                .unwrap_or(false);
            HaServiceMember {
                node: o.peer.name.clone(),
                addr: o.peer.addr(),
                healthy: o.healthy,
                reachable: o.reachable,
                ready: o.ready,
                replication_healthy: o.replication_healthy,
                writer_eligible: o.writer_eligible,
                fencing_epoch: if is_lease_holder { fencing_epoch } else { 0 },
                eligibility_reason: o.eligibility_reason.clone(),
                is_master: o.is_master || is_lease_holder,
            }
        })
        .collect();
    let healthy_members = members.iter().filter(|m| m.healthy).count();
    let desc = HaServiceDescriptor {
        name: svc.name.clone(),
        domain: svc.domain.clone(),
        lease_key: svc.lease_key.clone(),
        mode: svc.mode.clone(),
        default_port: svc.default_port,
        ingress_port: svc.ingress_port,
        auto_elect: svc.auto_elect,
        pinned_writer: svc.pinned_writer.clone(),
        active_writer,
        healthy_members,
        members,
        updated_at: system_time_to_rfc3339(now),
    };

    let svc_key = svc.service_key();
    let (_, existing_opt) = backend.get(&svc_key, 0, false).await?;
    match existing_opt {
        None => {
            let payload = serde_json::to_vec(&desc)
                .map_err(|e| BackendError::Internal(format!("marshal service desc: {e}")))?;
            let _ = backend.create(&svc_key, payload, 0).await;
        }
        Some(kv) => {
            let unchanged = serde_json::from_slice::<HaServiceDescriptor>(&kv.value)
                .map(|prev| prev.same_state(&desc))
                .unwrap_or(false);
            if !unchanged {
                let payload = serde_json::to_vec(&desc)
                    .map_err(|e| BackendError::Internal(format!("marshal service desc: {e}")))?;
                let _ = backend.update(&svc_key, payload, kv.mod_revision, 0).await;
            }
        }
    }
    Ok(())
}

pub async fn list_services(backend: &Arc<dyn StorageBackend>) -> Vec<HaServiceDescriptor> {
    let end = prefix_range_end(CANONICAL_SERVICES_PREFIX);
    let Ok((_, kvs)) = backend.list(CANONICAL_SERVICES_PREFIX, &end, 0, 0, false).await else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for kv in kvs {
        if let Ok(desc) = serde_json::from_slice::<HaServiceDescriptor>(&kv.value) {
            out.push(desc);
        }
    }
    out
}

pub async fn list_leases(backend: &Arc<dyn StorageBackend>) -> Vec<HaWriterLease> {
    let end = prefix_range_end(CANONICAL_HA_PREFIX);
    let Ok((_, kvs)) = backend.list(CANONICAL_HA_PREFIX, &end, 0, 0, false).await else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for kv in kvs {
        if kv.key.starts_with(CANONICAL_SERVICES_PREFIX) {
            continue;
        }
        if let Ok(mut lease) = serde_json::from_slice::<HaWriterLease>(&kv.value) {
            if lease.key.is_empty() {
                lease.key = kv.key;
            }
            out.push(lease);
        }
    }
    out
}

/// Ensures `/hanzo/ha/pg/writer` holds a valid `hanzoai/ha@v1.0.0` `WriterLease` with
/// `key` and `addr` (`ip:port`). Never preempts an unexpired lease held by another node;
/// upgrades legacy `ip`-only leases in-place via atomic `mod_revision` CAS.
pub async fn reconcile_pg_writer(
    cfg: &LeaseCoordinatorConfig,
    backend: &Arc<dyn StorageBackend>,
    now: SystemTime,
) -> Result<(), BackendError> {
    let (_rev, cur_opt) = backend.get(CANONICAL_PG_WRITER_KEY, 0, false).await?;
    let Some(kv) = cur_opt else {
        return Ok(());
    };
    let Ok(cur) = serde_json::from_slice::<HaWriterLease>(&kv.value) else {
        return Ok(());
    };

    let peer_for = |node: &str, ip: &str| -> String {
        if let Some(p) = cfg.peers.iter().find(|p| p.name == node || p.ip == ip) {
            return p.pg_addr();
        }
        cur.effective_addr(5432)
    };

    let desired_addr = peer_for(&cur.node, &cur.ip);
    if desired_addr.is_empty() {
        return Ok(());
    }

    let is_owner = cur.node == cfg.node_id;
    let needs_schema_upgrade = cur.addr.trim().is_empty() || cur.key.trim().is_empty();
    let expired = cur.is_expired(now);

    if !is_owner && !needs_schema_upgrade && !expired {
        return Ok(());
    }

    // Only renew/upgrade if the target PG endpoint responds cleanly to SSLRequest.
    if !probe_pg_ssl(&desired_addr).await {
        return Ok(());
    }

    let floor = cur.monotonic_floor();
    let updated = HaWriterLease {
        key: CANONICAL_PG_WRITER_KEY.to_string(),
        node: cur.node.clone(),
        addr: desired_addr,
        ip: cur.ip.clone(),
        epoch: cur.epoch.max(floor),
        highest_epoch: floor,
        ttl_seconds: cfg.lease_ttl.as_secs(),
        updated_at: system_time_to_rfc3339(now),
        expires_at: system_time_to_rfc3339(now + cfg.lease_ttl),
    };
    let payload = serde_json::to_vec(&updated)
        .map_err(|e| BackendError::Internal(format!("marshal pg lease: {e}")))?;
    let _ = backend
        .update(CANONICAL_PG_WRITER_KEY, payload, kv.mod_revision, 0)
        .await;
    Ok(())
}

/// Discovers the authoritative KV master via Sentinel (`get-master-addr-by-name`)
/// or direct `ROLE` probe and publishes/renews `/hanzo/ha/kv/master` in `StorageBackend`.
pub async fn reconcile_kv_master(
    cfg: &LeaseCoordinatorConfig,
    backend: &Arc<dyn StorageBackend>,
    now: SystemTime,
) -> Result<(), BackendError> {
    let kv_svc = cfg
        .dataservices
        .iter()
        .find(|s| s.name == "kv")
        .cloned()
        .unwrap_or_else(|| DataServiceSpec {
            name: "kv".to_string(),
            domain: "data.kv".to_string(),
            lease_key: CANONICAL_KV_MASTER_KEY.to_string(),
            mode: "pinned_writer".to_string(),
            default_port: 6380,
            ingress_port: 6381,
            probe: DataServiceProbe::KvSentinelOrRole,
            auto_elect: true,
            pinned_writer: None,
            peers: peers_with_port(&cfg.peers, 6380),
        });
    reconcile_dataservice(cfg, &kv_svc, backend, now).await
}

async fn probe_pg_ssl(addr: &str) -> bool {
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await
    else {
        return false;
    };
    let ssl_req: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
    if stream.write_all(&ssl_req).await.is_err() {
        return false;
    }
    let mut b = [0u8; 1];
    matches!(
        tokio::time::timeout(PROBE_TIMEOUT, stream.read_exact(&mut b)).await,
        Ok(Ok(_)) if b[0] == b'N' || b[0] == b'S'
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KvRoleStatus {
    Master,
    Replica,
    Down,
}

async fn probe_kv_role(addr: &str) -> KvRoleStatus {
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await
    else {
        return KvRoleStatus::Down;
    };
    if stream
        .write_all(b"*1\r\n$4\r\nROLE\r\n")
        .await
        .is_err()
    {
        return KvRoleStatus::Down;
    }
    let mut buf = [0u8; 256];
    let Ok(Ok(n)) = tokio::time::timeout(PROBE_TIMEOUT, stream.read(&mut buf)).await else {
        return KvRoleStatus::Down;
    };
    if n == 0 {
        return KvRoleStatus::Down;
    }
    let text = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
    if text.contains("master") {
        KvRoleStatus::Master
    } else if text.contains("slave") || text.contains("replica") {
        KvRoleStatus::Replica
    } else {
        KvRoleStatus::Down
    }
}

struct S3ProbeOutcome {
    reachable: bool,
    ready: bool,
    replication_healthy: bool,
    writer_eligible: bool,
    is_master: bool,
    reason: String,
}

async fn probe_http_get(addr: &str, path: &str) -> (bool, Option<u16>, Option<String>) {
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await
    else {
        return (false, None, None);
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).await.is_err() {
        return (true, None, None);
    }
    let mut buf = [0u8; 4096];
    let mut total = 0usize;
    loop {
        if total >= buf.len() {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf[total..])).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                total += n;
                let s = String::from_utf8_lossy(&buf[..total]);
                if let Some((hdr, body)) = s.split_once("\r\n\r\n") {
                    // Stop early if Content-Length is already satisfied or body looks complete.
                    let has_len = hdr
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        });
                    if let Some(len) = has_len {
                        if body.len() >= len {
                            break;
                        }
                    } else if total >= 512 {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    if total == 0 {
        return (true, None, None);
    }
    let resp = String::from_utf8_lossy(&buf[..total]);
    let status = resp
        .lines()
        .next()
        .filter(|l| l.starts_with("HTTP/"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok());
    let body = resp.split_once("\r\n\r\n").map(|(_, b)| b.to_string());
    (true, status, body)
}

async fn probe_datastore_ping_status(addr: &str) -> (bool, bool) {
    let (reachable, status, body) = probe_http_get(addr, "/ping").await;
    if !reachable {
        return (false, false);
    }
    let status_ok = matches!(status, Some(200));
    let body_ok = body
        .as_deref()
        .map(|b| b.trim_start().starts_with("Ok."))
        .unwrap_or(false);
    (true, status_ok && body_ok)
}

async fn probe_s3_master(addr: &str, peer_count: usize) -> S3ProbeOutcome {
    let (reachable, filer_status, _) = probe_http_get(addr, "/healthz").await;
    let master_addr = match addr.rsplit_once(':') {
        Some((host, port)) if port == "9000" => format!("{host}:9333"),
        _ => addr.to_string(),
    };
    let (m_reach, m_status, m_body) = probe_http_get(&master_addr, "/cluster/status").await;
    let any_reachable = reachable || m_reach;
    if !any_reachable {
        return S3ProbeOutcome {
            reachable: false,
            ready: false,
            replication_healthy: false,
            writer_eligible: false,
            is_master: false,
            reason: "s3_unreachable".to_string(),
        };
    }

    let filer_ok = matches!(filer_status, Some(c) if (200..400).contains(&c));
    let master_ok = matches!(m_status, Some(c) if (200..400).contains(&c));
    let ready = filer_ok || master_ok;
    let parsed = m_body
        .as_deref()
        .and_then(|b| serde_json::from_str::<serde_json::Value>(b.trim()).ok());
    let is_writer = parsed
        .as_ref()
        .and_then(|v| v.get("IsWriter"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let members_len = parsed
        .as_ref()
        .and_then(|v| v.get("Members"))
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let has_quorum = if peer_count >= 3 {
        members_len >= 2
    } else {
        members_len >= 1 || is_writer
    };
    let replication_healthy = master_ok && has_quorum;
    let writer_eligible = ready && is_writer && has_quorum;
    let reason = if writer_eligible {
        "s3_master_quorum".to_string()
    } else if !master_ok {
        "s3_master_status_unavailable".to_string()
    } else if !is_writer {
        "s3_standby_not_master".to_string()
    } else {
        "s3_insufficient_quorum".to_string()
    };

    S3ProbeOutcome {
        reachable: any_reachable,
        ready,
        replication_healthy,
        writer_eligible,
        is_master: is_writer,
        reason,
    }
}

async fn probe_http_status(addr: &str, path: &str) -> (bool, bool) {
    let (reachable, status, _) = probe_http_get(addr, path).await;
    if !reachable {
        return (false, false);
    }
    let ready = match status {
        Some(c) if (200..400).contains(&c) => true,
        Some(c) if c >= 500 => false,
        Some(_) => true,
        None => true,
    };
    (true, ready)
}

async fn probe_tcp(addr: &str) -> bool {
    matches!(
        tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

async fn discover_kv_master(cfg: &LeaseCoordinatorConfig) -> Option<(String, u16)> {
    for sentinel in &cfg.sentinels {
        if let Some(pair) = query_sentinel_master(sentinel, &cfg.sentinel_name).await {
            return Some(pair);
        }
    }
    None
}

async fn query_sentinel_master(sentinel: &str, name: &str) -> Option<(String, u16)> {
    let stream = tokio::time::timeout(Duration::from_millis(900), TcpStream::connect(sentinel))
        .await
        .ok()?
        .ok()?;
    let (r, mut w) = stream.into_split();
    let cmd = format!(
        "*3\r\n$8\r\nSENTINEL\r\n$23\r\nget-master-addr-by-name\r\n${}\r\n{}\r\n",
        name.len(),
        name
    );
    w.write_all(cmd.as_bytes()).await.ok()?;
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    tokio::time::timeout(Duration::from_millis(900), reader.read_line(&mut line))
        .await
        .ok()?
        .ok()?;
    if !line.starts_with("*2") {
        return None;
    }
    let mut vals = Vec::with_capacity(2);
    for _ in 0..2 {
        line.clear();
        reader.read_line(&mut line).await.ok()?;
        line.clear();
        reader.read_line(&mut line).await.ok()?;
        vals.push(line.trim().to_string());
    }
    let port: u16 = vals[1].parse().ok()?;
    Some((vals[0].clone(), port))
}

fn parse_rfc3339_utc(s: &str) -> Option<SystemTime> {
    let s = s.trim();
    if s.len() < 20 || !s.ends_with('Z') {
        return None;
    }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let m: u32 = s.get(5..7)?.parse().ok()?;
    let d: u32 = s.get(8..10)?.parse().ok()?;
    let hh: i64 = s.get(11..13)?.parse().ok()?;
    let mm: i64 = s.get(14..16)?.parse().ok()?;
    let ss: i64 = s.get(17..19)?.parse().ok()?;
    let days = days_from_civil(y, m, d);
    let secs = days * 86_400 + hh * 3600 + mm * 60 + ss;
    if secs < 0 {
        return None;
    }
    Some(UNIX_EPOCH + Duration::from_secs(secs as u64))
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::cluster::{QuasarBackend, QuasarConfig};
    use std::collections::HashMap;
    use tokio::net::TcpListener;

    async fn open_test_store(node_id: &str) -> (tempfile::TempDir, Arc<dyn StorageBackend>) {
        let dir = tempfile::tempdir().unwrap();
        let qcfg = QuasarConfig {
            data_dir: dir.path().to_path_buf(),
            node_id: node_id.into(),
            listen_addr: String::new(),
            advertise_addr: String::new(),
            peers: Vec::new(),
            quorum: 1,
            heartbeat_interval: Duration::from_millis(100),
            lease_timeout: Duration::from_secs(2),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: false,
        };
        let store: Arc<dyn StorageBackend> = Arc::new(QuasarBackend::open(qcfg).await.unwrap());
        store.start().await.unwrap();
        (dir, store)
    }

    #[test]
    fn writer_lease_json_matches_hanzoai_ha_v1_schema() {
        let l = HaWriterLease {
            key: CANONICAL_PG_WRITER_KEY.to_string(),
            node: "dgx".to_string(),
            addr: "10.0.0.19:5432".to_string(),
            ip: "10.0.0.19".to_string(),
            epoch: 3,
            highest_epoch: 3,
            ttl_seconds: 15,
            expires_at: "2026-12-11T22:00:00Z".to_string(),
            updated_at: "2026-12-11T21:59:45Z".to_string(),
        };
        let v: serde_json::Value = serde_json::to_value(&l).unwrap();
        assert_eq!(v["key"], "/hanzo/ha/pg/writer");
        assert_eq!(v["node"], "dgx");
        assert_eq!(v["addr"], "10.0.0.19:5432");
        assert_eq!(v["epoch"], 3);
        assert_eq!(v["highest_epoch"], 3);
        assert_eq!(v["ttl_seconds"], 15);
    }

    #[test]
    fn default_config_registers_all_five_dataservices_plus_custom() {
        let mut env = HashMap::new();
        env.insert("HANZO_HA_DATASERVICES", "search:7700:http:7705,vector:6333:tcp:6335");
        let cfg = LeaseCoordinatorConfig::from_env_with("dgx", |k| env.get(k).map(|s| s.to_string()));
        let names: Vec<&str> = cfg.dataservices.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["sql", "kv", "datastore", "s3", "base", "search", "vector"]
        );

        let ds = cfg.dataservices.iter().find(|s| s.name == "datastore").unwrap();
        assert_eq!(ds.lease_key, CANONICAL_DATASTORE_WRITER_KEY);
        assert_eq!(ds.domain, "data.datastore");
        assert_eq!(ds.default_port, 8123);
        assert_eq!(ds.ingress_port, 8125);
        assert!(!ds.auto_elect, "Datastore auto_elect must default to false until replicated/fenced");
        assert_eq!(ds.probe, DataServiceProbe::DatastorePing);

        let sql = cfg.dataservices.iter().find(|s| s.name == "sql").unwrap();
        assert!(!sql.auto_elect, "SQL must stay fail-closed unless seeded");

        let s3 = cfg.dataservices.iter().find(|s| s.name == "s3").unwrap();
        assert_eq!(s3.lease_key, CANONICAL_S3_FILER_KEY);
        assert_eq!(s3.ingress_port, 9005);
        assert_eq!(s3.probe, DataServiceProbe::S3MasterQuorum);
        assert!(s3.auto_elect);

        let base = cfg.dataservices.iter().find(|s| s.name == "base").unwrap();
        assert_eq!(base.lease_key, CANONICAL_BASE_WRITER_KEY);
        assert_eq!(base.ingress_port, 8097);
        assert!(!base.auto_elect, "Base auto_elect must default to false until replicated/fenced");

        let search = cfg.dataservices.iter().find(|s| s.name == "search").unwrap();
        assert_eq!(search.lease_key, "/hanzo/ha/search/writer");
        assert_eq!(search.ingress_port, 7705);
        assert!(!search.auto_elect);
        assert_eq!(
            search.probe,
            DataServiceProbe::HttpHealth {
                path: "/health".to_string()
            }
        );

        // Explicit opt-in still enables flags cleanly without touching defaults.
        env.insert("HANZO_HA_DATASTORE_AUTO_ELECT", "true");
        env.insert("HANZO_HA_BASE_AUTO_ELECT", "true");
        let cfg_opt = LeaseCoordinatorConfig::from_env_with("dgx", |k| env.get(k).map(|s| s.to_string()));
        assert!(cfg_opt.dataservices.iter().find(|s| s.name == "datastore").unwrap().auto_elect);
        assert!(cfg_opt.dataservices.iter().find(|s| s.name == "base").unwrap().auto_elect);
    }

    #[tokio::test]
    async fn upgrades_legacy_ip_only_pg_lease_to_canonical_addr() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 8];
                let _ = s.read_exact(&mut buf).await;
                let _ = s.write_all(b"N").await;
            }
        });

        let (_dir, store) = open_test_store("dgx").await;
        let legacy = serde_json::json!({
            "node": "dgx",
            "ip": "127.0.0.1",
            "epoch": 2,
            "ttl_seconds": 15,
            "expires_at": "2099-01-01T00:00:00Z",
            "updated_at": "2026-12-11T21:00:00Z"
        });
        store
            .create(CANONICAL_PG_WRITER_KEY, serde_json::to_vec(&legacy).unwrap(), 0)
            .await
            .unwrap();

        let cfg = LeaseCoordinatorConfig {
            node_id: "dgx".into(),
            peers: vec![NodePeer {
                name: "dgx".into(),
                ip: "127.0.0.1".into(),
                pg_port: port,
            }],
            sentinels: vec![],
            sentinel_name: "hanzo-kv".into(),
            lease_ttl: Duration::from_secs(15),
            renew_interval: Duration::from_secs(4),
            dataservices: Vec::new(),
        };
        reconcile_pg_writer(&cfg, &store, SystemTime::now())
            .await
            .unwrap();

        let (_, kv) = store.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap();
        let upgraded: HaWriterLease = serde_json::from_slice(&kv.unwrap().value).unwrap();
        assert_eq!(upgraded.key, CANONICAL_PG_WRITER_KEY);
        assert_eq!(upgraded.addr, format!("127.0.0.1:{port}"));
        assert_eq!(upgraded.epoch, 2);
    }

    #[tokio::test]
    async fn kv_direct_role_fallback_elects_master_without_sentinel() {
        let master_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let master_port = master_ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = master_ln.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"*3\r\n$6\r\nmaster\r\n:0\r\n*0\r\n")
                        .await;
                });
            }
        });

        let replica_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let replica_port = replica_ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = replica_ln.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"*5\r\n$5\r\nslave\r\n$9\r\n127.0.0.1\r\n:6380\r\n$9\r\nconnected\r\n:0\r\n")
                        .await;
                });
            }
        });

        let (_dir, store) = open_test_store("dgx").await;
        let kv_spec = DataServiceSpec {
            name: "kv".to_string(),
            domain: "data.kv".to_string(),
            lease_key: CANONICAL_KV_MASTER_KEY.to_string(),
            mode: "pinned_writer".to_string(),
            default_port: 6380,
            ingress_port: 6381,
            probe: DataServiceProbe::KvSentinelOrRole,
            auto_elect: true,
            pinned_writer: None,
            peers: vec![
                NodePeer {
                    name: "evo".into(),
                    ip: "127.0.0.1".into(),
                    pg_port: replica_port,
                },
                NodePeer {
                    name: "dgx".into(),
                    ip: "127.0.0.1".into(),
                    pg_port: master_port,
                },
            ],
        };
        let cfg = LeaseCoordinatorConfig {
            node_id: "evo".into(),
            peers: Vec::new(),
            sentinels: Vec::new(),
            sentinel_name: "hanzo-kv".into(),
            lease_ttl: Duration::from_secs(15),
            renew_interval: Duration::from_secs(4),
            dataservices: vec![kv_spec],
        };

        reconcile_once(&cfg, &store).await;

        let (_, kv) = store.get(CANONICAL_KV_MASTER_KEY, 0, false).await.unwrap();
        let lease: HaWriterLease = serde_json::from_slice(&kv.unwrap().value).unwrap();
        assert_eq!(lease.node, "dgx");
        assert_eq!(lease.addr, format!("127.0.0.1:{master_port}"));
        assert_eq!(lease.epoch, 1);

        let svcs = list_services(&store).await;
        let kv_desc = svcs.iter().find(|s| s.name == "kv").unwrap();
        assert_eq!(kv_desc.healthy_members, 2);
        assert_eq!(kv_desc.active_writer.as_ref().unwrap().node, "dgx");
    }

    #[tokio::test]
    async fn datastore_ping_auto_elect_respects_fail_closed_and_monotonic_epoch() {
        let ds_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ds_port = ds_ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = ds_ln.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nOk.\n")
                        .await;
                });
            }
        });

        let (_dir, store) = open_test_store("dgx").await;

        // 1. auto_elect=false stays fail-closed when no lease is seeded.
        let mut cfg = LeaseCoordinatorConfig {
            node_id: "dgx".into(),
            peers: Vec::new(),
            sentinels: Vec::new(),
            sentinel_name: "hanzo-kv".into(),
            lease_ttl: Duration::from_secs(15),
            renew_interval: Duration::from_secs(4),
            dataservices: vec![DataServiceSpec {
                name: "datastore".to_string(),
                domain: "data.datastore".to_string(),
                lease_key: CANONICAL_DATASTORE_WRITER_KEY.to_string(),
                mode: "pinned_writer".to_string(),
                default_port: 8123,
                ingress_port: 8125,
                probe: DataServiceProbe::DatastorePing,
                auto_elect: false,
                pinned_writer: None,
                peers: vec![NodePeer {
                    name: "dgx".into(),
                    ip: "127.0.0.1".into(),
                    pg_port: ds_port,
                }],
            }],
        };
        reconcile_once(&cfg, &store).await;
        let (_, none_kv) = store.get(CANONICAL_DATASTORE_WRITER_KEY, 0, false).await.unwrap();
        assert!(none_kv.is_none(), "auto_elect=false must fail closed without creating a lease");

        let svcs = list_services(&store).await;
        assert_eq!(svcs.len(), 1);
        assert_eq!(svcs[0].healthy_members, 1);
        assert!(svcs[0].members[0].reachable);
        assert!(svcs[0].members[0].ready);
        assert!(!svcs[0].members[0].writer_eligible);
        assert!(svcs[0].active_writer.is_none());

        // 2. HTTP /ping alone must STILL refuse unpinned writer election even when auto_elect=true.
        cfg.dataservices[0].auto_elect = true;
        reconcile_once(&cfg, &store).await;
        let (_, still_none) = store.get(CANONICAL_DATASTORE_WRITER_KEY, 0, false).await.unwrap();
        assert!(
            still_none.is_none(),
            "HTTP /ping verifies reachability only and must never auto-elect an unpinned writer"
        );

        // 3. Operator-pinned writer with healthy/ready /ping elects epoch=1, highest_epoch=1.
        cfg.dataservices[0].pinned_writer = Some("dgx".into());
        reconcile_once(&cfg, &store).await;
        let (_, kv1) = store.get(CANONICAL_DATASTORE_WRITER_KEY, 0, false).await.unwrap();
        let lease1: HaWriterLease = serde_json::from_slice(&kv1.clone().unwrap().value).unwrap();
        assert_eq!(lease1.node, "dgx");
        assert_eq!(lease1.epoch, 1);
        assert_eq!(lease1.highest_epoch, 1);

        // 4. Expired lease carrying highest_epoch=6 > epoch=4 triggers monotonic epoch=7 takeover.
        let stale = HaWriterLease {
            key: CANONICAL_DATASTORE_WRITER_KEY.to_string(),
            node: "evo".to_string(),
            addr: "127.0.0.1:9999".to_string(),
            ip: "127.0.0.1".to_string(),
            epoch: 4,
            highest_epoch: 6,
            ttl_seconds: 15,
            updated_at: "2020-01-01T00:00:00Z".to_string(),
            expires_at: "2020-01-01T00:00:15Z".to_string(),
        };
        store
            .update(
                CANONICAL_DATASTORE_WRITER_KEY,
                serde_json::to_vec(&stale).unwrap(),
                kv1.unwrap().mod_revision,
                0,
            )
            .await
            .unwrap();

        reconcile_once(&cfg, &store).await;
        let (_, kv2) = store.get(CANONICAL_DATASTORE_WRITER_KEY, 0, false).await.unwrap();
        let lease2: HaWriterLease = serde_json::from_slice(&kv2.unwrap().value).unwrap();
        assert_eq!(lease2.node, "dgx");
        assert_eq!(lease2.epoch, 7);
        assert_eq!(lease2.highest_epoch, 7);

        let leases = list_leases(&store).await;
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].key, CANONICAL_DATASTORE_WRITER_KEY);
    }

    #[tokio::test]
    async fn unified_reconcile_covers_s3_base_and_custom_service() {
        let s3_master_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s3_master_port = s3_master_ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = s3_master_ln.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    let _ = s.read(&mut buf).await;
                    let body = format!(
                        "{{\"IsWriter\":true,\"Writer\":\"127.0.0.1:{s3_master_port}\",\"Members\":[\"127.0.0.1:{s3_master_port}\",\"10.0.0.57:9333\"]}}"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let s3_standby_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s3_standby_port = s3_standby_ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = s3_standby_ln.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    let _ = s.read(&mut buf).await;
                    let body = format!(
                        "{{\"IsWriter\":false,\"Writer\":\"127.0.0.1:{s3_master_port}\",\"Members\":[\"127.0.0.1:{s3_master_port}\",\"127.0.0.1:{s3_standby_port}\"]}}"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let base_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_port = base_ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = base_ln.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
                });
            }
        });

        let custom_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let custom_port = custom_ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((_s, _)) = custom_ln.accept().await {}
        });

        let (_dir, store) = open_test_store("evo").await;
        let cfg = LeaseCoordinatorConfig {
            node_id: "evo".into(),
            peers: Vec::new(),
            sentinels: Vec::new(),
            sentinel_name: "hanzo-kv".into(),
            lease_ttl: Duration::from_secs(15),
            renew_interval: Duration::from_secs(4),
            dataservices: vec![
                DataServiceSpec {
                    name: "s3".into(),
                    domain: "data.s3".into(),
                    lease_key: CANONICAL_S3_FILER_KEY.into(),
                    mode: "pinned_writer".into(),
                    default_port: 9000,
                    ingress_port: 9005,
                    probe: DataServiceProbe::S3MasterQuorum,
                    auto_elect: true,
                    pinned_writer: None,
                    peers: vec![
                        NodePeer { name: "evo".into(), ip: "127.0.0.1".into(), pg_port: s3_standby_port },
                        NodePeer { name: "dgx".into(), ip: "127.0.0.1".into(), pg_port: s3_master_port },
                    ],
                },
                DataServiceSpec {
                    name: "base".into(),
                    domain: "data.base".into(),
                    lease_key: CANONICAL_BASE_WRITER_KEY.into(),
                    mode: "pinned_writer".into(),
                    default_port: 8090,
                    ingress_port: 8097,
                    probe: DataServiceProbe::HttpHealth { path: "/api/health".into() },
                    auto_elect: true,
                    pinned_writer: None,
                    peers: vec![NodePeer { name: "dgx".into(), ip: "127.0.0.1".into(), pg_port: base_port }],
                },
                DataServiceSpec {
                    name: "search".into(),
                    domain: "data.search".into(),
                    lease_key: "/hanzo/ha/search/writer".into(),
                    mode: "pinned_writer".into(),
                    default_port: 7700,
                    ingress_port: 7705,
                    probe: DataServiceProbe::Tcp,
                    auto_elect: true,
                    pinned_writer: Some("dgx".into()),
                    peers: vec![NodePeer { name: "dgx".into(), ip: "127.0.0.1".into(), pg_port: custom_port }],
                },
            ],
        };

        reconcile_once(&cfg, &store).await;

        let svcs = list_services(&store).await;
        assert_eq!(svcs.len(), 3);
        let s3_desc = svcs.iter().find(|s| s.name == "s3").unwrap();
        assert_eq!(s3_desc.active_writer.as_ref().unwrap().node, "dgx", "S3 must elect IsWriter=true master, never standby evo");
        assert!(s3_desc.members.iter().find(|m| m.node == "dgx").unwrap().writer_eligible);
        assert!(!s3_desc.members.iter().find(|m| m.node == "evo").unwrap().writer_eligible);

        let base_desc = svcs.iter().find(|s| s.name == "base").unwrap();
        assert!(base_desc.active_writer.is_none(), "Unpinned HTTP health must not auto-elect base");

        let leases = list_leases(&store).await;
        assert_eq!(leases.len(), 2);
        assert!(leases.iter().any(|l| l.key == CANONICAL_S3_FILER_KEY && l.epoch == 1 && l.node == "dgx"));
        assert!(leases.iter().any(|l| l.key == "/hanzo/ha/search/writer" && l.epoch == 1 && l.node == "dgx"));
    }

    #[test]
    fn parse_peers_and_rfc3339_roundtrip() {
        let peers = parse_peers(DEFAULT_PEERS);
        assert_eq!(peers.len(), 3);
        assert_eq!(peers[0].pg_addr(), "10.0.0.57:5432");
        assert_eq!(peers[2].pg_addr(), "10.0.0.235:5433");

        let ts = UNIX_EPOCH + Duration::from_secs(1_797_026_400);
        let formatted = system_time_to_rfc3339(ts);
        assert_eq!(parse_rfc3339_utc(&formatted), Some(ts));
    }
}

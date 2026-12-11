// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Authoritative Hanzo HA writer-lease coordinator (`hanzoai/ha@v1.0.0` wire format).
//!
//! Pure coordination (zero TCP proxy sockets, zero embedded proxy runtime threads):
//! maintains Quasar-backed `/hanzo/ha/pg/writer` and `/hanzo/ha/kv/master` leases
//! in `StorageBackend` so canonical `hanzoai/ingress` (`quasarha.Provider`) owns all
//! L4/L7 listeners, epoch fencing, and active stale-connection draining.

use crate::ha::backend::{BackendError, StorageBackend};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Notify;

pub const CANONICAL_PG_WRITER_KEY: &str = "/hanzo/ha/pg/writer";
pub const CANONICAL_KV_MASTER_KEY: &str = "/hanzo/ha/kv/master";

pub const DEFAULT_LEASE_TTL_SECS: u64 = 15;
pub const DEFAULT_RENEW_INTERVAL_SECS: u64 = 4;
pub const DEFAULT_PEERS: &str = "evo=10.0.0.57,dgx=10.0.0.19,van=10.0.0.235:5433";
pub const DEFAULT_SENTINELS: &str = "10.0.0.57:26379,10.0.0.19:26379,10.0.0.235:26379";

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
}

pub fn parse_peers(spec: &str) -> Vec<NodePeer> {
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
                (target.to_string(), 5432)
            }
        } else {
            (target.to_string(), 5432)
        };
        if !name.is_empty() && !ip.is_empty() {
            out.push(NodePeer { name, ip, pg_port });
        }
    }
    out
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

    pub fn is_expired(&self, now: SystemTime) -> bool {
        match parse_rfc3339_utc(&self.expires_at) {
            Some(exp) => now >= exp,
            None => true,
        }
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
}

impl LeaseCoordinatorConfig {
    pub fn from_env(node_id: &str) -> Self {
        let peers_raw = std::env::var("HANZO_HA_PEERS_PG")
            .or_else(|_| std::env::var("HANZO_HA_PROXY_PEERS"))
            .unwrap_or_else(|_| DEFAULT_PEERS.to_string());
        let sentinels_raw = std::env::var("HANZO_KV_SENTINELS")
            .or_else(|_| std::env::var("HANZO_HA_PROXY_SENTINELS"))
            .unwrap_or_else(|_| DEFAULT_SENTINELS.to_string());
        let sentinels = sentinels_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let sentinel_name = std::env::var("HANZO_KV_SENTINEL_NAME")
            .or_else(|_| std::env::var("HANZO_HA_PROXY_SENTINEL_NAME"))
            .unwrap_or_else(|_| "hanzo-kv".to_string());
        Self {
            node_id: node_id.to_string(),
            peers: parse_peers(&peers_raw),
            sentinels,
            sentinel_name,
            lease_ttl: Duration::from_secs(DEFAULT_LEASE_TTL_SECS),
            renew_interval: Duration::from_secs(DEFAULT_RENEW_INTERVAL_SECS),
        }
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
    // Immediate initial tick so leases are fresh right after boot.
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
    let _ = reconcile_pg_writer(cfg, backend, now).await;
    let _ = reconcile_kv_master(cfg, backend, now).await;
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

    let updated = HaWriterLease {
        key: CANONICAL_PG_WRITER_KEY.to_string(),
        node: cur.node.clone(),
        addr: desired_addr,
        ip: cur.ip.clone(),
        epoch: cur.epoch.max(1),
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
    let Some((master_ip, master_port)) = discover_kv_master(cfg).await else {
        return Ok(());
    };
    let master_addr = format!("{master_ip}:{master_port}");
    let master_node = cfg
        .peers
        .iter()
        .find(|p| p.ip == master_ip)
        .map(|p| p.name.clone())
        .unwrap_or_else(|| master_ip.clone());

    let (_rev, cur_opt) = backend.get(CANONICAL_KV_MASTER_KEY, 0, false).await?;
    match cur_opt {
        None => {
            let lease = HaWriterLease {
                key: CANONICAL_KV_MASTER_KEY.to_string(),
                node: master_node,
                addr: master_addr,
                ip: master_ip,
                epoch: 1,
                ttl_seconds: cfg.lease_ttl.as_secs(),
                updated_at: system_time_to_rfc3339(now),
                expires_at: system_time_to_rfc3339(now + cfg.lease_ttl),
            };
            let payload = serde_json::to_vec(&lease)
                .map_err(|e| BackendError::Internal(format!("marshal kv lease: {e}")))?;
            let _ = backend.create(CANONICAL_KV_MASTER_KEY, payload, 0).await;
        }
        Some(kv) => {
            let cur = serde_json::from_slice::<HaWriterLease>(&kv.value).ok();
            let (next_epoch, same_holder) = match &cur {
                Some(c) => {
                    let same = c.effective_addr(6380) == master_addr;
                    let ep = if same { c.epoch.max(1) } else { c.epoch.saturating_add(1) };
                    (ep, same)
                }
                None => (1, false),
            };
            // Only the master node itself (or any node on master change / expiry / schema upgrade) updates.
            let should_write = master_node == cfg.node_id
                || !same_holder
                || cur
                    .as_ref()
                    .map(|c| c.is_expired(now) || c.addr.trim().is_empty())
                    .unwrap_or(true);
            if !should_write {
                return Ok(());
            }
            let lease = HaWriterLease {
                key: CANONICAL_KV_MASTER_KEY.to_string(),
                node: master_node,
                addr: master_addr,
                ip: master_ip,
                epoch: next_epoch,
                ttl_seconds: cfg.lease_ttl.as_secs(),
                updated_at: system_time_to_rfc3339(now),
                expires_at: system_time_to_rfc3339(now + cfg.lease_ttl),
            };
            let payload = serde_json::to_vec(&lease)
                .map_err(|e| BackendError::Internal(format!("marshal kv lease: {e}")))?;
            let _ = backend
                .update(CANONICAL_KV_MASTER_KEY, payload, kv.mod_revision, 0)
                .await;
        }
    }
    Ok(())
}

async fn probe_pg_ssl(addr: &str) -> bool {
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(Duration::from_millis(1200), TcpStream::connect(addr)).await
    else {
        return false;
    };
    let ssl_req: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];
    if stream.write_all(&ssl_req).await.is_err() {
        return false;
    }
    let mut b = [0u8; 1];
    matches!(
        tokio::time::timeout(Duration::from_millis(1200), stream.read_exact(&mut b)).await,
        Ok(Ok(_)) if b[0] == b'N' || b[0] == b'S'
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
    // $len\r\n<ip>\r\n$len\r\n<port>\r\n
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
    use tokio::net::TcpListener;

    #[test]
    fn writer_lease_json_matches_hanzoai_ha_v1_schema() {
        let l = HaWriterLease {
            key: CANONICAL_PG_WRITER_KEY.to_string(),
            node: "dgx".to_string(),
            addr: "10.0.0.19:5432".to_string(),
            ip: "10.0.0.19".to_string(),
            epoch: 3,
            ttl_seconds: 15,
            expires_at: "2026-12-11T22:00:00Z".to_string(),
            updated_at: "2026-12-11T21:59:45Z".to_string(),
        };
        let v: serde_json::Value = serde_json::to_value(&l).unwrap();
        assert_eq!(v["key"], "/hanzo/ha/pg/writer");
        assert_eq!(v["node"], "dgx");
        assert_eq!(v["addr"], "10.0.0.19:5432");
        assert_eq!(v["epoch"], 3);
        assert_eq!(v["ttl_seconds"], 15);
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

        let dir = tempfile::tempdir().unwrap();
        let qcfg = QuasarConfig {
            data_dir: dir.path().to_path_buf(),
            node_id: "dgx".into(),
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

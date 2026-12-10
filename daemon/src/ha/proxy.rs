// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Pure native Rust local-loopback HA failover proxy embedded directly inside
//! `hanzod`'s isolated `hanzo-ha-rt` Tokio runtime (zero Go FFI, zero separate
//! `hanzo-ha-proxy` daemon).
//!
//! Wire- and lease-compatible with the 3-node Sovereign Production cluster
//! (`evo=10.0.0.57`, `dgx=10.0.0.19`, `van=10.0.0.235:5433`):
//! - Authoritative PG18 writer lease at `/hanzo/ha/pg/writer` directly in the
//!   in-process `StorageBackend` (2/3 CFT Quasar+Fjall quorum) with monotonic
//!   epoch fencing and atomic `mod_revision` CAS.
//! - Protocol-aware health probes: PostgreSQL SSLRequest (`'N'`/`'S'`),
//!   Hanzo KV Sentinel quorum + `PING` -> `+PONG`, HTTP `HEAD /` (`100..500`),
//!   and TCP connect for PG ZAP `:9651`.
//! - Local L4 TCP listeners (`:5435`, `:9655`, `:5436`, `:6381`, `:9005`,
//!   `:8085`, `:8086`, `:8087`) with instant connection severing on failover.

use crate::ha::backend::{BackendError, StorageBackend};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, TcpStream as StdTcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

pub const DEFAULT_WRITER_LEASE_KEY: &str = "/hanzo/ha/pg/writer";
pub const DEFAULT_LEASE_TTL_SECS: u64 = 15;
pub const DEFAULT_RENEW_INTERVAL_SECS: u64 = 4;
pub const DEFAULT_TAKEOVER_JITTER_SECS: u64 = 2;
pub const DEFAULT_PEERS: &str = "evo=10.0.0.57,dgx=10.0.0.19,van=10.0.0.235:5433";
pub const DEFAULT_SENTINELS: &str = "10.0.0.57:26379,10.0.0.19:26379,10.0.0.235:26379";
pub const DEFAULT_S3_HOSTS: &str = "10.0.0.57:9000,10.0.0.19:9000,10.0.0.235:9000";

const PG_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const KV_PROBE_TIMEOUT: Duration = Duration::from_millis(1000);
const HTTP_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(1200);
const BACKEND_DIAL_TIMEOUT: Duration = Duration::from_secs(2);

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

fn split_csv(spec: &str) -> Vec<String> {
    spec.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn host_port_list(peers: &[NodePeer], port: u16) -> Vec<String> {
    peers
        .iter()
        .filter(|p| !p.ip.is_empty())
        .map(|p| format!("{}:{port}", p.ip))
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub enabled: bool,
    pub node_id: String,
    pub peers: Vec<NodePeer>,
    pub preferred_writer: String,
    pub writer_candidate: bool,
    pub pg_local_addr: String,
    pub pg_lease_key: String,
    pub pg_lease_ttl_secs: u64,
    pub pg_listen: String,
    pub pg_zap_listen: String,
    pub pg_read_listen: String,
    pub sentinels: Vec<String>,
    pub sentinel_name: String,
    pub kv_listen: String,
    pub s3_hosts: Vec<String>,
    pub s3_listen: String,
    pub enso_listen: String,
    pub zen_listen: String,
    pub kai_listen: String,
    pub enso_hosts: Vec<String>,
    pub zen_hosts: Vec<String>,
    pub kai_hosts: Vec<String>,
    pub interval_secs: u64,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        let peers = parse_peers(DEFAULT_PEERS);
        let enso_hosts = host_port_list(&peers, 8080);
        let zen_hosts = host_port_list(&peers, 8081);
        let kai_hosts = host_port_list(&peers, 8082);
        Self {
            enabled: false,
            node_id: String::new(),
            peers,
            preferred_writer: "evo".into(),
            writer_candidate: true,
            pg_local_addr: "127.0.0.1:5432".into(),
            pg_lease_key: DEFAULT_WRITER_LEASE_KEY.into(),
            pg_lease_ttl_secs: DEFAULT_LEASE_TTL_SECS,
            pg_listen: "127.0.0.1:5435".into(),
            pg_zap_listen: "127.0.0.1:9655".into(),
            pg_read_listen: "127.0.0.1:5436".into(),
            sentinels: split_csv(DEFAULT_SENTINELS),
            sentinel_name: "hanzo-kv".into(),
            kv_listen: "127.0.0.1:6381".into(),
            s3_hosts: split_csv(DEFAULT_S3_HOSTS),
            s3_listen: "127.0.0.1:9005".into(),
            enso_listen: "127.0.0.1:8085".into(),
            zen_listen: "127.0.0.1:8086".into(),
            kai_listen: "127.0.0.1:8087".into(),
            enso_hosts,
            zen_hosts,
            kai_hosts,
            interval_secs: 2,
        }
    }
}

impl ProxyConfig {
    pub fn from_sources<F>(json_cfg: &Value, default_node_id: &str, env_fn: &F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let pjson = json_cfg.get("proxy").unwrap_or(&Value::Null);
        let str_opt = |env_key: &str, json_key: &str| -> Option<String> {
            if let Some(v) = env_fn(env_key) {
                let t = v.trim().to_string();
                if !t.is_empty() {
                    return Some(t);
                }
            }
            pjson
                .get(json_key)
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let str_allow_empty = |env_key: &str, json_key: &str| -> Option<String> {
            if let Some(v) = env_fn(env_key) {
                return Some(v.trim().to_string());
            }
            pjson
                .get(json_key)
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
        };
        let bool_opt = |env_key: &str, json_key: &str| -> Option<bool> {
            if let Some(v) = env_fn(env_key) {
                let low = v.trim().to_ascii_lowercase();
                if matches!(low.as_str(), "1" | "true" | "yes" | "on") {
                    return Some(true);
                }
                if matches!(low.as_str(), "0" | "false" | "no" | "off") {
                    return Some(false);
                }
            }
            pjson.get(json_key).and_then(|v| v.as_bool())
        };

        let mut cfg = Self::default();
        cfg.enabled = bool_opt("HANZO_HA_PROXY", "enabled").unwrap_or(false);
        cfg.node_id = str_opt("HANZO_HA_PROXY_NODE_ID", "node_id")
            .unwrap_or_else(|| default_node_id.to_string());
        if let Some(spec) = str_opt("HANZO_HA_PROXY_PEERS", "peers") {
            let parsed = parse_peers(&spec);
            if !parsed.is_empty() {
                cfg.peers = parsed;
            }
        }
        if let Some(v) = str_opt("HANZO_HA_PROXY_PREFERRED_WRITER", "preferred_writer") {
            cfg.preferred_writer = v;
        }
        if let Some(v) = bool_opt("HANZO_HA_PROXY_WRITER_CANDIDATE", "writer_candidate") {
            cfg.writer_candidate = v;
        }
        if let Some(v) = str_opt("HANZO_HA_PROXY_PG_LOCAL_ADDR", "pg_local_addr") {
            cfg.pg_local_addr = v;
        }
        if let Some(v) = str_opt("HANZO_HA_PROXY_PG_LEASE_KEY", "pg_lease_key") {
            cfg.pg_lease_key = v;
        }
        if let Some(v) = str_opt("HANZO_HA_PROXY_PG_LEASE_TTL_SECS", "pg_lease_ttl_secs")
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0)
        {
            cfg.pg_lease_ttl_secs = v;
        }
        if let Some(v) = str_allow_empty("HANZO_HA_PROXY_PG_LISTEN", "pg_listen") {
            cfg.pg_listen = v;
        }
        if let Some(v) = str_allow_empty("HANZO_HA_PROXY_PG_ZAP_LISTEN", "pg_zap_listen") {
            cfg.pg_zap_listen = v;
        }
        if let Some(v) = str_allow_empty("HANZO_HA_PROXY_PG_READ_LISTEN", "pg_read_listen") {
            cfg.pg_read_listen = v;
        }
        if let Some(v) = str_opt("HANZO_HA_PROXY_SENTINELS", "sentinels") {
            cfg.sentinels = split_csv(&v);
        }
        if let Some(v) = str_opt("HANZO_HA_PROXY_SENTINEL_NAME", "sentinel_name") {
            cfg.sentinel_name = v;
        }
        if let Some(v) = str_allow_empty("HANZO_HA_PROXY_KV_LISTEN", "kv_listen") {
            cfg.kv_listen = v;
        }
        if let Some(v) = str_opt("HANZO_HA_PROXY_S3_HOSTS", "s3_hosts") {
            cfg.s3_hosts = split_csv(&v);
        }
        if let Some(v) = str_allow_empty("HANZO_HA_PROXY_S3_LISTEN", "s3_listen") {
            cfg.s3_listen = v;
        }
        if let Some(v) = str_allow_empty("HANZO_HA_PROXY_ENSO_LISTEN", "enso_listen") {
            cfg.enso_listen = v;
        }
        if let Some(v) = str_allow_empty("HANZO_HA_PROXY_ZEN_LISTEN", "zen_listen") {
            cfg.zen_listen = v;
        }
        if let Some(v) = str_allow_empty("HANZO_HA_PROXY_KAI_LISTEN", "kai_listen") {
            cfg.kai_listen = v;
        }
        cfg.enso_hosts = str_opt("HANZO_HA_PROXY_ENSO_HOSTS", "enso_hosts")
            .map(|v| split_csv(&v))
            .unwrap_or_else(|| host_port_list(&cfg.peers, 8080));
        cfg.zen_hosts = str_opt("HANZO_HA_PROXY_ZEN_HOSTS", "zen_hosts")
            .map(|v| split_csv(&v))
            .unwrap_or_else(|| host_port_list(&cfg.peers, 8081));
        cfg.kai_hosts = str_opt("HANZO_HA_PROXY_KAI_HOSTS", "kai_hosts")
            .map(|v| split_csv(&v))
            .unwrap_or_else(|| host_port_list(&cfg.peers, 8082));
        if let Some(v) = str_opt("HANZO_HA_PROXY_INTERVAL_SECS", "interval_secs")
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0)
        {
            cfg.interval_secs = v;
        }
        cfg
    }

    pub fn probe_addr(&self) -> Option<SocketAddr> {
        if self.pg_listen.is_empty() {
            return None;
        }
        self.pg_listen
            .replace("0.0.0.0:", "127.0.0.1:")
            .replace("[::]:", "127.0.0.1:")
            .parse()
            .ok()
    }

    pub fn resolve_self(&self) -> (String, String, u16) {
        if !self.node_id.is_empty() {
            if let Some(p) = self
                .peers
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case(&self.node_id) || p.ip == self.node_id)
            {
                return (p.name.clone(), p.ip.clone(), p.pg_port);
            }
        }
        if let Ok(hn) = std::env::var("HOSTNAME") {
            let low = hn.trim().to_ascii_lowercase();
            if let Some(p) = self.peers.iter().find(|p| {
                let pn = p.name.to_ascii_lowercase();
                low == pn || low.starts_with(&format!("{pn}."))
            }) {
                return (p.name.clone(), p.ip.clone(), p.pg_port);
            }
        }
        (self.node_id.clone(), String::new(), 5432)
    }
}

/// Wire-compatible `/hanzo/ha/pg/writer` lease record shared with Go `hanzo-ha-proxy`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WriterLease {
    pub node: String,
    pub ip: String,
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub ttl_seconds: u64,
    pub expires_at: String,
    pub updated_at: String,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WriterDecision {
    pub node: String,
    pub ip: String,
    pub target: String,
    pub epoch: u64,
    pub source: String,
    pub degraded: bool,
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency RFC3339 UTC timestamp formatter & parser
// ---------------------------------------------------------------------------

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

pub fn parse_rfc3339_to_system_time(s: &str) -> Option<SystemTime> {
    let s = s.trim();
    if s.len() < 20 {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    if s.as_bytes().get(4) != Some(&b'-') {
        return None;
    }
    let month: u32 = s.get(5..7)?.parse().ok()?;
    if s.as_bytes().get(7) != Some(&b'-') {
        return None;
    }
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let sep = *s.as_bytes().get(10)?;
    if sep != b'T' && sep != b't' && sep != b' ' {
        return None;
    }
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    if s.as_bytes().get(13) != Some(&b':') {
        return None;
    }
    let minute: i64 = s.get(14..16)?.parse().ok()?;
    if s.as_bytes().get(16) != Some(&b':') {
        return None;
    }
    let second: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }

    let rest = &s[19..];
    let (nanos, tz) = if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_end = after_dot
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_dot.len());
        let frac_str = &after_dot[..digits_end];
        let mut nanos: u32 = 0;
        let mut scale: u32 = 100_000_000;
        for b in frac_str.bytes().take(9) {
            nanos += ((b - b'0') as u32) * scale;
            scale /= 10;
        }
        (nanos, &after_dot[digits_end..])
    } else {
        (0u32, rest)
    };

    let tz_offset_secs: i64 = if tz.eq_ignore_ascii_case("Z") {
        0
    } else if tz.len() == 6 && (tz.starts_with('+') || tz.starts_with('-')) && &tz[3..4] == ":" {
        let sign: i64 = if tz.starts_with('-') { -1 } else { 1 };
        let th: i64 = tz[1..3].parse().ok()?;
        let tm: i64 = tz[4..6].parse().ok()?;
        sign * (th * 3600 + tm * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let unix_secs = days * 86_400 + hour * 3600 + minute * 60 + second - tz_offset_secs;
    if unix_secs < 0 {
        return None;
    }
    Some(UNIX_EPOCH + Duration::new(unix_secs as u64, nanos))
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

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

// ---------------------------------------------------------------------------
// Async protocol-aware health probes
// ---------------------------------------------------------------------------

/// PostgreSQL SSLRequest (`length=8, code=80877103`) expecting `'N'` or `'S'`.
pub async fn check_pg(addr: &str) -> bool {
    let fut = async {
        let mut s = TcpStream::connect(addr).await.ok()?;
        let ssl_req: [u8; 8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];
        s.write_all(&ssl_req).await.ok()?;
        let mut resp = [0u8; 1];
        s.read_exact(&mut resp).await.ok()?;
        Some(resp[0] == b'N' || resp[0] == b'S')
    };
    tokio::time::timeout(PG_PROBE_TIMEOUT, fut)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

/// Hanzo KV RESP `PING` expecting `+PONG`.
pub async fn check_kv(addr: &str) -> bool {
    let fut = async {
        let mut s = TcpStream::connect(addr).await.ok()?;
        s.write_all(b"*1\r\n$4\r\nPING\r\n").await.ok()?;
        let mut buf = [0u8; 32];
        let n = s.read(&mut buf).await.ok()?;
        let reply = std::str::from_utf8(&buf[..n]).unwrap_or("");
        Some(reply.contains("+PONG"))
    };
    tokio::time::timeout(KV_PROBE_TIMEOUT, fut)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

async fn query_sentinel_one(sentinel_addr: &str, master_name: &str) -> Option<String> {
    let cmd = format!(
        "*3\r\n$8\r\nSENTINEL\r\n$23\r\nget-master-addr-by-name\r\n${}\r\n{}\r\n",
        master_name.len(),
        master_name
    );
    let fut = async {
        let mut s = TcpStream::connect(sentinel_addr).await.ok()?;
        s.write_all(cmd.as_bytes()).await.ok()?;
        let mut r = BufReader::new(s);
        let mut line = String::new();
        r.read_line(&mut line).await.ok()?;
        if !line.starts_with("*2") {
            return None;
        }
        line.clear();
        r.read_line(&mut line).await.ok()?;
        let mut host = String::new();
        r.read_line(&mut host).await.ok()?;
        line.clear();
        r.read_line(&mut line).await.ok()?;
        let mut port = String::new();
        r.read_line(&mut port).await.ok()?;
        let h = host.trim();
        let p = port.trim();
        if !h.is_empty() && !p.is_empty() {
            Some(format!("{h}:{p}"))
        } else {
            None
        }
    };
    tokio::time::timeout(KV_PROBE_TIMEOUT, fut)
        .await
        .ok()
        .flatten()
}

pub async fn query_sentinel_master(sentinels: &[String], master_name: &str) -> Option<String> {
    if sentinels.is_empty() {
        return None;
    }
    let mut handles = Vec::with_capacity(sentinels.len());
    for s in sentinels {
        let addr = s.clone();
        let name = master_name.to_string();
        handles.push(tokio::spawn(async move {
            query_sentinel_one(&addr, &name).await
        }));
    }
    let mut votes: HashMap<String, usize> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for h in handles {
        if let Ok(Some(m)) = h.await {
            let entry = votes.entry(m.clone()).or_insert(0);
            if *entry == 0 {
                order.push(m);
            }
            *entry += 1;
        }
    }
    let quorum = sentinels.len() / 2 + 1;
    for m in &order {
        if votes.get(m).copied().unwrap_or(0) >= quorum && check_kv(m).await {
            return Some(m.clone());
        }
    }
    for m in &order {
        if check_kv(m).await {
            return Some(m.clone());
        }
    }
    None
}

/// Lightweight HTTP `HEAD / HTTP/1.0` accepting any valid status `< 500`.
pub async fn check_http(addr: &str) -> bool {
    let fut = async {
        let mut s = TcpStream::connect(addr).await.ok()?;
        s.write_all(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .await
            .ok()?;
        let mut r = BufReader::new(s);
        let mut line = String::new();
        r.read_line(&mut line).await.ok()?;
        if !line.starts_with("HTTP/") {
            return Some(false);
        }
        let code: u16 = line.split_whitespace().nth(1)?.parse().ok()?;
        Some((100..500).contains(&code))
    };
    tokio::time::timeout(HTTP_PROBE_TIMEOUT, fut)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

pub async fn check_tcp(addr: &str) -> bool {
    tokio::time::timeout(TCP_PROBE_TIMEOUT, TcpStream::connect(addr))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}


/// Sticky HTTP backend selector with consecutive-failure hysteresis.
/// Never preempts a healthy active target and never switches on a single
/// transient probe failure (requires `fail_threshold` consecutive misses).
struct StickyHttpPool {
    current: String,
    consecutive_failures: u32,
    fail_threshold: u32,
}

impl StickyHttpPool {
    fn new(initial: String, fail_threshold: u32) -> Self {
        Self {
            current: initial,
            consecutive_failures: 0,
            fail_threshold: fail_threshold.max(1),
        }
    }

    async fn reconcile(&mut self, addrs: &[String]) -> Option<String> {
        if !self.current.is_empty() {
            if check_http(&self.current).await {
                self.consecutive_failures = 0;
                return Some(self.current.clone());
            }
            self.consecutive_failures += 1;
            if self.consecutive_failures < self.fail_threshold {
                return Some(self.current.clone());
            }
        }
        if let Some(next) = pick_first_http(addrs).await {
            self.current = next.clone();
            self.consecutive_failures = 0;
            return Some(next);
        }
        None
    }
}

async fn pick_first_http(addrs: &[String]) -> Option<String> {
    for a in addrs {
        if !a.is_empty() && check_http(a).await {
            return Some(a.clone());
        }
    }
    None
}

async fn pick_read_replica(local_addr: &str, peers: &[NodePeer]) -> Option<String> {
    if !local_addr.is_empty() && check_pg(local_addr).await {
        return Some(local_addr.to_string());
    }
    for p in peers {
        let cand = p.pg_addr();
        if check_pg(&cand).await {
            return Some(cand);
        }
    }
    None
}

async fn pick_zap_for_writer(writer_ip: &str) -> Option<String> {
    if writer_ip.is_empty() {
        return None;
    }
    let primary = format!("{writer_ip}:9651");
    if check_tcp(&primary).await {
        return Some(primary);
    }
    None
}

// ---------------------------------------------------------------------------
// Authoritative PG18 Writer Elector backed directly by in-process StorageBackend
// ---------------------------------------------------------------------------

struct ElectorState {
    last_seen_epoch: u64,
    last_writer_node: String,
    last_writer_ip: String,
    last_expires_at: Option<SystemTime>,
    local_unhealthy_hits: u32,
}

pub struct WriterElector {
    backend: Arc<dyn StorageBackend>,
    key: String,
    self_node: String,
    self_ip: String,
    self_pg_port: u16,
    preferred_writer: String,
    writer_candidate: bool,
    peers: Vec<NodePeer>,
    lease_ttl: Duration,
    renew_interval: Duration,
    takeover_jitter: Duration,
    state: StdMutex<ElectorState>,
}

impl WriterElector {
    pub fn new(backend: Arc<dyn StorageBackend>, cfg: &ProxyConfig) -> Self {
        let (self_node, self_ip, self_pg_port) = cfg.resolve_self();
        Self {
            backend,
            key: cfg.pg_lease_key.clone(),
            self_node,
            self_ip,
            self_pg_port,
            preferred_writer: cfg.preferred_writer.clone(),
            writer_candidate: cfg.writer_candidate,
            peers: cfg.peers.clone(),
            lease_ttl: Duration::from_secs(cfg.pg_lease_ttl_secs.max(5)),
            renew_interval: Duration::from_secs(DEFAULT_RENEW_INTERVAL_SECS),
            takeover_jitter: Duration::from_secs(DEFAULT_TAKEOVER_JITTER_SECS),
            state: StdMutex::new(ElectorState {
                last_seen_epoch: 0,
                last_writer_node: String::new(),
                last_writer_ip: String::new(),
                last_expires_at: None,
                local_unhealthy_hits: 0,
            }),
        }
    }

    fn pg_target_for(&self, node: &str, ip: &str) -> String {
        if ip.is_empty() {
            return String::new();
        }
        let port = self
            .peers
            .iter()
            .find(|p| p.name == node || p.ip == ip)
            .map(|p| p.pg_port)
            .unwrap_or(5432);
        format!("{ip}:{port}")
    }

    fn peer_index(&self, name: &str) -> usize {
        self.peers
            .iter()
            .position(|p| p.name == name)
            .unwrap_or(self.peers.len())
    }

    fn remember(&self, l: &WriterLease) {
        let mut st = self.state.lock().unwrap();
        if l.epoch >= st.last_seen_epoch {
            st.last_seen_epoch = l.epoch;
            st.last_writer_node = l.node.clone();
            st.last_writer_ip = l.ip.clone();
            st.last_expires_at = parse_rfc3339_to_system_time(&l.expires_at);
        }
    }

    async fn self_healthy(&self) -> bool {
        if !self.writer_candidate || self.self_ip.is_empty() {
            return false;
        }
        let addr = format!("{}:{}", self.self_ip, self.self_pg_port);
        if check_pg(&addr).await {
            self.state.lock().unwrap().local_unhealthy_hits = 0;
            true
        } else {
            self.state.lock().unwrap().local_unhealthy_hits += 1;
            false
        }
    }

    /// Fail-closed fallback when quorum / consensus storage is unavailable.
    ///
    /// Permits routing to the last authoritative writer ONLY while its
    /// quorum-issued lease has not yet expired (`now < last_expires_at`).
    /// Once the lease expires or no unexpired lease is known, returns an empty
    /// target (`fenced-no-quorum`) so the forwarder severs stale connections
    /// and never routes writes to an unverified peer.
    async fn fallback(&self, now: SystemTime) -> WriterDecision {
        let (last_node, last_ip, last_epoch, last_expires_at) = {
            let st = self.state.lock().unwrap();
            (
                st.last_writer_node.clone(),
                st.last_writer_ip.clone(),
                st.last_seen_epoch,
                st.last_expires_at,
            )
        };
        let still_valid = last_expires_at.map(|exp| now < exp).unwrap_or(false);
        // Strict fail-closed on quorum loss: NEVER route writes without live quorum verification.
        let _ = (still_valid, last_ip);
        WriterDecision {
            node: last_node,
            ip: String::new(),
            target: String::new(),
            epoch: last_epoch,
            source: "fenced-no-quorum".into(),
            degraded: true,
        }
    }

    async fn get_lease(&self) -> Result<Option<(i64, WriterLease)>, BackendError> {
        let (_rev, kv_opt) = self.backend.get(&self.key, 0, false).await?;
        let Some(kv) = kv_opt else {
            return Ok(None);
        };
        let lease: WriterLease = serde_json::from_slice(&kv.value)
            .map_err(|e| BackendError::Internal(format!("unmarshal lease {}: {e}", self.key)))?;
        Ok(Some((kv.mod_revision, lease)))
    }

    async fn bootstrap(&self, now: SystemTime) -> WriterDecision {
        if !self.writer_candidate {
            return self.fallback(now).await;
        }
        let mut cand: Option<NodePeer> = None;
        if !self.preferred_writer.is_empty() {
            if let Some(p) = self.peers.iter().find(|p| p.name == self.preferred_writer) {
                if check_pg(&p.pg_addr()).await {
                    cand = Some(p.clone());
                }
            }
        }
        if cand.is_none() {
            for p in &self.peers {
                if check_pg(&p.pg_addr()).await {
                    cand = Some(p.clone());
                    break;
                }
            }
        }
        let Some(chosen) = cand else {
            return self.fallback(now).await;
        };

        let next_epoch = self.state.lock().unwrap().last_seen_epoch.max(0) + 1;
        let lease = WriterLease {
            node: chosen.name.clone(),
            ip: chosen.ip.clone(),
            epoch: next_epoch,
            ttl_seconds: self.lease_ttl.as_secs(),
            updated_at: system_time_to_rfc3339(now),
            expires_at: system_time_to_rfc3339(now + self.lease_ttl),
        };
        let Ok(payload) = serde_json::to_vec(&lease) else {
            return self.fallback(now).await;
        };
        match self.backend.create(&self.key, payload, 0).await {
            Ok(_) => {
                self.remember(&lease);
                let target = self.pg_target_for(&lease.node, &lease.ip);
                WriterDecision {
                    node: lease.node,
                    ip: lease.ip,
                    target,
                    epoch: lease.epoch,
                    source: "kine-bootstrap".into(),
                    degraded: false,
                }
            }
            Err(BackendError::KeyExists) => {
                if let Ok(Some((_, cur))) = self.get_lease().await {
                    self.remember(&cur);
                    let target = self.pg_target_for(&cur.node, &cur.ip);
                    return WriterDecision {
                        node: cur.node,
                        ip: cur.ip,
                        target,
                        epoch: cur.epoch,
                        source: "kine-lease".into(),
                        degraded: false,
                    };
                }
                self.fallback(now).await
            }
            Err(_) => self.fallback(now).await,
        }
    }

    pub async fn reconcile(&self, now: SystemTime) -> WriterDecision {
        let rec = match self.get_lease().await {
            Ok(r) => r,
            Err(_) => return self.fallback(now).await,
        };

        let Some((mod_rev, lease)) = rec else {
            return self.bootstrap(now).await;
        };

        // Epoch regression fencing: reject any backend read older than the
        // highest quorum-issued epoch already observed by this node.
        {
            let st = self.state.lock().unwrap();
            if lease.epoch < st.last_seen_epoch {
                let still_valid = st.last_expires_at.map(|exp| now < exp).unwrap_or(false);
                if still_valid && !st.last_writer_ip.is_empty() {
                    let target = self.pg_target_for(&st.last_writer_node, &st.last_writer_ip);
                    return WriterDecision {
                        node: st.last_writer_node.clone(),
                        ip: st.last_writer_ip.clone(),
                        target,
                        epoch: st.last_seen_epoch,
                        source: "fenced-stale-read".into(),
                        degraded: false,
                    };
                }
                return WriterDecision {
                    node: st.last_writer_node.clone(),
                    ip: String::new(),
                    target: String::new(),
                    epoch: st.last_seen_epoch,
                    source: "fenced-stale-read-expired".into(),
                    degraded: true,
                };
            }
        }

        let expires_at = parse_rfc3339_to_system_time(&lease.expires_at).unwrap_or(UNIX_EPOCH);
        let updated_at = parse_rfc3339_to_system_time(&lease.updated_at).unwrap_or(UNIX_EPOCH);
        let expired = now >= expires_at;

        if !expired {
            self.remember(&lease);
            if self.writer_candidate
                && !self.self_node.is_empty()
                && lease.node == self.self_node
            {
                let needs_renew = now
                    .duration_since(updated_at)
                    .map(|d| d >= self.renew_interval)
                    .unwrap_or(true)
                    || expires_at
                        .duration_since(now)
                        .map(|rem| rem <= self.lease_ttl / 2)
                        .unwrap_or(true);
                if needs_renew && self.self_healthy().await {
                    let renewed = WriterLease {
                        node: self.self_node.clone(),
                        ip: self.self_ip.clone(),
                        epoch: lease.epoch,
                        ttl_seconds: self.lease_ttl.as_secs(),
                        updated_at: system_time_to_rfc3339(now),
                        expires_at: system_time_to_rfc3339(now + self.lease_ttl),
                    };
                    if let Ok(payload) = serde_json::to_vec(&renewed) {
                        if let Ok((_, _, true)) =
                            self.backend.update(&self.key, payload, mod_rev, 0).await
                        {
                            self.remember(&renewed);
                            let target = self.pg_target_for(&renewed.node, &renewed.ip);
                            return WriterDecision {
                                node: renewed.node,
                                ip: renewed.ip,
                                target,
                                epoch: renewed.epoch,
                                source: "kine-lease".into(),
                                degraded: false,
                            };
                        }
                    }
                }
            }
            let target = self.pg_target_for(&lease.node, &lease.ip);
            return WriterDecision {
                node: lease.node,
                ip: lease.ip,
                target,
                epoch: lease.epoch,
                source: "kine-lease".into(),
                degraded: false,
            };
        }

        // Expired lease: fail closed for non-candidates / unhealthy nodes so no
        // writes can be forwarded to an expired lease holder.
        if !self.self_healthy().await || self.self_node.is_empty() || self.self_ip.is_empty() {
            self.remember(&lease);
            return WriterDecision {
                node: lease.node,
                ip: String::new(),
                target: String::new(),
                epoch: lease.epoch,
                source: "fenced-lease-expired".into(),
                degraded: true,
            };
        }

        // Deterministic priority yield window to minimize CAS contention — fail
        // closed during the yield window rather than forwarding to an expired writer.
        if lease.node != self.self_node
            && !self.takeover_jitter.is_zero()
            && now
                .duration_since(expires_at)
                .map(|d| d < self.takeover_jitter)
                .unwrap_or(false)
        {
            let my_idx = self.peer_index(&self.self_node);
            for p in self.peers.iter().take(my_idx) {
                if p.name == lease.node {
                    continue;
                }
                if check_pg(&p.pg_addr()).await {
                    return WriterDecision {
                        node: lease.node,
                        ip: String::new(),
                        target: String::new(),
                        epoch: lease.epoch,
                        source: "fenced-expired-yield".into(),
                        degraded: true,
                    };
                }
            }
        }

        let last_seen = self.state.lock().unwrap().last_seen_epoch;
        let next_epoch = (lease.epoch + 1).max(last_seen + 1);
        let takeover = WriterLease {
            node: self.self_node.clone(),
            ip: self.self_ip.clone(),
            epoch: next_epoch,
            ttl_seconds: self.lease_ttl.as_secs(),
            updated_at: system_time_to_rfc3339(now),
            expires_at: system_time_to_rfc3339(now + self.lease_ttl),
        };
        let Ok(payload) = serde_json::to_vec(&takeover) else {
            return self.fallback(now).await;
        };
        match self.backend.update(&self.key, payload, mod_rev, 0).await {
            Ok((_, _, true)) => {
                self.remember(&takeover);
                let target = self.pg_target_for(&takeover.node, &takeover.ip);
                WriterDecision {
                    node: takeover.node,
                    ip: takeover.ip,
                    target,
                    epoch: takeover.epoch,
                    source: "kine-takeover".into(),
                    degraded: false,
                }
            }
            Ok((_, Some(cur_kv), false)) => {
                if let Ok(cur) = serde_json::from_slice::<WriterLease>(&cur_kv.value) {
                    self.remember(&cur);
                    let cur_exp =
                        parse_rfc3339_to_system_time(&cur.expires_at).unwrap_or(UNIX_EPOCH);
                    if now < cur_exp {
                        let target = self.pg_target_for(&cur.node, &cur.ip);
                        return WriterDecision {
                            node: cur.node,
                            ip: cur.ip,
                            target,
                            epoch: cur.epoch,
                            source: "kine-lease".into(),
                            degraded: false,
                        };
                    }
                }
                self.fallback(now).await
            }
            _ => self.fallback(now).await,
        }
    }
}

// ---------------------------------------------------------------------------
// Async L4 TCP forwarder with instant failover connection severing
// ---------------------------------------------------------------------------

struct TcpForwarder {
    name: String,
    listen: String,
    target: StdRwLock<String>,
    active: AtomicBool,
    gen_tx: watch::Sender<u64>,
}

impl TcpForwarder {
    fn new(name: impl Into<String>, listen: impl Into<String>, initial: impl Into<String>) -> Arc<Self> {
        let (gen_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            name: name.into(),
            listen: listen.into(),
            target: StdRwLock::new(initial.into()),
            active: AtomicBool::new(false),
            gen_tx,
        })
    }

    fn target(&self) -> String {
        self.target.read().unwrap().clone()
    }

    fn set_target(&self, next: &str) {
        if next.is_empty() {
            return;
        }
        let mut guard = self.target.write().unwrap();
        if *guard == next {
            return;
        }
        let old = std::mem::replace(&mut *guard, next.to_string());
        drop(guard);
        eprintln!("hanzod ha-proxy [{}]: target switched {} -> {}", self.name, old, next);
        let cur_gen = *self.gen_tx.borrow();
        let _ = self.gen_tx.send(cur_gen.wrapping_add(1));
    }

    fn clear_target(&self, reason: &str) {
        let mut guard = self.target.write().unwrap();
        if guard.is_empty() {
            return;
        }
        let old = std::mem::take(&mut *guard);
        drop(guard);
        eprintln!(
            "hanzod ha-proxy [{}]: target cleared ({}) — severing active connections from {}",
            self.name, reason, old
        );
        let cur_gen = *self.gen_tx.borrow();
        let _ = self.gen_tx.send(cur_gen.wrapping_add(1));
    }

    fn status_json(&self) -> Value {
        json!({
            "name": self.name,
            "listen": self.listen,
            "target": self.target(),
            "active": self.active.load(Ordering::Acquire),
        })
    }

    async fn serve_listener(
        self: Arc<Self>,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) {
        self.active.store(true, Ordering::Release);
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accept = listener.accept() => {
                    match accept {
                        Ok((client, _)) => {
                            let fwd = Arc::clone(&self);
                            let mut conn_shutdown = shutdown.clone();
                            let mut gen_rx = self.gen_tx.subscribe();
                            tokio::spawn(async move {
                                let target = fwd.target();
                                if target.is_empty() {
                                    return;
                                }
                                let Ok(Ok(mut backend)) = tokio::time::timeout(
                                    BACKEND_DIAL_TIMEOUT,
                                    TcpStream::connect(&target),
                                )
                                .await
                                else {
                                    return;
                                };
                                let mut client = client;
                                let _ = client.set_nodelay(true);
                                let _ = backend.set_nodelay(true);
                                tokio::select! {
                                    _ = tokio::io::copy_bidirectional(&mut client, &mut backend) => {}
                                    _ = gen_rx.changed() => {}
                                    _ = conn_shutdown.changed() => {}
                                }
                            });
                        }
                        Err(_) => {
                            if *shutdown.borrow() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
        self.active.store(false, Ordering::Release);
        let cur_gen = *self.gen_tx.borrow();
        let _ = self.gen_tx.send(cur_gen.wrapping_add(1));
    }

    async fn serve_with_retry(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                return;
            }
            match TcpListener::bind(&self.listen).await {
                Ok(ln) => {
                    self.serve_listener(ln, shutdown).await;
                    return;
                }
                Err(e) => {
                    eprintln!(
                        "hanzod ha-proxy [{}]: bind {} failed ({e}); retrying in 5s",
                        self.name, self.listen
                    );
                    tokio::select! {
                        _ = shutdown.changed() => return,
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Running in-process HA proxy handle
// ---------------------------------------------------------------------------

struct ProxySnapshot {
    node: String,
    ip: String,
    pg_writer: WriterDecision,
    pg_read: String,
    pg_zap: String,
    kv_master: String,
    s3: String,
    enso: String,
    zen: String,
    kai: String,
}

pub struct HaProxyHandle {
    running: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    snapshot: Arc<StdRwLock<ProxySnapshot>>,
    listeners: Vec<(String, Arc<TcpForwarder>)>,
    tasks: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl HaProxyHandle {
    /// Start the pure-Rust HA failover proxy on the caller's Tokio runtime
    /// (intended to be `hanzo-ha-rt`). Fails fast if any required core port
    /// (`pg_listen`, `pg_zap_listen`, `kv_listen`, `s3_listen`) cannot bind.
    pub async fn start(
        cfg: ProxyConfig,
        backend: Arc<dyn StorageBackend>,
    ) -> io::Result<Arc<Self>> {
        let (self_node, self_ip, _) = cfg.resolve_self();
        let elector = Arc::new(WriterElector::new(backend, &cfg));

        let init_dec = elector.reconcile(SystemTime::now()).await;
        // Fail closed at startup: never default to an arbitrary peer if no
        // quorum-backed writer lease is active.
        let init_pg_ip = init_dec.ip.clone();
        let init_pg_target = init_dec.target.clone();
        let init_zap = pick_zap_for_writer(&init_pg_ip).await.unwrap_or_default();
        let init_pg_read = pick_read_replica(&cfg.pg_local_addr, &cfg.peers)
            .await
            .unwrap_or_else(|| init_pg_target.clone());
        let init_kv = query_sentinel_master(&cfg.sentinels, &cfg.sentinel_name)
            .await
            .unwrap_or_else(|| "10.0.0.235:6380".into());
        let init_s3 = pick_first_http(&cfg.s3_hosts)
            .await
            .unwrap_or_else(|| cfg.s3_hosts.first().cloned().unwrap_or_default());
        let init_enso = pick_first_http(&cfg.enso_hosts)
            .await
            .unwrap_or_else(|| cfg.enso_hosts.first().cloned().unwrap_or_default());
        let init_zen = pick_first_http(&cfg.zen_hosts)
            .await
            .unwrap_or_else(|| cfg.zen_hosts.first().cloned().unwrap_or_default());
        let init_kai = pick_first_http(&cfg.kai_hosts)
            .await
            .unwrap_or_else(|| cfg.kai_hosts.first().cloned().unwrap_or_default());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let running = Arc::new(AtomicBool::new(true));

        let mut listeners: Vec<(String, Arc<TcpForwarder>)> = Vec::new();
        let mut bound_required: Vec<(Arc<TcpForwarder>, TcpListener)> = Vec::new();
        let mut optional_fwds: Vec<Arc<TcpForwarder>> = Vec::new();

        let mut add_required = |key: &str, name: &str, listen: &str, target: &str| {
            if listen.is_empty() {
                return None;
            }
            let f = TcpForwarder::new(name, listen, target);
            listeners.push((key.to_string(), Arc::clone(&f)));
            Some(f)
        };

        let pg_fwd = add_required("pg_writer", "pg-writer", &cfg.pg_listen, &init_pg_target);
        let pg_zap_fwd = add_required("pg_zap", "pg-zap-writer", &cfg.pg_zap_listen, &init_zap);
        let kv_fwd = add_required("kv_master", "hanzo-kv-master", &cfg.kv_listen, &init_kv);
        let s3_fwd = add_required("s3", "s3-gateway", &cfg.s3_listen, &init_s3);

        for f_opt in [&pg_fwd, &pg_zap_fwd, &kv_fwd, &s3_fwd] {
            if let Some(f) = f_opt {
                let ln = TcpListener::bind(&f.listen).await.map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("ha-proxy {} bind {}: {e}", f.name, f.listen),
                    )
                })?;
                bound_required.push((Arc::clone(f), ln));
            }
        }

        let mut add_optional = |key: &str, name: &str, listen: &str, target: &str| {
            if listen.is_empty() {
                return None;
            }
            let f = TcpForwarder::new(name, listen, target);
            listeners.push((key.to_string(), Arc::clone(&f)));
            optional_fwds.push(Arc::clone(&f));
            Some(f)
        };

        let pg_read_fwd = add_optional(
            "pg_read",
            "pg-read-replica",
            &cfg.pg_read_listen,
            &init_pg_read,
        );
        let enso_fwd = add_optional("enso", "ai-enso", &cfg.enso_listen, &init_enso);
        let zen_fwd = add_optional("zen", "ai-zen", &cfg.zen_listen, &init_zen);
        let kai_fwd = add_optional("kai", "ai-kai", &cfg.kai_listen, &init_kai);

        let snapshot = Arc::new(StdRwLock::new(ProxySnapshot {
            node: self_node.clone(),
            ip: self_ip.clone(),
            pg_writer: init_dec.clone(),
            pg_read: init_pg_read,
            pg_zap: init_zap,
            kv_master: init_kv,
            s3: init_s3.clone(),
            enso: init_enso.clone(),
            zen: init_zen.clone(),
            kai: init_kai.clone(),
        }));

        let mut tasks = Vec::new();
        for (fwd, ln) in bound_required {
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                fwd.serve_listener(ln, rx).await;
            }));
        }
        for fwd in optional_fwds {
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                fwd.serve_with_retry(rx).await;
            }));
        }

        // Background consensus & health reconciliation loop.
        let rec_snap = Arc::clone(&snapshot);
        let mut rec_shutdown = shutdown_rx.clone();
        let rec_cfg = cfg.clone();
        tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(rec_cfg.interval_secs.max(1)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut s3_pool = StickyHttpPool::new(init_s3.clone(), 3);
            let mut enso_pool = StickyHttpPool::new(init_enso.clone(), 3);
            let mut zen_pool = StickyHttpPool::new(init_zen.clone(), 3);
            let mut kai_pool = StickyHttpPool::new(init_kai.clone(), 3);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = rec_shutdown.changed() => {
                        if *rec_shutdown.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let dec = elector.reconcile(SystemTime::now()).await;
                        if !dec.target.is_empty() {
                            if let Some(ref f) = pg_fwd {
                                f.set_target(&dec.target);
                            }
                            let zap_target = pick_zap_for_writer(&dec.ip).await;
                            if let Some(ref f) = pg_zap_fwd {
                                match zap_target {
                                    Some(ref zt) => f.set_target(zt),
                                    None => f.clear_target("pg-zap-unreachable"),
                                }
                            }
                            let mut snap = rec_snap.write().unwrap();
                            snap.pg_writer = dec.clone();
                            snap.pg_zap = zap_target.unwrap_or_default();
                        } else {
                            if let Some(ref f) = pg_fwd {
                                f.clear_target(&dec.source);
                            }
                            if let Some(ref f) = pg_zap_fwd {
                                f.clear_target(&dec.source);
                            }
                            let mut snap = rec_snap.write().unwrap();
                            snap.pg_writer = dec.clone();
                            snap.pg_zap.clear();
                        }
                        if let Some(read_target) =
                            pick_read_replica(&rec_cfg.pg_local_addr, &rec_cfg.peers).await
                        {
                            if let Some(ref f) = pg_read_fwd {
                                f.set_target(&read_target);
                            }
                            rec_snap.write().unwrap().pg_read = read_target;
                        }
                        if let Some(kv_master) =
                            query_sentinel_master(&rec_cfg.sentinels, &rec_cfg.sentinel_name).await
                        {
                            if let Some(ref f) = kv_fwd {
                                f.set_target(&kv_master);
                            }
                            rec_snap.write().unwrap().kv_master = kv_master;
                        }
                        if let Some(s3_target) = s3_pool.reconcile(&rec_cfg.s3_hosts).await {
                            if let Some(ref f) = s3_fwd {
                                f.set_target(&s3_target);
                            }
                            rec_snap.write().unwrap().s3 = s3_target;
                        }
                        if let Some(ref f) = enso_fwd {
                            if let Some(t) = enso_pool.reconcile(&rec_cfg.enso_hosts).await {
                                f.set_target(&t);
                                rec_snap.write().unwrap().enso = t;
                            }
                        }
                        if let Some(ref f) = zen_fwd {
                            if let Some(t) = zen_pool.reconcile(&rec_cfg.zen_hosts).await {
                                f.set_target(&t);
                                rec_snap.write().unwrap().zen = t;
                            }
                        }
                        if let Some(ref f) = kai_fwd {
                            if let Some(t) = kai_pool.reconcile(&rec_cfg.kai_hosts).await {
                                f.set_target(&t);
                                rec_snap.write().unwrap().kai = t;
                            }
                        }
                    }
                }
            }
        }));

        eprintln!(
            "hanzod: native-rust HA failover proxy started (node={} pg_writer={} source={} epoch={})",
            self_node, init_dec.target, init_dec.source, init_dec.epoch
        );

        Ok(Arc::new(Self {
            running,
            shutdown_tx,
            snapshot,
            listeners,
            tasks: StdMutex::new(tasks),
        }))
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    pub fn stop(&self) {
        if !self.running.swap(false, Ordering::AcqRel) {
            return;
        }
        let _ = self.shutdown_tx.send(true);
        let handles = std::mem::take(&mut *self.tasks.lock().unwrap());
        for h in handles {
            h.abort();
        }
    }

    pub fn status_detail(&self) -> Value {
        let snap = self.snapshot.read().unwrap();
        let mut lmap = serde_json::Map::new();
        for (k, fwd) in &self.listeners {
            lmap.insert(k.clone(), fwd.status_json());
        }
        json!({
            "running": self.is_running(),
            "node": snap.node,
            "ip": snap.ip,
            "pg_writer": snap.pg_writer,
            "pg_read": snap.pg_read,
            "pg_zap": snap.pg_zap,
            "kv_master": snap.kv_master,
            "s3": snap.s3,
            "enso": snap.enso,
            "zen": snap.zen,
            "kai": snap.kai,
            "listeners": lmap,
        })
    }
}

pub fn probe_addr_open(addr: SocketAddr) -> bool {
    StdTcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::cluster::{parse_quasar_dsn, QuasarBackend};

    #[test]
    fn rfc3339_round_trip_and_go_compatibility() {
        let now = UNIX_EPOCH + Duration::new(1_765_340_400, 123_456_789);
        let s = system_time_to_rfc3339(now);
        assert!(s.ends_with('Z'));
        let parsed = parse_rfc3339_to_system_time(&s).expect("parse own");
        assert_eq!(parsed, now);

        // Parse Go RFC3339 with negative timezone offset.
        let go_tz = parse_rfc3339_to_system_time("2026-12-09T20:00:00-08:00").expect("tz");
        let go_utc = parse_rfc3339_to_system_time("2026-12-10T04:00:00Z").expect("utc");
        assert_eq!(go_tz, go_utc);
    }

    #[test]
    fn parse_peers_supports_optional_pg_port() {
        let peers = parse_peers("evo=10.0.0.57,dgx=10.0.0.19,van=10.0.0.235:5433");
        assert_eq!(peers.len(), 3);
        assert_eq!(peers[0].pg_addr(), "10.0.0.57:5432");
        assert_eq!(peers[1].pg_addr(), "10.0.0.19:5432");
        assert_eq!(peers[2].pg_addr(), "10.0.0.235:5433");
    }

    async fn spawn_mock_pg() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let h = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = ln.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 8];
                    if s.read_exact(&mut buf).await.is_ok() {
                        let _ = s.write_all(b"N").await;
                    }
                });
            }
        });
        (addr, h)
    }

    #[tokio::test]
    async fn writer_elector_bootstrap_renew_non_preempt_and_non_candidate() {
        let (pg1, h1) = spawn_mock_pg().await;
        let (pg2, h2) = spawn_mock_pg().await;

        let dir = tempfile::tempdir().unwrap();
        let dsn = format!(
            "quasar://{}?node-id=evo&quorum=1&sync=false",
            dir.path().display()
        );
        let qcfg = parse_quasar_dsn(&dsn).unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(QuasarBackend::open(qcfg).await.unwrap());
        backend.start().await.unwrap();

        let peers_spec = format!("evo=127.0.0.1:{},dgx=127.0.0.1:{}", pg1.port(), pg2.port());
        let mut cfg_evo = ProxyConfig::default();
        cfg_evo.node_id = "evo".into();
        cfg_evo.peers = parse_peers(&peers_spec);
        cfg_evo.preferred_writer = "evo".into();
        cfg_evo.writer_candidate = true;

        let mut cfg_van = cfg_evo.clone();
        cfg_van.node_id = "dgx".into();
        cfg_van.writer_candidate = false;

        let elector_evo = WriterElector::new(Arc::clone(&backend), &cfg_evo);
        let elector_van = WriterElector::new(Arc::clone(&backend), &cfg_van);

        let t0 = SystemTime::now();
        // Non-candidate never bootstraps.
        let d_van0 = elector_van.reconcile(t0).await;
        assert_ne!(d_van0.source, "kine-bootstrap");

        // Candidate bootstraps epoch=1 cleanly.
        let d_evo1 = elector_evo.reconcile(t0).await;
        assert_eq!(d_evo1.source, "kine-bootstrap");
        assert_eq!(d_evo1.node, "evo");
        assert_eq!(d_evo1.epoch, 1);

        // Non-candidate observes authoritative lease.
        let d_van1 = elector_van.reconcile(t0 + Duration::from_secs(1)).await;
        assert_eq!(d_van1.source, "kine-lease");
        assert_eq!(d_van1.node, "evo");
        assert_eq!(d_van1.epoch, 1);

        // Holder renews in place keeping epoch=1.
        let d_evo2 = elector_evo.reconcile(t0 + Duration::from_secs(6)).await;
        assert_eq!(d_evo2.source, "kine-lease");
        assert_eq!(d_evo2.epoch, 1);

        // Expired lease taken over by candidate dgx at epoch=2.
        let mut cfg_dgx = cfg_evo.clone();
        cfg_dgx.node_id = "dgx".into();
        cfg_dgx.writer_candidate = true;
        let elector_dgx = WriterElector::new(Arc::clone(&backend), &cfg_dgx);
        let d_dgx = elector_dgx.reconcile(t0 + Duration::from_secs(30)).await;
        assert_eq!(d_dgx.source, "kine-takeover");
        assert_eq!(d_dgx.node, "dgx");
        assert_eq!(d_dgx.epoch, 2);

        backend.stop().await;
        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn tcp_forwarder_proxies_and_hot_swaps_target() {
        let echo1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = echo1.local_addr().unwrap();
        let t1 = tokio::spawn(async move {
            if let Ok((mut s, _)) = echo1.accept().await {
                let _ = s.write_all(b"backend-1").await;
            }
        });
        let echo2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = echo2.local_addr().unwrap();
        let t2 = tokio::spawn(async move {
            if let Ok((mut s, _)) = echo2.accept().await {
                let _ = s.write_all(b"backend-2").await;
            }
        });

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = ln.local_addr().unwrap();
        let fwd = TcpForwarder::new("test-fwd", proxy_addr.to_string(), addr1.to_string());
        let (tx, rx) = watch::channel(false);
        let srv = tokio::spawn(Arc::clone(&fwd).serve_listener(ln, rx));

        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        let mut buf = [0u8; 16];
        let n = c1.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"backend-1");

        fwd.set_target(&addr2.to_string());
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        let n2 = c2.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"backend-2");

        let _ = tx.send(true);
        let _ = srv.await;
        t1.abort();
        t2.abort();
    }

    #[tokio::test]
    async fn fail_closed_when_quorum_lost_and_lease_expired() {
        let (pg1, h1) = spawn_mock_pg().await;
        let (pg2, h2) = spawn_mock_pg().await;

        let dir = tempfile::tempdir().unwrap();
        let dsn = format!(
            "quasar://{}?node-id=evo&quorum=1&sync=false",
            dir.path().display()
        );
        let qcfg = parse_quasar_dsn(&dsn).unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(QuasarBackend::open(qcfg).await.unwrap());
        backend.start().await.unwrap();

        let peers_spec = format!("evo=127.0.0.1:{},dgx=127.0.0.1:{}", pg1.port(), pg2.port());
        let mut cfg_evo = ProxyConfig::default();
        cfg_evo.node_id = "evo".into();
        cfg_evo.peers = parse_peers(&peers_spec);
        cfg_evo.preferred_writer = "evo".into();
        cfg_evo.writer_candidate = true;
        cfg_evo.pg_lease_ttl_secs = 15;

        let mut cfg_ro = cfg_evo.clone();
        cfg_ro.node_id = "dgx".into();
        cfg_ro.writer_candidate = false;

        let elector_evo = WriterElector::new(Arc::clone(&backend), &cfg_evo);
        let elector_ro = WriterElector::new(Arc::clone(&backend), &cfg_ro);

        let t0 = SystemTime::now();

        // Non-candidate before any lease exists MUST fail closed (never probe peers).
        let d_empty = elector_ro.reconcile(t0).await;
        assert!(d_empty.target.is_empty(), "expected empty target, got {d_empty:?}");
        assert_eq!(d_empty.source, "fenced-no-quorum");
        assert!(d_empty.degraded);

        // Candidate bootstraps epoch=1 lease valid until t0+15s.
        let d_boot = elector_evo.reconcile(t0).await;
        assert_eq!(d_boot.source, "kine-bootstrap");
        assert_eq!(d_boot.epoch, 1);
        assert!(!d_boot.target.is_empty());

        // Non-candidate observes active lease.
        let d_obs = elector_ro.reconcile(t0 + Duration::from_secs(2)).await;
        assert_eq!(d_obs.source, "kine-lease");
        assert_eq!(d_obs.target, d_boot.target);

        // Simulated quorum loss INSIDE lease window MUST also fail closed.
        let d_fb_ok = elector_ro.fallback(t0 + Duration::from_secs(5)).await;
        assert!(d_fb_ok.target.is_empty(), "expected fenced target on quorum loss, got {d_fb_ok:?}");
        assert_eq!(d_fb_ok.source, "fenced-no-quorum");
        assert!(d_fb_ok.degraded);

        // Simulated quorum loss AFTER lease expiry MUST fail closed.
        let d_fb_exp = elector_ro.fallback(t0 + Duration::from_secs(20)).await;
        assert!(d_fb_exp.target.is_empty(), "expected fenced target, got {d_fb_exp:?}");
        assert_eq!(d_fb_exp.source, "fenced-no-quorum");
        assert!(d_fb_exp.degraded);

        // Reconcile on non-candidate after lease expiry MUST fail closed.
        let d_exp = elector_ro.reconcile(t0 + Duration::from_secs(20)).await;
        assert!(d_exp.target.is_empty(), "expected fenced expired target, got {d_exp:?}");
        assert_eq!(d_exp.source, "fenced-lease-expired");
        assert!(d_exp.degraded);

        backend.stop().await;
        h1.abort();
        h2.abort();
    }

    #[tokio::test]
    async fn clear_target_severs_active_stale_writer_connections() {
        // Hold-open backend that stays connected until severed by proxy.
        let hold_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hold_addr = hold_ln.local_addr().unwrap();
        let hold_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = hold_ln.accept().await else { break };
                tokio::spawn(async move {
                    let _ = s.write_all(b"ready").await;
                    let mut sink = [0u8; 64];
                    loop {
                        match s.read(&mut sink).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                });
            }
        });

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = ln.local_addr().unwrap();
        let fwd = TcpForwarder::new("pg-writer", proxy_addr.to_string(), hold_addr.to_string());
        let (tx, rx) = watch::channel(false);
        let srv = tokio::spawn(Arc::clone(&fwd).serve_listener(ln, rx));

        // Open persistent client connection and confirm data flows.
        let mut active_conn = TcpStream::connect(proxy_addr).await.unwrap();
        let mut buf = [0u8; 16];
        let n = active_conn.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ready");

        // Fence the forwarder: active connection MUST receive EOF promptly.
        fwd.clear_target("fenced-no-quorum");
        assert!(fwd.target().is_empty());
        let eof = tokio::time::timeout(Duration::from_secs(2), active_conn.read(&mut buf))
            .await
            .expect("active connection was not severed on clear_target")
            .unwrap();
        assert_eq!(eof, 0, "expected EOF on severed stale-writer connection");

        // Subsequent new connections while fenced MUST be dropped immediately.
        let mut blocked = TcpStream::connect(proxy_addr).await.unwrap();
        let blocked_n = tokio::time::timeout(Duration::from_secs(2), blocked.read(&mut buf))
            .await
            .expect("fenced connection should close immediately")
            .unwrap();
        assert_eq!(blocked_n, 0);

        let _ = tx.send(true);
        let _ = srv.await;
        hold_task.abort();
    }

    #[tokio::test]
    async fn sticky_http_pool_hysteresis_prevents_transient_flapping() {
        let mut pool = StickyHttpPool::new("127.0.0.1:1".into(), 3);
        let peers = vec!["127.0.0.1:1".into()];
        // First 2 failures must hold current target (no spurious transition).
        assert_eq!(pool.reconcile(&peers).await.as_deref(), Some("127.0.0.1:1"));
        assert_eq!(pool.consecutive_failures, 1);
        assert_eq!(pool.reconcile(&peers).await.as_deref(), Some("127.0.0.1:1"));
        assert_eq!(pool.consecutive_failures, 2);
        // 3rd consecutive failure reaches threshold and attempts failover.
        assert_eq!(pool.reconcile(&peers).await, None);
        assert_eq!(pool.consecutive_failures, 3);
    }
}

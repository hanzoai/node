// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Pure native Rust local-loopback HA failover proxy embedded directly inside
//! `hanzod`'s isolated `hanzo-ha-proxy-rt` Tokio runtime (zero Go FFI, zero separate
//! `hanzo-ha-proxy` daemon, decoupled from `hanzo-ha-rt` consensus/disk I/O).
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
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};

pub const DEFAULT_WRITER_LEASE_KEY: &str = "/hanzo/ha/pg/writer";
pub const DEFAULT_LEASE_TTL_SECS: u64 = 15;
pub const DEFAULT_RENEW_INTERVAL_SECS: u64 = 4;
pub const DEFAULT_TAKEOVER_JITTER_SECS: u64 = 2;
pub const DEFAULT_PEERS: &str = "evo=10.0.0.57,dgx=10.0.0.19,van=10.0.0.235:5433";
pub const DEFAULT_SENTINELS: &str = "10.0.0.57:26379,10.0.0.19:26379,10.0.0.235:26379";
pub const DEFAULT_S3_HOSTS: &str = "10.0.0.57:9000,10.0.0.19:9000,10.0.0.235:9000";
pub const DEFAULT_JITTER_PCT: u8 = 25;
pub const DEFAULT_FAIL_THRESHOLD: u32 = 3;
pub const DEFAULT_RECOVER_THRESHOLD: u32 = 2;
pub const DEFAULT_HEALTH_CACHE_TTL_MS: u64 = 1000;
pub const DEFAULT_DIAL_MAX_RETRIES: usize = 2;
pub const DEFAULT_DIAL_DEADLINE_MS: u64 = 2000;
pub const DEFAULT_DRAIN_TIMEOUT_SECS: u64 = 5;

const PG_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const KV_PROBE_TIMEOUT: Duration = Duration::from_millis(1000);
const HTTP_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(1200);
const PROBE_SCAN_DEADLINE: Duration = Duration::from_millis(2500);
const BACKEND_DIAL_TIMEOUT: Duration = Duration::from_secs(2);
const DIAL_RETRY_BASE_BACKOFF: Duration = Duration::from_millis(75);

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
    pub jitter_pct: u8,
    pub fail_threshold: u32,
    pub recover_threshold: u32,
    pub health_cache_ttl_ms: u64,
    pub dial_max_retries: usize,
    pub dial_deadline_ms: u64,
    pub drain_timeout_secs: u64,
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
            jitter_pct: DEFAULT_JITTER_PCT,
            fail_threshold: DEFAULT_FAIL_THRESHOLD,
            recover_threshold: DEFAULT_RECOVER_THRESHOLD,
            health_cache_ttl_ms: DEFAULT_HEALTH_CACHE_TTL_MS,
            dial_max_retries: DEFAULT_DIAL_MAX_RETRIES,
            dial_deadline_ms: DEFAULT_DIAL_DEADLINE_MS,
            drain_timeout_secs: DEFAULT_DRAIN_TIMEOUT_SECS,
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
        let u64_opt = |env_key: &str, json_key: &str| -> Option<u64> {
            if let Some(v) = env_fn(env_key) {
                if let Ok(n) = v.trim().parse::<u64>() {
                    return Some(n);
                }
            }
            pjson.get(json_key).and_then(|v| v.as_u64())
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
        if let Some(v) = u64_opt("HANZO_HA_PROXY_PG_LEASE_TTL_SECS", "pg_lease_ttl_secs")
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
        if let Some(v) = u64_opt("HANZO_HA_PROXY_INTERVAL_SECS", "interval_secs").filter(|&n| n > 0)
        {
            cfg.interval_secs = v;
        }
        if let Some(v) = u64_opt("HANZO_HA_PROXY_JITTER_PCT", "jitter_pct") {
            cfg.jitter_pct = (v.min(50)) as u8;
        }
        if let Some(v) = u64_opt("HANZO_HA_PROXY_FAIL_THRESHOLD", "fail_threshold").filter(|&n| n > 0)
        {
            cfg.fail_threshold = v as u32;
        }
        if let Some(v) =
            u64_opt("HANZO_HA_PROXY_RECOVER_THRESHOLD", "recover_threshold").filter(|&n| n > 0)
        {
            cfg.recover_threshold = v as u32;
        }
        if let Some(v) = u64_opt("HANZO_HA_PROXY_HEALTH_CACHE_TTL_MS", "health_cache_ttl_ms") {
            cfg.health_cache_ttl_ms = v;
        }
        if let Some(v) =
            u64_opt("HANZO_HA_PROXY_DIAL_MAX_RETRIES", "dial_max_retries").filter(|&n| n > 0)
        {
            cfg.dial_max_retries = (v as usize).min(5);
        }
        if let Some(v) =
            u64_opt("HANZO_HA_PROXY_DIAL_DEADLINE_MS", "dial_deadline_ms").filter(|&n| n >= 100)
        {
            cfg.dial_deadline_ms = v;
        }
        if let Some(v) = u64_opt("HANZO_HA_PROXY_DRAIN_TIMEOUT_SECS", "drain_timeout_secs") {
            cfg.drain_timeout_secs = v;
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
// Propagated deadlines, bounded retries, and jittered probe scheduling
// ---------------------------------------------------------------------------

/// Compute the remaining time budget before `deadline`, capped at `cap`.
/// Returns `None` once `deadline` has elapsed so callers fail fast.
pub fn remaining_budget(deadline: Instant, cap: Duration) -> Option<Duration> {
    let rem = deadline.checked_duration_since(Instant::now())?;
    if rem.is_zero() {
        return None;
    }
    Some(rem.min(cap))
}

/// Dial a TCP backend with bounded retries strictly capped by a single
/// propagated `deadline` (no timeout multiplication across retry attempts).
pub async fn dial_with_retry_deadline(
    addr: &str,
    max_attempts: usize,
    deadline: Instant,
    base_backoff: Duration,
) -> io::Result<TcpStream> {
    let attempts = max_attempts.max(1);
    let mut last_err = io::Error::new(io::ErrorKind::TimedOut, "dial deadline expired");
    for attempt in 0..attempts {
        let Some(budget) = remaining_budget(deadline, BACKEND_DIAL_TIMEOUT) else {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "dial deadline expired"));
        };
        match tokio::time::timeout(budget, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last_err = e,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("dial {addr} exceeded propagated deadline"),
                ));
            }
        }
        if attempt + 1 < attempts {
            let step = base_backoff.saturating_mul((attempt as u32) + 1);
            let Some(sleep_for) = remaining_budget(deadline, step) else {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "dial deadline expired"));
            };
            tokio::time::sleep(sleep_for).await;
        }
    }
    Err(last_err)
}

fn fnv1a_64(parts: &[&str]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for &b in part.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    if h == 0 { 0x9e37_79b9_7f4a_7c15 } else { h }
}

/// Zero-dependency per-node, per-service jittered probe scheduler preventing
/// synchronized fleet-wide probe storms across `[ai-zen]`, `[s3-gateway]`,
/// `[sql]`, and sibling services.
#[derive(Debug, Clone)]
pub struct JitterSchedule {
    base: Duration,
    max_jitter: Duration,
    state: u64,
}

impl JitterSchedule {
    pub fn for_service(node_id: &str, service: &str, base: Duration, jitter_pct: u8) -> Self {
        let pct = jitter_pct.min(50) as u128;
        let base_ms = base.as_millis().max(1);
        let max_jitter_ms = (base_ms * pct) / 100;
        let seed = fnv1a_64(&[node_id, service]);
        Self {
            base,
            max_jitter: Duration::from_millis(max_jitter_ms as u64),
            state: seed,
        }
    }

    fn next_u64(&mut self) -> u64 {
        // SplitMix64 step — fast, high-entropy, deterministic in tests.
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Initial stagger offset in `[0, base)` so services started together do not
    /// fire their first reconciliation probes in lockstep.
    pub fn initial_delay(&mut self) -> Duration {
        if self.max_jitter.is_zero() {
            return Duration::ZERO;
        }
        let span_ms = self.base.as_millis().max(1) as u64;
        Duration::from_millis(self.next_u64() % span_ms)
    }

    /// Next jittered interval strictly bounded within
    /// `[base - max_jitter, base + max_jitter]`.
    pub fn next_delay(&mut self) -> Duration {
        let max_ms = self.max_jitter.as_millis() as u64;
        if max_ms == 0 {
            return self.base;
        }
        let base_ms = self.base.as_millis() as u64;
        let span = max_ms.saturating_mul(2).saturating_add(1);
        let offset = self.next_u64() % span;
        let delay_ms = base_ms
            .saturating_sub(max_ms)
            .saturating_add(offset)
            .max(1);
        Duration::from_millis(delay_ms)
    }

    pub fn bounds(&self) -> (Duration, Duration) {
        let low = self.base.saturating_sub(self.max_jitter).max(Duration::from_millis(1));
        let high = self.base.saturating_add(self.max_jitter);
        (low, high)
    }
}

// ---------------------------------------------------------------------------
// Shared health-state cache (deduplicates probes across proxy subsystems)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeKind {
    Pg,
    Kv,
    Http,
    Tcp,
}

impl ProbeKind {
    fn as_str(self) -> &'static str {
        match self {
            ProbeKind::Pg => "pg",
            ProbeKind::Kv => "kv",
            ProbeKind::Http => "http",
            ProbeKind::Tcp => "tcp",
        }
    }
}

#[derive(Debug, Clone)]
pub struct CachedHealth {
    pub healthy: bool,
    pub checked_at: Instant,
    pub consecutive_ok: u32,
    pub consecutive_err: u32,
    pub latency_ms: u64,
}

pub struct HealthCache {
    ttl: Duration,
    entries: StdRwLock<HashMap<(ProbeKind, String), CachedHealth>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl HealthCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: StdRwLock::new(HashMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    #[allow(dead_code)]
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    pub fn get_fresh(&self, kind: ProbeKind, addr: &str, now: Instant) -> Option<CachedHealth> {
        if self.ttl.is_zero() {
            return None;
        }
        let guard = self.entries.read().unwrap();
        let entry = guard.get(&(kind, addr.to_string()))?;
        if now.saturating_duration_since(entry.checked_at) < self.ttl {
            self.hits.fetch_add(1, Ordering::Relaxed);
            Some(entry.clone())
        } else {
            None
        }
    }

    pub fn record(
        &self,
        kind: ProbeKind,
        addr: &str,
        healthy: bool,
        now: Instant,
        latency: Duration,
    ) -> CachedHealth {
        let mut guard = self.entries.write().unwrap();
        let prev = guard.get(&(kind, addr.to_string()));
        let (consecutive_ok, consecutive_err) = if healthy {
            (prev.map(|p| p.consecutive_ok).unwrap_or(0).saturating_add(1), 0)
        } else {
            (0, prev.map(|p| p.consecutive_err).unwrap_or(0).saturating_add(1))
        };
        let next = CachedHealth {
            healthy,
            checked_at: now,
            consecutive_ok,
            consecutive_err,
            latency_ms: latency.as_millis() as u64,
        };
        guard.insert((kind, addr.to_string()), next.clone());
        next
    }

    pub fn invalidate(&self, kind: ProbeKind, addr: &str) {
        self.entries.write().unwrap().remove(&(kind, addr.to_string()));
    }

    pub async fn probe_cached<F, Fut>(
        &self,
        kind: ProbeKind,
        addr: &str,
        probe: F,
    ) -> bool
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let now = Instant::now();
        if let Some(hit) = self.get_fresh(kind, addr, now) {
            return hit.healthy;
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();
        let healthy = probe().await;
        let finished = Instant::now();
        self.record(kind, addr, healthy, finished, finished.saturating_duration_since(started));
        healthy
    }

    pub fn snapshot_json(&self) -> Value {
        let now = Instant::now();
        let guard = self.entries.read().unwrap();
        let mut entries = serde_json::Map::new();
        for ((kind, addr), v) in guard.iter() {
            let age_ms = now.saturating_duration_since(v.checked_at).as_millis() as u64;
            entries.insert(
                format!("{}:{addr}", kind.as_str()),
                json!({
                    "healthy": v.healthy,
                    "age_ms": age_ms,
                    "consecutive_ok": v.consecutive_ok,
                    "consecutive_err": v.consecutive_err,
                    "latency_ms": v.latency_ms,
                }),
            );
        }
        json!({
            "ttl_ms": self.ttl.as_millis() as u64,
            "hits": self.hits(),
            "misses": self.misses(),
            "entries": entries,
        })
    }
}

// ---------------------------------------------------------------------------
// Async protocol-aware health probes (pure native Rust, zero subprocesses)
// ---------------------------------------------------------------------------

/// PostgreSQL SSLRequest (`length=8, code=80877103`) expecting `'N'` or `'S'`.
#[allow(dead_code)]
pub async fn check_pg(addr: &str) -> bool {
    check_pg_with_deadline(addr, Instant::now() + PG_PROBE_TIMEOUT).await
}

pub async fn check_pg_with_deadline(addr: &str, deadline: Instant) -> bool {
    let Some(budget) = remaining_budget(deadline, PG_PROBE_TIMEOUT) else {
        return false;
    };
    let fut = async {
        let mut s = TcpStream::connect(addr).await.ok()?;
        let ssl_req: [u8; 8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];
        s.write_all(&ssl_req).await.ok()?;
        let mut resp = [0u8; 1];
        s.read_exact(&mut resp).await.ok()?;
        Some(resp[0] == b'N' || resp[0] == b'S')
    };
    tokio::time::timeout(budget, fut)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

/// Hanzo KV RESP `PING` expecting `+PONG`.
#[allow(dead_code)]
pub async fn check_kv(addr: &str) -> bool {
    check_kv_with_deadline(addr, Instant::now() + KV_PROBE_TIMEOUT).await
}

pub async fn check_kv_with_deadline(addr: &str, deadline: Instant) -> bool {
    let Some(budget) = remaining_budget(deadline, KV_PROBE_TIMEOUT) else {
        return false;
    };
    let fut = async {
        let mut s = TcpStream::connect(addr).await.ok()?;
        s.write_all(b"*1\r\n$4\r\nPING\r\n").await.ok()?;
        let mut buf = [0u8; 32];
        let n = s.read(&mut buf).await.ok()?;
        let reply = std::str::from_utf8(&buf[..n]).unwrap_or("");
        Some(reply.contains("+PONG"))
    };
    tokio::time::timeout(budget, fut)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

async fn query_sentinel_one(
    sentinel_addr: &str,
    master_name: &str,
    deadline: Instant,
) -> Option<String> {
    let budget = remaining_budget(deadline, KV_PROBE_TIMEOUT)?;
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
    tokio::time::timeout(budget, fut).await.ok().flatten()
}

#[allow(dead_code)]
pub async fn query_sentinel_master(sentinels: &[String], master_name: &str) -> Option<String> {
    let cache = HealthCache::new(Duration::ZERO);
    query_sentinel_master_cached(
        sentinels,
        master_name,
        &cache,
        Instant::now() + PROBE_SCAN_DEADLINE,
    )
    .await
}

pub async fn query_sentinel_master_cached(
    sentinels: &[String],
    master_name: &str,
    cache: &HealthCache,
    deadline: Instant,
) -> Option<String> {
    if sentinels.is_empty() {
        return None;
    }
    let mut handles = Vec::with_capacity(sentinels.len());
    for s in sentinels {
        let addr = s.clone();
        let name = master_name.to_string();
        handles.push(tokio::spawn(async move {
            query_sentinel_one(&addr, &name, deadline).await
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
        if votes.get(m).copied().unwrap_or(0) >= quorum
            && cache
                .probe_cached(ProbeKind::Kv, m, || check_kv_with_deadline(m, deadline))
                .await
        {
            return Some(m.clone());
        }
    }
    for m in &order {
        if cache
            .probe_cached(ProbeKind::Kv, m, || check_kv_with_deadline(m, deadline))
            .await
        {
            return Some(m.clone());
        }
    }
    None
}

/// Lightweight HTTP `HEAD / HTTP/1.0` accepting any valid status `< 500`.
#[allow(dead_code)]
pub async fn check_http(addr: &str) -> bool {
    check_http_with_deadline(addr, Instant::now() + HTTP_PROBE_TIMEOUT).await
}

pub async fn check_http_with_deadline(addr: &str, deadline: Instant) -> bool {
    let Some(budget) = remaining_budget(deadline, HTTP_PROBE_TIMEOUT) else {
        return false;
    };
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
    tokio::time::timeout(budget, fut)
        .await
        .ok()
        .flatten()
        .unwrap_or(false)
}

#[allow(dead_code)]
pub async fn check_tcp(addr: &str) -> bool {
    check_tcp_with_deadline(addr, Instant::now() + TCP_PROBE_TIMEOUT).await
}

pub async fn check_tcp_with_deadline(addr: &str, deadline: Instant) -> bool {
    let Some(budget) = remaining_budget(deadline, TCP_PROBE_TIMEOUT) else {
        return false;
    };
    tokio::time::timeout(budget, TcpStream::connect(addr))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackendHealthState {
    Healthy,
    Unhealthy { consecutive_ok: u32 },
}

/// Sticky backend selector with both consecutive-failure hysteresis and
/// consecutive-success recovery hysteresis.
///
/// - Never preempts a healthy active target.
/// - Requires `fail_threshold` consecutive misses before failing over away from
///   the active target (prevents flapping on transient probe blips).
/// - Once a backend records a failure, requires `recover_threshold` consecutive
///   healthy probes before it becomes eligible for promotion again.
struct StickyHttpPool {
    current: String,
    consecutive_failures: u32,
    fail_threshold: u32,
    recover_threshold: u32,
    states: HashMap<String, BackendHealthState>,
}

impl StickyHttpPool {
    fn new(initial: String, fail_threshold: u32) -> Self {
        Self::with_hysteresis(initial, fail_threshold, DEFAULT_RECOVER_THRESHOLD)
    }

    fn with_hysteresis(initial: String, fail_threshold: u32, recover_threshold: u32) -> Self {
        Self {
            current: initial,
            consecutive_failures: 0,
            fail_threshold: fail_threshold.max(1),
            recover_threshold: recover_threshold.max(1),
            states: HashMap::new(),
        }
    }

    fn observe(&mut self, addr: &str, ok: bool) -> bool {
        let entry = self
            .states
            .entry(addr.to_string())
            .or_insert(BackendHealthState::Healthy);
        if ok {
            match entry {
                BackendHealthState::Healthy => true,
                BackendHealthState::Unhealthy { consecutive_ok } => {
                    *consecutive_ok = consecutive_ok.saturating_add(1);
                    if *consecutive_ok >= self.recover_threshold {
                        *entry = BackendHealthState::Healthy;
                        true
                    } else {
                        false
                    }
                }
            }
        } else {
            *entry = BackendHealthState::Unhealthy { consecutive_ok: 0 };
            false
        }
    }

    async fn reconcile_with<F, Fut>(&mut self, addrs: &[String], mut probe: F) -> Option<String>
    where
        F: FnMut(&str) -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        if !self.current.is_empty() {
            let ok = probe(&self.current).await;
            if ok {
                let cur = self.current.clone();
                self.observe(&cur, true);
                self.consecutive_failures = 0;
                return Some(cur);
            }
            let cur = self.current.clone();
            self.observe(&cur, false);
            self.consecutive_failures += 1;
            if self.consecutive_failures < self.fail_threshold {
                return Some(cur);
            }
        }

        // Failover scan: prefer healthy/recovered alternate candidates first,
        // then check current last if it recovers cleanly.
        let mut promoted: Option<String> = None;
        for a in addrs {
            if a.is_empty() || *a == self.current {
                continue;
            }
            let ok = probe(a).await;
            let eligible = self.observe(a, ok);
            if eligible && promoted.is_none() {
                promoted = Some(a.clone());
                break;
            }
        }
        if let Some(next) = promoted {
            self.current = next.clone();
            self.consecutive_failures = 0;
            return Some(next);
        }
        None
    }

    async fn reconcile(&mut self, addrs: &[String]) -> Option<String> {
        let deadline = Instant::now() + PROBE_SCAN_DEADLINE;
        self.reconcile_with(addrs, |addr| {
            let a = addr.to_string();
            async move { check_http_with_deadline(&a, deadline).await }
        })
        .await
    }

    async fn reconcile_cached(
        &mut self,
        addrs: &[String],
        kind: ProbeKind,
        cache: &HealthCache,
        deadline: Instant,
    ) -> Option<String> {
        self.reconcile_with(addrs, |addr| {
            let a = addr.to_string();
            async move {
                cache
                    .probe_cached(kind, &a, || async {
                        match kind {
                            ProbeKind::Http => check_http_with_deadline(&a, deadline).await,
                            ProbeKind::Pg => check_pg_with_deadline(&a, deadline).await,
                            ProbeKind::Kv => check_kv_with_deadline(&a, deadline).await,
                            ProbeKind::Tcp => check_tcp_with_deadline(&a, deadline).await,
                        }
                    })
                    .await
            }
        })
        .await
    }
}

async fn pick_first_http_cached(
    addrs: &[String],
    cache: &HealthCache,
    deadline: Instant,
) -> Option<String> {
    for a in addrs {
        if !a.is_empty()
            && cache
                .probe_cached(ProbeKind::Http, a, || check_http_with_deadline(a, deadline))
                .await
        {
            return Some(a.clone());
        }
    }
    None
}

async fn pick_read_replica_cached(
    local_addr: &str,
    peers: &[NodePeer],
    cache: &HealthCache,
    deadline: Instant,
) -> Option<String> {
    if !local_addr.is_empty()
        && cache
            .probe_cached(ProbeKind::Pg, local_addr, || {
                check_pg_with_deadline(local_addr, deadline)
            })
            .await
    {
        return Some(local_addr.to_string());
    }
    for p in peers {
        let cand = p.pg_addr();
        if cache
            .probe_cached(ProbeKind::Pg, &cand, || {
                check_pg_with_deadline(&cand, deadline)
            })
            .await
        {
            return Some(cand);
        }
    }
    None
}

async fn pick_zap_for_writer_cached(
    writer_ip: &str,
    cache: &HealthCache,
    deadline: Instant,
) -> Option<String> {
    if writer_ip.is_empty() {
        return None;
    }
    let primary = format!("{writer_ip}:9651");
    if cache
        .probe_cached(ProbeKind::Tcp, &primary, || {
            check_tcp_with_deadline(&primary, deadline)
        })
        .await
    {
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
    health_cache: Arc<HealthCache>,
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
        Self::with_health_cache(
            backend,
            cfg,
            Arc::new(HealthCache::new(Duration::from_millis(
                cfg.health_cache_ttl_ms,
            ))),
        )
    }

    pub fn with_health_cache(
        backend: Arc<dyn StorageBackend>,
        cfg: &ProxyConfig,
        health_cache: Arc<HealthCache>,
    ) -> Self {
        let (self_node, self_ip, self_pg_port) = cfg.resolve_self();
        Self {
            backend,
            health_cache,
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

    async fn check_pg_cached(&self, addr: &str, deadline: Instant) -> bool {
        self.health_cache
            .probe_cached(ProbeKind::Pg, addr, || check_pg_with_deadline(addr, deadline))
            .await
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

    async fn self_healthy(&self, deadline: Instant) -> bool {
        if !self.writer_candidate || self.self_ip.is_empty() {
            return false;
        }
        let addr = format!("{}:{}", self.self_ip, self.self_pg_port);
        if self.check_pg_cached(&addr, deadline).await {
            self.state.lock().unwrap().local_unhealthy_hits = 0;
            true
        } else {
            self.state.lock().unwrap().local_unhealthy_hits += 1;
            false
        }
    }

    /// Fail-closed fallback when quorum / consensus storage is unavailable.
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

    async fn bootstrap(&self, now: SystemTime, deadline: Instant) -> WriterDecision {
        if !self.writer_candidate {
            return self.fallback(now).await;
        }
        let mut cand: Option<NodePeer> = None;
        if !self.preferred_writer.is_empty() {
            if let Some(p) = self.peers.iter().find(|p| p.name == self.preferred_writer) {
                if self.check_pg_cached(&p.pg_addr(), deadline).await {
                    cand = Some(p.clone());
                }
            }
        }
        if cand.is_none() {
            for p in &self.peers {
                if self.check_pg_cached(&p.pg_addr(), deadline).await {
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
        let deadline = Instant::now() + PROBE_SCAN_DEADLINE;
        let rec = match self.get_lease().await {
            Ok(r) => r,
            Err(_) => return self.fallback(now).await,
        };

        let Some((mod_rev, lease)) = rec else {
            return self.bootstrap(now, deadline).await;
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
                if needs_renew && self.self_healthy(deadline).await {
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
        if !self.self_healthy(deadline).await || self.self_node.is_empty() || self.self_ip.is_empty() {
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
                if self.check_pg_cached(&p.pg_addr(), deadline).await {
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
// Async L4 TCP forwarder with fail-closed severing, bounded retries, & draining
// ---------------------------------------------------------------------------

struct ConnGuard {
    active_conns: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if self.active_conns.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.drain_notify.notify_waiters();
        }
    }
}

struct TcpForwarder {
    name: String,
    listen: String,
    target: StdRwLock<String>,
    active: AtomicBool,
    draining: AtomicBool,
    sever_on_switch: bool,
    drain_timeout: Duration,
    dial_max_retries: usize,
    dial_deadline: Duration,
    active_conns: Arc<AtomicUsize>,
    drain_notify: Arc<Notify>,
    gen_tx: watch::Sender<u64>,
}

impl TcpForwarder {
    fn new(
        name: impl Into<String>,
        listen: impl Into<String>,
        initial: impl Into<String>,
    ) -> Arc<Self> {
        Self::with_options(
            name,
            listen,
            initial,
            true,
            Duration::from_secs(DEFAULT_DRAIN_TIMEOUT_SECS),
            DEFAULT_DIAL_MAX_RETRIES,
            Duration::from_millis(DEFAULT_DIAL_DEADLINE_MS),
        )
    }

    fn with_options(
        name: impl Into<String>,
        listen: impl Into<String>,
        initial: impl Into<String>,
        sever_on_switch: bool,
        drain_timeout: Duration,
        dial_max_retries: usize,
        dial_deadline: Duration,
    ) -> Arc<Self> {
        let (gen_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            name: name.into(),
            listen: listen.into(),
            target: StdRwLock::new(initial.into()),
            active: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            sever_on_switch,
            drain_timeout,
            dial_max_retries: dial_max_retries.max(1),
            dial_deadline: dial_deadline.max(Duration::from_millis(50)),
            active_conns: Arc::new(AtomicUsize::new(0)),
            drain_notify: Arc::new(Notify::new()),
            gen_tx,
        })
    }

    fn target(&self) -> String {
        self.target.read().unwrap().clone()
    }

    fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::Acquire)
    }

    fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    fn sever_active(&self) {
        let cur_gen = *self.gen_tx.borrow();
        let _ = self.gen_tx.send(cur_gen.wrapping_add(1));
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
        eprintln!(
            "hanzod ha-proxy [{}]: target switched {} -> {} (sever_on_switch={})",
            self.name, old, next, self.sever_on_switch
        );
        if self.sever_on_switch {
            self.sever_active();
        }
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
        self.sever_active();
    }

    fn status_json(&self) -> Value {
        json!({
            "name": self.name,
            "listen": self.listen,
            "target": self.target(),
            "active": self.active.load(Ordering::Acquire),
            "draining": self.is_draining(),
            "active_connections": self.active_connections(),
        })
    }

    async fn wait_for_drain(&self) {
        if self.active_connections() == 0 {
            return;
        }
        if self.drain_timeout.is_zero() {
            return;
        }
        let deadline = Instant::now() + self.drain_timeout;
        while self.active_connections() > 0 {
            let notified = self.drain_notify.notified();
            if self.active_connections() == 0 {
                break;
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if tokio::time::timeout(rem, notified).await.is_err() {
                break;
            }
        }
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
                            let mut gen_rx = self.gen_tx.subscribe();
                            self.active_conns.fetch_add(1, Ordering::AcqRel);
                            let conn_guard = ConnGuard {
                                active_conns: Arc::clone(&self.active_conns),
                                drain_notify: Arc::clone(&self.drain_notify),
                            };
                            tokio::spawn(async move {
                                let _guard = conn_guard;
                                let target = fwd.target();
                                if target.is_empty() {
                                    return;
                                }
                                let deadline = Instant::now() + fwd.dial_deadline;
                                let dial_res = tokio::select! {
                                    res = dial_with_retry_deadline(
                                        &target,
                                        fwd.dial_max_retries,
                                        deadline,
                                        DIAL_RETRY_BASE_BACKOFF,
                                    ) => Some(res),
                                    _ = gen_rx.changed() => None,
                                };
                                let Some(Ok(mut backend)) = dial_res else {
                                    return;
                                };
                                let mut client = client;
                                let _ = client.set_nodelay(true);
                                let _ = backend.set_nodelay(true);
                                tokio::select! {
                                    _ = tokio::io::copy_bidirectional(&mut client, &mut backend) => {}
                                    _ = gen_rx.changed() => {}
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
        // Stop accepting new connections immediately, then drain in-flight
        // connections cleanly up to `drain_timeout` before severing stragglers.
        drop(listener);
        self.active.store(false, Ordering::Release);
        self.draining.store(true, Ordering::Release);
        self.wait_for_drain().await;
        self.sever_active();
        self.draining.store(false, Ordering::Release);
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

struct DedicatedProxyRuntime(Option<tokio::runtime::Runtime>);

impl DedicatedProxyRuntime {
    fn take(&mut self) -> Option<tokio::runtime::Runtime> {
        self.0.take()
    }
}

impl Drop for DedicatedProxyRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_background();
        }
    }
}

pub struct HaProxyHandle {
    running: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    snapshot: Arc<StdRwLock<ProxySnapshot>>,
    health_cache: Arc<HealthCache>,
    listeners: Vec<(String, Arc<TcpForwarder>)>,
    tasks: StdMutex<Vec<tokio::task::JoinHandle<()>>>,
    dedicated_rt: StdMutex<Option<DedicatedProxyRuntime>>,
    jitter_pct: u8,
    drain_timeout_secs: u64,
}

async fn sleep_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    if delay.is_zero() {
        return false;
    }
    tokio::select! {
        _ = shutdown.changed() => *shutdown.borrow(),
        _ = tokio::time::sleep(delay) => *shutdown.borrow(),
    }
}

impl HaProxyHandle {
    /// Start the pure-Rust HA failover proxy on its own dedicated isolated Tokio
    /// runtime (`hanzo-ha-proxy-rt`) so Quasar consensus or ZAPDB disk I/O on
    /// `hanzo-ha-rt` can never stall TCP packet forwarding. Fails fast if any
    /// required core port (`pg_listen`, `pg_zap_listen`, `kv_listen`, `s3_listen`)
    /// cannot bind.
    pub async fn start(
        cfg: ProxyConfig,
        backend: Arc<dyn StorageBackend>,
    ) -> io::Result<Arc<Self>> {
        let proxy_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .thread_name("hanzo-ha-proxy-rt")
            .enable_all()
            .build()
            .map_err(|e| io::Error::other(format!("ha-proxy runtime: {e}")))?;
        let mut rt_guard = DedicatedProxyRuntime(Some(proxy_rt));
        let proxy_handle = rt_guard.0.as_ref().unwrap().handle().clone();

        let boot_res = proxy_handle
            .spawn(async move { Self::start_on_current_runtime(cfg, backend).await })
            .await
            .map_err(|e| io::Error::other(format!("ha-proxy boot join: {e}")))
            .and_then(|r| r);

        match boot_res {
            Ok(handle) => {
                *handle.dedicated_rt.lock().unwrap() = Some(rt_guard);
                Ok(handle)
            }
            Err(err) => {
                if let Some(rt) = rt_guard.take() {
                    let _ = tokio::task::spawn_blocking(move || {
                        rt.shutdown_timeout(Duration::from_secs(1));
                    })
                    .await;
                }
                Err(err)
            }
        }
    }

    async fn start_on_current_runtime(
        cfg: ProxyConfig,
        backend: Arc<dyn StorageBackend>,
    ) -> io::Result<Arc<Self>> {
        let (self_node, self_ip, _) = cfg.resolve_self();
        let health_cache = Arc::new(HealthCache::new(Duration::from_millis(
            cfg.health_cache_ttl_ms,
        )));
        let elector = Arc::new(WriterElector::with_health_cache(
            backend,
            &cfg,
            Arc::clone(&health_cache),
        ));

        let init_deadline = Instant::now() + PROBE_SCAN_DEADLINE;
        let init_dec = elector.reconcile(SystemTime::now()).await;
        // Fail closed at startup: never default to an arbitrary peer if no
        // quorum-backed writer lease is active.
        let init_pg_ip = init_dec.ip.clone();
        let init_pg_target = init_dec.target.clone();
        let init_zap = pick_zap_for_writer_cached(&init_pg_ip, &health_cache, init_deadline)
            .await
            .unwrap_or_default();
        let init_pg_read = pick_read_replica_cached(
            &cfg.pg_local_addr,
            &cfg.peers,
            &health_cache,
            init_deadline,
        )
        .await
        .unwrap_or_else(|| init_pg_target.clone());
        let init_kv = query_sentinel_master_cached(
            &cfg.sentinels,
            &cfg.sentinel_name,
            &health_cache,
            init_deadline,
        )
        .await
        .unwrap_or_else(|| "10.0.0.235:6380".into());
        let init_s3 = pick_first_http_cached(&cfg.s3_hosts, &health_cache, init_deadline)
            .await
            .unwrap_or_else(|| cfg.s3_hosts.first().cloned().unwrap_or_default());
        let init_enso = pick_first_http_cached(&cfg.enso_hosts, &health_cache, init_deadline)
            .await
            .unwrap_or_else(|| cfg.enso_hosts.first().cloned().unwrap_or_default());
        let init_zen = pick_first_http_cached(&cfg.zen_hosts, &health_cache, init_deadline)
            .await
            .unwrap_or_else(|| cfg.zen_hosts.first().cloned().unwrap_or_default());
        let init_kai = pick_first_http_cached(&cfg.kai_hosts, &health_cache, init_deadline)
            .await
            .unwrap_or_else(|| cfg.kai_hosts.first().cloned().unwrap_or_default());

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let running = Arc::new(AtomicBool::new(true));
        let drain_timeout = Duration::from_secs(cfg.drain_timeout_secs);
        let dial_deadline = Duration::from_millis(cfg.dial_deadline_ms);

        let mut listeners: Vec<(String, Arc<TcpForwarder>)> = Vec::new();
        let mut bound_required: Vec<(Arc<TcpForwarder>, TcpListener)> = Vec::new();
        let mut optional_fwds: Vec<Arc<TcpForwarder>> = Vec::new();

        let mut add_required =
            |key: &str, name: &str, listen: &str, target: &str, sever_on_switch: bool| {
                if listen.is_empty() {
                    return None;
                }
                let f = TcpForwarder::with_options(
                    name,
                    listen,
                    target,
                    sever_on_switch,
                    drain_timeout,
                    cfg.dial_max_retries,
                    dial_deadline,
                );
                listeners.push((key.to_string(), Arc::clone(&f)));
                Some(f)
            };

        // Writer paths MUST immediately sever stale connections on switch/fence.
        let pg_fwd = add_required("pg_writer", "pg-writer", &cfg.pg_listen, &init_pg_target, true);
        let pg_zap_fwd = add_required(
            "pg_zap",
            "pg-zap-writer",
            &cfg.pg_zap_listen,
            &init_zap,
            true,
        );
        let kv_fwd = add_required(
            "kv_master",
            "hanzo-kv-master",
            &cfg.kv_listen,
            &init_kv,
            true,
        );
        // Stateless HTTP / S3 / read paths drain existing connections on target rotation.
        let s3_fwd = add_required("s3", "s3-gateway", &cfg.s3_listen, &init_s3, false);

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
            let f = TcpForwarder::with_options(
                name,
                listen,
                target,
                false,
                drain_timeout,
                cfg.dial_max_retries,
                dial_deadline,
            );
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
            pg_read: init_pg_read.clone(),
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

        let base_interval = Duration::from_secs(cfg.interval_secs.max(1));
        let fail_threshold = cfg.fail_threshold;
        let recover_threshold = cfg.recover_threshold;
        let jitter_pct = cfg.jitter_pct;

        // 1. Independent jittered [sql] writer + ZAP quorum reconciliation loop.
        {
            let snap = Arc::clone(&snapshot);
            let cache = Arc::clone(&health_cache);
            let mut rx = shutdown_rx.clone();
            let mut sched = JitterSchedule::for_service(&self_node, "sql", base_interval, jitter_pct);
            tasks.push(tokio::spawn(async move {
                if sleep_or_shutdown(sched.initial_delay(), &mut rx).await {
                    return;
                }
                loop {
                    let deadline = Instant::now() + PROBE_SCAN_DEADLINE;
                    let dec = elector.reconcile(SystemTime::now()).await;
                    if !dec.target.is_empty() {
                        if let Some(ref f) = pg_fwd {
                            f.set_target(&dec.target);
                        }
                        let zap_target = pick_zap_for_writer_cached(&dec.ip, &cache, deadline).await;
                        if let Some(ref f) = pg_zap_fwd {
                            match zap_target {
                                Some(ref zt) => f.set_target(zt),
                                None => f.clear_target("pg-zap-unreachable"),
                            }
                        }
                        let mut s = snap.write().unwrap();
                        s.pg_writer = dec;
                        s.pg_zap = zap_target.unwrap_or_default();
                    } else {
                        if let Some(ref f) = pg_fwd {
                            f.clear_target(&dec.source);
                        }
                        if let Some(ref f) = pg_zap_fwd {
                            f.clear_target(&dec.source);
                        }
                        let mut s = snap.write().unwrap();
                        s.pg_writer = dec;
                        s.pg_zap.clear();
                    }
                    if sleep_or_shutdown(sched.next_delay(), &mut rx).await {
                        break;
                    }
                }
            }));
        }

        // 2. Independent jittered [sql-read] sticky read-replica loop.
        if let Some(pg_read_fwd) = pg_read_fwd {
            let snap = Arc::clone(&snapshot);
            let cache = Arc::clone(&health_cache);
            let mut rx = shutdown_rx.clone();
            let mut sched =
                JitterSchedule::for_service(&self_node, "sql-read", base_interval, jitter_pct);
            let mut read_addrs = Vec::new();
            if !cfg.pg_local_addr.is_empty() {
                read_addrs.push(cfg.pg_local_addr.clone());
            }
            for p in &cfg.peers {
                let cand = p.pg_addr();
                if !read_addrs.contains(&cand) {
                    read_addrs.push(cand);
                }
            }
            let mut pool = StickyHttpPool::with_hysteresis(
                init_pg_read,
                fail_threshold,
                recover_threshold,
            );
            tasks.push(tokio::spawn(async move {
                if sleep_or_shutdown(sched.initial_delay(), &mut rx).await {
                    return;
                }
                loop {
                    let deadline = Instant::now() + PROBE_SCAN_DEADLINE;
                    if let Some(t) = pool
                        .reconcile_cached(&read_addrs, ProbeKind::Pg, &cache, deadline)
                        .await
                    {
                        pg_read_fwd.set_target(&t);
                        snap.write().unwrap().pg_read = t;
                    }
                    if sleep_or_shutdown(sched.next_delay(), &mut rx).await {
                        break;
                    }
                }
            }));
        }

        // 3. Independent jittered [kv] sentinel master loop.
        if let Some(kv_fwd) = kv_fwd {
            let snap = Arc::clone(&snapshot);
            let cache = Arc::clone(&health_cache);
            let mut rx = shutdown_rx.clone();
            let sentinels = cfg.sentinels.clone();
            let sentinel_name = cfg.sentinel_name.clone();
            let mut sched = JitterSchedule::for_service(&self_node, "kv", base_interval, jitter_pct);
            tasks.push(tokio::spawn(async move {
                if sleep_or_shutdown(sched.initial_delay(), &mut rx).await {
                    return;
                }
                loop {
                    let deadline = Instant::now() + PROBE_SCAN_DEADLINE;
                    if let Some(kv_master) =
                        query_sentinel_master_cached(&sentinels, &sentinel_name, &cache, deadline)
                            .await
                    {
                        kv_fwd.set_target(&kv_master);
                        snap.write().unwrap().kv_master = kv_master;
                    }
                    if sleep_or_shutdown(sched.next_delay(), &mut rx).await {
                        break;
                    }
                }
            }));
        }

        // 4. Independent jittered sticky HTTP loops for [s3-gateway], [ai-enso], [ai-zen], [ai-kai].
        let spawn_http_pool = |tasks: &mut Vec<tokio::task::JoinHandle<()>>,
                               svc_name: &'static str,
                               fwd: Option<Arc<TcpForwarder>>,
                               initial: String,
                               hosts: Vec<String>,
                               set_snap: fn(&mut ProxySnapshot, String)| {
            let Some(fwd) = fwd else {
                return;
            };
            let snap = Arc::clone(&snapshot);
            let cache = Arc::clone(&health_cache);
            let mut rx = shutdown_rx.clone();
            let mut sched =
                JitterSchedule::for_service(&self_node, svc_name, base_interval, jitter_pct);
            let mut pool =
                StickyHttpPool::with_hysteresis(initial, fail_threshold, recover_threshold);
            tasks.push(tokio::spawn(async move {
                if sleep_or_shutdown(sched.initial_delay(), &mut rx).await {
                    return;
                }
                loop {
                    let deadline = Instant::now() + PROBE_SCAN_DEADLINE;
                    if let Some(t) = pool
                        .reconcile_cached(&hosts, ProbeKind::Http, &cache, deadline)
                        .await
                    {
                        fwd.set_target(&t);
                        set_snap(&mut snap.write().unwrap(), t);
                    }
                    if sleep_or_shutdown(sched.next_delay(), &mut rx).await {
                        break;
                    }
                }
            }));
        };

        spawn_http_pool(&mut tasks, "s3-gateway", s3_fwd, init_s3, cfg.s3_hosts.clone(), |s, t| {
            s.s3 = t
        });
        spawn_http_pool(&mut tasks, "ai-enso", enso_fwd, init_enso, cfg.enso_hosts.clone(), |s, t| {
            s.enso = t
        });
        spawn_http_pool(&mut tasks, "ai-zen", zen_fwd, init_zen, cfg.zen_hosts.clone(), |s, t| {
            s.zen = t
        });
        spawn_http_pool(&mut tasks, "ai-kai", kai_fwd, init_kai, cfg.kai_hosts.clone(), |s, t| {
            s.kai = t
        });

        eprintln!(
            "hanzod: native-rust HA failover proxy started (node={} pg_writer={} source={} epoch={} jitter_pct={} drain_timeout={}s)",
            self_node, init_dec.target, init_dec.source, init_dec.epoch, jitter_pct, cfg.drain_timeout_secs
        );

        Ok(Arc::new(Self {
            running,
            shutdown_tx,
            snapshot,
            health_cache,
            listeners,
            tasks: StdMutex::new(tasks),
            dedicated_rt: StdMutex::new(None),
            jitter_pct,
            drain_timeout_secs: cfg.drain_timeout_secs,
        }))
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Gracefully stop accepting new connections, drain in-flight connections
    /// up to `timeout`, and abort any straggling background tasks.
    pub async fn stop_graceful(&self, timeout: Duration) {
        if !self.running.swap(false, Ordering::AcqRel) {
            return;
        }
        let _ = self.shutdown_tx.send(true);
        let handles = std::mem::take(&mut *self.tasks.lock().unwrap());
        let deadline = Instant::now() + timeout + Duration::from_millis(250);
        for mut h in handles {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                h.abort();
                continue;
            };
            if tokio::time::timeout(rem, &mut h).await.is_err() {
                h.abort();
            }
        }
        let proxy_rt = {
            let mut guard = self.dedicated_rt.lock().unwrap();
            guard.take().and_then(|mut w| w.take())
        };
        if let Some(proxy_rt) = proxy_rt {
            let _ = tokio::task::spawn_blocking(move || {
                proxy_rt.shutdown_timeout(Duration::from_millis(200));
            })
            .await;
        }
    }

    #[allow(dead_code)]
    pub fn stop(&self) {
        if !self.running.swap(false, Ordering::AcqRel) {
            return;
        }
        let _ = self.shutdown_tx.send(true);
        let handles = std::mem::take(&mut *self.tasks.lock().unwrap());
        for h in handles {
            h.abort();
        }
        let _ = self.dedicated_rt.lock().unwrap().take();
    }

    pub fn status_detail(&self) -> Value {
        let snap = self.snapshot.read().unwrap();
        let mut lmap = serde_json::Map::new();
        for (k, fwd) in &self.listeners {
            lmap.insert(k.clone(), fwd.status_json());
        }
        json!({
            "running": self.is_running(),
            "runtime": "hanzo-ha-proxy-rt",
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
            "jitter_pct": self.jitter_pct,
            "drain_timeout_secs": self.drain_timeout_secs,
            "health_cache": self.health_cache.snapshot_json(),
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

    #[test]
    fn jitter_schedule_bounds_and_decorrelation() {
        let base = Duration::from_secs(2);
        let mut s_evo_zen = JitterSchedule::for_service("evo", "ai-zen", base, 25);
        let mut s_dgx_zen = JitterSchedule::for_service("dgx", "ai-zen", base, 25);
        let mut s_van_zen = JitterSchedule::for_service("van", "ai-zen", base, 25);
        let mut s_dgx_s3 = JitterSchedule::for_service("dgx", "s3-gateway", base, 25);
        let mut s_dgx_sql = JitterSchedule::for_service("dgx", "sql", base, 25);

        let (low, high) = s_dgx_zen.bounds();
        assert_eq!(low, Duration::from_millis(1500));
        assert_eq!(high, Duration::from_millis(2500));

        // Initial stagger offsets across nodes and services must not all synchronize.
        let init_delays = [
            s_evo_zen.initial_delay(),
            s_dgx_zen.initial_delay(),
            s_van_zen.initial_delay(),
            s_dgx_s3.initial_delay(),
            s_dgx_sql.initial_delay(),
        ];
        for d in init_delays {
            assert!(d < base, "initial delay {d:?} exceeded base {base:?}");
        }
        assert!(
            init_delays.iter().collect::<std::collections::HashSet<_>>().len() >= 4,
            "expected decorrelated startup delays across nodes/services, got {init_delays:?}"
        );

        // Subsequent delays must stay strictly within [base - 25%, base + 25%] and vary.
        let mut samples = std::collections::HashSet::new();
        for _ in 0..32 {
            let d = s_dgx_zen.next_delay();
            assert!(d >= low && d <= high, "delay {d:?} outside [{low:?}, {high:?}]");
            samples.insert(d);
        }
        assert!(samples.len() > 8, "expected jittered spread, got only {} unique values", samples.len());

        // Zero jitter produces exact base interval.
        let mut exact = JitterSchedule::for_service("dgx", "ai-zen", base, 0);
        assert_eq!(exact.initial_delay(), Duration::ZERO);
        assert_eq!(exact.next_delay(), base);
    }

    #[tokio::test]
    async fn sticky_pool_enforces_failure_and_recovery_hysteresis() {
        let peers = vec!["a:8081".to_string(), "b:8081".to_string()];
        let mut pool = StickyHttpPool::with_hysteresis("a:8081".into(), 3, 2);
        let health: Arc<StdMutex<HashMap<String, bool>>> = Arc::new(StdMutex::new(HashMap::from([
            ("a:8081".into(), true),
            ("b:8081".into(), false),
        ])));

        let probe_fn = |map: Arc<StdMutex<HashMap<String, bool>>>| {
            move |addr: &str| {
                let ok = map.lock().unwrap().get(addr).copied().unwrap_or(false);
                async move { ok }
            }
        };

        // Sticky routing: healthy primary stays pinned.
        assert_eq!(
            pool.reconcile_with(&peers, probe_fn(Arc::clone(&health))).await.as_deref(),
            Some("a:8081")
        );

        // Mark b unhealthy once explicitly so recovery hysteresis applies to b.
        pool.observe("b:8081", false);

        // Primary fails twice -> failure hysteresis holds a:8081.
        health.lock().unwrap().insert("a:8081".into(), false);
        health.lock().unwrap().insert("b:8081".into(), true);
        assert_eq!(
            pool.reconcile_with(&peers, probe_fn(Arc::clone(&health))).await.as_deref(),
            Some("a:8081")
        );
        assert_eq!(
            pool.reconcile_with(&peers, probe_fn(Arc::clone(&health))).await.as_deref(),
            Some("a:8081")
        );

        // 3rd failure hits fail_threshold=3 and probes b:8081:
        // b has only 1 consecutive pass (< recover_threshold=2), so it is NOT promoted yet!
        assert_eq!(
            pool.reconcile_with(&peers, probe_fn(Arc::clone(&health))).await,
            None
        );

        // Next tick: b passes its 2nd consecutive check (== recover_threshold) and is promoted!
        assert_eq!(
            pool.reconcile_with(&peers, probe_fn(Arc::clone(&health))).await.as_deref(),
            Some("b:8081")
        );

        // Primary a comes back healthy, but sticky routing MUST NOT preempt healthy b!
        health.lock().unwrap().insert("a:8081".into(), true);
        assert_eq!(
            pool.reconcile_with(&peers, probe_fn(Arc::clone(&health))).await.as_deref(),
            Some("b:8081")
        );
    }

    #[tokio::test]
    async fn shared_health_cache_deduplicates_probes_and_honors_ttl_and_invalidation() {
        let cache = HealthCache::new(Duration::from_millis(80));
        let calls = Arc::new(AtomicUsize::new(0));

        let c1 = Arc::clone(&calls);
        let ok1 = cache
            .probe_cached(ProbeKind::Http, "10.0.0.19:8081", || async move {
                c1.fetch_add(1, Ordering::SeqCst);
                true
            })
            .await;
        assert!(ok1);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(cache.misses(), 1);
        assert_eq!(cache.hits(), 0);

        // Second caller within TTL MUST reuse cached state without invoking probe closure.
        let c2 = Arc::clone(&calls);
        let ok2 = cache
            .probe_cached(ProbeKind::Http, "10.0.0.19:8081", || async move {
                c2.fetch_add(1, Ordering::SeqCst);
                false
            })
            .await;
        assert!(ok2);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(cache.hits(), 1);

        // Explicit invalidation forces a fresh probe immediately.
        cache.invalidate(ProbeKind::Http, "10.0.0.19:8081");
        let c3 = Arc::clone(&calls);
        let ok3 = cache
            .probe_cached(ProbeKind::Http, "10.0.0.19:8081", || async move {
                c3.fetch_add(1, Ordering::SeqCst);
                false
            })
            .await;
        assert!(!ok3);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Waiting past TTL refreshes entry automatically.
        tokio::time::sleep(Duration::from_millis(95)).await;
        let c4 = Arc::clone(&calls);
        let ok4 = cache
            .probe_cached(ProbeKind::Http, "10.0.0.19:8081", || async move {
                c4.fetch_add(1, Ordering::SeqCst);
                true
            })
            .await;
        assert!(ok4);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn dial_with_retry_propagates_deadline_and_bounds_attempts() {
        // Already-expired deadline MUST fail immediately with TimedOut.
        let expired = Instant::now() - Duration::from_millis(1);
        let err = dial_with_retry_deadline("127.0.0.1:1", 3, expired, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // Bounded retry stays within total propagated deadline even when target is refused.
        let start = Instant::now();
        let deadline = start + Duration::from_millis(120);
        let res = dial_with_retry_deadline("127.0.0.1:1", 5, deadline, Duration::from_millis(40)).await;
        assert!(res.is_err());
        assert!(
            start.elapsed() < Duration::from_millis(350),
            "retry exceeded propagated deadline: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn tcp_forwarder_graceful_draining_completes_inflight_and_bounds_stragglers() {
        // 1. In-flight connection completes cleanly during graceful drain window.
        let backend_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_ln.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = backend_ln.accept().await {
                let mut req = [0u8; 4];
                let _ = s.read_exact(&mut req).await;
                tokio::time::sleep(Duration::from_millis(80)).await;
                let _ = s.write_all(b"done").await;
            }
        });

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = ln.local_addr().unwrap();
        let fwd = TcpForwarder::with_options(
            "ai-zen",
            proxy_addr.to_string(),
            backend_addr.to_string(),
            false,
            Duration::from_millis(400),
            2,
            Duration::from_millis(500),
        );
        let (tx, rx) = watch::channel(false);
        let srv = tokio::spawn(Arc::clone(&fwd).serve_listener(ln, rx));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        // Wait briefly so proxy has accepted & entered copy_bidirectional.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(fwd.active_connections(), 1);

        // Initiate graceful drain: in-flight request MUST still receive "done".
        let _ = tx.send(true);
        let mut resp = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(1), client.read_exact(&mut resp))
            .await
            .expect("in-flight connection was prematurely severed during graceful drain")
            .unwrap();
        assert_eq!(&resp, b"done");
        drop(client);

        tokio::time::timeout(Duration::from_secs(1), srv)
            .await
            .expect("listener did not finish draining after in-flight connection closed")
            .unwrap();
        assert_eq!(fwd.active_connections(), 0);
        backend_task.abort();

        // 2. Stuck straggler connection MUST be force-severed when drain_timeout expires.
        let stuck_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stuck_addr = stuck_ln.local_addr().unwrap();
        let stuck_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = stuck_ln.accept().await {
                let _ = s.write_all(b"ok").await;
                let mut sink = [0u8; 16];
                while let Ok(n) = s.read(&mut sink).await {
                    if n == 0 {
                        break;
                    }
                }
            }
        });

        let ln2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr2 = ln2.local_addr().unwrap();
        let fwd2 = TcpForwarder::with_options(
            "s3-gateway",
            proxy_addr2.to_string(),
            stuck_addr.to_string(),
            false,
            Duration::from_millis(120),
            1,
            Duration::from_millis(500),
        );
        let (tx2, rx2) = watch::channel(false);
        let srv2 = tokio::spawn(Arc::clone(&fwd2).serve_listener(ln2, rx2));

        let mut straggler = TcpStream::connect(proxy_addr2).await.unwrap();
        let mut b2 = [0u8; 2];
        straggler.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b2, b"ok");

        let drain_start = Instant::now();
        let _ = tx2.send(true);
        let eof = tokio::time::timeout(Duration::from_secs(1), straggler.read(&mut b2))
            .await
            .expect("straggler was not severed after drain timeout")
            .unwrap();
        assert_eq!(eof, 0);
        assert!(
            drain_start.elapsed() >= Duration::from_millis(90),
            "straggler severed too early before drain window: {:?}",
            drain_start.elapsed()
        );
        tokio::time::timeout(Duration::from_secs(1), srv2).await.unwrap().unwrap();
        stuck_task.abort();
    }
}

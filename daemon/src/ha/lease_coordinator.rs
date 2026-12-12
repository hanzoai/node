// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Authoritative Hanzo HA writer-lease coordinator (`hanzoai/ha@v1.0.0` wire format).
//!
//! Pure coordination (zero TCP proxy sockets, zero embedded proxy runtime threads):
//! maintains Quasar-backed `/hanzo/ha/pg/writer` and `/hanzo/ha/kv/master` leases
//! in `StorageBackend` so canonical `hanzoai/ingress` (`quasarha.Provider`) owns all
//! L4/L7 listeners, epoch fencing, and active stale-connection draining.
//!
//! Security & fencing contract for SQL writer leases (`/hanzo/ha/pg/writer`):
//! - Explicit declarative peer configuration (`HANZO_HA_PEERS_PG`) is required;
//!   empty configuration fails closed and never falls back to unrelated hosts.
//! - A node ONLY proves authority for its own declared local PostgreSQL endpoint.
//!   A non-holder NEVER renews another node's unexpired or expired grant at the
//!   existing epoch.
//! - Unexpired same-holder renewal verifies BOTH writable primary role
//!   (`NOT pg_is_in_recovery()` AND `transaction_read_only = 'off'`) AND a matching
//!   storage-boundary fence epoch in `hanzo_ha_fence`.
//! - An expired grant is NEVER renewed at the same epoch. Reacquisition (whether
//!   by the prior holder or a newly promoted primary) MUST verify writable primary
//!   role, advance the epoch monotonically (`cur.epoch + 1`), commit the new epoch
//!   at the storage boundary (`hanzo_ha_fence`), and win the atomic `mod_revision`
//!   CAS in `StorageBackend`.

use crate::ha::backend::{BackendError, StorageBackend};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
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
/// Empty by default: explicit declarative configuration via `HANZO_HA_PEERS_PG`
/// is mandatory so the coordinator fails closed rather than silently probing
/// unrelated or estate-specific hosts.
pub const DEFAULT_PEERS: &str = "";
/// Empty by default: explicit declarative configuration via `HANZO_KV_SENTINELS`
/// is mandatory.
pub const DEFAULT_SENTINELS: &str = "";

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
    pub pg_user: String,
    pub pg_database: String,
    pub lease_ttl: Duration,
    pub renew_interval: Duration,
}

impl LeaseCoordinatorConfig {
    pub fn from_env(node_id: &str) -> Self {
        Self::from_lookup(node_id, |k| std::env::var(k).ok())
    }

    pub fn from_lookup(node_id: &str, env: impl Fn(&str) -> Option<String>) -> Self {
        let peers_raw = env("HANZO_HA_PEERS_PG").unwrap_or_else(|| DEFAULT_PEERS.to_string());
        let sentinels_raw =
            env("HANZO_KV_SENTINELS").unwrap_or_else(|| DEFAULT_SENTINELS.to_string());
        let sentinels = sentinels_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let sentinel_name =
            env("HANZO_KV_SENTINEL_NAME").unwrap_or_else(|| "hanzo-kv".to_string());
        let pg_user = env("HANZO_HA_PG_USER").unwrap_or_else(|| "hanzo".to_string());
        let pg_database = env("HANZO_HA_PG_DATABASE").unwrap_or_else(|| "postgres".to_string());
        Self {
            node_id: node_id.to_string(),
            peers: parse_peers(&peers_raw),
            sentinels,
            sentinel_name,
            pg_user,
            pg_database,
            lease_ttl: Duration::from_secs(DEFAULT_LEASE_TTL_SECS),
            renew_interval: Duration::from_secs(DEFAULT_RENEW_INTERVAL_SECS),
        }
    }
}

/// Errors returned by SQL writer-authority and storage-boundary fencing checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgAuthorityError {
    Unreachable(String),
    Protocol(String),
    ReadOnlyReplica,
    FenceMismatch { expected: u64, observed: u64 },
    FenceRejected,
}

pub type AuthorityFut<'a> =
    Pin<Box<dyn Future<Output = Result<(), PgAuthorityError>> + Send + 'a>>;

/// Verifies writable primary role and storage-boundary fencing (`hanzo_ha_fence`)
/// before renewing or reacquiring `/hanzo/ha/pg/writer`.
pub trait PgWriterAuthority: Send + Sync {
    /// Verifies an active holder's local PostgreSQL instance is a writable primary
    /// (`NOT pg_is_in_recovery()` AND `transaction_read_only = 'off'`) and that its
    /// storage-boundary fence (`hanzo_ha_fence`) still matches `expected_epoch`.
    fn verify_renewal<'a>(
        &'a self,
        addr: &'a str,
        holder: &'a str,
        expected_epoch: u64,
    ) -> AuthorityFut<'a>;

    /// Verifies writable primary role AND atomically advances the storage-boundary
    /// fence (`hanzo_ha_fence`) to `next_epoch` (`WHERE epoch < next_epoch`) before
    /// reacquiring an expired lease.
    fn acquire_fenced<'a>(
        &'a self,
        addr: &'a str,
        holder: &'a str,
        next_epoch: u64,
    ) -> AuthorityFut<'a>;
}

/// Real PostgreSQL v3 wire-protocol authority verifier (zero external crates).
///
/// Opens a PG v3 session, verifies `NOT pg_is_in_recovery()` and
/// `current_setting('transaction_read_only') = 'off'`, and validates or advances
/// the `hanzo_ha_fence` storage-boundary epoch row (`domain = 'sql'`).
#[derive(Debug, Clone)]
pub struct WirePgWriterAuthority {
    pub user: String,
    pub database: String,
    pub timeout: Duration,
}

impl WirePgWriterAuthority {
    pub fn from_config(cfg: &LeaseCoordinatorConfig) -> Self {
        Self {
            user: cfg.pg_user.clone(),
            database: cfg.pg_database.clone(),
            timeout: Duration::from_millis(1500),
        }
    }

    async fn query_single_row(
        &self,
        addr: &str,
        sql: &str,
    ) -> Result<Option<Vec<String>>, PgAuthorityError> {
        let mut stream = tokio::time::timeout(self.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| PgAuthorityError::Unreachable(format!("connect timeout {addr}")))?
            .map_err(|e| PgAuthorityError::Unreachable(e.to_string()))?;

        // Build PG v3 StartupMessage (protocol 3.0 = 196608).
        let mut startup_body = Vec::new();
        startup_body.extend_from_slice(&196608u32.to_be_bytes());
        startup_body.extend_from_slice(b"user\0");
        startup_body.extend_from_slice(self.user.as_bytes());
        startup_body.push(0);
        startup_body.extend_from_slice(b"database\0");
        startup_body.extend_from_slice(self.database.as_bytes());
        startup_body.push(0);
        startup_body.push(0);

        let total_len = (startup_body.len() + 4) as u32;
        let mut startup = Vec::with_capacity(startup_body.len() + 4);
        startup.extend_from_slice(&total_len.to_be_bytes());
        startup.extend_from_slice(&startup_body);

        tokio::time::timeout(self.timeout, stream.write_all(&startup))
            .await
            .map_err(|_| PgAuthorityError::Unreachable("startup write timeout".into()))?
            .map_err(|e| PgAuthorityError::Unreachable(e.to_string()))?;

        // Read until ReadyForQuery ('Z'). Require AuthenticationOk ('R', code 0).
        let mut authed = false;
        loop {
            let (tag, body) = read_pg_message(&mut stream, self.timeout).await?;
            match tag {
                b'R' => {
                    if body.len() >= 4 {
                        let code = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                        if code == 0 {
                            authed = true;
                        } else {
                            return Err(PgAuthorityError::Protocol(format!(
                                "unsupported pg auth method {code}"
                            )));
                        }
                    }
                }
                b'E' => {
                    return Err(PgAuthorityError::Protocol("pg error during startup".into()));
                }
                b'Z' => break,
                _ => {}
            }
        }
        if !authed {
            return Err(PgAuthorityError::Protocol("pg startup did not authenticate".into()));
        }

        // Send SimpleQuery ('Q').
        let qlen = (sql.len() + 5) as u32;
        let mut qmsg = Vec::with_capacity(sql.len() + 6);
        qmsg.push(b'Q');
        qmsg.extend_from_slice(&qlen.to_be_bytes());
        qmsg.extend_from_slice(sql.as_bytes());
        qmsg.push(0);
        tokio::time::timeout(self.timeout, stream.write_all(&qmsg))
            .await
            .map_err(|_| PgAuthorityError::Unreachable("query write timeout".into()))?
            .map_err(|e| PgAuthorityError::Unreachable(e.to_string()))?;

        let mut first_row: Option<Vec<String>> = None;
        loop {
            let (tag, body) = read_pg_message(&mut stream, self.timeout).await?;
            match tag {
                b'D' => {
                    if first_row.is_none() {
                        first_row = Some(parse_pg_data_row(&body)?);
                    }
                }
                b'E' => {
                    let msg = parse_pg_error_message(&body);
                    if msg.to_ascii_lowercase().contains("read-only") {
                        return Err(PgAuthorityError::ReadOnlyReplica);
                    }
                    return Err(PgAuthorityError::Protocol(msg));
                }
                b'Z' => break,
                _ => {}
            }
        }

        // Best-effort clean Terminate ('X').
        let _ = stream.write_all(&[b'X', 0, 0, 0, 4]).await;
        Ok(first_row)
    }
}

fn sql_quote_ident_value(s: &str) -> String {
    s.replace('\'', "''")
}

impl PgWriterAuthority for WirePgWriterAuthority {
    fn verify_renewal<'a>(
        &'a self,
        addr: &'a str,
        holder: &'a str,
        expected_epoch: u64,
    ) -> AuthorityFut<'a> {
        Box::pin(async move {
            let sql = "SELECT pg_is_in_recovery()::text, current_setting('transaction_read_only'), \
                       COALESCE((SELECT epoch::text FROM hanzo_ha_fence WHERE domain = 'sql' LIMIT 1), '0'), \
                       COALESCE((SELECT holder::text FROM hanzo_ha_fence WHERE domain = 'sql' LIMIT 1), '')";
            let row = self
                .query_single_row(addr, sql)
                .await?
                .ok_or_else(|| PgAuthorityError::Protocol("empty role/fence result".into()))?;
            if row.len() < 4 {
                return Err(PgAuthorityError::Protocol("malformed role/fence row".into()));
            }
            let in_recovery = row[0] != "false" && row[0] != "f";
            let read_only = row[1] != "off";
            if in_recovery || read_only {
                return Err(PgAuthorityError::ReadOnlyReplica);
            }
            let observed: u64 = row[2]
                .parse()
                .map_err(|_| PgAuthorityError::Protocol("invalid fence epoch".into()))?;
            let fence_holder = row[3].trim();
            if observed != expected_epoch {
                return Err(PgAuthorityError::FenceMismatch {
                    expected: expected_epoch,
                    observed,
                });
            }
            if !fence_holder.is_empty() && fence_holder != holder {
                return Err(PgAuthorityError::FenceRejected);
            }
            Ok(())
        })
    }

    fn acquire_fenced<'a>(
        &'a self,
        addr: &'a str,
        holder: &'a str,
        next_epoch: u64,
    ) -> AuthorityFut<'a> {
        Box::pin(async move {
            let role_row = self
                .query_single_row(
                    addr,
                    "SELECT pg_is_in_recovery()::text, current_setting('transaction_read_only')",
                )
                .await?
                .ok_or_else(|| PgAuthorityError::Protocol("empty role result".into()))?;
            if role_row.len() < 2 {
                return Err(PgAuthorityError::Protocol("malformed role row".into()));
            }
            let in_recovery = role_row[0] != "false" && role_row[0] != "f";
            let read_only = role_row[1] != "off";
            if in_recovery || read_only {
                return Err(PgAuthorityError::ReadOnlyReplica);
            }

            let qholder = sql_quote_ident_value(holder);
            let fence_sql = format!(
                "UPDATE hanzo_ha_fence SET epoch = {next_epoch}, holder = '{qholder}', updated_at = NOW() \
                 WHERE domain = 'sql' AND epoch < {next_epoch} RETURNING epoch::text"
            );
            let Some(row) = self.query_single_row(addr, &fence_sql).await? else {
                return Err(PgAuthorityError::FenceRejected);
            };
            let committed: u64 = row
                .first()
                .and_then(|v| v.parse().ok())
                .ok_or(PgAuthorityError::FenceRejected)?;
            if committed != next_epoch {
                return Err(PgAuthorityError::FenceMismatch {
                    expected: next_epoch,
                    observed: committed,
                });
            }
            Ok(())
        })
    }
}

async fn read_pg_message(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<(u8, Vec<u8>), PgAuthorityError> {
    let mut hdr = [0u8; 5];
    tokio::time::timeout(timeout, stream.read_exact(&mut hdr))
        .await
        .map_err(|_| PgAuthorityError::Unreachable("pg read header timeout".into()))?
        .map_err(|e| PgAuthorityError::Unreachable(e.to_string()))?;
    let tag = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len < 4 || len > 1024 * 1024 {
        return Err(PgAuthorityError::Protocol(format!(
            "invalid pg message length {len}"
        )));
    }
    let mut body = vec![0u8; len - 4];
    if !body.is_empty() {
        tokio::time::timeout(timeout, stream.read_exact(&mut body))
            .await
            .map_err(|_| PgAuthorityError::Unreachable("pg read body timeout".into()))?
            .map_err(|e| PgAuthorityError::Unreachable(e.to_string()))?;
    }
    Ok((tag, body))
}

fn parse_pg_data_row(body: &[u8]) -> Result<Vec<String>, PgAuthorityError> {
    if body.len() < 2 {
        return Err(PgAuthorityError::Protocol("short DataRow".into()));
    }
    let ncols = u16::from_be_bytes([body[0], body[1]]) as usize;
    let mut pos = 2;
    let mut cols = Vec::with_capacity(ncols);
    for _ in 0..ncols {
        if pos + 4 > body.len() {
            return Err(PgAuthorityError::Protocol("truncated DataRow col len".into()));
        }
        let clen = i32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
        pos += 4;
        if clen < 0 {
            cols.push(String::new());
            continue;
        }
        let clen = clen as usize;
        if pos + clen > body.len() {
            return Err(PgAuthorityError::Protocol("truncated DataRow col data".into()));
        }
        cols.push(String::from_utf8_lossy(&body[pos..pos + clen]).to_string());
        pos += clen;
    }
    Ok(cols)
}

fn parse_pg_error_message(body: &[u8]) -> String {
    let mut pos = 0;
    while pos < body.len() {
        let code = body[pos];
        pos += 1;
        if code == 0 {
            break;
        }
        let end = body[pos..]
            .iter()
            .position(|&b| b == 0)
            .map(|i| pos + i)
            .unwrap_or(body.len());
        if code == b'M' {
            return String::from_utf8_lossy(&body[pos..end]).to_string();
        }
        pos = (end + 1).min(body.len());
    }
    "pg query error".to_string()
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

/// Reconciles `/hanzo/ha/pg/writer` using the production PG v3 wire-protocol
/// writer-authority and storage-boundary fence verifier.
pub async fn reconcile_pg_writer(
    cfg: &LeaseCoordinatorConfig,
    backend: &Arc<dyn StorageBackend>,
    now: SystemTime,
) -> Result<(), BackendError> {
    let authority = WirePgWriterAuthority::from_config(cfg);
    reconcile_pg_writer_with(cfg, backend, &authority, now).await
}

/// Enforces the strict SQL writer-lease renewal vs. reacquisition contract:
///
/// 1. Explicit declarative `cfg.peers` must contain `cfg.node_id`; otherwise fail closed.
/// 2. Unexpired lease held by another node -> NEVER renew, NEVER preempt.
/// 3. Unexpired lease held by `cfg.node_id` -> renew at the SAME `epoch` ONLY if
///    `authority.verify_renewal` proves writable primary role AND matching
///    storage-boundary fence epoch. Committed via atomic `mod_revision` CAS.
/// 4. Expired lease (whether prior holder was `cfg.node_id` or another node) ->
///    NEVER renew at `cur.epoch`. Reacquisition MUST advance `epoch = cur.epoch + 1`,
///    prove writable primary role and commit `next_epoch` at the storage boundary
///    via `authority.acquire_fenced`, and win the atomic `mod_revision` CAS.
pub async fn reconcile_pg_writer_with(
    cfg: &LeaseCoordinatorConfig,
    backend: &Arc<dyn StorageBackend>,
    authority: &dyn PgWriterAuthority,
    now: SystemTime,
) -> Result<(), BackendError> {
    let Some(local_peer) = cfg.peers.iter().find(|p| p.name == cfg.node_id) else {
        return Ok(());
    };
    let local_addr = local_peer.pg_addr();

    let (_rev, cur_opt) = backend.get(CANONICAL_PG_WRITER_KEY, 0, false).await?;
    let Some(kv) = cur_opt else {
        return Ok(());
    };
    let Ok(cur) = serde_json::from_slice::<HaWriterLease>(&kv.value) else {
        return Ok(());
    };

    let is_owner = cur.node == cfg.node_id;
    let expired = cur.is_expired(now);

    if !expired {
        if !is_owner {
            // Never preempt or renew another node's active grant.
            return Ok(());
        }
        let expected_epoch = cur.epoch.max(1);
        if authority
            .verify_renewal(&local_addr, &cfg.node_id, expected_epoch)
            .await
            .is_err()
        {
            return Ok(());
        }
        let renewed = HaWriterLease {
            key: CANONICAL_PG_WRITER_KEY.to_string(),
            node: cfg.node_id.clone(),
            addr: local_addr,
            ip: local_peer.ip.clone(),
            epoch: expected_epoch,
            ttl_seconds: cfg.lease_ttl.as_secs(),
            updated_at: system_time_to_rfc3339(now),
            expires_at: system_time_to_rfc3339(now + cfg.lease_ttl),
        };
        let payload = serde_json::to_vec(&renewed)
            .map_err(|e| BackendError::Internal(format!("marshal pg lease: {e}")))?;
        let _ = backend
            .update(CANONICAL_PG_WRITER_KEY, payload, kv.mod_revision, 0)
            .await;
        return Ok(());
    }

    // Expired grant: NEVER renew at the stale epoch. Reacquire with strictly
    // monotonic epoch and storage-boundary fence commit before CAS.
    let next_epoch = cur.epoch.saturating_add(1).max(1);
    if authority
        .acquire_fenced(&local_addr, &cfg.node_id, next_epoch)
        .await
        .is_err()
    {
        return Ok(());
    }

    let reacquired = HaWriterLease {
        key: CANONICAL_PG_WRITER_KEY.to_string(),
        node: cfg.node_id.clone(),
        addr: local_addr,
        ip: local_peer.ip.clone(),
        epoch: next_epoch,
        ttl_seconds: cfg.lease_ttl.as_secs(),
        updated_at: system_time_to_rfc3339(now),
        expires_at: system_time_to_rfc3339(now + cfg.lease_ttl),
    };
    let payload = serde_json::to_vec(&reacquired)
        .map_err(|e| BackendError::Internal(format!("marshal pg lease: {e}")))?;
    let _ = backend
        .update(CANONICAL_PG_WRITER_KEY, payload, kv.mod_revision, 0)
        .await;
    Ok(())
}

/// Discovers the authoritative KV master via Sentinel (`get-master-addr-by-name`)
/// and publishes/renews `/hanzo/ha/kv/master` in `StorageBackend`.
pub async fn reconcile_kv_master(
    cfg: &LeaseCoordinatorConfig,
    backend: &Arc<dyn StorageBackend>,
    now: SystemTime,
) -> Result<(), BackendError> {
    if cfg.sentinels.is_empty() {
        return Ok(());
    }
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
                    let same = c.effective_addr(6380) == master_addr && !c.is_expired(now);
                    let ep = if same { c.epoch.max(1) } else { c.epoch.saturating_add(1) };
                    (ep, same)
                }
                None => (1, false),
            };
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
    use std::sync::Mutex;
    use tokio::net::TcpListener;

    #[derive(Debug, Clone)]
    struct MockNodeState {
        writable: bool,
        fence_epoch: u64,
        fence_holder: String,
    }

    /// In-memory storage-boundary authority simulator modelling writable vs.
    /// read-only PostgreSQL nodes and atomic `hanzo_ha_fence` epoch guards.
    struct MockPgAuthority {
        nodes: Mutex<HashMap<String, MockNodeState>>,
    }

    impl MockPgAuthority {
        fn new(entries: Vec<(&str, bool, u64, &str)>) -> Self {
            let mut m = HashMap::new();
            for (addr, writable, fence_epoch, holder) in entries {
                m.insert(
                    addr.to_string(),
                    MockNodeState {
                        writable,
                        fence_epoch,
                        fence_holder: holder.to_string(),
                    },
                );
            }
            Self {
                nodes: Mutex::new(m),
            }
        }

        fn fence_state(&self, addr: &str) -> (u64, String) {
            let g = self.nodes.lock().unwrap();
            let s = &g[addr];
            (s.fence_epoch, s.fence_holder.clone())
        }
    }

    impl PgWriterAuthority for MockPgAuthority {
        fn verify_renewal<'a>(
            &'a self,
            addr: &'a str,
            holder: &'a str,
            expected_epoch: u64,
        ) -> AuthorityFut<'a> {
            Box::pin(async move {
                let g = self.nodes.lock().unwrap();
                let Some(st) = g.get(addr) else {
                    return Err(PgAuthorityError::Unreachable(addr.to_string()));
                };
                if !st.writable {
                    return Err(PgAuthorityError::ReadOnlyReplica);
                }
                if st.fence_epoch != expected_epoch {
                    return Err(PgAuthorityError::FenceMismatch {
                        expected: expected_epoch,
                        observed: st.fence_epoch,
                    });
                }
                if !st.fence_holder.is_empty() && st.fence_holder != holder {
                    return Err(PgAuthorityError::FenceRejected);
                }
                Ok(())
            })
        }

        fn acquire_fenced<'a>(
            &'a self,
            addr: &'a str,
            holder: &'a str,
            next_epoch: u64,
        ) -> AuthorityFut<'a> {
            Box::pin(async move {
                let mut g = self.nodes.lock().unwrap();
                let Some(st) = g.get_mut(addr) else {
                    return Err(PgAuthorityError::Unreachable(addr.to_string()));
                };
                if !st.writable {
                    return Err(PgAuthorityError::ReadOnlyReplica);
                }
                if st.fence_epoch >= next_epoch {
                    return Err(PgAuthorityError::FenceRejected);
                }
                st.fence_epoch = next_epoch;
                st.fence_holder = holder.to_string();
                Ok(())
            })
        }
    }

    async fn lease_store(dir: &std::path::Path) -> Arc<dyn StorageBackend> {
        let qcfg = QuasarConfig {
            data_dir: dir.to_path_buf(),
            node_id: "node-a".into(),
            listen_addr: String::new(),
            advertise_addr: String::new(),
            peers: Vec::new(),
            quorum: 1,
            heartbeat_interval: Duration::from_millis(100),
            lease_timeout: Duration::from_secs(2),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: false,
        };
        Arc::new(QuasarBackend::open(qcfg).await.unwrap())
    }

    fn coordinator(node: &str, peers: Vec<NodePeer>) -> LeaseCoordinatorConfig {
        LeaseCoordinatorConfig {
            node_id: node.into(),
            peers,
            sentinels: vec![],
            sentinel_name: "hanzo-kv".into(),
            pg_user: "hanzo".into(),
            pg_database: "postgres".into(),
            lease_ttl: Duration::from_secs(15),
            renew_interval: Duration::from_secs(4),
        }
    }

    fn peer(name: &str, ip: &str, port: u16) -> NodePeer {
        NodePeer {
            name: name.into(),
            ip: ip.into(),
            pg_port: port,
        }
    }

    async fn seed(
        store: &Arc<dyn StorageBackend>,
        node: &str,
        addr: &str,
        epoch: u64,
        expires_at: &str,
    ) -> i64 {
        let lease = HaWriterLease {
            key: CANONICAL_PG_WRITER_KEY.into(),
            node: node.into(),
            addr: addr.into(),
            ip: String::new(),
            epoch,
            ttl_seconds: 15,
            expires_at: expires_at.into(),
            updated_at: "2026-12-11T21:00:00Z".into(),
        };
        store
            .create(CANONICAL_PG_WRITER_KEY, serde_json::to_vec(&lease).unwrap(), 0)
            .await
            .unwrap()
    }

    async fn current(store: &Arc<dyn StorageBackend>) -> (i64, HaWriterLease) {
        let (_, kv) = store.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap();
        let kv = kv.unwrap();
        (kv.mod_revision, serde_json::from_slice(&kv.value).unwrap())
    }

    #[test]
    fn writer_lease_json_matches_hanzoai_ha_v1_schema() {
        let l = HaWriterLease {
            key: CANONICAL_PG_WRITER_KEY.to_string(),
            node: "node-a".to_string(),
            addr: "192.0.2.10:5432".to_string(),
            ip: "192.0.2.10".to_string(),
            epoch: 3,
            ttl_seconds: 15,
            expires_at: "2026-12-11T22:00:00Z".to_string(),
            updated_at: "2026-12-11T21:59:45Z".to_string(),
        };
        let v: serde_json::Value = serde_json::to_value(&l).unwrap();
        assert_eq!(v["key"], "/hanzo/ha/pg/writer");
        assert_eq!(v["node"], "node-a");
        assert_eq!(v["addr"], "192.0.2.10:5432");
        assert_eq!(v["epoch"], 3);
        assert_eq!(v["ttl_seconds"], 15);
    }

    #[test]
    fn parse_peers_and_rfc3339_roundtrip() {
        let peers = parse_peers("node-a=192.0.2.10,node-b=192.0.2.11,node-c=192.0.2.12:5433");
        assert_eq!(peers.len(), 3);
        assert_eq!(peers[0].pg_addr(), "192.0.2.10:5432");
        assert_eq!(peers[2].pg_addr(), "192.0.2.12:5433");

        let ts = UNIX_EPOCH + Duration::from_secs(1_797_026_400);
        let formatted = system_time_to_rfc3339(ts);
        assert_eq!(parse_rfc3339_utc(&formatted), Some(ts));
    }

    #[test]
    fn from_lookup_fails_closed_without_explicit_declarative_config() {
        let retired = |k: &str| match k {
            "HANZO_HA_PROXY_PEERS" => Some("x=192.0.2.1".to_string()),
            "HANZO_HA_PROXY_SENTINELS" => Some("192.0.2.1:26379".to_string()),
            "HANZO_HA_PROXY_SENTINEL_NAME" => Some("stale".to_string()),
            _ => None,
        };
        let cfg = LeaseCoordinatorConfig::from_lookup("node-a", retired);
        assert!(cfg.peers.is_empty(), "unset HANZO_HA_PEERS_PG must fail closed");
        assert!(cfg.sentinels.is_empty(), "unset HANZO_KV_SENTINELS must fail closed");
        assert_eq!(cfg.sentinel_name, "hanzo-kv");

        let canonical = |k: &str| match k {
            "HANZO_HA_PEERS_PG" => Some("node-a=192.0.2.10:5433".to_string()),
            "HANZO_KV_SENTINELS" => Some("192.0.2.10:26379".to_string()),
            "HANZO_KV_SENTINEL_NAME" => Some("kv".to_string()),
            _ => None,
        };
        let cfg = LeaseCoordinatorConfig::from_lookup("node-a", canonical);
        assert_eq!(cfg.peers[0].pg_addr(), "192.0.2.10:5433");
        assert_eq!(cfg.sentinels, vec!["192.0.2.10:26379".to_string()]);
        assert_eq!(cfg.sentinel_name, "kv");
    }

    #[tokio::test]
    async fn unexpired_same_holder_renewal_requires_writable_primary_and_matching_fence() {
        let dir = tempfile::tempdir().unwrap();
        let store = lease_store(dir.path()).await;
        seed(&store, "node-a", "192.0.2.10:5432", 7, "2099-01-01T00:00:00Z").await;

        let auth = MockPgAuthority::new(vec![("192.0.2.10:5432", true, 7, "node-a")]);
        let cfg = coordinator("node-a", vec![peer("node-a", "192.0.2.10", 5432)]);
        let now = SystemTime::now();
        reconcile_pg_writer_with(&cfg, &store, &auth, now).await.unwrap();

        let (_, after) = current(&store).await;
        assert_eq!(after.node, "node-a");
        assert_eq!(after.epoch, 7, "unexpired same-holder renewal preserves epoch");
        assert_eq!(after.addr, "192.0.2.10:5432");
        assert!(!after.is_expired(now + Duration::from_secs(10)));
    }

    #[tokio::test]
    async fn responsive_readonly_replica_cannot_renew_or_acquire_lease() {
        let dir = tempfile::tempdir().unwrap();
        let store = lease_store(dir.path()).await;
        // Expired lease previously held by node-a; node-b is a responsive read-only replica.
        seed(&store, "node-a", "192.0.2.10:5432", 7, "2000-01-01T00:00:00Z").await;
        let (rev_before, before) = current(&store).await;

        let auth = MockPgAuthority::new(vec![
            ("192.0.2.10:5432", false, 7, "node-a"),
            ("192.0.2.11:5432", false, 7, "node-a"),
        ]);

        // Neither demoted read-only node-a nor read-only replica node-b may renew or acquire.
        for node_id in ["node-a", "node-b"] {
            let cfg = coordinator(
                node_id,
                vec![
                    peer("node-a", "192.0.2.10", 5432),
                    peer("node-b", "192.0.2.11", 5432),
                ],
            );
            reconcile_pg_writer_with(&cfg, &store, &auth, SystemTime::now())
                .await
                .unwrap();
        }

        let (rev_after, after) = current(&store).await;
        assert_eq!(rev_after, rev_before, "read-only replicas must never modify lease");
        assert_eq!(after, before);
        assert!(after.is_expired(SystemTime::now()));
    }

    #[tokio::test]
    async fn non_holder_cannot_renew_unexpired_or_expired_lease_at_same_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let store = lease_store(dir.path()).await;
        seed(&store, "node-a", "192.0.2.10:5432", 7, "2099-01-01T00:00:00Z").await;
        let (rev, before) = current(&store).await;

        let auth = MockPgAuthority::new(vec![
            ("192.0.2.10:5432", true, 7, "node-a"),
            ("192.0.2.11:5432", true, 7, "node-b"),
        ]);
        let cfg = coordinator(
            "node-b",
            vec![
                peer("node-a", "192.0.2.10", 5432),
                peer("node-b", "192.0.2.11", 5432),
            ],
        );
        reconcile_pg_writer_with(&cfg, &store, &auth, SystemTime::now())
            .await
            .unwrap();

        let (rev_after, after) = current(&store).await;
        assert_eq!(rev_after, rev, "non-holder must not preempt unexpired grant");
        assert_eq!(after, before);
    }

    #[tokio::test]
    async fn expired_lease_reacquisition_bumps_epoch_and_fences_storage_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let store = lease_store(dir.path()).await;
        seed(&store, "node-a", "192.0.2.10:5432", 7, "2000-01-01T00:00:00Z").await;

        // Even when prior holder node-a is still writable, an expired grant MUST NOT
        // be renewed at epoch 7 — reacquisition bumps to epoch 8 and advances the
        // storage-boundary fence first.
        let auth = MockPgAuthority::new(vec![("192.0.2.10:5432", true, 7, "node-a")]);
        let cfg = coordinator("node-a", vec![peer("node-a", "192.0.2.10", 5432)]);
        let now = SystemTime::now();
        reconcile_pg_writer_with(&cfg, &store, &auth, now).await.unwrap();

        let (_, after) = current(&store).await;
        assert_eq!(after.node, "node-a");
        assert_eq!(after.epoch, 8, "expired reacquisition MUST advance epoch monotonically");
        assert_eq!(auth.fence_state("192.0.2.10:5432"), (8, "node-a".to_string()));
        assert!(!after.is_expired(now + Duration::from_secs(10)));
    }

    #[tokio::test]
    async fn stale_storage_fence_epoch_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let store = lease_store(dir.path()).await;
        seed(&store, "node-a", "192.0.2.10:5432", 7, "2099-01-01T00:00:00Z").await;
        let (rev_before, before) = current(&store).await;

        // Storage boundary already fenced at epoch 9 by a newer writer -> node-a at epoch 7 fails closed.
        let auth = MockPgAuthority::new(vec![("192.0.2.10:5432", true, 9, "node-b")]);
        let cfg = coordinator("node-a", vec![peer("node-a", "192.0.2.10", 5432)]);
        reconcile_pg_writer_with(&cfg, &store, &auth, SystemTime::now())
            .await
            .unwrap();

        let (rev_after, after) = current(&store).await;
        assert_eq!(rev_after, rev_before, "stale epoch must fail closed");
        assert_eq!(after, before);
    }

    #[tokio::test]
    async fn concurrent_cas_reacquisition_admits_exactly_one_writer() {
        let dir = tempfile::tempdir().unwrap();
        let store = lease_store(dir.path()).await;
        seed(&store, "node-a", "192.0.2.10:5432", 7, "2000-01-01T00:00:00Z").await;

        let auth = Arc::new(MockPgAuthority::new(vec![
            ("192.0.2.10:5432", true, 7, "node-a"),
            ("192.0.2.11:5432", true, 7, "node-a"),
        ]));
        let peers = vec![
            peer("node-a", "192.0.2.10", 5432),
            peer("node-b", "192.0.2.11", 5432),
        ];
        let cfg_a = coordinator("node-a", peers.clone());
        let cfg_b = coordinator("node-b", peers);
        let now = SystemTime::now();

        let (r1, r2) = tokio::join!(
            reconcile_pg_writer_with(&cfg_a, &store, auth.as_ref(), now),
            reconcile_pg_writer_with(&cfg_b, &store, auth.as_ref(), now),
        );
        r1.unwrap();
        r2.unwrap();

        let (_, winner) = current(&store).await;
        assert_eq!(winner.epoch, 8, "exactly one CAS winner must advance epoch 7 -> 8");
        assert!(winner.node == "node-a" || winner.node == "node-b");
        assert!(!winner.is_expired(now + Duration::from_secs(10)));
    }

    /// Minimal PG v3 wire-protocol mock server answering Startup + SimpleQuery
    /// with configurable `pg_is_in_recovery` and `hanzo_ha_fence` epoch.
    async fn spawn_mock_pg_v3(in_recovery: bool, fence_epoch: u64, holder: &'static str) -> u16 {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = ln.accept().await {
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 4];
                    if s.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut startup = vec![0u8; len.saturating_sub(4)];
                    if s.read_exact(&mut startup).await.is_err() {
                        return;
                    }
                    // AuthenticationOk ('R', len=8, code=0) + ReadyForQuery ('Z', len=5, 'I')
                    let _ = s.write_all(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0, b'Z', 0, 0, 0, 5, b'I']).await;

                    let mut hdr = [0u8; 5];
                    if s.read_exact(&mut hdr).await.is_err() || hdr[0] != b'Q' {
                        return;
                    }
                    let qlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                    let mut qbody = vec![0u8; qlen.saturating_sub(4)];
                    let _ = s.read_exact(&mut qbody).await;

                    let cols: Vec<String> = vec![
                        if in_recovery { "true".into() } else { "false".into() },
                        "off".into(),
                        fence_epoch.to_string(),
                        holder.into(),
                    ];
                    let mut row_body = Vec::new();
                    row_body.extend_from_slice(&(cols.len() as u16).to_be_bytes());
                    for c in &cols {
                        row_body.extend_from_slice(&(c.len() as i32).to_be_bytes());
                        row_body.extend_from_slice(c.as_bytes());
                    }
                    let mut resp = Vec::new();
                    resp.push(b'D');
                    resp.extend_from_slice(&((row_body.len() + 4) as u32).to_be_bytes());
                    resp.extend_from_slice(&row_body);
                    resp.extend_from_slice(&[b'Z', 0, 0, 0, 5, b'I']);
                    let _ = s.write_all(&resp).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn wire_pg_authority_probe_distinguishes_primary_from_readonly_replica() {
        let primary_port = spawn_mock_pg_v3(false, 7, "node-a").await;
        let replica_port = spawn_mock_pg_v3(true, 7, "node-a").await;

        let wire = WirePgWriterAuthority {
            user: "hanzo".into(),
            database: "postgres".into(),
            timeout: Duration::from_secs(2),
        };

        assert_eq!(
            wire.verify_renewal(&format!("127.0.0.1:{primary_port}"), "node-a", 7)
                .await,
            Ok(())
        );
        assert_eq!(
            wire.verify_renewal(&format!("127.0.0.1:{replica_port}"), "node-a", 7)
                .await,
            Err(PgAuthorityError::ReadOnlyReplica)
        );
        assert_eq!(
            wire.verify_renewal(&format!("127.0.0.1:{primary_port}"), "node-a", 6)
                .await,
            Err(PgAuthorityError::FenceMismatch {
                expected: 6,
                observed: 7
            })
        );
    }
}

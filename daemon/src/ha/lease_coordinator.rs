//! Writer-lease coordinator, `hanzoai/ha@v1` `WriterLease` wire format.
//!
//! Each hanzod speaks only for itself. It writes a lease naming its own node,
//! and only after verifying that its local server is the primary: an
//! authenticated query showing `pg_is_in_recovery()` false and
//! `transaction_read_only` off, or KV `ROLE`
//! answering `master`. Answering the protocol is not authority.
//!
//! The rules follow `hanzoai/ha` `lease.Elector`:
//! - an unexpired lease held by another node is never preempted;
//! - the holder renews at the same epoch while it stays a verified primary,
//!   and withholds renewal the moment it is not, so the lease expires. A slow
//!   answer is waited for while a renewal can still commit; no answer renews
//!   nothing, and a lease too close to its end is left to expire;
//! - a lease is dated from when its probe was sent, so it names a server for at
//!   most one TTL after the last probe that found it primary was sent;
//! - each service runs on its own loop, so one slow server delays only itself;
//! - an expired lease is reacquired by its former holder, or taken over by
//!   another node only when that service's takeover is enabled, always at an
//!   epoch above every epoch this node has seen, so ingress drains the old
//!   writer's connections;
//! - a missing lease is never created by the loop: an operator grants it
//!   (`POST /v1/ha/grant`), which still requires a verified primary and still
//!   cannot preempt;
//! - a read whose epoch is below this node's high-water mark is stale and
//!   authorizes nothing;
//! - every write is a compare-and-swap on the record's mod revision, and any
//!   storage error fails closed.
//!
//! Promotion stays an operator action unless dynamic or static policy enables
//! takeover: demote or stop the old primary (its hanzod stops renewing),
//! promote the new one, let the lease expire, then grant on the new primary.
//! Takeover is off by default.

mod latency;
use latency::timed;

use crate::ha::backend::{BackendError, StorageBackend};
use crate::ha::hooks::writer_addr;
use crate::ha::promoter::{
    eligible, loopback_base, positions_prefix, prefix_end, Hook, PositionRecord, Promotion,
};
use crate::ha::state_ledger::{
    canonical_service_name, is_reserved_ha_field, LedgerHeadRead, StateLedger, StateLedgerEntry,
};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, MutexGuard, Notify, Semaphore};
use tokio::time::Instant;

pub const CANONICAL_PG_WRITER_KEY: &str = "/hanzo/ha/pg/writer";
pub const CANONICAL_KV_MASTER_KEY: &str = "/hanzo/ha/kv/master";
pub const CANONICAL_S3_MASTER_KEY: &str = "/hanzo/ha/s3/master";
pub const CANONICAL_S3_FILER_KEY: &str = CANONICAL_S3_MASTER_KEY;
pub const CANONICAL_PUBSUB_LEADER_KEY: &str = "/hanzo/ha/pubsub/leader";
pub const CANONICAL_DATASTORE_WRITER_KEY: &str = "/hanzo/ha/datastore/writer";
pub const CANONICAL_BASE_WRITER_KEY: &str = "/hanzo/ha/base/writer";
pub const CANONICAL_CLOUD_LEADER_KEY: &str = "/hanzo/ha/cloud/leader";
pub const CANONICAL_CHAIN_LEADER_KEY: &str = "/hanzo/ha/chain/leader";

pub const HA_CONFIG_PREFIX: &str = "/hanzo/ha/config/";
pub const HA_CONFIG_END: &str = "/hanzo/ha/config0";

pub const DEFAULT_LEASE_TTL_SECS: u64 = 30;
pub const DEFAULT_RENEW_INTERVAL_SECS: u64 = 5;
pub const MIN_POLICY_LEASE_TTL_MS: u64 = 2_000;
pub const MAX_POLICY_LEASE_TTL_MS: u64 = 600_000;
pub const MIN_POLICY_RENEW_INTERVAL_MS: u64 = 500;

fn default_true() -> bool {
    true
}

fn default_lease_ttl_ms() -> u64 {
    DEFAULT_LEASE_TTL_SECS * 1_000
}

fn default_renew_interval_ms() -> u64 {
    DEFAULT_RENEW_INTERVAL_SECS * 1_000
}

/// Canonical Quasar storage key for a service's dynamic HA policy.
pub fn ha_config_key(service: &str) -> String {
    format!("{HA_CONFIG_PREFIX}{service}")
}

/// Validate and normalize a logical HA service name (`sql`, `kv`, `s3`,
/// `pubsub`, `datastore`, ...). Rejects empty strings, path characters, and
/// reserved `ha` metadata keys so flattened `ha.<service>` keys can never
/// collide with top-level metadata.
pub fn validate_service_name(raw: &str) -> Result<String, String> {
    let svc = canonical_service_name(raw);
    if svc.is_empty() || svc.len() > 64 {
        return Err("service name must be 1..=64 characters".into());
    }
    if !svc
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "invalid service name {raw:?}: only [a-z0-9_-] allowed"
        ));
    }
    if is_reserved_ha_field(&svc) {
        return Err(format!(
            "service name {svc:?} collides with reserved HA metadata field"
        ));
    }
    Ok(svc)
}

/// Dynamic per-service HA policy persisted in Quasar under
/// `/hanzo/ha/config/<service>` and hot-applied to [`LeaseCoordinatorHandle`]
/// with zero pod restarts or env var edits.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceHaPolicy {
    pub service: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub takeover: bool,
    #[serde(default = "default_lease_ttl_ms")]
    pub lease_ttl_ms: u64,
    #[serde(default = "default_renew_interval_ms")]
    pub renew_interval_ms: u64,
    #[serde(default = "default_true")]
    pub fencing: bool,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated_by: String,
}

impl ServiceHaPolicy {
    pub fn default_for(
        service: &str,
        takeover: bool,
        lease_ttl: Duration,
        renew_interval: Duration,
    ) -> Self {
        Self {
            service: canonical_service_name(service),
            enabled: true,
            takeover,
            lease_ttl_ms: lease_ttl.as_millis() as u64,
            renew_interval_ms: renew_interval.as_millis() as u64,
            fencing: true,
            updated_at_ms: 0,
            updated_by: String::new(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let _ = validate_service_name(&self.service)?;
        if self.lease_ttl_ms < MIN_POLICY_LEASE_TTL_MS || self.lease_ttl_ms > MAX_POLICY_LEASE_TTL_MS {
            return Err(format!(
                "lease_ttl_ms ({}) must be between {} and {}",
                self.lease_ttl_ms, MIN_POLICY_LEASE_TTL_MS, MAX_POLICY_LEASE_TTL_MS
            ));
        }
        if self.renew_interval_ms < MIN_POLICY_RENEW_INTERVAL_MS
            || self.renew_interval_ms >= self.lease_ttl_ms / 2
        {
            return Err(format!(
                "renew_interval_ms ({}) must be >= {} and < lease_ttl_ms / 2 ({})",
                self.renew_interval_ms,
                MIN_POLICY_RENEW_INTERVAL_MS,
                self.lease_ttl_ms / 2
            ));
        }
        Ok(())
    }
}
/// Long enough for a healthy server on a busy disk to answer.
pub const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 10;
/// Lease time kept back from a probe so the renewal can still commit.
const COMMIT_MARGIN: Duration = Duration::from_secs(2);
const TRANSIENT_RETRY_DELAY: Duration = Duration::from_millis(250);
/// How long a holder whose probe is misconfigured keeps its lease on that alone. Past it the
/// lease is withheld and lapses: a server that cannot be verified for this long is not a
/// writer to keep, and a process that answers where the server should is no way to pin it.
const BLIND_HOLD: Duration = Duration::from_secs(300);

/// What this node's local writer is, as verified just now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Primary,
    NotPrimary,
    /// The server did not answer.
    Unreachable,
    /// The probe cannot establish trust in the server (a certificate, a CA, a
    /// conninfo): that says nothing about the server itself, so it is never
    /// read as the server being gone.
    Misconfigured,
}

/// How to verify that the local server is the primary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// Authenticated `SELECT pg_is_in_recovery()`. The libpq conninfo is read
    /// from the file on every probe, so a rotated credential needs no restart.
    Pg { conninfo_file: PathBuf },
    /// RESP `ROLE`, after `AUTH` with the password file's contents when given.
    Kv {
        addr: String,
        password_file: Option<PathBuf>,
    },
    /// Named ACL authentication requires a password file. No legacy retry.
    KvAcl {
        addr: String,
        user: String,
        password_file: PathBuf,
    },
    /// Pure-PQ mTLS 1.3 binary ZAP KV (`ZAP_MSG_KV_BIN = 302`) `ROLE` probe
    /// (after optional `AUTH [<user>] <password>`). Zero plaintext RESP fallback.
    KvZap {
        client: crate::ha::kv_zap::KvZapClientConfig,
        user: Option<String>,
        password_file: Option<PathBuf>,
    },
    /// HTTP health probe (`GET <url>`). A 2xx response verifies authority
    /// (`Primary`), any non-2xx HTTP status fails closed (`NotPrimary`), and
    /// transport/timeout errors yield `Unreachable`.
    Http { url: String },
}

impl Probe {
    pub async fn verify(&self) -> Verdict {
        self.verify_with_timeout(Duration::from_secs(DEFAULT_PROBE_TIMEOUT_SECS))
            .await
    }

    pub async fn verify_with_timeout(&self, timeout: Duration) -> Verdict {
        let fut = async {
            match self {
                Probe::Pg { conninfo_file } => verify_pg(conninfo_file, timeout).await,
                Probe::Kv {
                    addr,
                    password_file,
                } => verify_kv(addr, password_file.as_deref(), None, timeout).await,
                Probe::KvAcl { addr, user, password_file } => {
                    verify_kv(addr, Some(password_file), Some(user), timeout).await
                }
                Probe::KvZap {
                    client,
                    user,
                    password_file,
                } => {
                    crate::ha::kv_zap::verify_kv_zap(
                        client,
                        password_file.as_deref(),
                        user.as_deref(),
                        timeout,
                    )
                    .await
                }
                Probe::Http { url } => verify_http(url, timeout).await,
            }
        };
        tokio::time::timeout(timeout, fut)
            .await
            .unwrap_or(Verdict::Unreachable)
    }
}

async fn verify_http(url: &str, timeout: Duration) -> Verdict {
    let url = url.to_string();
    tokio::task::spawn_blocking(move || {
        match crate::zap_client::shared_http_agent()
            .get(&url)
            .timeout(timeout)
            .call()
        {
            Ok(resp) if (200..300).contains(&resp.status()) => Verdict::Primary,
            Ok(_) | Err(ureq::Error::Status(_, _)) => Verdict::NotPrimary,
            Err(ureq::Error::Transport(_)) => Verdict::Unreachable,
        }
    })
    .await
    .unwrap_or(Verdict::Unreachable)
}

async fn verify_pg(conninfo_file: &std::path::Path, timeout: Duration) -> Verdict {
    let misconfigured = |why: String| {
        crate::proc::rate_limited_eprintln("ha.pg.probe", &format!("hanzod ha pg probe misconfigured: {why}"));
        Verdict::Misconfigured
    };
    let conninfo_path = conninfo_file.to_path_buf();
    let conninfo = match tokio::task::spawn_blocking(move || std::fs::read_to_string(&conninfo_path)).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return misconfigured(format!("conninfo file {}: {e}", conninfo_file.display())),
        Err(_) => return Verdict::Unreachable,
    };
    let (client, conn) = match crate::ha::pg_tls::connect(&conninfo, timeout).await {
        Ok(session) => session,
        Err(crate::ha::pg_tls::Refusal::Misconfigured(why)) => return misconfigured(why),
        Err(crate::ha::pg_tls::Refusal::Down(_)) => return Verdict::Unreachable,
    };
    // The connection is driven here rather than on a task of its own, so it
    // closes with the probe however the probe ends.
    tokio::select! {
        biased;
        verdict = ask_pg(&client, timeout) => verdict,
        _ = conn => Verdict::Unreachable,
    }
}

async fn ask_pg(client: &tokio_postgres::Client, timeout: Duration) -> Verdict {
    // The server gives up on its side too.
    let limit = format!("SET statement_timeout = {}", timeout.as_millis());
    if client.batch_execute(&limit).await.is_err() {
        return Verdict::Unreachable;
    }
    let sql = "SELECT pg_is_in_recovery(), current_setting('transaction_read_only')";
    match client.query_one(sql, &[]).await {
        Ok(row) => match (row.try_get::<_, bool>(0), row.try_get::<_, String>(1)) {
            (Ok(in_recovery), Ok(read_only)) => pg_verdict(in_recovery, &read_only),
            _ => Verdict::Unreachable,
        },
        Err(_) => Verdict::Unreachable,
    }
}

/// A primary is out of recovery AND accepts writes: a primary forced
/// read-only (`default_transaction_read_only`) is no writer either.
fn pg_verdict(in_recovery: bool, transaction_read_only: &str) -> Verdict {
    if !in_recovery && transaction_read_only == "off" {
        Verdict::Primary
    } else {
        Verdict::NotPrimary
    }
}

async fn verify_kv(
    addr: &str,
    password_file: Option<&std::path::Path>,
    user: Option<&str>,
    timeout: Duration,
) -> Verdict {
    if crate::ha::kv_zap::is_zap_kv_url(addr) || crate::ha::kv_zap::process_require_pq() {
        let env_get = |k: &str| std::env::var(k).ok();
        let cfg = match crate::ha::kv_zap::resolve_kv_zap_config(
            "HANZO_HA_KV_PROBE_ADDR",
            addr,
            true,
            &env_get,
        ) {
            Ok(Some(c)) => c,
            Ok(None) => {
                crate::proc::rate_limited_eprintln(
                    "ha.kv.zap.probe",
                    "hanzod ha kv zap probe misconfigured: Pure-PQ ZAP required",
                );
                return Verdict::Misconfigured;
            }
            Err(why) => {
                crate::proc::rate_limited_eprintln(
                    "ha.kv.zap.probe",
                    &format!("hanzod ha kv zap probe misconfigured: {why}"),
                );
                return Verdict::Misconfigured;
            }
        };
        return crate::ha::kv_zap::verify_kv_zap(&cfg, password_file, user, timeout).await;
    }
    let Ok(stream) = TcpStream::connect(addr).await else {
        return Verdict::Unreachable;
    };
    let (r, w) = stream.into_split();
    kv_role(r, w, password_file, user).await
}

async fn kv_role(
    r: impl tokio::io::AsyncRead + Unpin,
    mut w: impl tokio::io::AsyncWrite + Unpin,
    password_file: Option<&std::path::Path>,
    user: Option<&str>,
) -> Verdict {
    if user.is_some() && password_file.is_none() {
        return Verdict::Unreachable;
    }
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    if let Some(path) = password_file {
        let pw_path = path.to_path_buf();
        let Ok(Ok(password)) =
            tokio::task::spawn_blocking(move || std::fs::read_to_string(&pw_path)).await
        else {
            return Verdict::Unreachable;
        };
        let password = password.trim();
        let auth = match user {
            Some("") => return Verdict::Unreachable,
            Some(_) if password.is_empty() => return Verdict::Unreachable,
            Some(name) => format!(
                "*3\r\n$4\r\nAUTH\r\n${}\r\n{}\r\n${}\r\n{}\r\n",
                name.len(), name, password.len(), password
            ),
            None => format!("*2\r\n$4\r\nAUTH\r\n${}\r\n{}\r\n", password.len(), password),
        };
        if w.write_all(auth.as_bytes()).await.is_err()
            || reader.read_line(&mut line).await.is_err()
            || line != "+OK\r\n"
        {
            return Verdict::Unreachable;
        }
        line.clear();
    }
    if w.write_all(b"*1\r\n$4\r\nROLE\r\n").await.is_err() {
        return Verdict::Unreachable;
    }
    // *N\r\n $len\r\n <role>\r\n ...
    for _ in 0..3 {
        line.clear();
        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
            return Verdict::Unreachable;
        }
    }
    match line.trim() {
        "master" => Verdict::Primary,
        "slave" | "replica" | "sentinel" => Verdict::NotPrimary,
        _ => Verdict::Unreachable,
    }
}

/// One writer-authority service this node may hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceLease {
    /// Canonical service name (`pg`, `kv`, `s3`, `pubsub`, `datastore`, `base`,
    /// `cloud`, `chain`); the name `POST /v1/ha/grant` takes.
    pub name: &'static str,
    pub key: &'static str,
    /// The address published in the lease: where ingress sends writers.
    pub addr: String,
    /// Port assumed for a legacy lease that carries only `ip`.
    pub default_port: u16,
    pub probe: Probe,
    /// Take over another node's expired lease without an operator grant.
    pub takeover: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseCoordinatorConfig {
    pub node_id: String,
    pub services: Vec<ServiceLease>,
    pub lease_ttl: Duration,
    pub renew_interval: Duration,
    pub probe_timeout: Duration,
    /// Engine hooks and members for automatic promotion; empty keeps promotion
    /// an operator action.
    pub promotion: Promotion,
}

fn flag(v: Option<String>) -> bool {
    matches!(
        v.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

fn host_port(name: &str, v: &str) -> Result<String, String> {
    let v = v.trim();
    match v.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && p.parse::<u16>().map(|p| p > 0).unwrap_or(false) => {
            Ok(v.to_string())
        }
        _ => Err(format!("{name}={v:?} is not host:port")),
    }
}

fn health_url(name: &str, v: &str) -> Result<String, String> {
    let v = v.trim();
    let rest = v
        .strip_prefix("http://")
        .or_else(|| v.strip_prefix("https://"));
    match rest {
        Some(r) if !r.is_empty() && !r.starts_with('/') && !r.bytes().any(|b| b.is_ascii_whitespace()) => {
            Ok(v.to_string())
        }
        _ => Err(format!("{name}={v:?} must be an http:// or https:// URL")),
    }
}

fn parse_positive_secs(name: &str, raw: Option<String>, default: u64) -> Result<u64, String> {
    match raw {
        None => Ok(default),
        Some(v) => match v.parse::<u64>() {
            Ok(n) if n > 0 => Ok(n),
            _ => Err(format!("{name}={v:?} must be a positive integer (seconds)")),
        },
    }
}

struct HttpServiceSpec {
    name: &'static str,
    key: &'static str,
    default_port: u16,
    addr_env: &'static str,
    health_env: &'static str,
    takeover_env: &'static str,
}

const HTTP_SERVICES: &[HttpServiceSpec] = &[
    HttpServiceSpec {
        name: "s3",
        key: CANONICAL_S3_MASTER_KEY,
        default_port: 9333,
        addr_env: "HANZO_HA_S3_ADDR",
        health_env: "HANZO_HA_S3_HEALTH_URL",
        takeover_env: "HANZO_HA_S3_TAKEOVER",
    },
    HttpServiceSpec {
        name: "pubsub",
        key: CANONICAL_PUBSUB_LEADER_KEY,
        default_port: 4222,
        addr_env: "HANZO_HA_PUBSUB_ADDR",
        health_env: "HANZO_HA_PUBSUB_HEALTH_URL",
        takeover_env: "HANZO_HA_PUBSUB_TAKEOVER",
    },
    HttpServiceSpec {
        name: "datastore",
        key: CANONICAL_DATASTORE_WRITER_KEY,
        default_port: 8123,
        addr_env: "HANZO_HA_DATASTORE_ADDR",
        health_env: "HANZO_HA_DATASTORE_HEALTH_URL",
        takeover_env: "HANZO_HA_DATASTORE_TAKEOVER",
    },
    HttpServiceSpec {
        name: "base",
        key: CANONICAL_BASE_WRITER_KEY,
        default_port: 8090,
        addr_env: "HANZO_HA_BASE_ADDR",
        health_env: "HANZO_HA_BASE_HEALTH_URL",
        takeover_env: "HANZO_HA_BASE_TAKEOVER",
    },
    HttpServiceSpec {
        name: "cloud",
        key: CANONICAL_CLOUD_LEADER_KEY,
        default_port: 8000,
        addr_env: "HANZO_HA_CLOUD_ADDR",
        health_env: "HANZO_HA_CLOUD_HEALTH_URL",
        takeover_env: "HANZO_HA_CLOUD_TAKEOVER",
    },
    HttpServiceSpec {
        name: "chain",
        key: CANONICAL_CHAIN_LEADER_KEY,
        default_port: 9650,
        addr_env: "HANZO_HA_CHAIN_ADDR",
        health_env: "HANZO_HA_CHAIN_HEALTH_URL",
        takeover_env: "HANZO_HA_CHAIN_TAKEOVER",
    },
];

impl LeaseCoordinatorConfig {
    /// Topology comes from configuration, never from built-in addresses:
    /// - `pg`: `HANZO_HA_PG_ADDR` + `HANZO_HA_PG_CONNINFO_FILE` (+ `HANZO_HA_PG_TAKEOVER`)
    /// - `kv`: `HANZO_HA_KV_ADDR` (+ `HANZO_HA_KV_PROBE_ADDR`, `HANZO_HA_KV_PASSWORD_FILE`, `HANZO_HA_KV_TAKEOVER`)
    /// - `s3`, `pubsub`, `datastore`, `base`, `cloud`, `chain`: `HANZO_HA_<SVC>_ADDR` +
    ///   `HANZO_HA_<SVC>_HEALTH_URL` (+ `HANZO_HA_<SVC>_TAKEOVER`)
    ///
    /// Timing is configurable via `HANZO_HA_LEASE_TTL_SECS` (default 30),
    /// `HANZO_HA_RENEW_INTERVAL_SECS` (default 5), and `HANZO_HA_PROBE_TIMEOUT_SECS`
    /// (default 10), with `renew < ttl / 2`. `members` are the quorum's member ids
    /// (empty for a single node); this node must be one of them.
    ///
    /// Set `HANZO_HA_KV_USER` with `HANZO_HA_KV_PASSWORD_FILE` for a named
    /// ROLE probe. Unset preserves the single-argument AUTH protocol.
    /// `Ok(None)` when no service is configured.
    pub fn from_lookup(
        node_id: &str,
        members: &[String],
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, String> {
        let get = |k: &str| env(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());

        let ttl_raw = get("HANZO_HA_LEASE_TTL_SECS");
        let renew_raw = get("HANZO_HA_RENEW_INTERVAL_SECS");
        let probe_raw = get("HANZO_HA_PROBE_TIMEOUT_SECS");

        let lease_ttl_secs = parse_positive_secs("HANZO_HA_LEASE_TTL_SECS", ttl_raw, DEFAULT_LEASE_TTL_SECS)?;
        let renew_interval_secs = parse_positive_secs(
            "HANZO_HA_RENEW_INTERVAL_SECS",
            renew_raw,
            DEFAULT_RENEW_INTERVAL_SECS,
        )?;
        let probe_timeout_secs = parse_positive_secs(
            "HANZO_HA_PROBE_TIMEOUT_SECS",
            probe_raw,
            DEFAULT_PROBE_TIMEOUT_SECS,
        )?;
        if renew_interval_secs >= lease_ttl_secs / 2 {
            return Err(format!(
                "HANZO_HA_RENEW_INTERVAL_SECS ({renew_interval_secs}) must be < HANZO_HA_LEASE_TTL_SECS / 2 ({})",
                lease_ttl_secs / 2
            ));
        }

        let mut services = Vec::new();

        match (get("HANZO_HA_PG_ADDR"), get("HANZO_HA_PG_CONNINFO_FILE")) {
            (Some(addr), Some(file)) => services.push(ServiceLease {
                name: "pg",
                key: CANONICAL_PG_WRITER_KEY,
                addr: writer_addr(&addr).map(|a| a.to_string()).map_err(|e| format!("HANZO_HA_PG_ADDR={e}"))?,
                default_port: 5432,
                probe: Probe::Pg {
                    conninfo_file: PathBuf::from(file),
                },
                takeover: flag(get("HANZO_HA_PG_TAKEOVER")),
            }),
            (None, None) => {}
            _ => {
                return Err(
                    "HANZO_HA_PG_ADDR and HANZO_HA_PG_CONNINFO_FILE must be set together".into(),
                )
            }
        }

        if let Some(raw_addr) = get("HANZO_HA_KV_ADDR") {
            let parsed_addr = crate::ha::kv_zap::parse_kv_addr("HANZO_HA_KV_ADDR", &raw_addr)?;
            let raw_probe = get("HANZO_HA_KV_PROBE_ADDR").unwrap_or_else(|| raw_addr.clone());
            let parsed_probe =
                crate::ha::kv_zap::parse_kv_addr("HANZO_HA_KV_PROBE_ADDR", &raw_probe)?;
            let zap_cfg = crate::ha::kv_zap::resolve_kv_zap_config(
                "HANZO_HA_KV_PROBE_ADDR",
                &raw_probe,
                parsed_addr.is_zap,
                &env,
            )?;
            let (user, password_file) = match env("HANZO_HA_KV_USER") {
                None => (None, get("HANZO_HA_KV_PASSWORD_FILE").map(PathBuf::from)),
                Some(user) => {
                    if user.is_empty()
                        || user.chars().any(|c| c.is_control() || c.is_whitespace())
                    {
                        return Err(
                            "HANZO_HA_KV_USER must be a nonempty ACL name without whitespace"
                                .into(),
                        );
                    }
                    let file = get("HANZO_HA_KV_PASSWORD_FILE")
                        .ok_or("HANZO_HA_KV_USER requires HANZO_HA_KV_PASSWORD_FILE")?;
                    (Some(user), Some(PathBuf::from(file)))
                }
            };
            let probe = match zap_cfg {
                Some(client) => Probe::KvZap {
                    client,
                    user,
                    password_file,
                },
                None => match user {
                    None => Probe::Kv {
                        addr: parsed_probe.host_port,
                        password_file,
                    },
                    Some(user) => Probe::KvAcl {
                        addr: parsed_probe.host_port,
                        user,
                        password_file: password_file.expect("validated above"),
                    },
                },
            };
            services.push(ServiceLease {
                name: "kv",
                key: CANONICAL_KV_MASTER_KEY,
                addr: parsed_addr.host_port,
                default_port: if parsed_addr.is_zap {
                    crate::ha::kv_zap::ZAP_KV_DEFAULT_PORT
                } else {
                    6380
                },
                probe,
                takeover: flag(get("HANZO_HA_KV_TAKEOVER")),
            });
        }

        for spec in HTTP_SERVICES {
            match (get(spec.addr_env), get(spec.health_env)) {
                (Some(addr), Some(url)) => services.push(ServiceLease {
                    name: spec.name,
                    key: spec.key,
                    addr: host_port(spec.addr_env, &addr)?,
                    default_port: spec.default_port,
                    probe: Probe::Http {
                        url: health_url(spec.health_env, &url)?,
                    },
                    takeover: flag(get(spec.takeover_env)),
                }),
                (None, None) => {}
                _ => {
                    return Err(format!(
                        "{} and {} must be set together",
                        spec.addr_env, spec.health_env
                    ))
                }
            }
        }

        if services.is_empty() {
            return Ok(None);
        }
        if !members.is_empty() && !members.iter().any(|m| m == node_id) {
            return Err(format!(
                "node {node_id:?} is not a quorum member ({}); it may not hold a writer lease",
                members.join(",")
            ));
        }
        let mut promotion = Promotion {
            members: members.to_vec(),
            hooks: Default::default(),
        };
        for s in &services {
            let up = s.name.to_ascii_uppercase();
            let (url_env, tok_env) = (format!("HANZO_HA_{up}_HOOK_URL"), format!("HANZO_HA_{up}_HOOK_TOKEN_FILE"));
            match (get(&url_env), get(&tok_env)) {
                (Some(u), Some(t)) => {
                    promotion.hooks.insert(
                        s.name.to_string(),
                        Hook { base: loopback_base(&u)?, token_file: PathBuf::from(t) },
                    );
                }
                (None, None) => {}
                _ => return Err(format!("{url_env} and {tok_env} must be set together")),
            }
        }
        if !promotion.hooks.is_empty() && members.len() < 3 {
            return Err("automatic promotion needs a quorum of at least 3 members".into());
        }
        Ok(Some(Self {
            node_id: node_id.to_string(),
            services,
            lease_ttl: Duration::from_secs(lease_ttl_secs),
            renew_interval: Duration::from_secs(renew_interval_secs),
            probe_timeout: Duration::from_secs(probe_timeout_secs),
            promotion,
        }))
    }
}

/// What one step decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// No lease exists; only an operator grant creates one.
    NoGrant,
    /// The stored record is not a valid lease for this key.
    InvalidGrant,
    /// The read epoch is below this node's high-water mark.
    StaleRead,
    /// Another node holds an unexpired lease.
    Follower,
    /// This node holds the lease; no renewal due yet.
    Held,
    /// Renewed at the same epoch.
    Renewed,
    /// This node holds the lease but its local writer failed verification
    /// (or the lease names another address): renewal withheld.
    Withheld,
    /// This node re-took its own expired lease at a higher epoch.
    Reacquired,
    /// This node took another node's expired lease at a higher epoch.
    TookOver,
    /// Another node's lease expired and takeover is disabled.
    AwaitingGrant,
    /// The lease expired and the local writer is not a verified primary.
    Expired,
    /// The probe of the local writer is misconfigured (a certificate, a CA, a
    /// conninfo), so the writer is neither verified nor shown to have failed.
    /// The step changes nothing: no engine is fenced, no lease is taken, and a
    /// lease this node holds is kept as it is. Fix the probe.
    Misconfigured,
    /// A concurrent writer changed the record first.
    Lost,
    /// Storage refused or failed; nothing authorized.
    QuorumLost,
    /// An operator grant created or re-granted the lease.
    Granted,
    /// An operator grant was refused.
    Refused,
    /// Dynamic HA policy disabled coordination for this service.
    Disabled,
}

#[derive(Debug, Clone, Serialize)]
pub struct Decision {
    pub service: &'static str,
    pub outcome: Outcome,
    /// This node holds a valid unexpired lease after the step.
    pub authorized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease: Option<HaWriterLease>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

impl Decision {
    // Only evaluate after status_at. A blind hold keeps its fencing semantics,
    // but cannot establish that a writer was verified.
    fn lease_ready(&self) -> bool {
        use Outcome::*;
        matches!(
            (self.outcome, self.authorized),
            (Follower, false) | (Held | Renewed | TookOver | Reacquired | Granted, true)
        )
    }

    /// A faster advisory position read can put this tick just before
    /// updated_at + interval. Wake at that boundary instead of losing a
    /// whole interval. Charge all work, including fencing, to the delay.
    fn next_delay(&self, start: SystemTime, elapsed: Duration, interval: Duration) -> Duration {
        let age = if self.authorized && self.outcome == Outcome::Held {
            self.lease.as_ref()
                .and_then(|l| parse_rfc3339_utc(&l.updated_at))
                .and_then(|updated| start.duration_since(updated).ok())
                .unwrap_or_default()
        } else {
            Duration::ZERO
        };
        interval.saturating_sub(age).saturating_sub(elapsed)
    }

    /// The last completed step may predate a blocked probe or hook. The
    /// status endpoint must never extend the validity of its cached grant.
    /// Keep the observed lease for diagnosis without changing the elector.
    fn status_at(mut self, now: SystemTime) -> Self {
        if self.authorized || self.outcome == Outcome::Follower {
            match &self.lease {
                Some(lease) if !lease.is_expired(now) => {}
                lease => {
                    self.authorized = false;
                    self.outcome = if lease.as_ref().and_then(HaWriterLease::expiry).is_some() {
                        if self.detail.is_empty() {
                            self.detail = "last observed lease expired; current holder unconfirmed".into();
                        }
                        Outcome::Expired
                    } else {
                        Outcome::InvalidGrant
                    };
                }
            }
        }
        self
    }
}

pub(crate) type Verifier = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Verdict> + Send>> + Send + Sync>;

struct ElectorState {
    high_water: u64,
    last_recorded: Option<(Outcome, u64)>,
    /// The epoch this node has held with a misconfigured probe, and since when.
    blind_since: Option<(u64, SystemTime)>,
}

// A failed holder probe must reach the engine before its ledger report.
// Carry the original elector lock through both operations. Neither a local
// grant nor a second reconcile may overtake the outstanding demotion.
struct WithheldReport<'a> {
    state: MutexGuard<'a, ElectorState>,
    at: SystemTime,
    revision: i64,
}

#[derive(Debug, Clone, Copy)]
struct RuntimePolicy {
    generation: u64,
    enabled: bool,
    takeover: bool,
    lease_ttl: Duration,
    renew_interval: Duration,
    fencing: bool,
}

/// The fenced writer-lease state machine for one service on this node.
pub struct Elector {
    node_id: String,
    service: ServiceLease,
    policy: StdMutex<RuntimePolicy>,
    verify: Verifier,
    promotion: Promotion,
    // One outstanding quorum read may finish replica repair in the background.
    // Allow a fresh read on the next tick, but cap detached work per service.
    read_slots: Arc<Semaphore>,
    // At most one advisory storage operation per service can outlive its waiter.
    position_slot: Arc<Semaphore>,
    // A slow ledger preflight must not consume the next lease read's slot.
    expiry_slot: Arc<Semaphore>,
    /// Highest epoch observed and last ledgered transition; held across a whole
    /// step so a reconcile and a grant on this node never interleave.
    state: AsyncMutex<ElectorState>,
    /// Unix-ms deadline until which local reconciliation yields authority during
    /// a coordinated rolling upgrade handoff.
    yield_until_ms: AtomicU64,
}

enum Read {
    Absent,
    Invalid(String),
    Valid(i64, HaWriterLease),
}

impl Elector {
    pub fn new(cfg: &LeaseCoordinatorConfig, service: ServiceLease) -> Self {
        let probe = service.probe.clone();
        let probe_timeout = cfg.probe_timeout;
        let verify: Verifier = Arc::new(move || {
            let p = probe.clone();
            Box::pin(async move { p.verify_with_timeout(probe_timeout).await })
        });
        Self::with_verifier(cfg, service, verify)
    }

    pub(crate) fn with_verifier(cfg: &LeaseCoordinatorConfig, service: ServiceLease, verify: Verifier) -> Self {
        let runtime = RuntimePolicy {
            generation: 0,
            enabled: true,
            takeover: service.takeover,
            lease_ttl: cfg.lease_ttl,
            renew_interval: cfg.renew_interval,
            fencing: true,
        };
        Self {
            node_id: cfg.node_id.clone(),
            service,
            policy: StdMutex::new(runtime),
            verify,
            promotion: cfg.promotion.clone(),
            read_slots: Arc::new(Semaphore::new(2)),
            position_slot: Arc::new(Semaphore::new(1)),
            expiry_slot: Arc::new(Semaphore::new(1)),
            state: AsyncMutex::new(ElectorState {
                high_water: 0,
                last_recorded: None,
                blind_since: None,
            }),
            yield_until_ms: AtomicU64::new(0),
        }
    }

    pub fn service(&self) -> &ServiceLease {
        &self.service
    }

    fn runtime_policy(&self) -> RuntimePolicy {
        *self.policy.lock().unwrap()
    }

    pub fn apply_policy(&self, policy: &ServiceHaPolicy) {
        let mut guard = self.policy.lock().unwrap();
        if guard.enabled != policy.enabled {
            // Ignore decisions that predate a service being re-enabled.
            guard.generation = guard.generation.wrapping_add(1);
        }
        guard.enabled = policy.enabled;
        guard.takeover = policy.takeover;
        guard.lease_ttl = Duration::from_millis(policy.lease_ttl_ms);
        guard.renew_interval = Duration::from_millis(policy.renew_interval_ms);
        guard.fencing = policy.fencing;
    }

    pub fn current_policy(&self) -> ServiceHaPolicy {
        let p = self.runtime_policy();
        ServiceHaPolicy {
            service: canonical_service_name(self.service.name),
            enabled: p.enabled,
            takeover: p.takeover,
            lease_ttl_ms: p.lease_ttl.as_millis() as u64,
            renew_interval_ms: p.renew_interval.as_millis() as u64,
            fencing: p.fencing,
            updated_at_ms: 0,
            updated_by: String::new(),
        }
    }

    /// Verify the local service once, retrying once after 250ms on a transient
    /// `Verdict::Unreachable` (e.g. brief CPU/IO stall under load).
    /// NEVER retries `Verdict::NotPrimary` or `Verdict::Misconfigured`.
    async fn verify_local(&self) -> Verdict {
        match (self.verify)().await {
            Verdict::Primary => Verdict::Primary,
            Verdict::NotPrimary => Verdict::NotPrimary,
            // Another look at the same certificate sees the same thing.
            Verdict::Misconfigured => Verdict::Misconfigured,
            Verdict::Unreachable => {
                tokio::time::sleep(TRANSIENT_RETRY_DELAY).await;
                (self.verify)().await
            }
        }
    }

    /// [`Self::verify_local`], retry included, waiting no longer than `budget`.
    async fn verified(&self, budget: Duration) -> Verdict {
        tokio::time::timeout(budget, self.verify_local())
            .await
            .unwrap_or(Verdict::Unreachable)
    }

    fn ledger_action(outcome: Outcome) -> Option<&'static str> {
        match outcome {
            Outcome::Granted => Some("grant"),
            Outcome::Reacquired => Some("reacquire"),
            Outcome::TookOver => Some("takeover"),
            Outcome::Withheld => Some("withheld"),
            Outcome::Expired => Some("expired"),
            _ => None,
        }
    }

    // The ledger is a report, never a source of lease authority. Expiration
    // removes the service from the ledger, so an old observation must not
    // follow a newer grant or a same-epoch renewal. Read the lease AFTER
    // the head. A concurrent append occupying our chosen height forces a
    // new check on the next attempt. No mutation runs in the detached task.
    async fn expiry_head(
        &self,
        backend: &Arc<dyn StorageBackend>,
        lease: &HaWriterLease,
        rev: i64,
        deadline: Instant,
    ) -> Result<LedgerHeadRead, String> {
        let store = Arc::clone(backend);
        let key = self.service.key;
        let expected = lease.clone();
        self.read_until(&self.expiry_slot, "expiry-read", deadline, async move {
            let head = StateLedger::read_head(&store).await.map_err(BackendError::Internal)?;
            if Instant::now() >= deadline {
                return Err(BackendError::Internal("expiry head read exceeded deadline".into()));
            }
            let (_, current) = store.get(key, 0, false).await?;
            if !current.is_some_and(|kv| {
                kv.key == key && kv.mod_revision == rev
                    && serde_json::from_slice::<HaWriterLease>(&kv.value).ok().as_ref() == Some(&expected)
            }) {
                return Err(BackendError::Internal("expiry no longer matches lease revision".into()));
            }
            Ok(head)
        }).await.map_err(|e| e.to_string())
    }

    async fn record_ledger_transition(
        &self,
        backend: &Arc<dyn StorageBackend>,
        state: &mut ElectorState,
        now: SystemTime,
        outcome: Outcome,
        lease: &HaWriterLease,
        quorum_revision: i64,
        detail: &str,
    ) {
        let Some(action) = Self::ledger_action(outcome) else {
            return;
        };
        if matches!(outcome, Outcome::Withheld | Outcome::Expired)
            && state.last_recorded == Some((outcome, lease.epoch))
        {
            return;
        }
        let (term, current_revision) = backend.ledger_position();
        let entry = StateLedgerEntry {
            timestamp_ms: now
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            node_id: self.node_id.clone(),
            service: self.service.name.to_string(),
            key: self.service.key.to_string(),
            action: action.to_string(),
            epoch: lease.epoch,
            owner: lease.node.clone(),
            addr: lease.effective_addr(self.service.default_port),
            quorum_term: term,
            quorum_revision: if quorum_revision > 0 {
                quorum_revision
            } else {
                current_revision
            },
            detail: detail.to_string(),
        };
        let append = async {
            if outcome == Outcome::Expired {
                let deadline = self.read_deadline();
                StateLedger::append_with_head(backend, entry, || {
                    self.expiry_head(backend, lease, quorum_revision, deadline)
                }).await
            } else if outcome == Outcome::Withheld {
                // The engine has been fenced or the hook has reported its
                // failure. Only the advisory head read may outlive the wait.
                // A withheld block never changes the committed owner map.
                let deadline = self.read_deadline();
                StateLedger::append_with_head(backend, entry, || {
                    let store = Arc::clone(backend);
                    async move {
                        self.read_until(&self.expiry_slot, "withheld-head", deadline, async move {
                            StateLedger::read_head(&store).await.map_err(BackendError::Internal)
                        }).await.map_err(|err| err.to_string())
                    }
                }).await
            } else {
                StateLedger::append(backend, entry).await
            }
        };
        match timed("ledger", append).await {
            Ok(_) => {
                state.last_recorded = Some((outcome, lease.epoch));
            }
            Err(e) => {
                crate::proc::rate_limited_eprintln(
                    "ha.state_ledger",
                    &format!(
                        "hanzod ha state ledger append failed ({}/{action} epoch={}): {e}",
                        self.service.name, lease.epoch
                    ),
                );
            }
        }
    }

    fn decide(&self, outcome: Outcome, lease: Option<HaWriterLease>, detail: String) -> Decision {
        Decision {
            service: self.service.name,
            outcome,
            authorized: false,
            lease,
            detail,
        }
    }

    fn read_deadline(&self) -> Instant {
        let interval = self.runtime_policy().renew_interval;
        Instant::now() + interval.min(Duration::from_secs(DEFAULT_RENEW_INTERVAL_SECS))
    }

    /// The linearizable read path may pull and durably install a missing range.
    /// Stop waiting after one renewal interval without dropping that work in
    /// the middle. Only the storage read is spawned. A late result has no path
    /// to the elector state, lease CAS or engine hook.
    async fn quorum_read<T: Send + 'static>(
        &self,
        phase: &'static str,
        deadline: Instant,
        read: impl Future<Output = Result<T, BackendError>> + Send + 'static,
    ) -> Result<T, BackendError> {
        self.read_until(&self.read_slots, phase, deadline, read).await
    }

    async fn read_until<T: Send + 'static>(
        &self,
        slots: &Arc<Semaphore>,
        phase: &'static str,
        deadline: Instant,
        read: impl Future<Output = Result<T, BackendError>> + Send + 'static,
    ) -> Result<T, BackendError> {
        let began = Instant::now();
        let timed_out = || {
            self.report_phase(phase, "quorum read timed out", began);
            BackendError::Internal(format!("{phase}: quorum read timed out"))
        };
        if began >= deadline {
            return Err(timed_out());
        }
        let slot = Arc::clone(slots).try_acquire_owned()
            .map_err(|_| BackendError::Internal(format!("{phase}: prior quorum reads still running")))?;
        let task = tokio::spawn(async move {
            let _slot = slot;
            if Instant::now() >= deadline {
                return Err(BackendError::Internal(format!("{phase}: missed read deadline")));
            }
            read.await
        });
        match timed(phase, tokio::time::timeout_at(deadline, task)).await {
            Ok(Ok(answer)) if Instant::now() < deadline => answer,
            Ok(Err(_)) => Err(BackendError::Internal(format!("{phase}: quorum read task failed"))),
            _ => Err(timed_out()),
        }
    }

    async fn read_locked(
        &self,
        backend: &Arc<dyn StorageBackend>,
    ) -> Result<(MutexGuard<'_, ElectorState>, Read), BackendError> {
        let deadline = self.read_deadline();
        let state = timed("state-lock", tokio::time::timeout_at(deadline, self.state.lock())).await
            .map_err(|_| BackendError::Internal("elector state lock timed out".into()))?;
        let record = self.read(backend, deadline, "lease-read").await?;
        Ok((state, record))
    }

    async fn read(
        &self,
        backend: &Arc<dyn StorageBackend>,
        deadline: Instant,
        phase: &'static str,
    ) -> Result<Read, BackendError> {
        let backend = Arc::clone(backend);
        let key = self.service.key;
        let (_, kv) = self.quorum_read(phase, deadline, async move {
            backend.get(key, 0, false).await
        }).await?;
        let Some(kv) = kv else {
            return Ok(Read::Absent);
        };
        let rev = kv.mod_revision;
        let parsed = if self.service.name == "pg" {
            PgLease::decode(&kv.value)
        } else {
            serde_json::from_slice(&kv.value).map_err(|e| e.to_string())
        };
        let lease = match parsed {
            Ok(l) => l,
            Err(e) => return Ok(Read::Invalid(format!("unparseable lease: {e}"))),
        };
        if self.service.name == "pg" && lease.node == self.node_id && !lease.arch.is_empty()
            && !lease.matches_cpu()
        {
            return Ok(Read::Invalid("SQL holder architecture differs from the native CPU".into()));
        }
        if !lease.key.is_empty() && lease.key != self.service.key {
            return Ok(Read::Invalid(format!("lease key {:?}", lease.key)));
        }
        if lease.node.trim().is_empty() || lease.epoch == 0 {
            return Ok(Read::Invalid("lease has no holder or epoch 0".into()));
        }
        if lease.expiry().is_none() {
            return Ok(Read::Invalid(format!("expires_at {:?}", lease.expires_at)));
        }
        Ok(Read::Valid(rev, lease))
    }

    fn mint(&self, epoch: u64, now: SystemTime, lease_ttl: Duration) -> HaWriterLease {
        HaWriterLease {
            key: self.service.key.to_string(),
            node: self.node_id.clone(),
            addr: self.service.addr.clone(),
            ip: String::new(),
            arch: crate::ha::hooks::local_arch(),
            epoch,
            ttl_seconds: lease_ttl.as_secs(),
            updated_at: system_time_to_rfc3339(now),
            expires_at: system_time_to_rfc3339(now + lease_ttl),
        }
    }

    async fn swap(
        &self,
        backend: &Arc<dyn StorageBackend>,
        state: &mut ElectorState,
        now: SystemTime,
        rev: Option<i64>,
        next: HaWriterLease,
        won: Outcome,
    ) -> Decision {
        let payload = match serde_json::to_vec(&next) {
            Ok(p) => p,
            Err(e) => return self.decide(Outcome::QuorumLost, None, format!("marshal: {e}")),
        };
        let result = match rev {
            None => match timed("lease-create", backend.create(self.service.key, payload, 0)).await {
                Ok(new_rev) => Ok(Some(new_rev)),
                Err(BackendError::KeyExists) => Ok(None),
                Err(e) => Err(e),
            },
            Some(rev) => timed("lease-cas", backend.update(self.service.key, payload, rev, 0))
                .await
                .map(|(new_rev, _, ok)| if ok { Some(new_rev) } else { None }),
        };
        // A write whose outcome is unknown may have committed. The record is
        // read back before anything is decided: if it is the lease just
        // written, the swap was won.
        let result = match result {
            Err(BackendError::OutcomeUnknown(why)) => match self.read(backend, self.read_deadline(), "lease-readback").await {
                Ok(Read::Valid(landed, lease)) if lease == next => Ok(Some(landed)),
                _ => Err(BackendError::OutcomeUnknown(why)),
            },
            settled => settled,
        };
        match result {
            Ok(Some(committed_rev)) => {
                state.high_water = state.high_water.max(next.epoch);
                self.record_ledger_transition(backend, state, now, won, &next, committed_rev, "")
                    .await;
                Decision {
                    service: self.service.name,
                    outcome: won,
                    authorized: true,
                    lease: Some(next),
                    detail: String::new(),
                }
            }
            Ok(None) => self.decide(
                Outcome::Lost,
                None,
                "the record changed first; re-read next step".into(),
            ),
            Err(e) => self.decide(Outcome::QuorumLost, None, format!("lease CAS: {e}")),
        }
    }

    /// One step of the loop, started at `now`. Never creates a missing lease.
    /// With an engine hook configured the step also publishes this node's
    /// position before deciding and fences or keeps alive the engine after.
    pub async fn reconcile(&self, backend: &Arc<dyn StorageBackend>, now: SystemTime) -> Decision {
        let policy = self.runtime_policy();
        if !policy.enabled {
            return self.decide(
                Outcome::Disabled,
                None,
                "coordination disabled by dynamic HA policy".into(),
            );
        }
        let now_ms = now
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        if now_ms < self.yield_until_ms.load(Ordering::Acquire) {
            return self.decide(
                Outcome::Withheld,
                None,
                "yielding writer lease for rolling upgrade".into(),
            );
        }
        let start = Instant::now();
        let hook = self.hook();
        if let Some(hook) = &hook {
            // Position is advisory, but election must still use only fresh records.
            // Keep publication ahead of eligibility, with one budget across hook,
            // quorum read and CAS. A late write retains its original timestamp.
            let budget = (policy.renew_interval / 2).min(Duration::from_secs(2));
            let mut phase = "position-hook";
            let deadline = start + budget;
            let publication = self.publish_position(backend, hook, now, deadline, &mut phase);
            if tokio::time::timeout_at(deadline, publication).await.is_err() {
                self.report_phase(phase, "publication timed out", start);
            }
        }
        let core = Instant::now();
        let mut withheld = None;
        let mut d = self.reconcile_core(backend, now + start.elapsed(), policy, &mut withheld).await;
        if matches!(d.outcome, Outcome::QuorumLost | Outcome::Lost | Outcome::Withheld)
            || core.elapsed() >= policy.renew_interval
        {
            self.report_phase("reconcile", &format!("{:?} {}", d.outcome, d.detail), core);
        }
        if let Some(hook) = hook.filter(|_| policy.fencing) {
            let began = Instant::now();
            let remaining = d.lease.as_ref().and_then(HaWriterLease::expiry)
                .and_then(|expiry| expiry.duration_since(now + start.elapsed()).ok())
                .unwrap_or_default();
            self.fence(&hook, &d, remaining.min(policy.lease_ttl)).await;
            if began.elapsed() >= policy.renew_interval {
                self.report_phase("fence", "slow hook", began);
            }
        }
        if let (Some(mut report), Some(lease)) = (withheld, d.lease.as_ref()) {
            debug_assert_eq!(d.outcome, Outcome::Withheld);
            self.record_ledger_transition(
                backend, &mut report.state, report.at, d.outcome, lease,
                report.revision, &d.detail,
            ).await;
        }
        if d.authorized && d.lease.as_ref().is_some_and(|l| l.is_expired(now + start.elapsed())) {
            self.report_phase("reconcile", "lease expired before completion", start);
            d = self.decide(Outcome::Expired, d.lease, "lease expired before completion".into());
        }
        d
    }

    fn report_phase(&self, phase: &str, detail: &str, began: Instant) {
        let name = self.service.name;
        crate::proc::rate_limited_eprintln(
            &format!("ha.{name}.{phase}"),
            &format!("hanzod ha {name} phase={phase} elapsed_ms={} {detail}", began.elapsed().as_millis()),
        );
    }

    fn hook(&self) -> Option<Hook> {
        self.promotion.hooks.get(self.service.name).cloned()
    }

    fn hook_failed(&self, what: &str, e: &crate::ha::promoter::HookError) {
        crate::proc::rate_limited_eprintln(
            &format!("ha.hook.{}.{what}", self.service.name),
            &format!("hanzod ha {} hook {what}: {e}", self.service.name),
        );
    }

    /// A storage read can start durable replica repair, and a CAS can own a
    /// whole group commit. Dropping the publication wait must not cancel either.
    /// Only this one storage operation survives a timeout. The caller must get
    /// the permit back before it can start another phase.
    async fn position_io<T: Send + 'static>(
        slot: tokio::sync::OwnedSemaphorePermit,
        deadline: Instant,
        op: impl Future<Output = Result<T, BackendError>> + Send + 'static,
    ) -> Result<(tokio::sync::OwnedSemaphorePermit, T), BackendError> {
        tokio::spawn(async move {
            if Instant::now() >= deadline {
                return Err(BackendError::Internal("missed position deadline".into()));
            }
            let result = op.await?;
            Ok((slot, result))
        })
        .await
        .map_err(|_| BackendError::Internal("position storage task failed".into()))?
    }

    /// Writes this node's engine position into the quorum, where every member
    /// reads it before deciding who may promote. A hook that does not answer
    /// publishes nothing, so the record goes stale and this node is passed over.
    async fn publish_position(
        &self,
        backend: &Arc<dyn StorageBackend>,
        hook: &Hook,
        now: SystemTime,
        deadline: Instant,
        phase: &mut &'static str,
    ) {
        let began = Instant::now();
        let Ok(slot) = Arc::clone(&self.position_slot).try_acquire_owned() else {
            return self.report_phase("position-busy", "prior publication still running", began);
        };
        let p = match timed("position-hook", hook.position()).await {
            Ok(p) => p,
            Err(e) => return self.hook_failed("position", &e),
        };
        let key = format!("{}{}", positions_prefix(self.service.key), self.node_id);
        let pg = self.service.name == "pg";
        let arch = crate::ha::hooks::local_arch();
        let comparable = !pg || p.physical_on(&arch);
        let rec = PositionRecord {
            node: self.node_id.clone(),
            role: p.role,
            position: p.position,
            timeline: p.timeline,
            fenced_epoch: p.fenced_epoch,
            ready: comparable && p.ready,
            reseeded: if comparable { p.reseeded } else { Some(false) },
            physical_arch: (pg && comparable).then_some(arch),
            updated_at: system_time_to_rfc3339(now),
        };
        let Ok(value) = serde_json::to_vec(&rec) else {
            return self.report_phase("position-encode", "serialization failed", began);
        };
        *phase = "position-read";
        let reader = Arc::clone(backend);
        let read_key = key.clone();
        let (slot, (_, existing)) = match timed(*phase, Self::position_io(slot, deadline, async move {
            reader.get(&read_key, 0, false).await
        })).await {
            Ok(result) => result,
            Err(e) => return self.report_phase(phase, &e.to_string(), began),
        };
        *phase = "position-write";
        let writer = Arc::clone(backend);
        let result = timed(*phase, Self::position_io(slot, deadline, async move {
            match existing {
                None => writer.create(&key, value, 0).await.map(|_| true),
                Some(kv) => writer.update(&key, value, kv.mod_revision, 0).await.map(|(_, _, ok)| ok),
            }
        })).await;
        match result {
            Ok((_, true)) => {}
            Ok((_, false)) => self.report_phase(phase, "revision changed", began),
            Err(e) => self.report_phase(phase, &e.to_string(), began),
        }
    }

    /// Every member's last published position and whether it is fresh.
    async fn read_positions(
        &self,
        backend: &Arc<dyn StorageBackend>,
        now: SystemTime,
        lease_ttl: Duration,
    ) -> Result<Vec<(PositionRecord, bool)>, BackendError> {
        let began = Instant::now();
        let prefix = positions_prefix(self.service.key);
        let backend = Arc::clone(backend);
        let (_, kvs) = self.quorum_read("positions-read", self.read_deadline(), async move {
            backend.list(&prefix, &prefix_end(&prefix), 0, 0, false).await
        }).await?;
        let now = now + began.elapsed();
        Ok(kvs
            .into_iter()
            .filter_map(|kv| serde_json::from_slice::<PositionRecord>(&kv.value).ok())
            .map(|r| {
                let fresh = parse_rfc3339_utc(&r.updated_at)
                    .and_then(|t| now.duration_since(t).ok().or(Some(Duration::ZERO)))
                    .is_some_and(|age| age <= lease_ttl);
                (r, fresh)
            })
            .collect())
    }

    /// What the engine is told after a step: kept alive while this node holds
    /// the lease, demoted the moment renewal is withheld, and demoted when a
    /// lease held elsewhere finds it still writable or fenced below that epoch.
    async fn fence(&self, hook: &Hook, d: &Decision, lease_ttl: Duration) {
        let Some(lease) = d.lease.as_ref() else { return };
        let name = self.service.name;
        let key = self.service.key;
        match d.outcome {
            Outcome::Renewed
            | Outcome::Held
            | Outcome::Reacquired
            | Outcome::TookOver
            | Outcome::Granted
            | Outcome::Misconfigured
                if d.authorized =>
            {
                let start = Instant::now();
                let left = || lease_ttl.saturating_sub(start.elapsed());
                let ka = || hook.notify_holder(name, lease, key, left(), false);
                match timed("keepalive-hook", ka()).await {
                    Ok(()) => {}
                    // The lease is this node's at an epoch the engine has not
                    // yet been promoted at (a re-acquisition, or an engine that
                    // was already primary): promote at the lease epoch, which
                    // is idempotent for the holder, then keep alive.
                    Err(crate::ha::promoter::HookError::Stale) => {
                        if name == "pg" && !self.sql_primary(Some(lease)).await {
                            return self.hook_failed("promote", &crate::ha::promoter::HookError::Failed(
                                "SQL writer parity unverified".into(),
                            ));
                        }
                        match timed("promote-hook", hook.notify_holder(name, lease, key, left(), true)).await {
                            Ok(()) => {
                                if let Err(e) = timed("keepalive-hook", ka()).await {
                                    self.hook_failed("keepalive", &e);
                                }
                            }
                            Err(e) => self.hook_failed("promote at lease epoch", &e),
                        }
                    }
                    Err(e) => self.hook_failed("keepalive", &e),
                }
            }
            Outcome::Withheld => {
                if let Err(e) = timed("demote-hook", hook.demote(name, lease.epoch, &lease.node, key, None)).await {
                    self.hook_failed("demote", &e);
                }
            }
            Outcome::Follower => match timed("position-hook", hook.position()).await {
                Ok(p) => {
                    // A legacy hook ignores arch and treats any follow address as physical.
                    // Fence without an address until both ends identify their CPUs.
                    let can_follow = name != "pg" || (
                        matches!(crate::ha::hooks::normalize_arch(&lease.arch).as_str(), "arm64" | "amd64")
                        && p.replication_mode.is_some()
                        && crate::ha::hooks::ensure_same_arch_for_physical(
                            p.arch.as_deref(), &crate::ha::hooks::local_arch(),
                        ).is_ok()
                    );
                    // A writer upgraded in place publishes arch at its current epoch.
                    let switch_to_logical = name == "pg" && can_follow && !lease.matches_cpu()
                        && p.replication_mode == Some(crate::ha::hooks::ReplicationMode::Physical)
                        && p.fenced_epoch == lease.epoch;
                    if p.role != "primary" && p.fenced_epoch >= lease.epoch && !switch_to_logical {
                        return;
                    }
                    let follow_addr = lease.effective_addr(self.service.default_port);
                    let follow = (can_follow && !follow_addr.is_empty() && lease.node != self.node_id)
                        .then_some(follow_addr.as_str());
                    let writer_arch = (can_follow && !lease.arch.is_empty()).then_some(lease.arch.as_str());
                    let demote = hook.demote_with_arch(name, lease.epoch, &lease.node, key, follow, writer_arch);
                    if let Err(e) = timed("demote-hook", demote).await {
                        self.hook_failed("demote", &e);
                    }
                }
                Err(e) => self.hook_failed("position", &e),
            },
            _ => {}
        }
    }

    /// Recheck the engine immediately before acquiring a new SQL epoch. A
    /// successful network probe or an earlier position cannot prove parity.
    async fn physical_candidate(&self, hook: &Hook, primary: bool) -> bool {
        matches!(timed("position-hook", hook.position()).await,
            Ok(p) if p.ready && p.reseeded == Some(true)
                && (!primary || p.role == "primary")
                && p.physical_on(&crate::ha::hooks::local_arch()))
    }

    /// A writable subscriber can pass the SQL probe. Only the initial explicit
    /// grant can lack a previous lease, and it still needs a physical primary.
    async fn sql_primary(&self, prior: Option<&HaWriterLease>) -> bool {
        if prior.is_some_and(|lease| !lease.matches_cpu()) {
            return false;
        }
        let Some(hook) = self.hook() else { return false };
        self.physical_candidate(&hook, true).await
    }

    /// An expired lease and a local engine that is a replica: promote it only
    /// if this node is the best-placed member, after the old holder's engine
    /// has had time to fence itself. The lease is won first, at an epoch above
    /// every one seen; only then is the engine told to promote, and a failed
    /// promotion is rolled back with a demote so no engine is writable without
    /// the lease that authorizes it.
    #[allow(clippy::too_many_arguments)]
    async fn promote_step(
        &self,
        backend: &Arc<dyn StorageBackend>,
        st: &mut ElectorState,
        hook: &Hook,
        lease: HaWriterLease,
        rev: i64,
        sent: SystemTime,
        now: SystemTime,
        policy: RuntimePolicy,
    ) -> Decision {
        let expires = lease.expiry().unwrap_or(UNIX_EPOCH);
        if now < expires + policy.renew_interval {
            return self.decide(
                Outcome::Expired,
                Some(lease),
                "waiting out the old holder's fencing grace".into(),
            );
        }
        let mut records = match self.read_positions(backend, now, policy.lease_ttl).await {
            Ok(r) => r,
            Err(e) => return self.decide(Outcome::QuorumLost, Some(lease), e.to_string()),
        };
        if self.service.name == "pg" {
            let arch = crate::ha::hooks::local_arch();
            if !lease.matches_cpu() {
                return self.decide(Outcome::Expired, Some(lease), "SQL writer architecture is unverified or different".into());
            }
            // Keep the full voter set as denominator. Only comparable WAL
            // records can contribute to readiness or outrank a candidate.
            records.retain(|(r, _)| r.physical_arch.as_deref() == Some(arch.as_str()));
        }
        let live_members = backend.members();
        let active_members = if live_members.len() <= 1 && !self.promotion.members.is_empty() {
            &self.promotion.members
        } else {
            &live_members
        };
        if let Err(why) = eligible(&self.node_id, &lease.node, lease.epoch, active_members, &records) {
            crate::proc::rate_limited_eprintln(
                "ha.promote.ineligible",
                &format!("hanzod ha {}: not eligible to promote: {why}", self.service.name),
            );
            return self.decide(Outcome::Expired, Some(lease), format!("not eligible to promote: {why}"));
        }
        if self.service.name == "pg" && !self.physical_candidate(hook, false).await {
            return self.decide(Outcome::Expired, Some(lease), "SQL replica parity unverified".into());
        }
        let Some(epoch) = lease.epoch.max(st.high_water).checked_add(1) else {
            return self.decide(Outcome::Refused, Some(lease), "writer epoch exhausted".into());
        };
        let next = self.mint(epoch, sent, policy.lease_ttl);
        let won = self
            .swap(backend, st, now, Some(rev), next, Outcome::TookOver)
            .await;
        if !won.authorized {
            return won;
        }
        let (name, key) = (self.service.name, self.service.key);
        let Some(committed) = won.lease.as_ref() else { return won };
        let failure = match timed("promote-hook", hook.notify_holder(name, committed, key, policy.lease_ttl, true)).await {
            Err(e) => Some(format!("promote failed: {e}")),
            Ok(()) if self.verify_local().await != Verdict::Primary => {
                Some("the engine is not primary after promote".to_string())
            }
            Ok(()) => None,
        };
        if let Some(detail) = failure {
            if let Err(e) = hook.demote(name, epoch, &self.node_id, key, None).await {
                self.hook_failed("demote", &e);
            }
            return self.decide(Outcome::Withheld, won.lease, detail);
        }
        won
    }

    async fn reconcile_core<'a>(
        &'a self,
        backend: &Arc<dyn StorageBackend>,
        now: SystemTime,
        policy: RuntimePolicy,
        withheld: &mut Option<WithheldReport<'a>>,
    ) -> Decision {
        let began = Instant::now();
        let clock = || now + began.elapsed();
        let (mut st, record) = match self.read_locked(backend).await {
            Ok(value) => value,
            Err(e) => return self.decide(Outcome::QuorumLost, None, format!("lease read: {e}")),
        };
        let (rev, lease) = match record {
            Read::Absent => return self.decide(Outcome::NoGrant, None, String::new()),
            Read::Invalid(why) => return self.decide(Outcome::InvalidGrant, None, why),
            Read::Valid(rev, lease) => (rev, lease),
        };
        if lease.epoch < st.high_water {
            let detail = format!("epoch {} below high water {}", lease.epoch, st.high_water);
            return self.decide(Outcome::StaleRead, Some(lease), detail);
        }
        st.high_water = lease.epoch;
        let mine = lease.node == self.node_id;

        if !lease.is_expired(clock()) {
            if !mine {
                return self.decide(Outcome::Follower, Some(lease), String::new());
            }
            let expires = lease.expiry().unwrap_or(UNIX_EPOCH);
            let sent = clock();
            let left = expires.duration_since(sent).unwrap_or_default();
            let verifying = Instant::now();
            let mut verdict = timed("writer-probe", self.verified(left.saturating_sub(COMMIT_MARGIN))).await;
            if verifying.elapsed() >= policy.renew_interval || verdict == Verdict::Unreachable {
                self.report_phase("writer-probe", &format!("{verdict:?}"), verifying);
            }
            let published = lease.effective_addr(self.service.default_port);
            // If this node's hook just restarted and fenced an active primary at this
            // exact unexpired lease epoch, verify the engine is still primary (not in
            // recovery) and reopen via keepalive before withholding renewal.
            if verdict == Verdict::NotPrimary
                && published == self.service.addr
                && clock() + COMMIT_MARGIN < expires
            {
                if let Some(hook) = self.hook() {
                    if let Ok(pos) = timed("position-hook", hook.position()).await {
                        if pos.role == "primary" && pos.fenced_epoch == lease.epoch {
                            if timed("keepalive-hook", hook
                                .notify_holder(
                                    self.service.name, &lease, self.service.key,
                                    policy.lease_ttl.min(expires.duration_since(clock()).unwrap_or_default()),
                                    false,
                                ))
                                .await
                                .is_ok()
                            {
                                let left2 = expires.duration_since(clock()).unwrap_or_default();
                                verdict = timed("writer-probe", self.verified(left2.saturating_sub(COMMIT_MARGIN))).await;
                            }
                        }
                    }
                }
            }
            let now = clock();
            // A probe that cannot establish trust shows nothing against the
            // writer. The lease is kept as it is, and the step says so, for as
            // long as BLIND_HOLD allows and while the hook, which reads the
            // engine itself, still reports a primary at this epoch.
            let blind = verdict == Verdict::Misconfigured;
            let mut refusal = None;
            if blind {
                let since = match st.blind_since {
                    Some((epoch, since)) if epoch == lease.epoch => since,
                    _ => {
                        st.blind_since = Some((lease.epoch, now));
                        now
                    }
                };
                if let Some(hook) = self.hook().filter(|_| now.duration_since(since).unwrap_or_default() < BLIND_HOLD) {
                    refusal = match timed("position-hook", hook.position()).await {
                        Ok(p) if p.role == "primary" && p.ready && p.fenced_epoch == lease.epoch => None,
                        Ok(p) => Some(format!(
                            "the local writer's probe is misconfigured and its hook reports {} at epoch {}, not a primary at epoch {}; letting the lease expire",
                            p.role, p.fenced_epoch, lease.epoch
                        )),
                        Err(e) => Some(format!(
                            "the local writer's probe is misconfigured and its hook cannot confirm the engine ({e}); letting the lease expire"
                        )),
                    };
                }
                // A position reply cannot extend the unverified hold.
                let held = clock().duration_since(since).unwrap_or_default();
                if held >= BLIND_HOLD {
                    refusal = Some(format!(
                        "the local writer's probe has been misconfigured for {}s, longer than the lease is held unverified; letting the lease expire",
                        held.as_secs()
                    ));
                }
                match &refusal {
                    Some(why) => {
                        verdict = Verdict::Unreachable;
                        crate::proc::rate_limited_eprintln("ha.misconfigured", &format!("hanzod ha {}: {why}", self.service.name));
                    }
                    None => {
                        verdict = Verdict::Primary;
                        crate::proc::rate_limited_eprintln(
                            "ha.misconfigured",
                            &format!(
                                "hanzod ha {}: the local writer cannot be verified, its probe is misconfigured; holding the lease at epoch {}",
                                self.service.name, lease.epoch
                            ),
                        );
                    }
                }
            } else {
                st.blind_since = None;
            }
            if verdict != Verdict::Primary {
                let detail = refusal.unwrap_or_else(|| format!("local writer is {verdict:?}; letting the lease expire"));
                *withheld = Some(WithheldReport { state: st, at: now, revision: rev });
                return self.decide(Outcome::Withheld, Some(lease), detail);
            }
            if published != self.service.addr {
                let detail = format!(
                    "lease names {published}, this node serves {}; a new address needs a new epoch",
                    self.service.addr
                );
                *withheld = Some(WithheldReport { state: st, at: now, revision: rev });
                return self.decide(Outcome::Withheld, Some(lease), detail);
            }
            // An expired lease is only re-taken at a higher epoch, so one that
            // may end before a renewal commits is not renewed.
            let now = clock();
            if now + COMMIT_MARGIN >= expires {
                let detail = "the lease ends before a renewal can commit".to_string();
                *withheld = Some(WithheldReport { state: st, at: now, revision: rev });
                return self.decide(Outcome::Withheld, Some(lease), detail);
            }
            let updated = parse_rfc3339_utc(&lease.updated_at).unwrap_or(UNIX_EPOCH);
            let due = now.duration_since(updated).unwrap_or_default() >= policy.renew_interval
                || expires.duration_since(now).unwrap_or_default() <= policy.lease_ttl / 2
                || lease.key.is_empty()
                || lease.addr.trim().is_empty()
                || (self.service.name == "pg" && !blind && lease.arch.is_empty());
            let kept = if due {
                let mut next = self.mint(lease.epoch, sent, policy.lease_ttl);
                if self.service.name == "pg" && blind && lease.arch.is_empty() {
                    next.arch.clear();
                }
                let writing = Instant::now();
                let result = self.swap(backend, &mut st, now, Some(rev), next, Outcome::Renewed).await;
                if writing.elapsed() >= policy.renew_interval || !result.authorized {
                    self.report_phase("lease-renew", &format!("{:?}", result.outcome), writing);
                }
                result
            } else {
                Decision {
                    service: self.service.name,
                    outcome: Outcome::Held,
                    authorized: true,
                    lease: Some(lease),
                    detail: String::new(),
                }
            };
            if blind && kept.authorized {
                let detail = "the local writer's probe is misconfigured; the lease is kept unverified".to_string();
                return Decision { outcome: Outcome::Misconfigured, detail, ..kept };
            }
            return kept;
        }

        let sent = clock();
        let verdict = timed("writer-probe", self.verify_local()).await;
        let now = clock();
        if verdict == Verdict::Misconfigured {
            // Not a primary, and not shown to be anything else: no lease is taken.
            crate::proc::rate_limited_eprintln(
                "ha.misconfigured",
                &format!("hanzod ha {}: the local writer cannot be verified, its probe is misconfigured", self.service.name),
            );
            let detail = "the local writer's probe is misconfigured; nothing is taken or released".to_string();
            return self.decide(Outcome::Misconfigured, Some(lease), detail);
        }
        if verdict == Verdict::NotPrimary && policy.takeover {
            if let Some(hook) = self.hook() {
                return self
                    .promote_step(backend, &mut st, &hook, lease, rev, sent, now, policy)
                    .await;
            }
        }
        if verdict != Verdict::Primary {
            let detail = format!("local writer is {verdict:?}");
            self.record_ledger_transition(
                backend,
                &mut st,
                now,
                Outcome::Expired,
                &lease,
                rev,
                &detail,
            )
            .await;
            return self.decide(Outcome::Expired, Some(lease), detail);
        }
        if self.service.name == "pg" && (mine || policy.takeover) && !self.sql_primary(Some(&lease)).await {
            return self.decide(Outcome::Expired, Some(lease), "SQL writer parity unverified".into());
        }
        let Some(epoch) = lease.epoch.max(st.high_water).checked_add(1) else {
            return self.decide(Outcome::Refused, Some(lease), "writer epoch exhausted".into());
        };
        if mine {
            let next = self.mint(epoch, sent, policy.lease_ttl);
            return self
                .swap(backend, &mut st, now, Some(rev), next, Outcome::Reacquired)
                .await;
        }
        if policy.takeover {
            let next = self.mint(epoch, sent, policy.lease_ttl);
            return self
                .swap(backend, &mut st, now, Some(rev), next, Outcome::TookOver)
                .await;
        }
        let detail = format!(
            "{}'s lease expired; takeover is disabled, an operator grant is required",
            lease.node
        );
        self.decide(Outcome::AwaitingGrant, Some(lease), detail)
    }

    /// Operator grant: creates the lease, or re-grants an expired one, to this
    /// node. Requires a verified primary; never preempts an unexpired lease.
    pub async fn grant(&self, backend: &Arc<dyn StorageBackend>, now: SystemTime) -> Decision {
        let policy = self.runtime_policy();
        let began = Instant::now();
        let clock = || now + began.elapsed();
        let (mut st, current) = match self.read_locked(backend).await {
            Err(e) => return self.decide(Outcome::QuorumLost, None, e.to_string()),
            Ok(r) => r,
        };
        let (rev, prior) = match current {
            Read::Absent if self.service.name == "pg" && st.high_water != 0 => {
                return self.decide(Outcome::Refused, None, "previous SQL writer lease missing".into());
            }
            Read::Absent => (None, None),
            Read::Invalid(why) => {
                let detail = format!("existing record is not a valid lease ({why}); remove it explicitly first");
                return self.decide(Outcome::Refused, None, detail);
            }
            Read::Valid(rev, lease) => {
                if lease.epoch < st.high_water {
                    let detail = format!("epoch {} below high water {}", lease.epoch, st.high_water);
                    return self.decide(Outcome::StaleRead, Some(lease), detail);
                }
                st.high_water = lease.epoch;
                if !lease.is_expired(clock()) {
                    if lease.node != self.node_id {
                        let detail = format!("{} holds an unexpired lease; grants never preempt", lease.node);
                        return Decision {
                            service: self.service.name,
                            outcome: Outcome::Refused,
                            authorized: false,
                            lease: Some(lease),
                            detail,
                        };
                    }
                    let held_addr = lease.effective_addr(self.service.default_port);
                    if held_addr != self.service.addr {
                        let detail = format!(
                            "held lease points at {held_addr} rather than local {}; cannot authorize address change via grant",
                            self.service.addr
                        );
                        return Decision {
                            service: self.service.name,
                            outcome: Outcome::Refused,
                            authorized: false,
                            lease: Some(lease),
                            detail,
                        };
                    }
                    let expires = lease.expiry().unwrap_or(UNIX_EPOCH);
                    let left = expires.duration_since(clock()).unwrap_or_default();
                    let verdict = self.verified(left.saturating_sub(COMMIT_MARGIN)).await;
                    if verdict != Verdict::Primary {
                        let detail = format!(
                            "local writer is {verdict:?}; unexpired lease holder is no longer primary"
                        );
                        return Decision {
                            service: self.service.name,
                            outcome: Outcome::Refused,
                            authorized: false,
                            lease: Some(lease),
                            detail,
                        };
                    }
                    return Decision {
                        service: self.service.name,
                        outcome: Outcome::Held,
                        authorized: true,
                        lease: Some(lease),
                        detail: String::new(),
                    }.status_at(clock());
                }
                (Some(rev), Some(lease))
            }
        };
        let sent = clock();
        let verdict = timed("writer-probe", self.verify_local()).await;
        if verdict != Verdict::Primary {
            let detail = format!("local writer is {verdict:?}; only a verified primary is granted");
            return self.decide(Outcome::Refused, None, detail);
        }
        if self.service.name == "pg" && !self.sql_primary(prior.as_ref()).await {
            return self.decide(Outcome::Refused, prior, "SQL writer parity unverified".into());
        }
        let now = clock();
        let Some(epoch) = st.high_water.checked_add(1) else {
            return self.decide(Outcome::Refused, prior, "writer epoch exhausted".into());
        };
        let next = self.mint(epoch, sent, policy.lease_ttl);
        // A delayed probe cannot create authority measured from its reply.
        // Keep the original issue time, including whole-second fencing.
        if next.is_expired(now) {
            return self.decide(Outcome::Refused, None, "grant expired during verification".into());
        }
        // Let the CAS and ledger write settle. The committed record is still
        // evidence of the epoch, even if its reply is too late to authorize.
        self.swap(backend, &mut st, now, rev, next, Outcome::Granted)
            .await
            .status_at(clock())
    }

    /// Cleanly yield an active lease held by this node before a rolling upgrade
    /// so a healthy standby can take over seamlessly at `epoch + 1`.
    pub async fn step_down_for_upgrade(
        &self,
        backend: &Arc<dyn StorageBackend>,
        yield_for: Duration,
    ) -> Result<bool, String> {
        let now = SystemTime::now();
        let (_st, current) = self
            .read_locked(backend)
            .await
            .map_err(|e| format!("lease read before step-down: {e}"))?;
        let Read::Valid(rev, mut lease) = current else {
            return Ok(false);
        };
        if lease.node != self.node_id || lease.is_expired(now) {
            return Ok(false);
        }
        let now_ms = now
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let deadline_ms = now_ms.saturating_add(yield_for.as_millis() as u64);
        self.yield_until_ms.store(deadline_ms, Ordering::Release);

        if let Some(hook) = self.hook() {
            if let Err(e) = hook
                .demote(self.service.name, lease.epoch, &self.node_id, self.service.key, None)
                .await
            {
                self.yield_until_ms.store(0, Ordering::Release);
                return Err(format!(
                    "demote hook for {} failed before rolling upgrade: {e}",
                    self.service.name
                ));
            }
        }

        let expired_at = now.checked_sub(Duration::from_secs(1)).unwrap_or(UNIX_EPOCH);
        lease.expires_at = system_time_to_rfc3339(expired_at);
        lease.updated_at = system_time_to_rfc3339(now);
        let payload = serde_json::to_vec(&lease)
            .map_err(|e| format!("marshal stepped-down lease for {}: {e}", self.service.name))?;
        match backend.update(self.service.key, payload, rev, 0).await {
            Ok((_, _, _)) => Ok(true),
            Err(e) => {
                self.yield_until_ms.store(0, Ordering::Release);
                Err(format!(
                    "lease CAS step-down for {} failed: {e}",
                    self.service.name
                ))
            }
        }
    }
}

#[derive(Clone)]
struct Observation {
    generation: u64,
    decision: Decision,
}

pub struct LeaseCoordinatorHandle {
    shutdown: Arc<AtomicBool>,
    notify: Arc<Notify>,
    electors: Vec<Arc<Elector>>,
    backend: Arc<dyn StorageBackend>,
    last: Arc<StdMutex<Vec<Option<Observation>>>>,
}

impl LeaseCoordinatorHandle {
    pub fn start(
        cfg: LeaseCoordinatorConfig,
        backend: Arc<dyn StorageBackend>,
        ha_handle: &tokio::runtime::Handle,
    ) -> Self {
        let electors: Vec<Arc<Elector>> = cfg
            .services
            .iter()
            .cloned()
            .map(|s| Arc::new(Elector::new(&cfg, s)))
            .collect();
        let shutdown = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let last = Arc::new(StdMutex::new(vec![None; electors.len()]));
        for (slot, elector) in electors.iter().cloned().enumerate() {
            let (s, n, b, l) = (
                Arc::clone(&shutdown),
                Arc::clone(&notify),
                Arc::clone(&backend),
                Arc::clone(&last),
            );
            ha_handle.spawn(async move {
                let mut scheduled = None;
                while !s.load(Ordering::Acquire) {
                    let began = Instant::now();
                    let policy = elector.runtime_policy();
                    let start = SystemTime::now();
                    let (step, wait) = latency::measure(elector.reconcile(&b, start)).await;
                    let elapsed = began.elapsed();
                    let delay = step.next_delay(start, elapsed, policy.renew_interval);
                    l.lock().unwrap()[slot] = Some(Observation {
                        generation: policy.generation,
                        decision: step,
                    });
                    let sleep = tokio::time::sleep(delay);
                    if let Some(summary) =
                        latency::slow_step(began, scheduled, elapsed, policy.renew_interval, wait)
                    {
                        let name = elector.service.name;
                        crate::proc::rate_limited_eprintln(
                            &format!("ha.{name}.renewal-latency"),
                            &format!("hanzod ha {name} phase=renewal-latency {summary}"),
                        );
                    }
                    scheduled = Some(sleep.deadline());
                    tokio::select! {
                        _ = sleep => {}
                        _ = n.notified() => {}
                    }
                }
            });
        }
        Self {
            shutdown,
            notify,
            electors,
            backend,
            last,
        }
    }

    /// Load persisted `/hanzo/ha/config/*` dynamic HA policies from Quasar at boot
    /// and apply them to matching electors immediately.
    pub async fn load_persisted_policies(&self) {
        let Ok((_, kvs)) = self
            .backend
            .list(HA_CONFIG_PREFIX, HA_CONFIG_END, 0, 0, false)
            .await
        else {
            return;
        };
        for kv in kvs {
            if let Ok(policy) = serde_json::from_slice::<ServiceHaPolicy>(&kv.value) {
                if policy.validate().is_ok() {
                    self.apply_policy(&policy);
                }
            }
        }
    }

    /// Hot-apply a dynamic per-service HA policy to the matching elector (if this
    /// node coordinates that service) and wake its reconcile loop immediately.
    pub fn apply_policy(&self, policy: &ServiceHaPolicy) -> bool {
        let target = canonical_service_name(&policy.service);
        let mut matched = false;
        for elector in &self.electors {
            if canonical_service_name(elector.service().name) == target {
                elector.apply_policy(policy);
                matched = true;
            }
        }
        if matched {
            self.notify.notify_waiters();
        }
        matched
    }

    /// Effective policies currently active on this node's electors.
    pub fn active_policies(&self) -> Vec<ServiceHaPolicy> {
        self.electors.iter().map(|e| e.current_policy()).collect()
    }

    /// Evaluate all configured leases at one instant, without probing storage.
    /// A pending first check must not disappear from the aggregate.
    pub(super) fn status(&self) -> (bool, Vec<Decision>) {
        let last = self.last.lock().unwrap().clone();
        let now = SystemTime::now();
        let mut ready = true;
        let mut decisions = Vec::with_capacity(last.len());
        for (elector, observation) in self.electors.iter().zip(last) {
            let policy = elector.runtime_policy();
            let step = observation
                .filter(|o| o.generation == policy.generation)
                .map(|o| o.decision.status_at(now));
            if policy.enabled {
                ready &= step.as_ref().is_some_and(Decision::lease_ready);
            }
            decisions.extend(step);
        }
        (ready, decisions)
    }

    /// `POST /v1/ha/grant`: `None` when this node does not serve `service`.
    pub async fn grant(&self, service: &str) -> Option<Decision> {
        let want = canonical_service_name(service);
        let elector = self
            .electors
            .iter()
            .find(|e| e.service().name == service || canonical_service_name(e.service().name) == want)?;
        Some(elector.grant(&self.backend, SystemTime::now()).await)
    }

    /// Cleanly step down a locally managed writer lease before rolling upgrade.
    /// Returns `Ok(true)` if this node held and stepped down the lease, `Ok(false)`
    /// if this coordinator does not manage or does not currently hold `service`.
    pub async fn step_down_for_upgrade(
        &self,
        service: &str,
        yield_for: Duration,
    ) -> Result<bool, String> {
        let want = canonical_service_name(service);
        let Some(elector) = self
            .electors
            .iter()
            .find(|e| e.service().name == service || canonical_service_name(e.service().name) == want)
        else {
            return Ok(false);
        };
        elector.step_down_for_upgrade(&self.backend, yield_for).await
    }

    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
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
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub arch: String,
    pub epoch: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub ttl_seconds: u64,
    pub expires_at: String,
    pub updated_at: String,
}

/// SQL leases may carry a second architecture in the SQL metadata string.
/// Never infer a missing native architecture from it or accept contradictory data.
#[derive(Deserialize)]
struct PgLease {
    #[serde(flatten)]
    lease: HaWriterLease,
    #[serde(default)]
    payload: String,
}

impl PgLease {
    fn decode(value: &[u8]) -> Result<HaWriterLease, String> {
        #[derive(Deserialize)]
        struct Metadata {
            arch: String,
            replication_mode: Option<crate::ha::hooks::ReplicationMode>,
        }
        let Self { lease, payload } = serde_json::from_slice(value).map_err(|e| e.to_string())?;
        if !payload.is_empty() {
            let meta: Metadata = serde_json::from_str(&payload).map_err(|e| e.to_string())?;
            if meta.replication_mode == Some(crate::ha::hooks::ReplicationMode::Logical)
                || crate::ha::hooks::ensure_same_arch_for_physical(Some(&meta.arch), &lease.arch).is_err()
            {
                return Err("conflicting SQL writer metadata".into());
            }
        }
        Ok(lease)
    }
}

impl HaWriterLease {
    fn matches_cpu(&self) -> bool {
        crate::ha::hooks::ensure_same_arch_for_physical(Some(&self.arch), &crate::ha::hooks::local_arch()).is_ok()
    }

    pub fn effective_addr(&self, default_port: u16) -> String {
        if !self.addr.trim().is_empty() {
            return self.addr.trim().to_string();
        }
        if !self.ip.trim().is_empty() {
            return format!("{}:{}", self.ip.trim(), default_port);
        }
        String::new()
    }

    pub(super) fn expiry(&self) -> Option<SystemTime> {
        // Older members fence and consider a takeover on the whole second.
        // Preserve that conservative boundary during mixed-version operation.
        // Renewal scheduling uses the full updated_at precision independently.
        let raw = parse_rfc3339_utc(&self.expires_at)?;
        let seconds = raw.duration_since(UNIX_EPOCH).ok()?.as_secs();
        UNIX_EPOCH.checked_add(Duration::from_secs(seconds))
    }

    pub fn is_expired(&self, now: SystemTime) -> bool {
        match self.expiry() {
            Some(exp) => now >= exp,
            None => true,
        }
    }
}

pub(crate) fn parse_rfc3339_utc(s: &str) -> Option<SystemTime> {
    let s = s.trim().strip_suffix('Z')?;
    let base = s.get(..19)?.as_bytes();
    for (i, &b) in base.iter().enumerate() {
        let valid = match i {
            4 | 7 => b == b'-',
            10 => b == b'T',
            13 | 16 => b == b':',
            _ => b.is_ascii_digit(),
        };
        if !valid {
            return None;
        }
    }
    let nanos = if s.len() == 19 {
        0
    } else {
        let fraction = s.get(19..)?.strip_prefix('.')?;
        if !(1..=9).contains(&fraction.len()) || !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        fraction.parse::<u32>().ok()? * 10u32.pow(9 - fraction.len() as u32)
    };
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let m: u32 = s.get(5..7)?.parse().ok()?;
    let d: u32 = s.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let hh: i64 = s.get(11..13)?.parse().ok()?;
    let mm: i64 = s.get(14..16)?.parse().ok()?;
    let ss: i64 = s.get(17..19)?.parse().ok()?;
    let days = days_from_civil(y, m, d);
    if hh > 23 || mm > 59 || ss > 59 || civil_from_days(days) != (y, m, d) {
        return None;
    }
    let secs = days * 86_400 + hh * 3600 + mm * 60 + ss;
    if secs < 0 {
        return None;
    }
    UNIX_EPOCH.checked_add(Duration::new(secs as u64, nanos))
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
pub(crate) mod promotion_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::cluster::{PeerInfo, QuasarBackend, QuasarConfig};
    use std::sync::atomic::AtomicU8;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    // Documentation addresses (RFC 5737) only: no real topology in fixtures.
    const A_PG: &str = "192.0.2.1:5432";
    const B_PG: &str = "192.0.2.2:5432";

    #[test]
    fn writer_lease_json_matches_hanzoai_ha_v1_schema() {
        let l = HaWriterLease {
            key: CANONICAL_PG_WRITER_KEY.to_string(),
            node: "a".to_string(),
            addr: A_PG.to_string(),
            ip: "192.0.2.1".to_string(),
            arch: String::new(),
            epoch: 3,
            ttl_seconds: 15,
            expires_at: "2026-12-11T22:00:00Z".to_string(),
            updated_at: "2026-12-11T21:59:45Z".to_string(),
        };
        let v: serde_json::Value = serde_json::to_value(&l).unwrap();
        assert_eq!(v["key"], "/hanzo/ha/pg/writer");
        assert_eq!(v["node"], "a");
        assert_eq!(v["addr"], A_PG);
        assert_eq!(v["epoch"], 3);
        assert_eq!(v["ttl_seconds"], 15);
    }

    #[test]
    fn sql_lease_metadata_cannot_substitute_or_contradict_the_native_cpu() {
        let mut record = serde_json::json!({
            "node":"a", "addr":A_PG, "epoch":5, "expires_at":at(15), "updated_at":at(0),
            "arch":"amd64", "payload":r#"{"arch":"x86_64","replication_mode":"physical"}"#
        });
        let decode = |v: &serde_json::Value| PgLease::decode(&serde_json::to_vec(v).unwrap());
        assert_eq!(decode(&record).unwrap().arch, "amd64");
        for bad in [r#"{"arch":"arm64"}"#, r#"{"arch":"amd64","replication_mode":"logical"}"#, "{}", "invalid"] {
            record["payload"] = bad.into();
            assert!(decode(&record).is_err());
        }
        record["payload"] = r#"{"arch":"amd64"}"#.into();
        record.as_object_mut().unwrap().remove("arch");
        assert!(decode(&record).is_err());
    }

    #[test]
    fn rfc3339_roundtrip() {
        let ts = UNIX_EPOCH + Duration::from_secs(1_797_026_400);
        for nanos in [0, 1, 1_000, 100_000_000, 751_003_401, 999_999_999] {
            let t = ts + Duration::from_nanos(nanos);
            assert_eq!(parse_rfc3339_utc(&system_time_to_rfc3339(t)), Some(t));
        }
        for malformed in [
            "2026-01-02T03:04:05.Z", "2026-01-02T03:04:05.1234567890Z",
            "2026-01-02T03:04:05junkZ", "2026-01-02T03:04:05.+3Z",
            "2026-02-29T03:04:05Z", "2026-00-00T00:00:00Z", "2026-01-02T24:00:00Z",
        ] {
            assert!(parse_rfc3339_utc(malformed).is_none(), "{malformed}");
        }
    }

    #[test]
    fn fractional_update_times_do_not_delay_legacy_fencing() {
        let end = UNIX_EPOCH + Duration::from_secs(1_797_026_400);
        let updated = end - Duration::from_millis(29_100);
        let a = local("a", A_PG, true, Verdict::Primary);
        let lease = a.elector.mint(4, updated, Duration::from_secs(30));
        assert_eq!(lease.expiry(), Some(end));
        assert!(lease.is_expired(end));
        let mut step = a.elector.decide(Outcome::Held, Some(lease), String::new());
        step.authorized = true;
        assert_eq!(
            step.next_delay(updated + Duration::from_millis(50), Duration::ZERO, Duration::from_millis(500)),
            Duration::from_millis(450),
        );
    }

    // ---- configuration ------------------------------------------------------

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
    }

    fn members(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn coordinator_is_off_without_declared_services() {
        let cfg = LeaseCoordinatorConfig::from_lookup("a", &members(&["a", "b"]), env_of(&[]));
        assert_eq!(cfg, Ok(None));
    }

    #[test]
    fn declared_services_parse_with_takeover_off_by_default() {
        let cfg = LeaseCoordinatorConfig::from_lookup(
            "a",
            &members(&["a", "b", "c"]),
            env_of(&[
                ("HANZO_HA_PG_ADDR", "192.0.2.1:5432"),
                ("HANZO_HA_PG_CONNINFO_FILE", "/run/hanzo/pg-probe"),
                ("HANZO_HA_KV_ADDR", "192.0.2.1:6380"),
                ("HANZO_HA_KV_PROBE_ADDR", "127.0.0.1:6380"),
                ("HANZO_HA_KV_TAKEOVER", "1"),
            ]),
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.services.len(), 2);
        let pg = &cfg.services[0];
        assert_eq!((pg.name, pg.key, pg.addr.as_str()), ("pg", CANONICAL_PG_WRITER_KEY, A_PG));
        assert!(!pg.takeover);
        let kv = &cfg.services[1];
        assert_eq!(kv.key, CANONICAL_KV_MASTER_KEY);
        assert!(kv.takeover);
        assert_eq!(
            kv.probe,
            Probe::Kv { addr: "127.0.0.1:6380".into(), password_file: None }
        );
    }

    #[test]
    fn kv_acl_requires_an_explicit_name_and_password_file() {
        let parse = |user: &str, file: Option<&str>| {
            LeaseCoordinatorConfig::from_lookup("a", &[], |key| match key {
                "HANZO_HA_KV_ADDR" => Some("192.0.2.1:6380".into()),
                "HANZO_HA_KV_USER" => Some(user.into()),
                "HANZO_HA_KV_PASSWORD_FILE" => file.map(String::from),
                _ => None,
            })
        };
        assert!(parse("probe", None).is_err());
        assert!(parse("probe", Some(" ")).is_err());
        assert!(parse("", Some("/probe")).is_err());
        assert!(parse("bad\nname", Some("/probe")).is_err());
        let cfg = parse("probe", Some("/probe")).unwrap().unwrap();
        assert_eq!(
            cfg.services[0].probe,
            Probe::KvAcl {
                addr: "192.0.2.1:6380".into(),
                user: "probe".into(),
                password_file: "/probe".into(),
            }
        );
    }

    #[tokio::test]
    async fn kv_acl_auth_frames_and_refusal_are_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("probe");
        let reply = b"+OK\r\n*3\r\n$6\r\nmaster\r\n:0\r\n*0\r\n";
        let mut sent = Vec::new();
        std::fs::write(&file, "abc\n").unwrap();
        assert_eq!(kv_role(&reply[..], &mut sent, Some(&file), None).await, Verdict::Primary);
        assert_eq!(sent, b"*2\r\n$4\r\nAUTH\r\n$3\r\nabc\r\n*1\r\n$4\r\nROLE\r\n");

        sent.clear();
        std::fs::write(&file, "next\n").unwrap();
        let user = Some("rôle");
        let auth = "*3\r\n$4\r\nAUTH\r\n$5\r\nrôle\r\n$4\r\nnext\r\n";
        assert_eq!(kv_role(&reply[..], &mut sent, Some(&file), user).await, Verdict::Primary);
        assert_eq!(sent, format!("{auth}*1\r\n$4\r\nROLE\r\n").as_bytes());
        for err in ["-WRONGPASS\r\n", "+OKAY\r\n", "+OK"] {
            sent.clear();
            assert_eq!(kv_role(err.as_bytes(), &mut sent, Some(&file), user).await, Verdict::Unreachable);
            assert_eq!(sent, auth.as_bytes());
        }

        sent.clear();
        std::fs::write(&file, "\n").unwrap();
        assert_eq!(kv_role(&reply[..], &mut sent, Some(&file), user).await, Verdict::Unreachable);
        assert_eq!(kv_role(&reply[..], &mut sent, None, user).await, Verdict::Unreachable);
        assert!(sent.is_empty());
    }

    #[tokio::test]
    async fn kv_zap_pq_config_and_fail_closed_without_resp_fallback() {
        // 1. zap+pq:// in HANZO_HA_KV_PROBE_ADDR inherits HANZO_HA_QUASAR_ZAP_TLS_* and defaults server_name.
        let cfg = LeaseCoordinatorConfig::from_lookup(
            "a",
            &members(&["a", "b", "c"]),
            env_of(&[
                ("HANZO_HA_KV_ADDR", "zap+pq://192.0.2.1:9653"),
                ("HANZO_HA_KV_PROBE_ADDR", "zap+pq://127.0.0.1:9653"),
                ("HANZO_HA_QUASAR_ZAP_TLS_CERT", "/etc/pq/tls.crt"),
                ("HANZO_HA_QUASAR_ZAP_TLS_KEY", "/etc/pq/tls.key"),
                ("HANZO_HA_QUASAR_ZAP_TLS_CA", "/etc/pq/ca.crt"),
                ("HANZO_HA_KV_USER", "ha"),
                ("HANZO_HA_KV_PASSWORD_FILE", "/run/hanzo/kv.pass"),
            ]),
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.services.len(), 1);
        let kv = &cfg.services[0];
        assert_eq!(kv.addr, "192.0.2.1:9653");
        assert_eq!(kv.default_port, crate::ha::kv_zap::ZAP_KV_DEFAULT_PORT);
        match &kv.probe {
            Probe::KvZap { client, user, password_file } => {
                assert_eq!(client.addr, "127.0.0.1:9653");
                assert_eq!(client.server_name, crate::ha::kv_zap::DEFAULT_KV_ZAP_SERVER_NAME);
                assert_eq!(user.as_deref(), Some("ha"));
                assert_eq!(password_file.as_deref(), Some(std::path::Path::new("/run/hanzo/kv.pass")));
            }
            other => panic!("expected Probe::KvZap, got {other:?}"),
        }

        // 1b. Port-less zap://<host> defaults to canonical :9999.
        let portless_cfg = LeaseCoordinatorConfig::from_lookup(
            "a",
            &members(&["a", "b", "c"]),
            env_of(&[
                ("HANZO_HA_KV_ADDR", "zap://dgx.zt"),
                ("HANZO_HA_KV_PROBE_ADDR", "zap://127.0.0.1"),
                ("HANZO_HA_QUASAR_ZAP_TLS_CERT", "/etc/pq/tls.crt"),
                ("HANZO_HA_QUASAR_ZAP_TLS_KEY", "/etc/pq/tls.key"),
                ("HANZO_HA_QUASAR_ZAP_TLS_CA", "/etc/pq/ca.crt"),
            ]),
        )
        .unwrap()
        .unwrap();
        assert_eq!(portless_cfg.services[0].addr, "dgx.zt:9999");
        assert_eq!(portless_cfg.services[0].default_port, 9999);
        match &portless_cfg.services[0].probe {
            Probe::KvZap { client, .. } => assert_eq!(client.addr, "127.0.0.1:9999"),
            other => panic!("expected Probe::KvZap, got {other:?}"),
        }

        // 2. zap+pq:// or HANZO_ZAP_REQUIRE_PQ=true without TLS certs fails closed at config load.
        assert!(LeaseCoordinatorConfig::from_lookup(
            "a",
            &[],
            env_of(&[("HANZO_HA_KV_ADDR", "zap+pq://127.0.0.1:9653")]),
        )
        .is_err());
        assert!(LeaseCoordinatorConfig::from_lookup(
            "a",
            &[],
            env_of(&[
                ("HANZO_HA_KV_ADDR", "127.0.0.1:9653"),
                ("HANZO_ZAP_REQUIRE_PQ", "true"),
            ]),
        )
        .is_err());

        // 3. Direct Probe::Kv with zap+pq:// pointing at a plaintext RESP master NEVER falls back to RESP.
        let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_addr = ln.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = ln.accept().await {
                let _ = s.write_all(b"*3\r\n$6\r\nmaster\r\n:0\r\n*0\r\n").await;
            }
        });
        let probe = Probe::Kv {
            addr: format!("zap+pq://{plain_addr}"),
            password_file: None,
        };
        assert_ne!(probe.verify().await, Verdict::Primary);
    }

    #[test]
    fn incomplete_or_foreign_declarations_are_refused() {
        let m = members(&["a", "b", "c"]);
        let half = LeaseCoordinatorConfig::from_lookup(
            "a",
            &m,
            env_of(&[("HANZO_HA_PG_ADDR", "192.0.2.1:5432")]),
        );
        assert!(half.unwrap_err().contains("set together"));
        let bad = LeaseCoordinatorConfig::from_lookup(
            "a",
            &m,
            env_of(&[("HANZO_HA_KV_ADDR", "192.0.2.1")]),
        );
        assert!(bad.unwrap_err().contains("host:port"));
        let outsider = LeaseCoordinatorConfig::from_lookup(
            "z",
            &m,
            env_of(&[("HANZO_HA_KV_ADDR", "192.0.2.9:6380")]),
        );
        assert!(outsider.unwrap_err().contains("not a quorum member"));
    }

    #[test]
    fn ha_sources_carry_no_private_topology() {
        for (name, src) in [
            ("lease_coordinator.rs", include_str!("lease_coordinator.rs")),
            ("state_ledger.rs", include_str!("state_ledger.rs")),
            ("mod.rs", include_str!("mod.rs")),
        ] {
            // Spelled in pieces so this list does not match itself.
            for prefix in [concat!("1", "0."), concat!("192", ".168."), concat!("172", ".16.")] {
                let needle = format!("\"{prefix}");
                assert!(!src.contains(&needle), "{name} contains a literal {prefix}x address");
                let needle = format!("@{prefix}");
                assert!(!src.contains(&needle), "{name} contains a literal {prefix}x peer");
                let needle = format!("={prefix}");
                assert!(!src.contains(&needle), "{name} contains a literal {prefix}x value");
            }
        }
    }

    // ---- probes ---------------------------------------------------------------

    async fn fake_kv(role: &'static str, password: Option<&'static str>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (r, mut w) = s.into_split();
                    let mut r = BufReader::new(r);
                    let mut authed = password.is_none();
                    loop {
                        let mut head = String::new();
                        if r.read_line(&mut head).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let n: usize = head.trim().trim_start_matches('*').parse().unwrap_or(0);
                        let mut args = Vec::new();
                        for _ in 0..n {
                            let mut l = String::new();
                            r.read_line(&mut l).await.unwrap();
                            l.clear();
                            r.read_line(&mut l).await.unwrap();
                            args.push(l.trim().to_string());
                        }
                        let reply = match args.first().map(String::as_str) {
                            Some("AUTH") if Some(args[1].as_str()) == password => {
                                authed = true;
                                "+OK\r\n".to_string()
                            }
                            Some("AUTH") => "-WRONGPASS\r\n".to_string(),
                            Some("ROLE") if !authed => "-NOAUTH\r\n".to_string(),
                            Some("ROLE") => {
                                format!("*3\r\n${}\r\n{}\r\n:0\r\n*0\r\n", role.len(), role)
                            }
                            _ => "-ERR\r\n".to_string(),
                        };
                        if w.write_all(reply.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        addr
    }

    /// A KV server that answers `ROLE` after `delay`.
    async fn slow_kv(role: &'static str, delay: Duration) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (r, mut w) = s.into_split();
                    let mut r = BufReader::new(r);
                    let mut line = String::new();
                    // `*1`, `$4`, `ROLE`.
                    for _ in 0..3 {
                        r.read_line(&mut line).await.unwrap();
                    }
                    tokio::time::sleep(delay).await;
                    let reply = format!("*3\r\n${}\r\n{}\r\n:0\r\n*0\r\n", role.len(), role);
                    let _ = w.write_all(reply.as_bytes()).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn a_cancelled_pg_probe_closes_its_connection() {
        use crate::ha::pg_tls::tests::{acceptor, conninfo, serve};
        use crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki;
        let dir = tempfile::tempdir().unwrap();
        let pki = generate_ephemeral_pure_pq_pki("probe");
        // A server that completes TLS and the startup handshake and then never answers.
        let served = serve(Some(acceptor(&pki))).await;
        let file = dir.path().join("conninfo");
        std::fs::write(&file, conninfo(dir.path(), &pki, "127.0.0.1", served.port)).unwrap();
        let probe = Probe::Pg { conninfo_file: file };
        let waited = tokio::time::timeout(Duration::from_secs(1), probe.verify()).await;
        assert!(waited.is_err(), "the server never answers: {waited:?}");
        let closed = tokio::time::timeout(Duration::from_secs(5), served.closed).await;
        closed.expect("connection left open").unwrap();
    }

    fn closed_addr() -> String {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn kv_probe_reads_role_and_honours_auth() {
        let kv = |addr: String, pw: Option<PathBuf>| Probe::Kv { addr, password_file: pw };
        assert_eq!(kv(fake_kv("master", None).await, None).verify().await, Verdict::Primary);
        assert_eq!(kv(fake_kv("slave", None).await, None).verify().await, Verdict::NotPrimary);
        assert_eq!(kv(closed_addr(), None).verify().await, Verdict::Unreachable);

        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good");
        let bad = dir.path().join("bad");
        std::fs::write(&good, "s3cret\n").unwrap();
        std::fs::write(&bad, "nope").unwrap();
        let addr = fake_kv("master", Some("s3cret")).await;
        assert_eq!(kv(addr.clone(), Some(good)).verify().await, Verdict::Primary);
        assert_eq!(kv(addr.clone(), Some(bad)).verify().await, Verdict::Unreachable);
        assert_eq!(kv(addr, None).verify().await, Verdict::Unreachable);
    }

    #[tokio::test]
    async fn a_pg_probe_that_cannot_trust_the_server_is_misconfigured_and_one_that_cannot_reach_it_is_unreachable() {
        use crate::ha::pg_tls::tests::{acceptor, conninfo, serve};
        use crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki;
        let dir = tempfile::tempdir().unwrap();
        let probe = |ci: String| {
            let file = dir.path().join("conninfo");
            std::fs::write(&file, ci).unwrap();
            Probe::Pg { conninfo_file: file }
        };
        let ours = generate_ephemeral_pure_pq_pki("probe");

        let missing = Probe::Pg { conninfo_file: dir.path().join("absent") };
        assert_eq!(missing.verify().await, Verdict::Misconfigured, "no conninfo to dial");

        // A server that refuses TLS is not a primary, and is never spoken to in plaintext.
        let served = serve(None).await;
        assert_eq!(probe(conninfo(dir.path(), &ours, "127.0.0.1", served.port)).verify().await, Verdict::Misconfigured);

        // A server the CA did not issue, and a name its certificate does not hold.
        let theirs = generate_ephemeral_pure_pq_pki("untrusted");
        let served = serve(Some(acceptor(&theirs))).await;
        assert_eq!(probe(conninfo(dir.path(), &ours, "127.0.0.1", served.port)).verify().await, Verdict::Misconfigured);
        let served = serve(Some(acceptor(&ours))).await;
        let wrong_name = conninfo(dir.path(), &ours, "wrong.example", served.port) + " hostaddr=127.0.0.1";
        assert_eq!(probe(wrong_name).verify().await, Verdict::Misconfigured);

        // A port nobody listens on says nothing about trust.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        assert_eq!(probe(conninfo(dir.path(), &ours, "127.0.0.1", closed)).verify().await, Verdict::Unreachable);
    }

    #[test]
    fn a_pg_server_is_the_primary_only_out_of_recovery_and_writable() {
        assert_eq!(pg_verdict(false, "off"), Verdict::Primary);
        assert_eq!(pg_verdict(true, "on"), Verdict::NotPrimary, "a replica");
        assert_eq!(pg_verdict(true, "off"), Verdict::NotPrimary);
        assert_eq!(pg_verdict(false, "on"), Verdict::NotPrimary, "a primary forced read-only is no writer");
    }

    // ---- state machine ----------------------------------------------------------

    pub(super) struct Local {
        pub(super) verdict: Arc<AtomicU8>,
        pub(super) elector: Elector,
    }

    impl Local {
        fn set(&self, v: Verdict) {
            self.verdict.store(v as u8, Ordering::SeqCst);
        }
    }

    pub(super) fn local(node: &str, addr: &str, takeover: bool, v: Verdict) -> Local {
        let verdict = Arc::new(AtomicU8::new(v as u8));
        let cell = Arc::clone(&verdict);
        let verify: Verifier = Arc::new(move || {
            let v = match cell.load(Ordering::SeqCst) {
                0 => Verdict::Primary,
                1 => Verdict::NotPrimary,
                3 => Verdict::Misconfigured,
                _ => Verdict::Unreachable,
            };
            Box::pin(async move { v })
        });
        let service = ServiceLease {
            name: "pg",
            key: CANONICAL_PG_WRITER_KEY,
            addr: addr.into(),
            default_port: 5432,
            probe: Probe::Pg { conninfo_file: PathBuf::from("/unused") },
            takeover,
        };
        let cfg = LeaseCoordinatorConfig {
            node_id: node.into(),
            services: vec![service.clone()],
            lease_ttl: Duration::from_secs(15),
            renew_interval: Duration::from_secs(4),
            probe_timeout: Duration::from_secs(DEFAULT_PROBE_TIMEOUT_SECS),
            promotion: Default::default(),
        };
        Local { verdict, elector: Elector::with_verifier(&cfg, service, verify) }
    }

    async fn primary_hook(dir: &std::path::Path, node: &str) -> Hook {
        let engine = promotion_tests::Eng { primary: true, ready: true, ..Default::default() };
        let base = promotion_tests::serve(Arc::new(StdMutex::new(engine))).await;
        let token_file = dir.join(format!("hook-{node}"));
        std::fs::write(&token_file, "t").unwrap();
        Hook { base, token_file }
    }

    pub(super) async fn primary(dir: &std::path::Path, node: &str, addr: &str, takeover: bool) -> Local {
        let mut member = local(node, addr, takeover, Verdict::Primary);
        member.elector.promotion.hooks.insert("pg".into(), primary_hook(dir, node).await);
        member
    }

    pub(super) async fn single(dir: &std::path::Path) -> Arc<dyn StorageBackend> {
        let qcfg = QuasarConfig {
            data_dir: dir.to_path_buf(),
            node_id: "a".into(),
            listen_addr: String::new(),
            advertise_addr: String::new(),
            peers: Vec::new(),
            quorum: 1,
            heartbeat_interval: Duration::from_millis(100),
            lease_timeout: Duration::from_secs(2),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: false,
            bft: None,
            peer_tls: None,
        };
        Arc::new(QuasarBackend::open(qcfg).await.unwrap())
    }

    fn at(secs_from_now: i64) -> String {
        let now = SystemTime::now();
        let t = if secs_from_now >= 0 {
            now + Duration::from_secs(secs_from_now as u64)
        } else {
            now - Duration::from_secs((-secs_from_now) as u64)
        };
        system_time_to_rfc3339(t)
    }

    #[tokio::test]
    async fn daemon_health_tracks_pending_expired_and_disabled_leases() {
        use crate::ha::{BackendStatus, Ha, HaConfig};
        use crate::ledger::Ledger;

        let dir = tempfile::tempdir().unwrap();
        let backend = single(dir.path()).await;
        let mut kv = probed(CANONICAL_KV_MASTER_KEY, "192.0.2.2:6380");
        kv.name = "kv";
        let config = only(vec![probed(CANONICAL_PG_WRITER_KEY, A_PG), kv]);
        let mut cfg = HaConfig::from_sources(&serde_json::Value::Null, &Default::default());
        cfg.coordinator = Some(config.clone());
        let ha = Ha::with_config(Arc::new(Ledger::open(dir.path().join("ledger.db"))), cfg);
        ha.running_flag.store(true, Ordering::Release);
        let health = || {
            ha.status_value(BackendStatus {
                node_id: "a".into(),
                writer_id: "a".into(),
                has_quorum: true,
                ..Default::default()
            })
        };
        assert_eq!(health()["ok"], false);
        let coord = Arc::new(LeaseCoordinatorHandle::start(config, backend, &tokio::runtime::Handle::current()));
        coord.stop();
        *ha.coord_ref.lock().unwrap() = Some(coord.clone());
        assert_eq!(health()["leases_ready"], false);
        let observe = |expiry| {
            let decision = Decision {
                service: "pg",
                outcome: Outcome::Follower,
                authorized: false,
                lease: Some(HaWriterLease {
                    key: CANONICAL_PG_WRITER_KEY.into(),
                    node: "b".into(),
                    addr: B_PG.into(),
                    ip: String::new(),
                    arch: String::new(),
                    epoch: 4,
                    ttl_seconds: 30,
                    expires_at: at(expiry),
                    updated_at: at(expiry - 30),
                }),
                detail: String::new(),
            };
            coord.last.lock().unwrap()[0] = Some(Observation {
                generation: coord.electors[0].runtime_policy().generation,
                decision,
            });
            health()
        };
        // SQL has a current holder, but KV has not reported yet.
        assert_eq!(observe(30)["ok"], false);
        let mut policies = coord.active_policies();
        policies[1].enabled = false;
        assert!(coord.apply_policy(&policies[1]));
        assert_eq!(health()["ok"], true);
        policies[0].enabled = false;
        assert!(coord.apply_policy(&policies[0]));
        policies[0].enabled = true;
        assert!(coord.apply_policy(&policies[0]));
        assert_eq!(health()["ok"], false);
        assert_eq!(observe(30)["ok"], true);
        let expired = observe(-1);
        assert_eq!(expired["ok"], false);
        assert_eq!(expired["leases"][0]["outcome"], "expired");
        assert_eq!(expired["leases_ready"], false);
    }

    #[test]
    fn cached_status_drops_writer_authority_at_expiry_without_touching_the_elector() {
        let expiry = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let mut step = Decision {
            service: "pg",
            outcome: Outcome::Renewed,
            authorized: true,
            lease: Some(HaWriterLease {
                key: CANONICAL_PG_WRITER_KEY.into(),
                node: "a".into(),
                addr: A_PG.into(),
                ip: String::new(),
                arch: String::new(),
                epoch: 293,
                ttl_seconds: 30,
                expires_at: system_time_to_rfc3339(expiry),
                updated_at: system_time_to_rfc3339(expiry - Duration::from_secs(30)),
            }),
            detail: String::new(),
        };
        let before = expiry - Duration::from_nanos(1);
        assert!(step.clone().status_at(before).lease_ready());
        let stale = step.clone().status_at(expiry);
        assert!(!stale.lease_ready());
        assert!(!stale.authorized);
        assert_eq!(stale.outcome, Outcome::Expired);
        assert_eq!(stale.lease.unwrap().epoch, 293);
        assert!(step.authorized);
        step.outcome = Outcome::Misconfigured;
        assert!(!step.clone().status_at(before).lease_ready());
        step.authorized = false;
        step.outcome = Outcome::Follower;
        assert!(step.clone().status_at(before).lease_ready());
        let follower = step.clone().status_at(expiry);
        assert!(!follower.lease_ready());
        assert_eq!(follower.outcome, Outcome::Expired);
        assert!(!follower.authorized);
        assert!(follower.detail.contains("last observed lease expired"));
        assert!(step.detail.is_empty());
        step.outcome = Outcome::Withheld;
        assert_eq!(step.clone().status_at(expiry).outcome, Outcome::Withheld);
        step.outcome = Outcome::Held;
        step.authorized = true;
        step.lease.as_mut().unwrap().expires_at = "invalid".into();
        assert_eq!(step.clone().status_at(expiry).outcome, Outcome::InvalidGrant);
        step.lease = None;
        let missing = step.status_at(expiry);
        assert_eq!(missing.outcome, Outcome::InvalidGrant);
        assert!(!missing.authorized);
    }

    async fn seed(store: &Arc<dyn StorageBackend>, node: &str, addr: &str, epoch: u64, expires: String) {
        let lease = HaWriterLease {
            key: CANONICAL_PG_WRITER_KEY.into(),
            node: node.into(),
            addr: addr.into(),
            ip: String::new(),
            arch: crate::ha::hooks::local_arch(),
            epoch,
            ttl_seconds: 15,
            expires_at: expires,
            updated_at: at(-1),
        };
        store
            .create(CANONICAL_PG_WRITER_KEY, serde_json::to_vec(&lease).unwrap(), 0)
            .await
            .unwrap();
    }

    async fn stored(store: &Arc<dyn StorageBackend>) -> Option<(i64, HaWriterLease)> {
        let (_, kv) = store.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap();
        kv.map(|kv| (kv.mod_revision, serde_json::from_slice(&kv.value).unwrap()))
    }

    pub(super) async fn rewrite(store: &Arc<dyn StorageBackend>, lease: &HaWriterLease) {
        let (rev, _) = stored(store).await.unwrap();
        let (_, _, ok) = store
            .update(CANONICAL_PG_WRITER_KEY, serde_json::to_vec(lease).unwrap(), rev, 0)
            .await
            .unwrap();
        assert!(ok);
    }

    /// The stored lease, moved to `node` at `addr`, ending at `expires`.
    async fn retarget(store: &Arc<dyn StorageBackend>, node: &str, addr: &str, expires: String) {
        let (_, mut l) = stored(store).await.unwrap();
        (l.node, l.addr, l.expires_at) = (node.into(), addr.into(), expires);
        rewrite(store, &l).await;
    }

    fn probed(key: &'static str, addr: &str) -> ServiceLease {
        ServiceLease {
            name: "pg",
            key,
            addr: addr.into(),
            default_port: 5432,
            probe: Probe::Kv { addr: addr.into(), password_file: None },
            takeover: false,
        }
    }

    fn only(services: Vec<ServiceLease>) -> LeaseCoordinatorConfig {
        LeaseCoordinatorConfig {
            node_id: "a".into(),
            services,
            lease_ttl: Duration::from_secs(15),
            renew_interval: Duration::from_secs(1),
            probe_timeout: Duration::from_secs(DEFAULT_PROBE_TIMEOUT_SECS),
            promotion: Default::default(),
        }
    }

    /// Seeds a lease held by `a` for `server`, lets `a` reconcile once against
    /// that server, and returns the decision, the revision before and after, and
    /// how long the step took.
    async fn holder_steps(server: &str, lasts: i64) -> (Decision, i64, i64, Duration) {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "a", server, 7, at(lasts)).await;
        let (before, _) = stored(&store).await.unwrap();
        let service = probed(CANONICAL_PG_WRITER_KEY, server);
        let elector = Elector::new(&only(vec![service.clone()]), service);
        let began = Instant::now();
        let d = elector.reconcile(&store, SystemTime::now()).await;
        let took = began.elapsed();
        let (after, _) = stored(&store).await.unwrap();
        (d, before, after, took)
    }

    #[tokio::test]
    async fn a_slow_primary_keeps_its_lease() {
        let server = slow_kv("master", Duration::from_secs(4)).await;
        let (d, before, after, _) = holder_steps(&server, 12).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Renewed, true), "{}", d.detail);
        assert!(after > before);
        let lease = d.lease.unwrap();
        assert_eq!(lease.epoch, 7);
        // Dated from when the probe was sent: the 4s it took is already spent.
        let expires = parse_rfc3339_utc(&lease.expires_at).unwrap();
        let answered = SystemTime::now();
        assert!(expires > answered && expires <= answered + Duration::from_secs(11));
    }

    #[tokio::test]
    async fn a_sustained_slow_primary_never_lapses() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let server = slow_kv("master", Duration::from_secs(5)).await;
        seed(&store, "a", &server, 7, at(15)).await;
        let (_, seeded) = stored(&store).await.unwrap();
        let mut cfg = only(vec![probed(CANONICAL_PG_WRITER_KEY, &server)]);
        cfg.renew_interval = Duration::from_secs(4);
        let rt = tokio::runtime::Handle::current();
        let handle = LeaseCoordinatorHandle::start(cfg, Arc::clone(&store), &rt);
        let began = Instant::now();
        let mut lease = seeded.clone();
        while began.elapsed() < Duration::from_secs(18) {
            tokio::time::sleep(Duration::from_millis(250)).await;
            lease = stored(&store).await.unwrap().1;
            assert_eq!(lease.epoch, 7);
            assert!(!lease.is_expired(SystemTime::now()), "lapsed: {}", lease.expires_at);
        }
        handle.stop();
        assert!(parse_rfc3339_utc(&lease.expires_at) > parse_rfc3339_utc(&seeded.expires_at));
    }

    #[tokio::test]
    async fn a_lease_with_under_two_seconds_left_is_not_renewed() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let a = local("a", A_PG, false, Verdict::Primary);
        seed(&store, "a", A_PG, 7, at(2)).await;
        let (before, _) = stored(&store).await.unwrap();
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{}", d.detail);
        assert_eq!(stored(&store).await.unwrap().0, before);
    }

    /// A probe that blocks its thread cannot be cut off, so the answer can
    /// arrive after the lease has ended.
    #[tokio::test]
    async fn an_answer_after_expiry_takes_a_new_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let stall = Arc::new(AtomicBool::new(true));
        let verify: Verifier = Arc::new(move || {
            let stall = Arc::clone(&stall);
            Box::pin(async move {
                if stall.swap(false, Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_secs(5));
                }
                Verdict::Primary
            })
        });
        let service = probed(CANONICAL_PG_WRITER_KEY, A_PG);
        let mut elector = Elector::with_verifier(&only(vec![service.clone()]), service, verify);
        seed(&store, "a", A_PG, 7, at(4)).await;
        let (before, _) = stored(&store).await.unwrap();

        let d = elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{}", d.detail);
        assert_eq!(stored(&store).await.unwrap().0, before);

        elector.promotion.hooks.insert("pg".into(), primary_hook(dir.path(), "a").await);
        let d = elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!(d.outcome, Outcome::Reacquired, "{}", d.detail);
        assert_eq!(d.lease.unwrap().epoch, 8);
    }

    #[tokio::test]
    async fn a_grant_does_not_wait_past_the_held_lease() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let verify: Verifier = Arc::new(|| Box::pin(std::future::pending()));
        let service = probed(CANONICAL_PG_WRITER_KEY, A_PG);
        let elector = Elector::with_verifier(&only(vec![service.clone()]), service, verify);
        seed(&store, "a", A_PG, 5, at(5)).await;
        let began = Instant::now();
        let d = elector.grant(&store, SystemTime::now()).await;
        assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
        assert_eq!((d.outcome, d.authorized), (Outcome::Refused, false), "{}", d.detail);
    }

    #[tokio::test]
    async fn a_grant_judges_expiry_after_it_holds_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let a = primary(dir.path(), "a", A_PG, false).await;
        seed(&store, "a", A_PG, 5, at(2)).await;
        let lock = a.elector.state.lock().await;
        let (d, ()) = tokio::join!(a.elector.grant(&store, SystemTime::now()), async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            drop(lock);
        });
        assert_eq!(d.outcome, Outcome::Granted, "{}", d.detail);
        assert_eq!(d.lease.unwrap().epoch, 6);
    }

    #[tokio::test(start_paused = true)]
    async fn a_grant_cannot_mint_an_expired_lease_after_slow_verification() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let service = probed(CANONICAL_PG_WRITER_KEY, A_PG);
        let cfg = only(vec![service.clone()]);
        let ttl = cfg.lease_ttl;
        let verify: Verifier = Arc::new(move || Box::pin(async move {
            tokio::time::sleep(ttl).await;
            Verdict::Primary
        }));
        let mut a = Elector::with_verifier(&cfg, service, verify);
        a.promotion.hooks.insert("pg".into(), primary_hook(dir.path(), "a").await);
        let d = a.grant(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Refused, false), "{d:?}");
        assert!(stored(&store).await.is_none());
    }

    #[tokio::test]
    async fn a_dead_or_read_only_writer_is_not_renewed() {
        for server in [closed_addr(), slow_kv("slave", Duration::ZERO).await] {
            let (d, before, after, _) = holder_steps(&server, 12).await;
            assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{}", d.detail);
            assert_eq!(before, after);
        }
    }

    #[tokio::test]
    async fn a_hung_writer_is_given_up_on_before_its_lease_ends() {
        let server = slow_kv("master", Duration::from_secs(60)).await;
        let (d, before, after, took) = holder_steps(&server, 6).await;
        assert!(took < Duration::from_secs(6), "{took:?}");
        assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{}", d.detail);
        assert_eq!(before, after);
    }

    #[tokio::test]
    async fn a_hung_service_does_not_hold_back_another() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let hung = slow_kv("master", Duration::from_secs(60)).await;
        let healthy = slow_kv("master", Duration::ZERO).await;
        seed(&store, "a", &hung, 1, at(9)).await;
        let (_, mut lease) = stored(&store).await.unwrap();
        lease.key = CANONICAL_KV_MASTER_KEY.into();
        lease.addr = healthy.clone();
        store
            .create(CANONICAL_KV_MASTER_KEY, serde_json::to_vec(&lease).unwrap(), 0)
            .await
            .unwrap();

        let cfg = only(vec![
            probed(CANONICAL_PG_WRITER_KEY, &hung),
            probed(CANONICAL_KV_MASTER_KEY, &healthy),
        ]);
        let rt = tokio::runtime::Handle::current();
        let handle = LeaseCoordinatorHandle::start(cfg, Arc::clone(&store), &rt);
        tokio::time::sleep(Duration::from_secs(3)).await;
        handle.stop();
        let (_, kv) = store.get(CANONICAL_KV_MASTER_KEY, 0, false).await.unwrap();
        let kv: HaWriterLease = serde_json::from_slice(&kv.unwrap().value).unwrap();
        let expires = parse_rfc3339_utc(&kv.expires_at).unwrap();
        let fresh = SystemTime::now() + Duration::from_secs(10);
        assert!(expires > fresh, "not renewed: {}", kv.expires_at);
    }

    #[tokio::test]
    async fn the_loop_never_creates_a_missing_lease() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let a = local("a", A_PG, true, Verdict::Primary);
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!(d.outcome, Outcome::NoGrant);
        assert!(!d.authorized);
        assert!(stored(&store).await.is_none());
    }

    #[tokio::test]
    async fn grant_requires_a_verified_primary() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let a = primary(dir.path(), "a", A_PG, false).await;
        a.set(Verdict::NotPrimary);
        assert_eq!(a.elector.grant(&store, SystemTime::now()).await.outcome, Outcome::Refused);
        a.set(Verdict::Unreachable);
        assert_eq!(a.elector.grant(&store, SystemTime::now()).await.outcome, Outcome::Refused);
        assert!(stored(&store).await.is_none());

        a.set(Verdict::Primary);
        let d = a.elector.grant(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Granted, true));
        let (_, l) = stored(&store).await.unwrap();
        assert_eq!((l.node.as_str(), l.addr.as_str(), l.epoch), ("a", A_PG, 1));
    }

    #[tokio::test]
    async fn grant_never_preempts_an_unexpired_lease() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "b", B_PG, 4, at(60)).await;
        let before = stored(&store).await.unwrap();
        let a = local("a", A_PG, true, Verdict::Primary);
        let d = a.elector.grant(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Refused, false));
        assert_eq!(stored(&store).await.unwrap().0, before.0);
    }

    #[tokio::test]
    async fn repeated_grant_refuses_demoted_holder_before_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let a = primary(dir.path(), "node-a", "192.0.2.10:5432", false).await;
        let d1 = a.elector.grant(&store, SystemTime::now()).await;
        assert_eq!(d1.outcome, Outcome::Granted);
        assert!(d1.authorized);

        // Holder is demoted to a read-only replica while its lease is still unexpired.
        a.set(Verdict::NotPrimary);
        let d2 = a.elector.grant(&store, SystemTime::now()).await;
        assert_eq!(d2.outcome, Outcome::Refused);
        assert!(!d2.authorized, "demoted holder must not receive authorized=true on repeated grant");
        assert!(d2.detail.contains("no longer primary"), "detail: {}", d2.detail);
    }

    #[tokio::test]
    async fn repeated_grant_refuses_holder_on_address_change_before_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "node-a", "192.0.2.10:5432", 5, at(60)).await;
        let moved = local("node-a", "192.0.2.10:5433", false, Verdict::Primary);
        let d = moved.elector.grant(&store, SystemTime::now()).await;
        assert_eq!(d.outcome, Outcome::Refused);
        assert!(!d.authorized, "address-changed holder must not receive authorized=true");
        assert!(d.detail.contains("192.0.2.10:5432"), "detail: {}", d.detail);
    }

    #[tokio::test]
    async fn unexpired_lease_of_another_node_is_never_preempted() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "b", B_PG, 7, at(60)).await;
        let before = stored(&store).await.unwrap();
        let a = local("a", A_PG, true, Verdict::Primary);
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Follower, false));
        assert_eq!(stored(&store).await.unwrap().0, before.0);
    }

    #[tokio::test]
    async fn holder_renews_at_the_same_epoch_only_while_primary() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        // Updated a second ago, 60 s left: nothing due.
        seed(&store, "a", A_PG, 5, at(60)).await;
        let a = local("a", A_PG, false, Verdict::Primary);
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Held, true));

        // Within half a TTL of expiry: renew, same holder, same epoch.
        let (_, mut l) = stored(&store).await.unwrap();
        l.expires_at = at(5);
        rewrite(&store, &l).await;
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Renewed, true));
        let (_, l) = stored(&store).await.unwrap();
        assert_eq!((l.node.as_str(), l.epoch), ("a", 5));
        assert!(!l.is_expired(SystemTime::now() + Duration::from_secs(10)));
    }

    #[tokio::test]
    async fn a_read_only_replica_withholds_renewal_of_its_own_lease() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "a", A_PG, 5, at(5)).await;
        let before = stored(&store).await.unwrap();
        let a = local("a", A_PG, false, Verdict::NotPrimary);
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false));
        assert_eq!(stored(&store).await.unwrap().0, before.0);
        a.set(Verdict::Unreachable);
        assert_eq!(a.elector.reconcile(&store, SystemTime::now()).await.outcome, Outcome::Withheld);
        assert_eq!(stored(&store).await.unwrap().0, before.0);
    }

    #[tokio::test]
    async fn a_node_with_no_hook_holds_a_misconfigured_lease_for_five_minutes_and_no_longer() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "a", A_PG, 5, at(5)).await;
        let a = local("a", A_PG, true, Verdict::Misconfigured);
        let t0 = SystemTime::now();
        for k in 0..60 {
            let d = a.elector.reconcile(&store, t0 + Duration::from_secs(k * 5)).await;
            assert_eq!((d.outcome, d.authorized), (Outcome::Misconfigured, true), "+{}s: {}", k * 5, d.detail);
        }
        let d = a.elector.reconcile(&store, t0 + Duration::from_secs(301)).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{}", d.detail);
        assert!(d.detail.contains("longer than the lease is held unverified"), "{}", d.detail);
    }

    #[tokio::test]
    async fn a_misconfigured_probe_holds_the_lease_it_cannot_judge_and_never_takes_one() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;

        // Holder, renewal due: the lease is kept, at its epoch, and the step says why.
        seed(&store, "a", A_PG, 5, at(5)).await;
        let a = local("a", A_PG, true, Verdict::Misconfigured);
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Misconfigured, true), "{}", d.detail);
        assert!(d.detail.contains("misconfigured"), "{}", d.detail);
        let (_, l) = stored(&store).await.unwrap();
        assert_eq!((l.node.as_str(), l.epoch), ("a", 5));
        assert!(!l.is_expired(SystemTime::now() + Duration::from_secs(10)), "renewed");

        // The same probe is no cover for another address: the lease is not rewritten to it.
        retarget(&store, "a", "192.0.2.77:5432", at(5)).await;
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{}", d.detail);

        // Not the holder, and the lease has lapsed: nothing is taken, and not for lack of a takeover policy.
        retarget(&store, "b", B_PG, at(-60)).await;
        let before = stored(&store).await.unwrap();
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Misconfigured, false), "{}", d.detail);
        assert_eq!(stored(&store).await.unwrap().0, before.0);

        // Nor is an operator grant made on a writer nobody could verify.
        let d = a.elector.grant(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Refused, false));
        assert_eq!(stored(&store).await.unwrap().0, before.0);

        // An unreachable server is still just that.
        a.set(Verdict::Unreachable);
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Expired, false), "{}", d.detail);
    }

    #[test]
    fn the_pg_writer_address_is_an_ip_and_a_port() {
        let members: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        let cfg = |addr: &'static str| {
            let env = move |k: &str| match k {
                "HANZO_HA_PG_ADDR" => Some(addr.to_string()),
                "HANZO_HA_PG_CONNINFO_FILE" => Some("/x".to_string()),
                _ => None,
            };
            LeaseCoordinatorConfig::from_lookup("a", &members, env)
        };
        let addr = |c: Result<Option<LeaseCoordinatorConfig>, String>| c.unwrap().unwrap().services[0].addr.clone();
        assert_eq!(addr(cfg("192.0.2.57:5432")), "192.0.2.57:5432");
        assert_eq!(addr(cfg(" [2001:db8::1]:5432 ")), "[2001:db8::1]:5432");
        for bad in ["sql.hanzo.svc:5432", "x sslmode=disable host=evil:5432", "192.0.2.57", "192.0.2.57:0", ":5432"] {
            assert!(cfg(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn an_exhausted_epoch_cannot_wrap_to_zero() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "b", B_PG, u64::MAX, at(-30)).await;
        let (rev, _) = stored(&store).await.unwrap();
        let a = primary(dir.path(), "a", A_PG, true).await;
        let now = SystemTime::now();
        for d in [a.elector.reconcile(&store, now).await, a.elector.grant(&store, now).await] {
            assert_eq!((d.outcome, d.authorized), (Outcome::Refused, false));
        }
        let (after, lease) = stored(&store).await.unwrap();
        assert_eq!((after, lease.node.as_str(), lease.epoch), (rev, "b", u64::MAX));
    }

    #[tokio::test]
    async fn an_address_change_is_never_a_renewal() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "a", "192.0.2.77:5432", 5, at(5)).await;
        let before = stored(&store).await.unwrap();
        let a = local("a", A_PG, false, Verdict::Primary);
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false));
        assert_eq!(stored(&store).await.unwrap().0, before.0);
    }

    #[tokio::test]
    async fn legacy_ip_only_lease_upgrades_on_holder_renewal() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let legacy = serde_json::json!({
            "node": "a", "ip": "192.0.2.1", "epoch": 2, "ttl_seconds": 15,
            "expires_at": at(60), "updated_at": at(-1)
        });
        store
            .create(CANONICAL_PG_WRITER_KEY, serde_json::to_vec(&legacy).unwrap(), 0)
            .await
            .unwrap();
        let a = local("a", A_PG, false, Verdict::Primary);
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!(d.outcome, Outcome::Renewed);
        let (_, l) = stored(&store).await.unwrap();
        assert_eq!((l.key.as_str(), l.addr.as_str(), l.epoch), (CANONICAL_PG_WRITER_KEY, A_PG, 2));
    }

    #[tokio::test]
    async fn only_the_verified_live_holder_repairs_missing_arch_at_the_same_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "a", A_PG, 5, at(60)).await;
        let (_, mut old) = stored(&store).await.unwrap();
        old.arch.clear();
        rewrite(&store, &old).await;
        let a = local("a", A_PG, false, Verdict::Primary);
        let b = primary(dir.path(), "b", B_PG, true).await;
        let now = SystemTime::now();
        assert_eq!(b.elector.reconcile(&store, now).await.outcome, Outcome::Follower);
        assert_eq!(stored(&store).await.unwrap().1, old);
        let renewal = a.elector.reconcile(&store, now).await;
        assert_eq!((renewal.outcome, renewal.authorized), (Outcome::Renewed, true));
        let (_, next) = stored(&store).await.unwrap();
        assert_eq!((next.epoch, next.node.as_str(), next.arch), (5, "a", crate::ha::hooks::local_arch()));
    }

    #[tokio::test]
    async fn a_missing_unknown_or_foreign_arch_cannot_authorize_a_new_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "a", A_PG, 5, at(-30)).await;
        let a = primary(dir.path(), "a", A_PG, true).await;
        let b = primary(dir.path(), "b", B_PG, true).await;
        let other = if crate::ha::hooks::local_arch() == "arm64" { "amd64" } else { "arm64" };
        let (_, mut old) = stored(&store).await.unwrap();
        for arch in ["", "unknown", other] {
            old.arch = arch.into();
            rewrite(&store, &old).await;
            let before = stored(&store).await.unwrap();
            for n in [&a, &b] {
                assert!(!n.elector.reconcile(&store, SystemTime::now()).await.authorized);
                assert!(!n.elector.grant(&store, SystemTime::now()).await.authorized);
                assert_eq!(stored(&store).await.unwrap(), before);
            }
        }
    }

    #[tokio::test]
    async fn reacquisition_after_expiry_raises_the_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "a", A_PG, 5, at(-30)).await;
        let a = primary(dir.path(), "a", A_PG, false).await;
        a.set(Verdict::NotPrimary);
        assert_eq!(a.elector.reconcile(&store, SystemTime::now()).await.outcome, Outcome::Expired);
        assert_eq!(stored(&store).await.unwrap().1.epoch, 5);

        a.set(Verdict::Primary);
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Reacquired, true));
        let (_, l) = stored(&store).await.unwrap();
        assert_eq!((l.node.as_str(), l.epoch), ("a", 6));
    }

    #[tokio::test]
    async fn takeover_of_an_expired_lease_needs_opt_in_or_a_grant() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "b", B_PG, 5, at(-30)).await;

        let a = primary(dir.path(), "a", A_PG, false).await;
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::AwaitingGrant, false));
        assert_eq!(stored(&store).await.unwrap().1.node, "b");

        let replica = local("c", "192.0.2.3:5432", true, Verdict::NotPrimary);
        assert_eq!(replica.elector.reconcile(&store, SystemTime::now()).await.outcome, Outcome::Expired);
        assert_eq!(stored(&store).await.unwrap().1.node, "b");

        // Operator promotion: grant on the verified new primary.
        let d = a.elector.grant(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Granted, true));
        let (_, l) = stored(&store).await.unwrap();
        assert_eq!((l.node.as_str(), l.addr.as_str(), l.epoch), ("a", A_PG, 6));
    }

    #[tokio::test]
    async fn opted_in_takeover_raises_the_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "b", B_PG, 5, at(-30)).await;
        let a = primary(dir.path(), "a", A_PG, true).await;
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::TookOver, true));
        assert_eq!(stored(&store).await.unwrap().1.epoch, 6);
    }

    #[tokio::test]
    async fn a_regressed_epoch_is_a_stale_read_that_authorizes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "a", A_PG, 9, at(60)).await;
        let a = local("a", A_PG, true, Verdict::Primary);
        assert!(a.elector.reconcile(&store, SystemTime::now()).await.authorized);

        // The store now shows an older epoch (a stale replica or a rollback).
        let (_, mut l) = stored(&store).await.unwrap();
        l.epoch = 3;
        rewrite(&store, &l).await;
        let before = stored(&store).await.unwrap();
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::StaleRead, false));
        let d = a.elector.grant(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::StaleRead, false));
        assert_eq!(stored(&store).await.unwrap().0, before.0);
    }

    #[tokio::test]
    async fn a_takeover_never_reuses_an_epoch_seen_before() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "b", B_PG, 9, at(60)).await;
        let a = primary(dir.path(), "a", A_PG, true).await;
        assert_eq!(a.elector.reconcile(&store, SystemTime::now()).await.outcome, Outcome::Follower);
        // Expired, and its epoch regressed to 9 again: next must be 10, not reused.
        let (_, mut l) = stored(&store).await.unwrap();
        l.expires_at = at(-30);
        rewrite(&store, &l).await;
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!(d.outcome, Outcome::TookOver);
        assert_eq!(stored(&store).await.unwrap().1.epoch, 10);
    }

    #[tokio::test]
    async fn concurrent_takeovers_elect_exactly_one_writer() {
        for _ in 0..20 {
            let dir = tempfile::tempdir().unwrap();
            let store = single(dir.path()).await;
            seed(&store, "c", "192.0.2.3:5432", 5, at(-30)).await;
            let a = primary(dir.path(), "a", A_PG, true).await;
            let b = primary(dir.path(), "b", B_PG, true).await;
            let now = SystemTime::now();
            let (da, db) = tokio::join!(
                a.elector.reconcile(&store, now),
                b.elector.reconcile(&store, now)
            );
            let winners = [&da, &db].iter().filter(|d| d.authorized).count();
            assert_eq!(winners, 1, "{da:?} / {db:?}");
            let loser = if da.authorized { &db } else { &da };
            assert!(matches!(loser.outcome, Outcome::Lost | Outcome::Follower));
            let (_, l) = stored(&store).await.unwrap();
            assert_eq!(l.epoch, 6);
            let winner = if da.authorized { "a" } else { "b" };
            assert_eq!(l.node, winner);
        }
    }

    #[tokio::test]
    async fn storage_rejects_a_write_prepared_against_a_superseded_revision() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "a", A_PG, 5, at(-30)).await;
        let (old_rev, _) = stored(&store).await.unwrap();
        let b = primary(dir.path(), "b", B_PG, true).await;
        assert_eq!(b.elector.reconcile(&store, SystemTime::now()).await.outcome, Outcome::TookOver);

        // a's renewal, computed before b's takeover, is refused at the boundary.
        let stale = HaWriterLease {
            key: CANONICAL_PG_WRITER_KEY.into(),
            node: "a".into(),
            addr: A_PG.into(),
            ip: String::new(),
            arch: String::new(),
            epoch: 5,
            ttl_seconds: 15,
            expires_at: at(15),
            updated_at: at(0),
        };
        let (_, _, ok) = store
            .update(CANONICAL_PG_WRITER_KEY, serde_json::to_vec(&stale).unwrap(), old_rev, 0)
            .await
            .unwrap();
        assert!(!ok);
        let (_, l) = stored(&store).await.unwrap();
        assert_eq!((l.node.as_str(), l.epoch), ("b", 6));

        // And a, still believing itself primary, now follows.
        let a = local("a", A_PG, true, Verdict::Primary);
        let d = a.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Follower, false));
    }

    fn free_addr() -> String {
        closed_addr()
    }

    #[tokio::test]
    async fn a_partitioned_minority_cannot_write_a_lease() {
        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let addrs: Vec<String> = (0..3).map(|_| free_addr()).collect();
        let ids = ["a", "b", "c"];
        let peers: Vec<PeerInfo> = ids
            .iter()
            .zip(&addrs)
            .map(|(id, addr)| PeerInfo { id: id.to_string(), addr: addr.clone() })
            .collect();
        let mut nodes = Vec::new();
        for i in 0..3 {
            let cfg = QuasarConfig {
                data_dir: dirs[i].path().to_path_buf(),
                node_id: ids[i].into(),
                listen_addr: addrs[i].clone(),
                advertise_addr: addrs[i].clone(),
                peers: peers.clone(),
                quorum: 2,
                heartbeat_interval: Duration::from_millis(80),
                lease_timeout: Duration::from_millis(600),
                rpc_timeout: Duration::from_millis(800),
                sync_writes: false,
                bft: None,
                peer_tls: None,
            };
            nodes.push(Arc::new(QuasarBackend::open(cfg).await.unwrap()));
        }
        let (r0, r1, r2) = tokio::join!(nodes[0].start(), nodes[1].start(), nodes[2].start());
        r0.unwrap();
        r1.unwrap();
        r2.unwrap();
        let backends: Vec<Arc<dyn StorageBackend>> =
            nodes.iter().map(|n| Arc::clone(n) as Arc<dyn StorageBackend>).collect();

        // With quorum, a verified primary on "c" is granted.
        let c = primary(dirs[2].path(), "c", "192.0.2.3:5432", true).await;
        let mut granted = None;
        for _ in 0..50 {
            let d = c.elector.grant(&backends[2], SystemTime::now()).await;
            if d.authorized {
                granted = Some(d);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let granted = granted.expect("grant with a healthy quorum");
        assert_eq!(granted.outcome, Outcome::Granted);

        // Partition "c" away from both peers.
        nodes[0].stop().await;
        nodes[1].stop().await;
        tokio::time::sleep(Duration::from_millis(1500)).await;

        // Force the renewal path: rewrite is impossible now, so present an
        // expired view by asking for a re-grant and a reconcile far in the future.
        let later = SystemTime::now() + Duration::from_secs(60);
        let d = c.elector.reconcile(&backends[2], later).await;
        assert!(!d.authorized, "minority reconcile authorized: {d:?}");
        assert!(matches!(d.outcome, Outcome::QuorumLost | Outcome::Lost), "{d:?}");
        let d = c.elector.grant(&backends[2], later).await;
        assert!(!d.authorized, "minority grant authorized: {d:?}");

        nodes[2].stop().await;
    }

    #[tokio::test]
    async fn partition_heal_recovers_writer_lease_with_monotonic_epoch() {
        let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let addrs: Vec<String> = (0..3).map(|_| free_addr()).collect();
        let ids = ["a", "b", "c"];
        let peers: Vec<PeerInfo> = ids
            .iter()
            .zip(&addrs)
            .map(|(id, addr)| PeerInfo { id: id.to_string(), addr: addr.clone() })
            .collect();
        let mk_cfg = |i: usize| QuasarConfig {
            data_dir: dirs[i].path().to_path_buf(),
            node_id: ids[i].into(),
            listen_addr: addrs[i].clone(),
            advertise_addr: addrs[i].clone(),
            peers: peers.clone(),
            quorum: 2,
            heartbeat_interval: Duration::from_millis(80),
            lease_timeout: Duration::from_millis(600),
            rpc_timeout: Duration::from_millis(800),
            sync_writes: true,
            bft: None,
            peer_tls: None,
        };

        let mut nodes = Vec::new();
        for i in 0..3 {
            nodes.push(Arc::new(QuasarBackend::open(mk_cfg(i)).await.unwrap()));
        }
        let (r0, r1, r2) = tokio::join!(nodes[0].start(), nodes[1].start(), nodes[2].start());
        r0.unwrap();
        r1.unwrap();
        r2.unwrap();
        let c_backend: Arc<dyn StorageBackend> = Arc::clone(&nodes[2]) as Arc<dyn StorageBackend>;

        let c = primary(dirs[2].path(), "c", "192.0.2.3:5432", true).await;
        let mut granted = None;
        for _ in 0..50 {
            let d = c.elector.grant(&c_backend, SystemTime::now()).await;
            if d.authorized {
                granted = Some(d);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let granted = granted.expect("initial grant with healthy quorum");
        assert_eq!(granted.outcome, Outcome::Granted);
        let initial_epoch = granted.lease.as_ref().unwrap().epoch;
        assert_eq!(initial_epoch, 1);

        // Partition "c" into a minority by stopping peers "a" and "b".
        nodes[0].stop().await;
        nodes[1].stop().await;
        tokio::time::sleep(Duration::from_millis(1200)).await;

        let later = SystemTime::now() + Duration::from_secs(60);
        let d = c.elector.reconcile(&c_backend, later).await;
        assert!(!d.authorized, "minority reconcile must be rejected: {d:?}");
        assert!(matches!(d.outcome, Outcome::QuorumLost | Outcome::Lost), "{d:?}");

        // Heal the partition by restarting "a" and "b" from their persisted sync=true state.
        let healed_a = Arc::new(QuasarBackend::open(mk_cfg(0)).await.unwrap());
        let healed_b = Arc::new(QuasarBackend::open(mk_cfg(1)).await.unwrap());
        let (ha, hb) = tokio::join!(healed_a.start(), healed_b.start());
        ha.unwrap();
        hb.unwrap();

        let mut recovered = None;
        for _ in 0..60 {
            let d = c.elector.reconcile(&c_backend, later).await;
            if d.authorized {
                recovered = Some(d);
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let recovered = recovered.expect("post-heal lease recovery with restored quorum");
        assert_eq!(recovered.outcome, Outcome::Reacquired);
        let recovered_lease = recovered.lease.expect("recovered lease payload");
        assert_eq!(recovered_lease.node, "c");
        assert!(
            recovered_lease.epoch > initial_epoch,
            "recovered epoch {} must be strictly greater than {}",
            recovered_lease.epoch,
            initial_epoch
        );

        let a_backend: Arc<dyn StorageBackend> = Arc::clone(&healed_a) as Arc<dyn StorageBackend>;
        let (_, observed) = stored(&a_backend).await.expect("healed peer observes recovered lease");
        assert_eq!(observed.node, "c");
        assert_eq!(observed.epoch, recovered_lease.epoch);

        healed_a.stop().await;
        healed_b.stop().await;
        nodes[2].stop().await;
    }

    #[tokio::test]
    async fn sync_true_acknowledged_writes_survive_reopen_without_loss() {
        let dir = tempfile::tempdir().unwrap();
        let mk_cfg = || QuasarConfig {
            data_dir: dir.path().to_path_buf(),
            node_id: "durability-test-node".into(),
            listen_addr: String::new(),
            advertise_addr: String::new(),
            peers: Vec::new(),
            quorum: 1,
            heartbeat_interval: Duration::from_millis(100),
            lease_timeout: Duration::from_secs(2),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: true,
            bft: None,
            peer_tls: None,
        };

        let expected_rev: i64;
        let expected_epoch: u64;
        {
            let backend: Arc<dyn StorageBackend> =
                Arc::new(QuasarBackend::open(mk_cfg()).await.unwrap());
            let writer = primary(dir.path(), "durability-test-node", A_PG, true).await;

            // Grant initial writer lease (epoch 1) and acknowledge 25 KV writes + updates.
            let t0 = SystemTime::now();
            let d1 = writer.elector.grant(&backend, t0).await;
            assert_eq!((d1.outcome, d1.authorized), (Outcome::Granted, true));
            assert_eq!(d1.lease.as_ref().unwrap().epoch, 1);

            for i in 0..25u32 {
                let key = format!("/ha/durability/key-{i:02}");
                let val_v1 = format!("v1-{i}").into_bytes();
                let rev1 = backend.create(&key, val_v1, 0).await.unwrap();
                assert!(rev1 > 0);
                let val_v2 = format!("v2-{i}").into_bytes();
                let (rev2, _, ok) = backend.update(&key, val_v2, rev1, 0).await.unwrap();
                assert!(ok, "acknowledged update {i} must succeed");
                assert!(rev2 > rev1);
            }
            // Delete one key and verify tombstone survives reopen.
            let (_, _, del_ok) = backend.delete("/ha/durability/key-00", 0).await.unwrap();
            assert!(del_ok);

            // Reacquire lease after expiry to advance epoch to 2 with sync_writes=true.
            let t1 = t0 + Duration::from_secs(60);
            let d2 = writer.elector.reconcile(&backend, t1).await;
            assert_eq!((d2.outcome, d2.authorized), (Outcome::Reacquired, true));
            expected_epoch = d2.lease.as_ref().unwrap().epoch;
            assert_eq!(expected_epoch, 2);
            expected_rev = backend.current_revision().await.unwrap();
            // Drop backend without calling stop() to simulate abrupt process termination.
        }

        // Reopen from the same data_dir with sync_writes=true and verify zero acknowledged-write loss.
        let reopened: Arc<dyn StorageBackend> =
            Arc::new(QuasarBackend::open(mk_cfg()).await.unwrap());
        assert_eq!(
            reopened.current_revision().await.unwrap(),
            expected_rev,
            "current_revision must survive reopen without loss"
        );
        let (_, lease) = stored(&reopened).await.expect("writer lease must survive reopen");
        assert_eq!(lease.node, "durability-test-node");
        assert_eq!(lease.addr, A_PG);
        assert_eq!(lease.epoch, expected_epoch);

        let (_, deleted) = reopened.get("/ha/durability/key-00", 0, false).await.unwrap();
        assert!(deleted.is_none(), "acknowledged tombstone must survive reopen");

        for i in 1..25u32 {
            let key = format!("/ha/durability/key-{i:02}");
            let (_, kv) = reopened.get(&key, 0, false).await.unwrap();
            let kv = kv.unwrap_or_else(|| panic!("acknowledged write missing after reopen: {key}"));
            assert_eq!(kv.value, format!("v2-{i}").into_bytes());
        }
    }

    // Forced-crash durability (SIGKILL, no orderly shutdown, no Drop). The
    // test binary re-executes itself: the child opens a sync_writes=true
    // backend and prints `ACK <key>` only after the write returned Ok; the
    // parent SIGKILLs it mid-stream, reopens, and requires every acknowledged
    // key. Process-kill proves the write reached the OS; it does not prove
    // power-loss durability (no fsync-to-media fault injection here).
    const CRASH_DIR_ENV: &str = "HANZOD_CRASH_CHILD_DIR";

    fn crash_cfg(dir: &std::path::Path) -> QuasarConfig {
        QuasarConfig {
            data_dir: dir.to_path_buf(),
            node_id: "crash-test-node".into(),
            listen_addr: String::new(),
            advertise_addr: String::new(),
            peers: Vec::new(),
            quorum: 1,
            heartbeat_interval: Duration::from_millis(100),
            lease_timeout: Duration::from_secs(2),
            rpc_timeout: Duration::from_secs(2),
            sync_writes: true,
            bft: None,
            peer_tls: None,
        }
    }

    // Child half. A no-op unless spawned by the parent test below.
    #[tokio::test]
    async fn crash_child_writer() {
        let Ok(dir) = std::env::var(CRASH_DIR_ENV) else { return };
        let backend = QuasarBackend::open(crash_cfg(std::path::Path::new(&dir))).await.unwrap();
        for i in 0u32.. {
            let key = format!("/ha/crash/key-{i:05}");
            backend.create(&key, format!("v-{i}").into_bytes(), 0).await.unwrap();
            println!("ACK {key}");
            use std::io::Write;
            std::io::stdout().flush().unwrap();
        }
    }

    #[tokio::test]
    async fn sync_true_acknowledged_writes_survive_sigkill() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "ha::lease_coordinator::tests::crash_child_writer", "--nocapture", "--test-threads=1"])
            .env(CRASH_DIR_ENV, dir.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut acked: Vec<String> = Vec::new();
        while acked.len() < 40 {
            let line = lines.next().expect("child exited before 40 acks").unwrap();
            if let Some(k) = line.strip_prefix("ACK ") {
                acked.push(k.to_string());
            }
        }
        // SIGKILL while the child is still writing.
        child.kill().unwrap();
        // Drain acks already in the pipe: each was returned Ok before kill.
        for line in lines.map_while(Result::ok) {
            if let Some(k) = line.strip_prefix("ACK ") {
                acked.push(k.to_string());
            }
        }
        let status = child.wait().unwrap();
        assert!(!status.success(), "child must have been killed, got {status:?}");
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(status.signal(), Some(9), "child must die by SIGKILL");
        }

        let reopened = QuasarBackend::open(crash_cfg(dir.path())).await.unwrap();
        for key in &acked {
            let (_, kv) = reopened.get(key, 0, false).await.unwrap();
            let kv = kv.unwrap_or_else(|| panic!("acknowledged write lost after SIGKILL: {key}"));
            let i: u32 = key.rsplit('-').next().unwrap().parse().unwrap();
            assert_eq!(kv.value, format!("v-{i}").into_bytes());
        }
        assert!(acked.len() >= 40);
    }

    #[test]
    fn all_eight_services_parse_with_canonical_keys_and_defaults() {
        let cfg = LeaseCoordinatorConfig::from_lookup(
            "a",
            &members(&["a", "b", "c"]),
            env_of(&[
                ("HANZO_HA_PG_ADDR", "192.0.2.1:5432"),
                ("HANZO_HA_PG_CONNINFO_FILE", "/run/hanzo/pg-probe"),
                ("HANZO_HA_KV_ADDR", "192.0.2.1:6380"),
                ("HANZO_HA_S3_ADDR", "192.0.2.1:9333"),
                ("HANZO_HA_S3_HEALTH_URL", "http://127.0.0.1:9333/cluster/writer"),
                ("HANZO_HA_S3_TAKEOVER", "true"),
                ("HANZO_HA_PUBSUB_ADDR", "192.0.2.1:4222"),
                ("HANZO_HA_PUBSUB_HEALTH_URL", "http://127.0.0.1:8223/primary"),
                ("HANZO_HA_PUBSUB_TAKEOVER", "1"),
                ("HANZO_HA_DATASTORE_ADDR", "192.0.2.1:8123"),
                ("HANZO_HA_DATASTORE_HEALTH_URL", "http://127.0.0.1:8123/ping"),
                ("HANZO_HA_BASE_ADDR", "192.0.2.1:8090"),
                ("HANZO_HA_BASE_HEALTH_URL", "http://127.0.0.1:8090/api/health"),
                ("HANZO_HA_CLOUD_ADDR", "192.0.2.1:8000"),
                ("HANZO_HA_CLOUD_HEALTH_URL", "http://127.0.0.1:8000/healthz"),
                ("HANZO_HA_CHAIN_ADDR", "192.0.2.1:9650"),
                ("HANZO_HA_CHAIN_HEALTH_URL", "http://127.0.0.1:9650/ext/health"),
                ("HANZO_HA_CHAIN_TAKEOVER", "1"),
            ]),
        )
        .unwrap()
        .unwrap();

        assert_eq!(cfg.lease_ttl, Duration::from_secs(DEFAULT_LEASE_TTL_SECS));
        assert_eq!(cfg.lease_ttl, Duration::from_secs(30));
        assert_eq!(cfg.renew_interval, Duration::from_secs(DEFAULT_RENEW_INTERVAL_SECS));
        assert_eq!(cfg.renew_interval, Duration::from_secs(5));
        assert_eq!(cfg.probe_timeout, Duration::from_secs(DEFAULT_PROBE_TIMEOUT_SECS));
        assert_eq!(cfg.probe_timeout, Duration::from_secs(10));

        assert_eq!(cfg.services.len(), 8);
        let summary: Vec<(&str, &str, bool)> = cfg
            .services
            .iter()
            .map(|s| (s.name, s.key, s.takeover))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("pg", CANONICAL_PG_WRITER_KEY, false),
                ("kv", CANONICAL_KV_MASTER_KEY, false),
                ("s3", CANONICAL_S3_MASTER_KEY, true),
                ("pubsub", CANONICAL_PUBSUB_LEADER_KEY, true),
                ("datastore", CANONICAL_DATASTORE_WRITER_KEY, false),
                ("base", CANONICAL_BASE_WRITER_KEY, false),
                ("cloud", CANONICAL_CLOUD_LEADER_KEY, false),
                ("chain", CANONICAL_CHAIN_LEADER_KEY, true),
            ]
        );

        // Half-declared HTTP service or invalid URL is refused fail-closed.
        let half = LeaseCoordinatorConfig::from_lookup(
            "a",
            &members(&["a"]),
            env_of(&[("HANZO_HA_S3_ADDR", "192.0.2.1:9000")]),
        );
        assert!(half.unwrap_err().contains("set together"));

        let bad_url = LeaseCoordinatorConfig::from_lookup(
            "a",
            &members(&["a"]),
            env_of(&[
                ("HANZO_HA_BASE_ADDR", "192.0.2.1:8090"),
                ("HANZO_HA_BASE_HEALTH_URL", "ftp://127.0.0.1:8090/health"),
            ]),
        );
        assert!(bad_url.unwrap_err().contains("http://"));
    }

    #[test]
    fn configurable_ttl_renew_and_probe_timeout_are_validated() {
        let m = members(&["a"]);
        let ok = LeaseCoordinatorConfig::from_lookup(
            "a",
            &m,
            env_of(&[
                ("HANZO_HA_KV_ADDR", "192.0.2.1:6380"),
                ("HANZO_HA_LEASE_TTL_SECS", "45"),
                ("HANZO_HA_RENEW_INTERVAL_SECS", "10"),
                ("HANZO_HA_PROBE_TIMEOUT_SECS", "6"),
            ]),
        )
        .unwrap()
        .unwrap();
        assert_eq!(ok.lease_ttl, Duration::from_secs(45));
        assert_eq!(ok.renew_interval, Duration::from_secs(10));
        assert_eq!(ok.probe_timeout, Duration::from_secs(6));

        // renew >= ttl / 2 must be rejected.
        let bad = LeaseCoordinatorConfig::from_lookup(
            "a",
            &m,
            env_of(&[
                ("HANZO_HA_KV_ADDR", "192.0.2.1:6380"),
                ("HANZO_HA_LEASE_TTL_SECS", "20"),
                ("HANZO_HA_RENEW_INTERVAL_SECS", "10"),
            ]),
        );
        assert!(bad.unwrap_err().contains("must be < HANZO_HA_LEASE_TTL_SECS / 2"));

        let zero_probe = LeaseCoordinatorConfig::from_lookup(
            "a",
            &m,
            env_of(&[
                ("HANZO_HA_KV_ADDR", "192.0.2.1:6380"),
                ("HANZO_HA_PROBE_TIMEOUT_SECS", "0"),
            ]),
        );
        assert!(zero_probe.unwrap_err().contains("positive integer"));
    }

    #[tokio::test]
    async fn http_probe_distinguishes_primary_not_primary_and_unreachable() {
        async fn serve_status(status_line: &'static str) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let resp = format!("HTTP/1.1 {status_line}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });
            format!("http://{addr}/health")
        }

        let ok_url = serve_status("200 OK").await;
        let unavail_url = serve_status("503 Service Unavailable").await;
        let dead_url = format!("http://{}/health", closed_addr());

        assert_eq!(Probe::Http { url: ok_url }.verify().await, Verdict::Primary);
        assert_eq!(Probe::Http { url: unavail_url }.verify().await, Verdict::NotPrimary);
        assert_eq!(Probe::Http { url: dead_url }.verify().await, Verdict::Unreachable);
    }

    #[tokio::test]
    async fn transient_unreachable_gets_one_retry_while_not_primary_fails_closed_immediately() {
        use std::sync::atomic::AtomicUsize;

        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        seed(&store, "a", A_PG, 5, at(5)).await;

        // 1. First probe returns Unreachable, second returns Primary -> retry saves the renewal!
        let calls_transient = Arc::new(AtomicUsize::new(0));
        let c1 = Arc::clone(&calls_transient);
        let verify_transient: Verifier = Arc::new(move || {
            let n = c1.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if n == 0 {
                    Verdict::Unreachable
                } else {
                    Verdict::Primary
                }
            })
        });
        let service = ServiceLease {
            name: "pg",
            key: CANONICAL_PG_WRITER_KEY,
            addr: A_PG.into(),
            default_port: 5432,
            probe: Probe::Pg { conninfo_file: PathBuf::from("/unused") },
            takeover: false,
        };
        let cfg = LeaseCoordinatorConfig {
            node_id: "a".into(),
            services: vec![service.clone()],
            lease_ttl: Duration::from_secs(DEFAULT_LEASE_TTL_SECS),
            renew_interval: Duration::from_secs(DEFAULT_RENEW_INTERVAL_SECS),
            probe_timeout: Duration::from_secs(DEFAULT_PROBE_TIMEOUT_SECS),
            promotion: Default::default(),
        };
        let elector_ok = Elector::with_verifier(&cfg, service.clone(), verify_transient);
        let d = elector_ok.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Renewed, true));
        assert_eq!(calls_transient.load(Ordering::SeqCst), 2, "must retry exactly once on Unreachable");

        // 2. First probe returns NotPrimary -> NEVER retry, fail closed immediately!
        let calls_not_primary = Arc::new(AtomicUsize::new(0));
        let c2 = Arc::clone(&calls_not_primary);
        let verify_not_primary: Verifier = Arc::new(move || {
            let n = c2.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if n == 0 {
                    Verdict::NotPrimary
                } else {
                    Verdict::Primary
                }
            })
        });
        let elector_demoted = Elector::with_verifier(&cfg, service, verify_not_primary);
        let d2 = elector_demoted.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d2.outcome, d2.authorized), (Outcome::Withheld, false));
        assert_eq!(
            calls_not_primary.load(Ordering::SeqCst),
            1,
            "NotPrimary must fail closed immediately without any retry"
        );
    }

    #[tokio::test]
    async fn elector_commits_state_transitions_to_verifiable_state_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let t0 = SystemTime::now();

        let a = primary(dir.path(), "a", A_PG, false).await;
        let b = primary(dir.path(), "b", B_PG, true).await;

        // 1. Granted -> block 1 ("grant")
        let d1 = a.elector.grant(&store, t0).await;
        assert_eq!(d1.outcome, Outcome::Granted);

        // 2. Withheld -> block 2 ("withheld")
        a.set(Verdict::NotPrimary);
        let d2 = a.elector.reconcile(&store, t0 + Duration::from_secs(5)).await;
        assert_eq!(d2.outcome, Outcome::Withheld);

        // 3. Expired -> block 3 ("expired")
        let t_exp = t0 + Duration::from_secs(60);
        let d3 = a.elector.reconcile(&store, t_exp).await;
        assert_eq!(d3.outcome, Outcome::Expired);

        // 4. TookOver by b -> block 4 ("takeover")
        let d4 = b.elector.reconcile(&store, t_exp).await;
        assert_eq!(d4.outcome, Outcome::TookOver);

        // 5. Reacquired by b after expiry -> block 5 ("reacquire")
        let t_exp2 = t_exp + Duration::from_secs(60);
        let d5 = b.elector.reconcile(&store, t_exp2).await;
        assert_eq!(d5.outcome, Outcome::Reacquired);

        let report = StateLedger::verify(&store).await.unwrap();
        assert!(report.valid);
        assert_eq!(report.height, 5);
        assert_eq!(report.verified_blocks, 5);

        let blocks = StateLedger::list(&store, 1, 20).await.unwrap();
        let actions: Vec<&str> = blocks.iter().map(|blk| blk.action.as_str()).collect();
        assert_eq!(actions, vec!["grant", "withheld", "expired", "takeover", "reacquire"]);

        let snap = StateLedger::current_state(&store).await.unwrap();
        assert_eq!(snap.height, 5);
        assert_eq!(snap.services[CANONICAL_PG_WRITER_KEY].owner, "b");
        assert_eq!(snap.services[CANONICAL_PG_WRITER_KEY].epoch, 3);
    }

    #[tokio::test]
    async fn dynamic_policy_hot_applies_to_elector_without_restart() {
        let dir = tempfile::tempdir().unwrap();
        let store = single(dir.path()).await;
        let b = primary(dir.path(), "b", B_PG, false).await;
        // Seed an expired lease held by node a.
        seed(&store, "a", A_PG, 1, at(-10)).await;

        // With takeover=false, b awaits operator grant.
        let d1 = b.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!(d1.outcome, Outcome::AwaitingGrant);

        // Hot-apply disabled policy -> Disabled.
        let disabled = ServiceHaPolicy {
            service: "sql".into(),
            enabled: false,
            takeover: true,
            lease_ttl_ms: 20_000,
            renew_interval_ms: 4_000,
            fencing: true,
            updated_at_ms: 1,
            updated_by: "admin/z".into(),
        };
        assert!(disabled.validate().is_ok());
        b.elector.apply_policy(&disabled);
        let d2 = b.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d2.outcome, d2.authorized), (Outcome::Disabled, false));

        // Hot-apply enabled + takeover=true + 20s TTL -> immediate takeover with 20s TTL.
        let enabled = ServiceHaPolicy {
            enabled: true,
            ..disabled
        };
        b.elector.apply_policy(&enabled);
        let d3 = b.elector.reconcile(&store, SystemTime::now()).await;
        assert_eq!((d3.outcome, d3.authorized), (Outcome::TookOver, true));
        assert_eq!(d3.lease.unwrap().ttl_seconds, 20);
    }
}

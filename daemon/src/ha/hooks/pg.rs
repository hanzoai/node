// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! PG hook. Fenced means two things at once: the server is read-only by default, and a commit made with the
//! default `synchronous_commit` waits for a synchronous standby that does not exist. Both are defaults a session may
//! override (`SET default_transaction_read_only = off`, `SET synchronous_commit = local`), so the fence ends the
//! sessions of roles that are not superusers and stops every client that keeps the defaults. What stops a client that
//! overrides them is the writer's `pg_hba.conf` (an application role that cannot connect to a fenced member), which
//! this hook does not manage.
//!
//! Fencing is the safe direction and runs whatever role the hook connects as. Promoting, following and creating a
//! slot are the operations that widen what the engine does, and each is refused unless its own session says its role
//! is no superuser.

use super::{is_cross_arch, local_arch, normalize_arch, Backend, BackupLabel, BoxFut, Call, HookError, ReplicationMode, Role};
use crate::ha::pg_tls::{conninfo_of, pairs};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// A synchronous standby that never exists: a commit waits for it forever.
const FENCED_SYNC: &str = "FIRST 1 (hanzo_fenced)";

// pg_subscription is shared across databases. A disabled subscription still
// owns its copy. Suppress the entire physical row, including the backup read.
macro_rules! physical_query {
    ($($sql:expr),+ $(,)?) => {
        concat!($($sql,)+ " WHERE NOT EXISTS (SELECT oid FROM pg_catalog.pg_subscription)")
    };
}

/// What the hook runs to read the timeline its volume's base backup began on, and whether its role is a superuser. It
/// calls the one function a superuser provisions (`provision.sql`) rather than `pg_read_file`, which reads any file of
/// the data directory and which its role holds no `EXECUTE` on.
const BACKUP_TIMELINE: &str = physical_query!("SELECT hanzo_ha.backup_label_timeline(), current_setting('is_superuser')");

/// What the hook runs to know whether the engine is a standby, and whether its role is a superuser.
const IN_RECOVERY: &str = "SELECT pg_is_in_recovery()::text, current_setting('is_superuser')";
const PHYSICAL_RECOVERY: &str = physical_query!("SELECT pg_is_in_recovery()::text, current_setting('is_superuser')");

/// What the hook runs to drop the writers already connected. The function (`provision.sql`) ends the sessions of
/// roles that are not superusers, the hook's own role's excepted, and no others; its role holds no right to end a session itself.
const DROP_WRITERS: &str = "SELECT hanzo_ha.drop_writers()";

/// The SQL a superuser runs to create the hook's role, with what it may do and nothing else, on the engine.
#[cfg(test)]
pub(crate) const PROVISION: &str = include_str!("provision.sql");

/// The hook's role is no superuser: `provision.sql` creates it with the rights the hook uses and no more, and a
/// session that reports otherwise holds every right regardless, so it is refused before it does anything.
fn unprivileged(is_superuser: Option<&str>) -> Result<(), HookError> {
    match is_superuser {
        Some("off") => Ok(()),
        other => Err(HookError::Engine(format!(
            "the hook's role must not be a superuser (is_superuser is {other:?}): create it with provision.sql"
        ))),
    }
}

/// One connection's worth of SQL. Each call runs on a fresh session so a
/// verification never reads a stale one.
pub trait Sql: Send + Sync {
    /// Runs one statement that changes the engine. The check and the statement are two round trips on one fresh
    /// session, not one atomic step: the session says whether its role is a superuser, and the statement is sent
    /// only when it says `off`. `is_superuser` is fixed when the session connects, so nothing between the two
    /// changes the answer, and it is asked of that connection for every statement, never taken from an earlier one.
    fn exec<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<(), HookError>>;
    /// Runs one statement whatever the session's role: the fence alone, which may only make the engine safer.
    fn exec_any<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<(), HookError>>;
    fn rows<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<Vec<Vec<String>>, HookError>>;
}

/// The address a Postgres writer serves on, as a standby is told to dial it:
/// an IP and a port, parsed whole. A name, a space, a scope or a key is no address.
pub fn writer_addr(addr: &str) -> Result<SocketAddr, String> {
    let sa: SocketAddr = addr.parse().map_err(|_| format!("{addr:?}: want ip:port"))?;
    let scoped = matches!(sa, SocketAddr::V6(v6) if v6.scope_id() != 0);
    if sa.port() == 0 || sa.ip().is_unspecified() || sa.ip().is_multicast() || scoped {
        return Err(format!("{addr:?}: not an address a writer serves on"));
    }
    Ok(sa)
}

/// The `primary_conninfo` of a standby that follows a new writer, with the
/// writer's address left to fill. The walreceiver must verify the writer, so the
/// template must: `sslmode=verify-full` and an `sslrootcert`, `port={port}`, and
/// the writer's IP as either `host={host}` (the certificate holds that IP) or
/// `hostaddr={host}` beside a fixed `host=<name>` (the certificate holds that
/// name). Nothing else in it is a placeholder. It carries no `password`: the hook's role reads `primary_conninfo`
/// (`pg_read_all_settings`), so a credential lives in the walreceiver's own passfile or in a client certificate. A
/// fixed `hostaddr` is refused: the address is the writer's, filled in at the call. `require_auth` (libpq 16 and
/// later) may be put in the template; the hook does not require it, since an older libpq rejects the keyword.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowTemplate(Vec<(String, String)>);

impl FollowTemplate {
    pub fn parse(conninfo: &str) -> Result<Self, String> {
        let pairs = pairs(conninfo).map_err(|e| format!("follow conninfo: {e}"))?;
        let get = |k: &str| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        if let Some((_, (k, _))) = pairs.iter().enumerate().find(|(i, (k, _))| pairs[..*i].iter().any(|(n, _)| n == k)) {
            return Err(format!("follow conninfo: {k} is set twice"));
        }
        if get("sslmode") != Some("verify-full") {
            return Err("follow conninfo: sslmode must be verify-full".into());
        }
        if get("sslrootcert").is_none_or(str::is_empty) {
            return Err("follow conninfo: sslrootcert is required".into());
        }
        if get("password").is_some() {
            return Err("follow conninfo: password is not allowed; primary_conninfo is readable by the hook's role".into());
        }
        let named = |v: Option<&str>| v.is_some_and(|v| !v.is_empty() && !v.contains(['{', '}']));
        match (get("host"), get("hostaddr")) {
            (Some("{host}"), None) => {}
            (host, Some("{host}")) if named(host) => {}
            _ => return Err("follow conninfo: want host={host}, or a fixed host= with hostaddr={host}".into()),
        }
        if get("port") != Some("{port}") {
            return Err("follow conninfo: want port={port}".into());
        }
        let stray = |(k, v): &&(String, String)| !matches!(k.as_str(), "host" | "hostaddr" | "port") && v.contains(['{', '}']);
        if let Some((k, _)) = pairs.iter().find(stray) {
            return Err(format!("follow conninfo: {k} holds a placeholder; only host, hostaddr and port may"));
        }
        Ok(FollowTemplate(pairs))
    }

    /// The conninfo for a standby to follow `addr`. Only an IP and a port go in:
    /// a name, a space or a key in `addr` is no address at all.
    fn render(&self, addr: &str) -> Result<String, String> {
        let sa = writer_addr(addr).map_err(|e| format!("follow {e}"))?;
        let (ip, port) = (sa.ip().to_string(), sa.port().to_string());
        let filled: Vec<_> =
            self.0.iter().map(|(k, v)| (k.clone(), v.replace("{host}", &ip).replace("{port}", &port))).collect();
        Ok(conninfo_of(&filled))
    }
}

/// Physical streaming requires positive evidence of a matching architecture.
pub fn ensure_same_arch_for_physical(writer_arch: Option<&str>, local_arch: &str) -> Result<(), HookError> {
    let w = writer_arch.map(normalize_arch).unwrap_or_default();
    let l = normalize_arch(local_arch);
    if !matches!(w.as_str(), "arm64" | "amd64") || !matches!(l.as_str(), "arm64" | "amd64") {
        return Err(HookError::Unsupported("physical replication requires known writer and local architectures".into()));
    }
    if w != l {
        return Err(HookError::Unsupported(format!(
            "cross-architecture physical replication refused (writer arch {w:?} != local arch {l:?}): physical primary_conninfo/standby.signal/pg_rewind corrupts PostgreSQL across architectures; use logical replication"
        )));
    }
    Ok(())
}

/// Reads the active timeline in O(1) with zero directory scans:
/// - On a primary / non-recovery node, `pg_walfile_name(pg_current_wal_flush_lsn())` gives the
///   exact current timeline with zero disk I/O.
/// - On a physical standby (`pg_is_in_recovery()`), `pg_control_checkpoint()` reads `pg_control`
///   (~0.1ms, zero `stat()` calls) rather than `pg_ls_waldir()`, which scans every file in `pg_wal`
///   and stacks leaked backends when disk I/O is busy. `PUBLIC` holds `EXECUTE` on `pg_control_checkpoint()`.
macro_rules! timeline_sql {
    () => {
        "CASE WHEN pg_is_in_recovery() \
         THEN (SELECT lpad(to_hex(timeline_id), 8, '0') FROM pg_control_checkpoint()) \
         ELSE substr(pg_walfile_name(pg_current_wal_flush_lsn()), 1, 8) END"
    };
}

/// A fresh hook session must see the fence both in effect and in the loaded
/// file defaults. A session override alone is no proof of a configured fence.
const LOGICAL_SETTINGS: &str = "SELECT current_setting('is_superuser'), \
    current_setting('default_transaction_read_only'), current_setting('transaction_read_only'), \
    current_setting('synchronous_standby_names'), \
    max(reset_val) FILTER (WHERE name = 'default_transaction_read_only'), \
    max(reset_val) FILTER (WHERE name = 'synchronous_standby_names') \
    FROM pg_catalog.pg_settings WHERE name IN ('default_transaction_read_only', 'synchronous_standby_names') \
    AND source = 'configuration file' AND NOT pending_restart";

#[derive(Default)]
struct LogicalSettings {
    superuser: String,
    read_only: bool,
    sync: bool,
    live_read_only: bool,
    live_sync: bool,
}

/// One row per enabled subscription. Only the main apply worker reports the
/// receive and reply offsets. Neither offset proves a physical replay position.
const LOGICAL_POSITION: &str = "SELECT CASE WHEN current_setting('transaction_read_only') = 'on' \
    THEN current_setting('default_transaction_read_only') ELSE 'off' END, \
    COUNT(s.pid)::text, \
    COALESCE((MAX(s.received_lsn) - '0/0'::pg_lsn)::text, '0'), \
    CASE WHEN COUNT(*) > 0 AND COUNT(s.pid) = COUNT(*) \
         AND COUNT(s.received_lsn) = COUNT(*) AND COUNT(s.latest_end_lsn) = COUNT(*) \
         AND bool_and(s.received_lsn >= s.latest_end_lsn) \
         THEN SUM(pg_wal_lsn_diff(s.received_lsn, s.latest_end_lsn))::text END, \
    CASE WHEN NOT pg_is_in_recovery() THEN substr(pg_walfile_name(pg_current_wal_flush_lsn()), 1, 8) END, \
    current_setting('is_superuser') \
    FROM pg_catalog.pg_subscription sub LEFT JOIN pg_catalog.pg_stat_subscription s \
    ON s.subid = sub.oid AND s.worker_type = 'apply' WHERE sub.subenabled";

pub struct PgBackend<S: Sql> {
    pub sql: S,
    /// synchronous_standby_names once writable; the engine's own durability floor.
    pub sync_names: String,
    /// `primary_conninfo` for a standby following a new writer.
    pub follow_conninfo: Option<FollowTemplate>,
    /// Physical replication slots ensured on promotion (`HANZO_HA_PG_REPLICATION_SLOTS`).
    pub replication_slots: Vec<String>,
    /// Normalized CPU architecture of this node (`"arm64"` / `"amd64"`).
    pub arch: String,
    /// Active replication mode (`Physical` for same-arch streaming; `Logical` for cross-arch).
    pub replication_mode: Arc<RwLock<ReplicationMode>>,
    /// Latest aggregate logical replication lag in bytes (observed from `pg_stat_subscription`).
    logical_lag: RwLock<Option<u64>>,
    pub settle: Duration,
}

pub fn parse_replication_slots(raw: Option<String>) -> Result<Vec<String>, String> {
    let Some(raw) = raw else { return Ok(Vec::new()) };
    let mut out = Vec::new();
    for item in raw.split(',') {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        if !s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
            return Err(format!(
                "HANZO_HA_PG_REPLICATION_SLOTS contains invalid slot name {s:?} (allowed: [a-z0-9_])"
            ));
        }
        if !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    Ok(out)
}

/// Computes strict >50% majority `synchronous_standby_names` for `slots`:
/// primary + `(majority_quorum(N) - 1)` standbys (`3 -> ANY 1 (...)`, `5 -> ANY 2 (...)`).
/// Falls back to `ANY 1 (*)` when fewer than 2 slots are declared.
pub fn majority_sync_names(slots: &[String]) -> String {
    if slots.len() < 2 {
        return "ANY 1 (*)".to_string();
    }
    let standbys_needed = crate::ha::promoter::majority_quorum(slots.len()).saturating_sub(1).max(1);
    format!("ANY {standbys_needed} ({})", slots.join(", "))
}

impl<S: Sql> PgBackend<S> {
    pub fn new(sql: S, sync_names: impl Into<String>, follow_conninfo: Option<FollowTemplate>) -> Self {
        PgBackend {
            sql,
            sync_names: sync_names.into(),
            follow_conninfo,
            replication_slots: Vec::new(),
            arch: local_arch(),
            replication_mode: Arc::new(RwLock::new(ReplicationMode::Physical)),
            logical_lag: RwLock::new(None),
            settle: Duration::from_secs(10),
        }
    }

    pub fn with_replication_slots(mut self, slots: Vec<String>) -> Self {
        self.replication_slots = slots;
        self
    }

    pub fn with_arch(mut self, arch: impl AsRef<str>) -> Self {
        let norm = normalize_arch(arch.as_ref());
        if !norm.is_empty() {
            self.arch = norm;
        }
        self
    }

    pub fn with_replication_mode(self, mode: ReplicationMode) -> Self {
        *self.replication_mode.write().unwrap() = mode;
        self
    }

    pub fn current_replication_mode(&self) -> ReplicationMode {
        *self.replication_mode.read().unwrap()
    }

    pub fn set_replication_mode(&self, mode: ReplicationMode) {
        *self.replication_mode.write().unwrap() = mode;
        *self.logical_lag.write().unwrap() = None;
    }

    async fn logical_settings(&self) -> Result<LogicalSettings, HookError> {
        let rows = self.sql.rows(LOGICAL_SETTINGS).await?;
        let row = rows.first().filter(|r| r.len() == 6).ok_or_else(|| HookError::Engine("no logical fence settings".into()))?;
        Ok(LogicalSettings {
            superuser: row[0].clone(),
            live_read_only: row[1] == "on" && row[2] == "on",
            live_sync: row[3] == FENCED_SYNC,
            read_only: row[4] == "on",
            sync: row[5] == FENCED_SYNC,
        })
    }

    /// Queries `pg_stat_subscription` lag/state + read-only GUC for `ReplicationMode::Logical`
    /// without requiring `pg_is_in_recovery() == true`.
    async fn logical_role_position(&self) -> Result<(Role, u64, Option<u64>), HookError> {
        *self.logical_lag.write().unwrap() = None;
        let r = self.sql.rows(LOGICAL_POSITION).await?;
        let row = r
            .first()
            .filter(|r| r.len() == 6)
            .ok_or_else(|| HookError::Engine("no logical subscription row".into()))?;
        unprivileged(row.get(5).map(String::as_str))?;
        if row[0] != "on" {
            return Err(HookError::Engine("logical follower is not read-only".into()));
        }
        let active_subs = row[1]
            .parse::<u64>()
            .map_err(|_| HookError::Engine(format!("bad logical subscription count {:?}", row[1])))?;
        let pos = row[2]
            .split('.')
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| HookError::Engine(format!("bad logical lsn {:?}", row[2])))?;
        let lag = if active_subs == 0 || row[3].is_empty() {
            None
        } else {
            Some(row[3].parse::<u64>().map_err(|_| HookError::Engine(format!("bad logical lag {:?}", row[3])))?)
        };
        let timeline = u64::from_str_radix(&row[4], 16).ok().filter(|t| *t > 0);
        *self.logical_lag.write().unwrap() = lag;
        Ok((Role::Replica, pos, timeline))
    }

    /// Physical streaming follow (`primary_conninfo`). Enforces the hard cross-arch guard
    /// first so physical replication can NEVER be configured across CPU architectures.
    pub async fn follow_physical(&self, addr: &str, writer_arch: Option<&str>) -> Result<(), HookError> {
        self.current_replication_mode().require_physical()?;
        ensure_same_arch_for_physical(writer_arch, &self.arch)?;
        let tpl = self
            .follow_conninfo
            .as_ref()
            .ok_or_else(|| HookError::Unsupported("no follow conninfo configured".into()))?;
        let ci = tpl.render(addr).map_err(HookError::Unsupported)?;
        if !self.in_recovery().await? {
            return Err(HookError::Unsupported(
                "a demoted primary stays fenced until its volume is re-seeded from the new writer".into(),
            ));
        }
        self.sql.exec(&format!("ALTER SYSTEM SET primary_conninfo = {}", quote_lit(&ci))).await?;
        self.sql.exec("SELECT pg_reload_conf()").await?;
        self.settled("primary_conninfo", move |v| v == ci).await
    }

    async fn setting(&self, name: &str) -> Result<String, HookError> {
        let r = self.sql.rows(&format!("SELECT current_setting('{name}')")).await?;
        r.first().and_then(|r| r.first()).cloned().ok_or_else(|| HookError::Engine(format!("no setting {name}")))
    }

    /// A reload is asynchronous; wait until a fresh session sees the value.
    async fn settled(&self, name: &str, want: impl Fn(&str) -> bool) -> Result<(), HookError> {
        let deadline = tokio::time::Instant::now() + self.settle;
        loop {
            let v = self.setting(name).await?;
            if want(&v) {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(HookError::Engine(format!("{name} did not settle (now {v:?})")));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Whether the engine is a standby, and what the session says of its role.
    async fn state(&self) -> Result<(bool, Option<String>), HookError> {
        let r = self.sql.rows(IN_RECOVERY).await?;
        let row = r.first().filter(|r| r.len() == 2).ok_or_else(|| HookError::Engine("no recovery row".into()))?;
        Ok((row[0] == "true", row.get(1).cloned()))
    }

    async fn physical_row(&self, sql: &str, columns: usize) -> Result<Vec<String>, HookError> {
        self.current_replication_mode().require_physical()?;
        let mut rows = self.sql.rows(sql).await?;
        if rows.is_empty() {
            // Hook::position sampled the mode before the query. Refuse this
            // observation so a logical offset can never be reported as WAL.
            self.set_replication_mode(ReplicationMode::Logical);
        }
        self.current_replication_mode().require_physical()?;
        let row = rows.pop().filter(|row| rows.is_empty() && row.len() == columns)
            .ok_or_else(|| HookError::Engine("invalid physical SQL result".into()))?;
        unprivileged(row.last().map(String::as_str))?;
        Ok(row)
    }

    // Keep state() independent of the catalog so fencing remains possible.
    async fn in_recovery(&self) -> Result<bool, HookError> {
        let row = self.physical_row(PHYSICAL_RECOVERY, 2).await?;
        row[0].parse().map_err(|_| HookError::Engine("invalid recovery status".into()))
    }
}

/// The SQLSTATEs of a role that cannot call a function: it does not exist for it (`42883`), or it may not execute it
/// (`42501`). `PgSessions` ends every database error's message with its SQLSTATE.
fn lacks_the_right(e: &HookError) -> bool {
    matches!(e, HookError::Engine(m) if m.ends_with("(SQLSTATE 42883)") || m.ends_with("(SQLSTATE 42501)"))
}

pub(crate) fn quote_lit(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// What the hook runs to read role, WAL position, WAL timeline, and whether its role is a superuser.
const PHYSICAL_POSITION: &str = physical_query!(
    "SELECT pg_is_in_recovery()::text, ",
    "(CASE WHEN pg_is_in_recovery() THEN pg_last_wal_replay_lsn() ELSE pg_current_wal_flush_lsn() END - '0/0'::pg_lsn)::numeric::text, ",
    timeline_sql!(),
    ", current_setting('is_superuser')",
);

/// What the hook runs to read role, WAL position, WAL timeline, backup label, and whether its role is a superuser
/// in a single round trip (reducing PQ TLS handshakes and PG session count when `reseed_above` is set).
const POSITION_WITH_BACKUP: &str = physical_query!(
    "SELECT pg_is_in_recovery()::text, ",
    "(CASE WHEN pg_is_in_recovery() THEN pg_last_wal_replay_lsn() ELSE pg_current_wal_flush_lsn() END - '0/0'::pg_lsn)::numeric::text, ",
    timeline_sql!(),
    ", hanzo_ha.backup_label_timeline(), ",
    "current_setting('is_superuser')",
);

/// Parse `hanzo_ha.backup_label_timeline()` return values:
/// - `""` -> `None`
/// - `"<decimal>"` -> `BaseBackup { timeline }`
/// - `"rewind:<0xhex|decimal>[:<epoch>]"` -> `Rewind { branch_timeline, started_at_unix }`
pub(crate) fn parse_backup_label(raw: &str) -> Result<Option<BackupLabel>, HookError> {
    if raw.is_empty() {
        return Ok(None);
    }
    if let Some(rest) = raw.strip_prefix("rewind:") {
        let mut parts = rest.split(':');
        let tli_raw = parts.next().unwrap_or("");
        let branch_timeline = if let Some(hex) = tli_raw.strip_prefix("0x").or_else(|| tli_raw.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16)
        } else if tli_raw.len() == 8 && tli_raw.bytes().any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F')) {
            u64::from_str_radix(tli_raw, 16)
        } else {
            tli_raw.parse::<u64>()
        }
        .ok()
        .filter(|t| *t > 0)
        .ok_or_else(|| HookError::Engine(format!("bad rewind timeline {raw:?}")))?;
        let started_at_unix = match parts.next() {
            Some(ep) if !ep.is_empty() => Some(
                ep.parse::<u64>()
                    .map_err(|_| HookError::Engine(format!("bad rewind timestamp {raw:?}")))?,
            ),
            _ => None,
        };
        if parts.next().is_some() {
            return Err(HookError::Engine(format!("bad backup label {raw:?}")));
        }
        return Ok(Some(BackupLabel::Rewind { branch_timeline, started_at_unix }));
    }
    raw.parse::<u64>()
        .ok()
        .filter(|t| *t > 0)
        .map(|timeline| Some(BackupLabel::BaseBackup { timeline }))
        .ok_or_else(|| HookError::Engine(format!("bad backup timeline {raw:?}")))
}

impl<S: Sql> Backend for PgBackend<S> {
    fn local_arch(&self) -> String {
        self.arch.clone()
    }

    fn replication_mode(&self) -> ReplicationMode {
        self.current_replication_mode()
    }

    fn logical_lag_bytes(&self) -> Option<u64> {
        if self.current_replication_mode() == ReplicationMode::Logical {
            *self.logical_lag.read().unwrap()
        } else {
            None
        }
    }

    fn role_position(&self) -> BoxFut<'_, Result<(Role, u64, Option<u64>), HookError>> {
        Box::pin(async move {
            if self.current_replication_mode() == ReplicationMode::Logical {
                return self.logical_role_position().await;
            }
            // Primary / non-recovery reads the active WAL segment timeline via pg_walfile_name();
            // standbys read pg_control_checkpoint() in O(1) rather than scanning pg_wal via
            // pg_ls_waldir() (which stats every WAL segment and leaks backends under load).
            let row = self.physical_row(PHYSICAL_POSITION, 4).await?;
            let role = if row[0] == "true" { Role::Replica } else { Role::Primary };
            let pos = row[1]
                .split('.')
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(|| HookError::Engine(format!("bad lsn {:?}", row[1])))?;
            let timeline = u64::from_str_radix(&row[2], 16)
                .ok()
                .filter(|t| *t > 0)
                .ok_or_else(|| HookError::Engine(format!("bad timeline {:?}", row[2])))?;
            Ok((role, pos, Some(timeline)))
        })
    }

    /// A primary cannot follow another: it stays fenced until its volume is re-seeded.
    fn reseed_on_demotion(&self) -> bool {
        true
    }

    /// A volume restored from a base backup or pg_rewind keeps the label beside the data
    /// (`backup_label.old`). A volume that was never restored has none; a role that cannot call
    /// the function that reads it (`provision.sql`) gets an error.
    fn restored_from(&self) -> BoxFut<'_, Result<Option<BackupLabel>, HookError>> {
        Box::pin(async move {
            let row = self.physical_row(BACKUP_TIMELINE, 2).await?;
            parse_backup_label(&row[0])
        })
    }

    fn role_position_and_backup(
        &self,
    ) -> BoxFut<'_, Result<(Role, u64, Option<u64>, Result<Option<BackupLabel>, HookError>), HookError>> {
        Box::pin(async move {
            if self.current_replication_mode() == ReplicationMode::Logical {
                let (role, pos, _) = self.logical_role_position().await?;
                return Ok((role, pos, None, Ok(None)));
            }
            match self.physical_row(POSITION_WITH_BACKUP, 5).await {
                Ok(row) => {
                    let role = if row[0] == "true" { Role::Replica } else { Role::Primary };
                    let pos = row[1]
                        .split('.')
                        .next()
                        .and_then(|v| v.parse::<u64>().ok())
                        .ok_or_else(|| HookError::Engine(format!("bad lsn {:?}", row[1])))?;
                    let timeline = u64::from_str_radix(&row[2], 16)
                        .ok()
                        .filter(|t| *t > 0)
                        .ok_or_else(|| HookError::Engine(format!("bad timeline {:?}", row[2])))?;
                    let backup = parse_backup_label(&row[3]);
                    Ok((role, pos, Some(timeline), backup))
                }
                Err(e) if lacks_the_right(&e) => {
                    let (role, pos, timeline) = self.role_position().await?;
                    Ok((role, pos, timeline, Err(e)))
                }
                Err(e) => Err(e),
            }
        })
    }

    /// Fences whatever role the hook connects as: a role that is a superuser can fence like any other, and a hook
    /// that did not fence on a lapsed lease would leave the old writer writing beside the new one.
    fn fence_writes(&self) -> BoxFut<'_, Result<(), HookError>> {
        Box::pin(async move {
            let (standby, superuser) = self.state().await?;
            if unprivileged(superuser.as_deref()).is_err() {
                crate::proc::rate_limited_eprintln(
                    "ha.hook.pg.superuser",
                    &format!(
                        "hanzod ha hook: the engine's role reports is_superuser={superuser:?}: fencing anyway; promote, follow and \
                         slot creation refuse until the conninfo names the role provision.sql creates"
                    ),
                );
            }
            if standby {
                return Ok(()); // a standby refuses writes by being one
            }
            // A failed inspection must never prevent fencing. A logical follower
            // that already has both settings still has to evict existing writers.
            let settings = if self.current_replication_mode() == ReplicationMode::Logical {
                self.logical_settings().await.unwrap_or_default()
            } else {
                LogicalSettings::default()
            };
            if !settings.read_only {
                self.sql.exec_any("ALTER SYSTEM SET default_transaction_read_only = 'on'").await?;
            }
            if !settings.sync {
                self.sql.exec_any(&format!("ALTER SYSTEM SET synchronous_standby_names = {}", quote_lit(FENCED_SYNC))).await?;
            }
            if !settings.read_only || !settings.sync || !settings.live_read_only || !settings.live_sync {
                self.sql.exec_any("SELECT pg_reload_conf()").await?;
                self.settled("default_transaction_read_only", |v| v == "on").await?;
                self.settled("synchronous_standby_names", |v| v.contains("hanzo_fenced")).await?;
            }
            // Drop the writers already connected: the sessions of roles that are not superusers. A role that holds
            // no right to the function (`provision.sql` not run, or an older one) fences without it, and says so;
            // any other error is the fence failing.
            if let Err(e) = self.sql.exec_any(DROP_WRITERS).await {
                if !lacks_the_right(&e) {
                    return Err(e);
                }
                crate::proc::rate_limited_eprintln(
                    "ha.hook.pg.drop_writers",
                    &format!("hanzod ha hook: the fence stands but the writers already connected are not dropped: {}", e.message()),
                );
            }
            Ok(())
        })
    }

    fn make_writable<'a>(&'a self, _call: &'a Call) -> BoxFut<'a, Result<(), HookError>> {
        Box::pin(async move {
            self.current_replication_mode().require_physical()?;
            if self.in_recovery().await? {
                self.sql.exec("SELECT pg_promote(true, 60)").await?;
            }
            if self.in_recovery().await? {
                return Err(HookError::Engine("still in recovery after pg_promote".into()));
            }
            self.sql.exec("ALTER SYSTEM RESET default_transaction_read_only").await?;
            self.sql
                .exec(&format!("ALTER SYSTEM SET synchronous_standby_names = {}", quote_lit(&self.sync_names)))
                .await?;
            self.sql.exec("SELECT pg_reload_conf()").await?;
            self.settled("default_transaction_read_only", |v| v == "off").await?;
            let want = self.sync_names.clone();
            self.settled("synchronous_standby_names", move |v| v == want).await?;
            self.settled("transaction_read_only", |v| v == "off").await?;
            for slot in &self.replication_slots {
                self.sql.exec(&format!("SELECT hanzo_ha.ensure_slot({})", quote_lit(slot))).await?;
            }
            Ok(())
        })
    }

    fn follow<'a>(&'a self, addr: &'a str) -> BoxFut<'a, Result<(), HookError>> {
        self.follow_with_arch(addr, None)
    }

    fn follow_with_arch<'a>(
        &'a self,
        addr: &'a str,
        writer_arch: Option<&'a str>,
    ) -> BoxFut<'a, Result<(), HookError>> {
        Box::pin(async move {
            let cross_arch = is_cross_arch(writer_arch, &self.arch);
            if cross_arch || self.current_replication_mode() == ReplicationMode::Logical {
                // Validate writer address fail-closed even in logical mode.
                writer_addr(addr).map_err(|e| HookError::Unsupported(format!("follow {e}")))?;
                // HARD CROSS-ARCH GUARD: NEVER write primary_conninfo / standby.signal or run pg_rewind.
                // Switch to ReplicationMode::Logical, enforce default_transaction_read_only=on for app
                // roles while logical apply workers run, and inspect pg_stat_subscription lag/state.
                self.set_replication_mode(ReplicationMode::Logical);
                let settings = self.logical_settings().await?;
                unprivileged(Some(&settings.superuser))?;
                if !settings.read_only {
                    self.sql.exec("ALTER SYSTEM SET default_transaction_read_only = 'on'").await?;
                }
                if !settings.read_only || !settings.live_read_only {
                    self.sql.exec("SELECT pg_reload_conf()").await?;
                    self.settled("default_transaction_read_only", |v| v == "on").await?;
                }
                let _ = self.logical_role_position().await?;
                return Ok(());
            }
            self.follow_physical(addr, writer_arch).await
        })
    }
}

/// Real sessions over `pg_tls`, conninfo read from a file at each call.
pub struct PgSessions {
    pub conninfo_file: PathBuf,
    pub timeout: Duration,
}

impl PgSessions {
    async fn client(&self, statement_timeout: Duration) -> Result<tokio_postgres::Client, HookError> {
        // The driver bounds TCP connect only. An accepted socket can stall
        // during TLS or PostgreSQL startup while the watchdog holds the gate.
        tokio::time::timeout(self.timeout, self.open_session(statement_timeout))
            .await
            .map_err(|_| HookError::Engine("pg connection timed out".into()))?
    }

    async fn open_session(&self, statement_timeout: Duration) -> Result<tokio_postgres::Client, HookError> {
        let ci = tokio::fs::read_to_string(&self.conninfo_file)
            .await
            .map_err(|e| HookError::Engine(format!("conninfo: {e}")))?;
        let (client, conn) =
            crate::ha::pg_tls::connect_with_statement_timeout(&ci, self.timeout, Some(statement_timeout))
                .await
                .map_err(|e| HookError::Engine(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(client)
    }

    /// One statement on a fresh session; with `checked`, the session first says whether its role is a superuser and
    /// the statement does not run unless it says `off`. The check and the statement share the connection.
    async fn run(&self, sql: &str, checked: bool, limit: Duration) -> Result<Vec<Vec<String>>, HookError> {
        let c = self.client(limit).await?;
        if checked {
            let said = query(&c, "SELECT current_setting('is_superuser')", self.timeout).await?;
            unprivileged(said.first().and_then(|r| r.first()).map(String::as_str))?;
        }
        query(&c, sql, limit).await
    }
}

async fn query(c: &tokio_postgres::Client, sql: &str, limit: Duration) -> Result<Vec<Vec<String>>, HookError> {
    let msgs = tokio::time::timeout(limit, c.simple_query(sql))
        .await
        .map_err(|_| HookError::Engine("pg timed out".into()))?
        .map_err(|e| match e.as_db_error() {
            // The server's message says what failed, on one line; the SQLSTATE is the end of it and the only part read.
            Some(db) => {
                let said: String = db.message().chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
                HookError::Engine(format!("pg: db error: {said} (SQLSTATE {})", db.code().code()))
            }
            None => HookError::Engine(format!("pg: {e}")),
        })?;
    Ok(msgs
        .into_iter()
        .filter_map(|m| match m {
            tokio_postgres::SimpleQueryMessage::Row(r) => Some((0..r.len()).map(|i| r.get(i).unwrap_or("").to_string()).collect()),
            _ => None,
        })
        .collect())
}

impl Sql for PgSessions {
    fn exec<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<(), HookError>> {
        Box::pin(async move { self.run(sql, true, self.timeout * 12).await.map(|_| ()) })
    }

    fn exec_any<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<(), HookError>> {
        Box::pin(async move { self.run(sql, false, self.timeout * 12).await.map(|_| ()) })
    }

    fn rows<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<Vec<Vec<String>>, HookError>> {
        Box::pin(async move { self.run(sql, false, self.timeout).await })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A fake server whose settings change only on `pg_reload_conf()`, like the real one.
    #[derive(Default)]
    pub struct FakePg {
        pub recovery: bool,
        pub lsn: u64,
        /// The newest timeline in `pg_wal`; a promotion starts the next one.
        pub timeline: u64,
        /// The timeline the volume's base backup began on, if the volume was restored from one.
        pub backup: Option<u64>,
        /// Raw `backup_label_timeline()` result override for `pg_rewind` and error-path testing.
        pub backup_raw: Option<String>,
        /// The role may not read the data directory's files.
        pub no_files: bool,
        /// The role the hook connects as is a superuser (it should not be).
        pub superuser: bool,
        /// The role becomes a superuser once this many statements have run (a conninfo re-rendered under the hook).
        pub su_after: Option<usize>,
        /// The statements that ran without the session saying its role is no superuser.
        pub unchecked: Vec<String>,
        /// What `hanzo_ha.drop_writers()` answers when it fails.
        pub drop_error: Option<String>,
        /// The server does not answer.
        pub down: bool,
        /// Active logical replication subscriptions (pg_stat_subscription apply workers).
        pub logical_active_subs: u64,
        pub subscription_disabled: bool,
        pub catalog_denied: bool,
        pub physical_queries: usize,
        /// Latest received/end LSN reported by pg_stat_subscription in logical standby mode.
        pub logical_received_lsn: u64,
        /// Aggregate logical replication lag in bytes reported by pg_stat_subscription.
        pub logical_lag_bytes: u64,
        pub logical_offsets_missing: bool,
        pub configured: std::collections::HashMap<String, String>,
        pub pending: Vec<(String, Option<String>)>,
        pub live: std::collections::HashMap<String, String>,
        pub log: Vec<String>,
    }

    #[derive(Clone)]
    pub struct Fake(pub Arc<Mutex<FakePg>>);

    pub fn fake(recovery: bool, lsn: u64) -> Fake {
        let mut p = FakePg { recovery, lsn, timeline: 1, ..Default::default() };
        p.live.insert("default_transaction_read_only".into(), if recovery { "on".into() } else { "off".into() });
        p.live.insert("synchronous_standby_names".into(), "ANY 1 (*)".into());
        p.live.insert("primary_conninfo".into(), "".into());
        p.configured = p.live.clone();
        Fake(Arc::new(Mutex::new(p)))
    }

    /// What a deployment sets in `HANZO_HA_PG_FOLLOW_CONNINFO`.
    pub fn follow() -> FollowTemplate {
        FollowTemplate::parse(
            "host=sql.hanzo.svc hostaddr={host} port={port} user=repl sslmode=verify-full sslrootcert=/run/hanzo/pg-ca.crt",
        )
        .unwrap()
    }

    fn lit(sql: &str) -> String {
        let a = sql.find('\'').unwrap() + 1;
        let b = sql.rfind('\'').unwrap();
        sql[a..b].replace("''", "'")
    }

    fn is_super(p: &FakePg) -> bool {
        p.superuser || p.su_after.is_some_and(|n| p.log.len() >= n)
    }

    impl Fake {
        /// What the real session does: a checked statement says `is_superuser` first and runs only on `off`.
        fn run(&self, sql: &str, checked: bool) -> Result<(), HookError> {
            let mut p = self.0.lock().unwrap();
            if p.down {
                return Err(HookError::Engine("fake: down".into()));
            }
            if checked {
                unprivileged(Some(if is_super(&p) { "on" } else { "off" }))?;
            } else {
                p.unchecked.push(sql.to_string());
            }
            p.log.push(sql.to_string());
            if sql == DROP_WRITERS {
                if let Some(e) = p.drop_error.clone() {
                    return Err(HookError::Engine(e));
                }
            }
            if let Some(rest) = sql.strip_prefix("ALTER SYSTEM SET ") {
                let name = rest.split_whitespace().next().unwrap().to_string();
                p.pending.push((name, Some(lit(sql))));
            } else if let Some(rest) = sql.strip_prefix("ALTER SYSTEM RESET ") {
                p.pending.push((rest.trim().to_string(), None));
            } else if sql.starts_with("SELECT pg_reload_conf") {
                let pend: Vec<_> = p.pending.drain(..).collect();
                let reset = if p.recovery { "on" } else { "off" };
                for (k, v) in pend {
                    p.configured.insert(k, v.unwrap_or_else(|| reset.to_string()));
                }
                p.live = p.configured.clone();
            } else if sql.starts_with("SELECT pg_promote") {
                p.recovery = false;
                p.timeline += 1;
            }
            Ok(())
        }
    }

    impl Sql for Fake {
        fn exec<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<(), HookError>> {
            Box::pin(async move { self.run(sql, true) })
        }

        fn exec_any<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<(), HookError>> {
            Box::pin(async move { self.run(sql, false) })
        }

        fn rows<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<Vec<Vec<String>>, HookError>> {
            Box::pin(async move {
                let mut p = self.0.lock().unwrap();
                if p.down {
                    return Err(HookError::Engine("fake: down".into()));
                }
                if sql.contains("NOT EXISTS (SELECT oid FROM pg_catalog.pg_subscription)") {
                    p.physical_queries += 1;
                    if p.catalog_denied {
                        return Err(HookError::Engine("catalog read denied (SQLSTATE 42501)".into()));
                    }
                    if p.subscription_disabled || p.logical_active_subs != 0 {
                        return Ok(Vec::new());
                    }
                }
                if sql == LOGICAL_SETTINGS {
                    let ro = &p.live["default_transaction_read_only"];
                    return Ok(vec![vec![
                        if is_super(&p) { "on" } else { "off" }.into(),
                        ro.clone(),
                        ro.clone(),
                        p.live["synchronous_standby_names"].clone(),
                        p.configured["default_transaction_read_only"].clone(),
                        p.configured["synchronous_standby_names"].clone(),
                    ]]);
                }
                if sql == LOGICAL_POSITION {
                    let su = if is_super(&p) { "on" } else { "off" }.to_string();
                    let ro = p.live.get("default_transaction_read_only").cloned().unwrap_or_else(|| "off".into());
                    let lag = if p.logical_active_subs == 0 || p.logical_offsets_missing {
                        String::new()
                    } else {
                        p.logical_lag_bytes.to_string()
                    };
                    return Ok(vec![vec![
                        ro,
                        p.logical_active_subs.to_string(),
                        if p.logical_active_subs == 0 { 0 } else { p.logical_received_lsn }.to_string(),
                        lag,
                        if p.recovery { String::new() } else { format!("{:08X}", p.timeline) },
                        su,
                    ]]);
                }
                if sql.starts_with("SELECT current_setting('") {
                    let name = sql.split('\'').nth(1).unwrap();
                    let v = if name == "transaction_read_only" {
                        p.live.get("default_transaction_read_only").cloned().unwrap_or_default()
                    } else {
                        p.live.get(name).cloned().unwrap_or_default()
                    };
                    return Ok(vec![vec![v]]);
                }
                let su = if is_super(&p) { "on" } else { "off" }.to_string();
                if sql == BACKUP_TIMELINE {
                    if p.no_files {
                        return Err(HookError::Engine("fake: permission denied for function backup_label_timeline (SQLSTATE 42501)".into()));
                    }
                    let b = p.backup_raw.clone().unwrap_or_else(|| p.backup.map(|t| t.to_string()).unwrap_or_default());
                    return Ok(vec![vec![b, su]]);
                }
                if sql == POSITION_WITH_BACKUP {
                    if p.no_files {
                        return Err(HookError::Engine("fake: permission denied for function backup_label_timeline (SQLSTATE 42501)".into()));
                    }
                    let b = p.backup_raw.clone().unwrap_or_else(|| p.backup.map(|t| t.to_string()).unwrap_or_default());
                    return Ok(vec![vec![p.recovery.to_string(), p.lsn.to_string(), format!("{:08X}", p.timeline), b, su]]);
                }
                if sql == IN_RECOVERY || sql == PHYSICAL_RECOVERY {
                    return Ok(vec![vec![p.recovery.to_string(), su]]);
                }
                if sql == PHYSICAL_POSITION {
                    return Ok(vec![vec![p.recovery.to_string(), p.lsn.to_string(), format!("{:08X}", p.timeline), su]]);
                }
                Err(HookError::Engine(format!("fake: unhandled {sql}")))
            })
        }
    }

    /// The statements of provision.sql, comments removed.
    fn provisioned() -> String {
        PROVISION.lines().filter(|l| !l.trim_start().starts_with("--")).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn the_hook_reads_the_data_directory_through_one_function_and_holds_no_grant_on_pg_read_file() {
        assert!(BACKUP_TIMELINE.starts_with("SELECT hanzo_ha.backup_label_timeline(), current_setting('is_superuser') WHERE "));
        assert!(!BACKUP_TIMELINE.contains("pg_read_file"));
        let code = provisioned();
        assert!(code.contains("CREATE OR REPLACE FUNCTION hanzo_ha.backup_label_timeline() RETURNS text"));
        // The one read is of the one file, and only the timeline leaves the function.
        assert_eq!(code.matches("pg_read_file('backup_label.old'").count(), 1);
        assert!(code.contains("pg_catalog.pg_read_file('backup_label.old', 0, 4096, true)"));
        assert!(code.contains("'START TIMELINE: ([0-9]+)'"));
        // Nothing grants the hook's role the function; what it holds of it is revoked, an earlier grant included.
        assert!(!code.lines().any(|l| l.trim_start().starts_with("GRANT") && l.contains("pg_read_file")));
        for overload in ["pg_read_file(text)", "pg_read_file(text, bigint, bigint)", "pg_read_file(text, bigint, bigint, boolean)"] {
            assert!(code.contains(&format!("pg_catalog.{overload}")), "{overload} is not revoked from the hook's role");
        }
    }

    #[test]
    fn the_hook_role_holds_what_the_hook_runs_and_no_more() {
        let code = provisioned();
        // Every function that acts as its superuser owner is the owner's alone to define: a fixed search_path, no
        // access for PUBLIC, and an owner that is the superuser running the file.
        for (create, bare) in [
            ("hanzo_ha.backup_label_timeline() RETURNS text", "hanzo_ha.backup_label_timeline()"),
            ("hanzo_ha.drop_writers() RETURNS integer", "hanzo_ha.drop_writers()"),
            ("hanzo_ha.ensure_slot(slot text) RETURNS void", "hanzo_ha.ensure_slot(text)"),
        ] {
            let at = code.find(&format!("CREATE OR REPLACE FUNCTION {create}")).unwrap_or_else(|| panic!("{create} is not created"));
            let head = &code[at..at + code[at..].find("AS $$").unwrap()];
            assert!(head.contains("SECURITY DEFINER"), "{bare} acts as its owner");
            assert!(head.contains("SET search_path = pg_catalog"), "{bare}: a definer's search_path is fixed");
            assert!(code.contains(&format!("ALTER FUNCTION {bare} OWNER TO CURRENT_USER")), "{bare}: owner");
            assert!(code.contains(&format!("REVOKE ALL ON FUNCTION {bare} FROM PUBLIC")), "{bare}: PUBLIC executes a function until revoked");
        }
        assert!(code.contains("REVOKE ALL ON SCHEMA hanzo_ha FROM PUBLIC"));
        // The role is made, or found, with no superuser, replication or role-creating right, and is a member of nothing
        // but the one role it is granted.
        let attributes = "LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS INHERIT";
        assert!(code.contains(&format!("CREATE ROLE :\"hook_role\" {attributes} CONNECTION LIMIT 8;")));
        assert!(code.contains(&format!("ALTER ROLE :\"hook_role\" {attributes};")));
        assert!(code.contains("pg_auth_members") && code.contains("g.rolname <> 'pg_read_all_settings'"), "a role that is a member of another is refused");
        assert!(code.contains("hook = CURRENT_USER OR EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = hook AND rolsuper)"), "a superuser is no hook role");
        assert!(code.contains("IF NOT (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER)"), "a superuser runs the file");
        // The grants are the whole of what the role holds: three parameters, three functions of the engine, the
        // settings it reads, and the schema's functions.
        let grants: Vec<&str> = code.lines().map(str::trim).filter(|l| l.starts_with("GRANT")).collect();
        assert_eq!(
            grants,
            [
                "GRANT ALTER SYSTEM ON PARAMETER default_transaction_read_only, synchronous_standby_names, primary_conninfo TO :\"hook_role\";",
                "GRANT EXECUTE ON FUNCTION pg_catalog.pg_promote(boolean, integer), pg_catalog.pg_reload_conf(), pg_catalog.pg_ls_waldir() TO :\"hook_role\";",
                "GRANT pg_read_all_settings TO :\"hook_role\";",
                "GRANT USAGE ON SCHEMA hanzo_ha TO :\"hook_role\";",
                "GRANT EXECUTE ON FUNCTION hanzo_ha.backup_label_timeline(), hanzo_ha.drop_writers(), hanzo_ha.ensure_slot(text) TO :\"hook_role\";",
            ]
        );
        for never in ["pg_monitor", "pg_signal_backend", "pg_read_server_files", "pg_write_server_files", "pg_execute_server_program", "pg_read_all_data", "pg_write_all_data"] {
            assert!(!code.contains(never), "provision.sql names {never}");
        }
        assert_eq!(code.matches("REPLICATION").count(), code.matches("NOREPLICATION").count(), "the role is given no REPLICATION");
        assert_eq!(code.matches("SUPERUSER").count(), code.matches("NOSUPERUSER").count(), "the role is made no SUPERUSER");
        // A failed statement stops the run whatever the caller passed, and psql is run with autocommit on.
        assert_eq!(PROVISION.lines().next(), Some("\\set ON_ERROR_STOP on"));
        assert!(code.contains("\\if :AUTOCOMMIT"));
        // A role that exists is stripped before it is granted anything: refused when it owns an object (nothing is
        // reassigned or dropped), then DROP OWNED, its members revoked, its settings reset, and what remains refused.
        assert!(!code.contains("REASSIGN OWNED"));
        let owns = code.find("d.deptype = 'o'").expect("an owner is refused");
        let strip = code.find("DROP OWNED BY :\"hook_role\";").expect("the role's grants are dropped");
        let first_grant = code.find("\nGRANT ").unwrap();
        assert!(owns < strip && strip < first_grant, "the strip comes after the refusals and before the first grant");
        assert!(code.contains("d.dbid NOT IN (0,"), "a grant in another database is refused: DROP OWNED does not reach it");
        assert!(code.contains("REVOKE %I FROM %I"), "members of the role are revoked");
        assert!(code.contains("ALTER ROLE :\"hook_role\" RESET ALL;"));
        assert!(code.contains("still has members after REVOKE") && code.contains("still holds something after DROP OWNED"));
        // The fence is two defaults a session may override; the file says no more of it than that.
        assert!(!PROVISION.contains("commit acknowledged"));
        // One transaction or nothing, and a schema that is created here or already the superuser's: no step between
        // looking for it and creating it that another session could take.
        assert!(code.contains("\\gset") && code.contains("pg_sleep") && code.contains("psql -1"), "the file checks it runs in one transaction");
        assert!(code.contains("CREATE SCHEMA hanzo_ha AUTHORIZATION CURRENT_USER;"));
        assert!(!code.contains("CREATE SCHEMA IF NOT EXISTS"));
        // A role that is no superuser is refused before the file creates anything, so the first failure is that refusal.
        let superuser = code.find("run as a superuser").expect("a superuser runs the file");
        assert!(superuser < code.find("CREATE SCHEMA").unwrap() && superuser < code.find("CREATE ROLE").unwrap());
        assert!(code.contains("n.nspowner <> (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = CURRENT_USER)"), "a schema another role owns is refused");
    }

    #[test]
    fn the_hook_drops_the_sessions_of_roles_that_are_not_superusers_and_asks_for_no_right_to_end_one() {
        let code = provisioned();
        let at = code.find("CREATE OR REPLACE FUNCTION hanzo_ha.drop_writers()").unwrap();
        let body = &code[at..at + code[at..].find("$$;").unwrap()];
        for want in ["backend_type = 'client backend'", "pid <> pg_catalog.pg_backend_pid()", "NOT r.rolsuper", "r.rolname <> session_user"] {
            assert!(body.contains(want), "drop_writers does not hold to {want}");
        }
        // Nothing the hook sends names pg_terminate_backend: its role holds no right to it, only to this function.
        assert_eq!(DROP_WRITERS, "SELECT hanzo_ha.drop_writers()");
        assert!(!DROP_WRITERS.contains("pg_terminate_backend"));
        assert!(!BACKUP_TIMELINE.contains("pg_terminate_backend") && !IN_RECOVERY.contains("pg_terminate_backend"));
        assert!(code.contains("hanzo_ha.ensure_slot(slot text)"));
        assert!(code.contains("slot !~ '^[a-z0-9_]{1,63}$'"), "a slot name is checked where the right is held");
    }

    #[test]
    fn a_role_that_is_no_superuser_changes_nothing() {
        let code = provisioned();
        let at = |needle: &str| code.find(needle).unwrap_or_else(|| panic!("provision.sql has no {needle}"));
        // The file proves it runs in one transaction with autocommit on before it creates anything.
        let (autocommit, one) = (at("\\if :AUTOCOMMIT"), at("\\if :one_transaction"));
        let superuser = at("IF NOT (SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = CURRENT_USER)");
        assert!(autocommit < one && one < superuser);
        // The superuser check comes before everything the file changes: a session that is no superuser creates and
        // alters nothing, and the first error it meets is that refusal.
        let before = &code[..superuser];
        for never in ["CREATE ", "ALTER ", "DROP ", "GRANT ", "REVOKE ", "pg_terminate_backend", "pg_read_file"] {
            assert!(!before.contains(never), "{never} comes before the superuser check");
        }
        for after in ["CREATE SCHEMA hanzo_ha", "CREATE ROLE", "ALTER ROLE :\"hook_role\" LOGIN", "DROP OWNED BY", "CREATE OR REPLACE FUNCTION", "ALTER FUNCTION", "\nGRANT ", "REVOKE "] {
            assert!(superuser < at(after), "{after} comes before the superuser check");
        }
    }

    fn promotion() -> Call {
        Call {
            service: "pg".into(),
            epoch: 2,
            holder: "evo".into(),
            key: "/hanzo/ha/pg/writer".into(),
            follow: Some("10.0.0.57:5432".into()),
            ttl_ms: Some(30_000),
            deadline_unix_ms: None,
            arch: None,
        }
    }

    #[tokio::test]
    async fn a_hook_whose_role_is_a_superuser_reads_nothing_it_trusts_and_changes_nothing_it_widens() {
        for recovery in [false, true] {
            let f = fake(recovery, 100);
            f.0.lock().unwrap().superuser = true;
            let b = PgBackend::new(f.clone(), "ANY 1 (sql_0)", Some(follow())).with_replication_slots(vec!["sql_0".into()]);
            let errors = [
                b.role_position().await.map(|_| ()),
                b.restored_from().await.map(|_| ()),
                b.make_writable(&promotion()).await,
                b.follow_with_arch("10.0.0.57:5432", Some(&local_arch())).await,
            ];
            for (i, e) in errors.into_iter().enumerate() {
                let e = e.unwrap_err();
                assert_eq!(e.status(), 502, "operation {i}");
                assert!(e.message().contains("must not be a superuser"), "operation {i}: {}", e.message());
            }
            let log = f.0.lock().unwrap().log.clone();
            assert!(log.is_empty(), "a superuser's hook changed the engine: {log:?}");
        }
    }

    #[tokio::test]
    async fn a_hook_whose_role_is_a_superuser_still_fences() {
        let f = fake(false, 100);
        f.0.lock().unwrap().superuser = true;
        let b = PgBackend::new(f.clone(), "ANY 1 (sql_0)", Some(follow()));
        b.fence_writes().await.unwrap();
        let s = f.0.lock().unwrap();
        assert_eq!(s.live["default_transaction_read_only"], "on");
        assert!(s.live["synchronous_standby_names"].contains("hanzo_fenced"));
        assert!(s.log.iter().any(|l| l == DROP_WRITERS), "{:?}", s.log);
        assert_eq!(s.unchecked, s.log, "the fence is the one thing that runs without the role check");
        drop(s);

        // A standby fences by being one, whatever the role.
        let f = fake(true, 100);
        f.0.lock().unwrap().superuser = true;
        PgBackend::new(f.clone(), "ANY 1 (sql_0)", None).fence_writes().await.unwrap();
        assert!(f.0.lock().unwrap().log.is_empty());
    }

    #[tokio::test]
    async fn every_statement_that_widens_the_engine_is_checked_on_its_own_session() {
        // A fence is unchecked and nothing else is: a promote, a follow and a slot never reach the unchecked path.
        let f = fake(true, 100);
        let b = PgBackend::new(f.clone(), "ANY 1 (sql_0)", Some(follow())).with_replication_slots(vec!["sql_0".into()]);
        b.make_writable(&promotion()).await.unwrap();
        assert!(f.0.lock().unwrap().log.len() >= 5);
        assert!(f.0.lock().unwrap().unchecked.is_empty(), "{:?}", f.0.lock().unwrap().unchecked);
        let f = fake(true, 100);
        PgBackend::new(f.clone(), "ANY 1 (sql_0)", Some(follow())).follow_with_arch("10.0.0.57:5432", Some(&local_arch())).await.unwrap();
        assert!(f.0.lock().unwrap().unchecked.is_empty());

        // The role becomes a superuser between statements (the conninfo was re-rendered): each statement says again.
        let f = fake(true, 100);
        f.0.lock().unwrap().su_after = Some(1);
        let err = PgBackend::new(f.clone(), "ANY 1 (sql_0)", Some(follow())).follow_with_arch("10.0.0.57:5432", Some(&local_arch())).await.unwrap_err();
        assert!(err.message().contains("must not be a superuser"), "{}", err.message());
        let log = f.0.lock().unwrap().log.clone();
        assert_eq!(log.len(), 1, "the reload was refused on its own session: {log:?}");
        assert!(log[0].starts_with("ALTER SYSTEM SET primary_conninfo"));

        // The slot is the last statement of a promotion, and has no read before it that could have caught the change.
        let f = fake(true, 100);
        f.0.lock().unwrap().su_after = Some(4);
        let b = PgBackend::new(f.clone(), "ANY 1 (sql_0)", None).with_replication_slots(vec!["sql_0".into()]);
        let err = b.make_writable(&promotion()).await.unwrap_err();
        assert_eq!(err.status(), 502);
        let log = f.0.lock().unwrap().log.clone();
        assert!(log.last().is_some_and(|l| l == "SELECT pg_reload_conf()"), "{log:?}");
        assert!(!log.iter().any(|l| l.contains("ensure_slot")), "{log:?}");
    }

    #[tokio::test]
    async fn a_fence_goes_on_without_the_right_to_drop_sessions_and_stops_for_any_other_error() {
        for (error, fences) in [
            ("pg: permission denied for function drop_writers (SQLSTATE 42501)", true),
            ("pg: function hanzo_ha.drop_writers() does not exist (SQLSTATE 42883)", true),
            ("pg: canceling statement due to statement timeout (SQLSTATE 57014)", false),
            ("pg timed out", false),
            ("conninfo: no such file", false),
            ("pg: permission denied for function drop_writers (SQLSTATE 42501) and more", false),
        ] {
            let f = fake(false, 100);
            f.0.lock().unwrap().drop_error = Some(error.into());
            let r = PgBackend::new(f.clone(), "ANY 1 (sql_0)", None).fence_writes().await;
            assert_eq!(r.is_ok(), fences, "{error}: {r:?}");
            assert_eq!(f.0.lock().unwrap().live["default_transaction_read_only"], "on", "{error}: the engine is fenced either way");
        }
    }

    #[test]
    fn a_session_that_does_not_say_it_is_no_superuser_is_refused() {
        assert!(unprivileged(Some("off")).is_ok());
        for other in [None, Some("on"), Some(""), Some("OFF"), Some("false")] {
            assert!(unprivileged(other).is_err(), "{other:?}");
        }
    }

    #[tokio::test]
    async fn a_role_that_turns_superuser_at_any_point_stops_every_widening_statement_after_it() {
        // (operation, the statements of it that widen the engine, in order): promote runs pg_promote, RESET, SET
        // synchronous_standby_names, reload and one slot; follow runs ALTER SYSTEM and the reload.
        for (what, total) in [("promote", 5usize), ("follow", 2)] {
            for flip in 1..=total + 1 {
                let f = fake(true, 100);
                f.0.lock().unwrap().su_after = Some(flip);
                let b = PgBackend::new(f.clone(), "ANY 1 (sql_0)", Some(follow())).with_replication_slots(vec!["sql_0".into()]);
                let r = if what == "promote" { b.make_writable(&promotion()).await } else { b.follow_with_arch("10.0.0.57:5432", Some(&local_arch())).await };
                let s = f.0.lock().unwrap();
                if flip >= total {
                    assert!(r.is_ok(), "{what}, role flips after {flip}: {r:?}");
                    assert_eq!(s.log.len(), total, "{what}, role flips after {flip}: {:?}", s.log);
                } else {
                    let e = r.unwrap_err();
                    assert_eq!(e.status(), 502, "{what}, role flips after {flip}");
                    assert!(e.message().contains("must not be a superuser"), "{what}, role flips after {flip}: {}", e.message());
                    assert_eq!(s.log.len(), flip, "{what}: nothing widened ran after the role flipped at {flip}: {:?}", s.log);
                }
                assert!(s.unchecked.is_empty(), "{what}, role flips after {flip}: {:?}", s.unchecked);
            }
        }
    }

    /// The top-level statements of `sql` as a server with standard_conforming_strings on (its default) reads it: a `;`
    /// inside a single-quoted literal does not end one.
    fn statements(sql: &str) -> usize {
        let (mut count, mut open, mut in_literal) = (0, false, false);
        let mut chars = sql.chars().peekable();
        while let Some(c) = chars.next() {
            match (c, in_literal) {
                ('\'', true) if chars.peek() == Some(&'\'') => {
                    chars.next();
                }
                ('\'', _) => {
                    in_literal = !in_literal;
                    open = true;
                }
                (';', false) => count += usize::from(std::mem::take(&mut open)),
                (c, _) => open = open || !c.is_whitespace(),
            }
        }
        count + usize::from(open)
    }

    #[test]
    fn the_statement_counter_reads_literals_as_the_server_does() {
        for (sql, want) in [
            ("SELECT 1", 1),
            ("SELECT 1;", 1),
            ("SELECT 1; SELECT 2", 2),
            ("SELECT 'a;b'", 1),
            ("SELECT 'it''s; here'", 1),
            ("ALTER SYSTEM SET x = 'a'';DROP TABLE t;--'", 1),
            ("ALTER SYSTEM SET x = 'a';DROP TABLE t", 2),
        ] {
            assert_eq!(statements(sql), want, "{sql}");
        }
    }

    #[tokio::test]
    async fn every_statement_the_hook_sends_is_one_statement_so_none_runs_in_an_implicit_transaction() {
        // A template whose option holds a quote, a semicolon and a backslash: quoted twice (libpq's, then SQL's), it stays
        // one literal.
        let hostile = FollowTemplate::parse(
            "host=sql.hanzo.svc hostaddr={host} port={port} user=repl options='-c a=it\\'s;DROP TABLE t;--\\\\' sslmode=verify-full sslrootcert=/run/hanzo/pg-ca.crt",
        )
        .unwrap();
        let mut sent: Vec<String> = Vec::new();

        let f = fake(false, 100);
        PgBackend::new(f.clone(), "ANY 1 (sql_0)", None).fence_writes().await.unwrap();
        sent.extend(f.0.lock().unwrap().log.clone());

        let f = fake(true, 100);
        let slots = vec!["sql_0".to_string(), "sql_1".to_string()];
        PgBackend::new(f.clone(), "ANY 1 (sql_0, sql_1)", None).with_replication_slots(slots).make_writable(&promotion()).await.unwrap();
        sent.extend(f.0.lock().unwrap().log.clone());

        let f = fake(true, 100);
        PgBackend::new(f.clone(), "ANY 1 (sql_0)", Some(hostile)).follow_with_arch("10.0.0.57:5432", Some(&local_arch())).await.unwrap();
        let log = f.0.lock().unwrap().log.clone();
        assert!(log[0].contains("DROP TABLE t"), "the hostile option reached the statement: {log:?}");
        sent.extend(log);

        assert!(sent.len() >= 12, "{sent:?}");
        for sql in [IN_RECOVERY, PHYSICAL_RECOVERY, BACKUP_TIMELINE, PHYSICAL_POSITION, POSITION_WITH_BACKUP, LOGICAL_POSITION, DROP_WRITERS] {
            sent.push(sql.to_string());
        }
        for sql in sent {
            assert_eq!(statements(&sql), 1, "{sql}");
        }
    }

    #[test]
    fn timeline_queries_use_pg_control_checkpoint_without_waldir_scan() {
        for sql in [POSITION_WITH_BACKUP, PHYSICAL_POSITION] {
            assert!(
                sql.contains("lpad(to_hex(timeline_id), 8, '0') FROM pg_control_checkpoint()"),
                "expected pg_control_checkpoint() standby timeline query in {sql}"
            );
            assert!(
                sql.contains("substr(pg_walfile_name(pg_current_wal_flush_lsn()), 1, 8)"),
                "expected O(1) pg_walfile_name() primary timeline query in {sql}"
            );
        }
        assert!(LOGICAL_POSITION.contains("substr(pg_walfile_name(pg_current_wal_flush_lsn()), 1, 8)"));
        for sql in [LOGICAL_POSITION, POSITION_WITH_BACKUP, PHYSICAL_POSITION] {
            assert!(!sql.contains("pg_ls_waldir"), "unexpected pg_ls_waldir() scan in {sql}");
        }
    }

    use crate::ha::quasar_zap::tests::{generate_ephemeral_pure_pq_pki, EphemeralPurePqPki};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const WHO: &str = "SELECT current_setting('is_superuser')";

    fn frame(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut m = vec![tag];
        m.extend_from_slice(&(body.len() as i32 + 4).to_be_bytes());
        m.extend_from_slice(body);
        m
    }

    /// The answer to a query that returns one row of text columns, and the one that returns none.
    fn answer_row(columns: &[(&str, &str)]) -> Vec<u8> {
        let mut description = (columns.len() as i16).to_be_bytes().to_vec();
        let mut row = (columns.len() as i16).to_be_bytes().to_vec();
        for (name, value) in columns {
            description.extend_from_slice(name.as_bytes());
            description.push(0);
            // table, column number, type text, length, modifier, text format
            description.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 25, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0]);
            row.extend_from_slice(&(value.len() as i32).to_be_bytes());
            row.extend_from_slice(value.as_bytes());
        }
        [frame(b'T', &description), frame(b'D', &row), frame(b'C', b"SELECT 1\0")].concat()
    }

    fn answer_done() -> Vec<u8> {
        frame(b'C', b"SELECT 0\0")
    }

    /// An ErrorResponse: the severity and the message in the server's language, the SQLSTATE as it is on every server.
    fn answer_error(severity: &str, code: &str, message: &str) -> Vec<u8> {
        let mut body = Vec::new();
        for (field, value) in [(b'S', severity), (b'V', "ERROR"), (b'C', code), (b'M', message)] {
            body.push(field);
            body.extend_from_slice(value.as_bytes());
            body.push(0);
        }
        body.push(0);
        frame(b'E', &body)
    }

    /// A Postgres server over the TLS the hook requires. It answers each simple query with what `answer` says, and
    /// records every query (and decoded StartupMessage parameters) with the number of the connection it came on.
    struct Wire {
        port: u16,
        seen: Arc<Mutex<Vec<(usize, String)>>>,
        startups: Arc<Mutex<Vec<(usize, Vec<(String, String)>)>>>,
    }

    fn decode_startup_params(startup: &[u8]) -> Vec<(String, String)> {
        let mut out = Vec::new();
        // Skip 4-byte protocol version header.
        let mut i = 4usize;
        while i < startup.len() && startup[i] != 0 {
            let Some(k_end) = startup[i..].iter().position(|&b| b == 0) else { break };
            let key = String::from_utf8_lossy(&startup[i..i + k_end]).into_owned();
            i += k_end + 1;
            let Some(v_end) = startup[i..].iter().position(|&b| b == 0) else { break };
            let val = String::from_utf8_lossy(&startup[i..i + v_end]).into_owned();
            i += v_end + 1;
            out.push((key, val));
        }
        out
    }

    async fn wire(pki: &EphemeralPurePqPki, answer: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static) -> Wire {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let startups = Arc::new(Mutex::new(Vec::new()));
        let (tls, answer, log, startup_log) = (
            crate::ha::pg_tls::tests::acceptor(pki),
            Arc::new(answer),
            seen.clone(),
            startups.clone(),
        );
        tokio::spawn(async move {
            for number in 0usize.. {
                let Ok((mut s, _)) = listener.accept().await else { return };
                let (tls, answer, log, startup_log) = (
                    tls.clone(),
                    answer.clone(),
                    log.clone(),
                    startup_log.clone(),
                );
                tokio::spawn(async move {
                    let _: std::io::Result<()> = async {
                        let mut ssl_request = [0u8; 8];
                        s.read_exact(&mut ssl_request).await?;
                        s.write_all(b"S").await?;
                        let mut s = tls.accept(s).await?;
                        let mut startup = vec![0u8; s.read_i32().await? as usize - 4];
                        s.read_exact(&mut startup).await?;
                        startup_log.lock().unwrap().push((number, decode_startup_params(&startup)));
                        // AuthenticationOk, then ReadyForQuery.
                        s.write_all(b"R\0\0\0\x08\0\0\0\0Z\0\0\0\x05I").await?;
                        loop {
                            let tag = s.read_u8().await?;
                            let mut body = vec![0u8; s.read_i32().await? as usize - 4];
                            s.read_exact(&mut body).await?;
                            if tag != b'Q' {
                                return Ok(());
                            }
                            let sql = String::from_utf8_lossy(&body[..body.len() - 1]).into_owned();
                            log.lock().unwrap().push((number, sql.clone()));
                            let mut reply = answer(&sql);
                            reply.extend_from_slice(b"Z\0\0\0\x05I");
                            s.write_all(&reply).await?;
                        }
                    }
                    .await;
                });
            }
        });
        Wire { port, seen, startups }
    }

    fn sessions(dir: &std::path::Path, pki: &EphemeralPurePqPki, port: u16) -> PgSessions {
        let file = dir.join("conninfo");
        std::fs::write(&file, crate::ha::pg_tls::tests::conninfo(dir, pki, "127.0.0.1", port)).unwrap();
        PgSessions { conninfo_file: file, timeout: Duration::from_secs(10) }
    }

    #[tokio::test]
    async fn stalled_pg_startup_releases_the_hook_session() {
        let dir = tempfile::tempdir().unwrap();
        let pki = generate_ephemeral_pure_pq_pki("pg");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut sql = sessions(dir.path(), &pki, listener.local_addr().unwrap().port());
        sql.timeout = Duration::from_millis(500);
        let stall = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            // Accept TCP and read SSLRequest, then never answer it. The hook
            // must abandon the session and close the socket without a query.
            assert_eq!(socket.read_u32().await.unwrap(), 8);
            assert_eq!(socket.read_u32().await.unwrap(), 80877103);
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(sql.rows(IN_RECOVERY), stall)
        }).await.expect("a stalled PG startup kept the hook busy");
        assert!(matches!(result, Err(HookError::Engine(ref e)) if e == "pg connection timed out"));
    }

    #[tokio::test]
    async fn a_checked_statement_goes_down_the_session_that_said_off_after_the_check_and_down_no_other() {
        let dir = tempfile::tempdir().unwrap();
        let pki = generate_ephemeral_pure_pq_pki("pg");
        let statement = "SELECT pg_reload_conf()";
        for (said, reply, runs) in [
            ("off", answer_row(&[("current_setting", "off")]), true),
            ("on", answer_row(&[("current_setting", "on")]), false),
            ("OFF", answer_row(&[("current_setting", "OFF")]), false),
            ("false", answer_row(&[("current_setting", "false")]), false),
            ("an empty answer", answer_done(), false),
            ("an empty value", answer_row(&[("current_setting", "")]), false),
            ("an error", answer_error("ERROR", "57014", "canceling statement due to statement timeout"), false),
        ] {
            let server = wire(&pki, move |sql: &str| if sql == WHO { reply.clone() } else { answer_done() }).await;
            let result = sessions(dir.path(), &pki, server.port).exec(statement).await;
            assert_eq!(result.is_ok(), runs, "{said}: {result:?}");
            let seen = server.seen.lock().unwrap().clone();
            let want: Vec<(usize, String)> =
                if runs { vec![(0, WHO.into()), (0, statement.into())] } else { vec![(0, WHO.into())] };
            assert_eq!(seen, want, "{said}: the role is asked of the session that runs the statement, first, and the statement follows only `off`");
        }

        // The fence and the reads ask nothing: one query, whatever the role would have said.
        let server = wire(&pki, |_: &str| answer_done()).await;
        let s = sessions(dir.path(), &pki, server.port);
        s.exec_any(statement).await.unwrap();
        s.rows("SELECT current_setting('default_transaction_read_only')").await.unwrap();
        let seen = server.seen.lock().unwrap().clone();
        assert_eq!(seen, [(0, statement.to_string()), (1, "SELECT current_setting('default_transaction_read_only')".to_string())]);
    }

    #[tokio::test]
    async fn pg_sessions_bind_bounded_statement_timeout_in_startup_options() {
        let dir = tempfile::tempdir().unwrap();
        let pki = generate_ephemeral_pure_pq_pki("pg");
        let server = wire(&pki, |sql: &str| {
            if sql == WHO {
                answer_row(&[("current_setting", "off")])
            } else if sql == PHYSICAL_POSITION {
                answer_row(&[
                    ("pg_is_in_recovery", "false"),
                    ("lsn", "1234"),
                    ("timeline", "0000000b"),
                    ("is_superuser", "off"),
                ])
            } else if sql == POSITION_WITH_BACKUP {
                answer_row(&[
                    ("pg_is_in_recovery", "true"),
                    ("lsn", "5678"),
                    ("timeline", "0000000c"),
                    ("backup_label_timeline", "12"),
                    ("is_superuser", "off"),
                ])
            } else {
                answer_done()
            }
        })
        .await;
        let mut s = sessions(dir.path(), &pki, server.port);
        s.timeout = Duration::from_secs(5);
        s.exec("SELECT pg_reload_conf()").await.unwrap();
        s.exec_any(DROP_WRITERS).await.unwrap();

        let backend = PgBackend::new(s, "ANY 1 (*)", None);
        assert_eq!(backend.role_position().await.unwrap(), (Role::Primary, 1234, Some(11)));
        assert_eq!(
            backend.role_position_and_backup().await.unwrap(),
            (Role::Replica, 5678, Some(12), Ok(Some(BackupLabel::BaseBackup { timeline: 12 })))
        );

        let startups = server.startups.lock().unwrap().clone();
        assert_eq!(startups.len(), 4);
        let opt_for = |idx: usize| -> String {
            startups[idx]
                .1
                .iter()
                .find(|(k, _)| k == "options")
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        assert_eq!(opt_for(0), "-c statement_timeout=60000");
        assert_eq!(opt_for(1), "-c statement_timeout=60000");
        assert_eq!(opt_for(2), "-c statement_timeout=5000");
        assert_eq!(opt_for(3), "-c statement_timeout=5000");
    }

    #[tokio::test]
    async fn the_sqlstate_that_lets_a_fence_go_on_is_the_servers_code_whatever_language_it_speaks() {
        let dir = tempfile::tempdir().unwrap();
        let pki = generate_ephemeral_pure_pq_pki("pg");
        for (severity, code, message, goes_on) in [
            ("ERROR", "42501", "permission denied for function drop_writers", true),
            ("FEHLER", "42501", "keine Berechtigung für Funktion drop_writers", true),
            ("ERREUR", "42501", "droit refusé pour la fonction drop_writers", true),
            ("エラー", "42501", "関数drop_writersの権限がありません", true),
            ("ОШИБКА", "42883", "функция hanzo_ha.drop_writers() не существует", true),
            ("ERROR", "42883", "la función hanzo_ha.drop_writers() no existe", true),
            // The words of a refusal under another code are not a refusal, and neither is a code written in the message.
            ("ERROR", "57014", "permission denied for function drop_writers", false),
            ("ERROR", "57014", "canceling statement due to statement timeout (SQLSTATE 42501)", false),
            ("FEHLER", "57014", "die Anweisung wurde abgebrochen (SQLSTATE 42883)", false),
            ("ERROR", "42P01", "relation \"hanzo_ha.drop_writers\" does not exist", false),
            ("ERROR", "XX000", "(SQLSTATE 42501)", false),
        ] {
            let server = wire(&pki, move |sql: &str| if sql == DROP_WRITERS { answer_error(severity, code, message) } else { answer_done() }).await;
            let err = sessions(dir.path(), &pki, server.port).exec_any(DROP_WRITERS).await.unwrap_err();
            assert!(err.message().ends_with(&format!("(SQLSTATE {code})")), "{code} {message}: {}", err.message());
            assert!(err.message().contains(message), "the server's message is in the error: {}", err.message());
            assert_eq!(lacks_the_right(&err), goes_on, "{code} {message}: {}", err.message());
        }
    }

    #[tokio::test]
    async fn the_servers_message_is_one_line_and_the_sqlstate_is_the_end_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let pki = generate_ephemeral_pure_pq_pki("pg");
        let server = wire(&pki, |sql: &str| if sql == DROP_WRITERS { answer_error("ERROR", "57014", "first\nsecond\r(SQLSTATE 42501)\u{1b}[0m") } else { answer_done() }).await;
        let err = sessions(dir.path(), &pki, server.port).exec_any(DROP_WRITERS).await.unwrap_err();
        assert_eq!(err.message(), "pg: db error: first second (SQLSTATE 42501) [0m (SQLSTATE 57014)");
        assert!(!lacks_the_right(&err), "a code written in the message is not the code of the error");
    }

    #[test]
    fn literals_are_quoted() {
        assert_eq!(quote_lit("a'b"), "'a''b'");
    }

    const FOLLOWING: &str = "host='sql.hanzo.svc' hostaddr='10.0.0.57' port='5432' user='repl' sslmode='verify-full' sslrootcert='/run/hanzo/pg-ca.crt'";

    #[tokio::test]
    async fn a_demoted_primary_stays_fenced_and_a_standby_follows_by_conninfo() {
        let f = fake(false, 500);
        let b = PgBackend::new(f.clone(), "ANY 1 (evo_standby, van_standby)", Some(follow()));
        let err = b.follow_with_arch("10.0.0.57:5432", Some(&local_arch())).await.unwrap_err();
        assert_eq!(err.status(), 501);
        assert!(err.message().contains("re-seeded"));
        assert!(f.0.lock().unwrap().log.is_empty(), "a primary is not reconfigured in place");

        let f = fake(true, 500);
        let b = PgBackend::new(f.clone(), "ANY 1 (evo_standby, van_standby)", Some(follow()));
        b.follow_with_arch("10.0.0.57:5432", Some(&local_arch())).await.unwrap();
        let log = f.0.lock().unwrap().log.clone();
        assert_eq!(log[0], format!("ALTER SYSTEM SET primary_conninfo = '{}'", FOLLOWING.replace('\'', "''")), "{log:?}");
    }

    #[tokio::test]
    async fn the_follow_address_is_an_ip_and_a_port_and_nothing_else() {
        let f = fake(true, 500);
        let b = PgBackend::new(f.clone(), "ANY 1 (*)", Some(follow()));
        for addr in [
            "x sslmode=disable host=evil:5432",
            "10.0.0.57:5432 sslmode=disable",
            "10.0.0.57 sslmode=disable:5432",
            "evil.example:5432",
            "localhost:5432",
            "10.0.0.57",
            "10.0.0.57:0",
            "10.0.0.57:5432:1",
            "10.0.0.57:65536",
            " 10.0.0.57:5432",
            "10.0.0.57:5432 ",
            "10.0.0.57:5432\n",
            "'10.0.0.57':5432",
            "10.0.0.57:5432'",
            "[fe80::1%2]:5432",
            "[2001:db8::1]",
            "2001:db8::1:5432",
            "0.0.0.0:5432",
            "224.0.0.1:5432",
            "",
        ] {
            let err = b.follow_with_arch(addr, Some(&local_arch())).await.unwrap_err();
            assert_eq!(err.status(), 501, "{addr:?}");
        }
        assert!(f.0.lock().unwrap().log.is_empty(), "nothing reached the engine");
    }

    #[tokio::test]
    async fn an_ipv4_and_an_ipv6_writer_round_trip_into_the_conninfo() {
        for (addr, ip) in [("10.0.0.57:5432", "10.0.0.57"), ("[2001:db8::1]:6432", "2001:db8::1")] {
            let f = fake(true, 500);
            let b = PgBackend::new(f.clone(), "ANY 1 (*)", Some(follow()));
            b.follow_with_arch(addr, Some(&local_arch())).await.unwrap();
            let want = FOLLOWING.replace("10.0.0.57", ip).replace("'5432'", &format!("'{}'", addr.rsplit(':').next().unwrap()));
            assert_eq!(f.0.lock().unwrap().live["primary_conninfo"], want);
            let back = pairs(&want).unwrap();
            assert!(back.contains(&("hostaddr".to_string(), ip.to_string())), "{back:?}");
            assert!(ip.parse::<std::net::IpAddr>().is_ok());
        }
    }

    #[test]
    fn a_follow_template_must_verify_the_writer_and_say_where_the_address_goes() {
        let ca = "sslmode=verify-full sslrootcert=/run/hanzo/pg-ca.crt";
        for ok in [
            format!("host=sql.hanzo.svc hostaddr={{host}} port={{port}} {ca}"),
            format!("host={{host}} port={{port}} user=repl {ca}"),
            format!("host='sql.hanzo.svc' hostaddr='{{host}}' port='{{port}}' options='-c a=b' {ca}"),
            format!("host=sql.hanzo.svc hostaddr={{host}} port={{port}} require_auth=scram-sha-256 {ca}"),
        ] {
            assert!(FollowTemplate::parse(&ok).is_ok(), "{ok}");
        }
        for (bad, why) in [
            ("host=sql hostaddr={host} port={port} sslrootcert=/ca", "no sslmode"),
            ("host=sql hostaddr={host} port={port} sslmode=require sslrootcert=/ca", "sslmode=require"),
            ("host=sql hostaddr={host} port={port} sslmode=verify-ca sslrootcert=/ca", "sslmode=verify-ca"),
            ("host=sql hostaddr={host} port={port} sslmode=verify-full", "no sslrootcert"),
            ("host=sql hostaddr={host} port={port} sslmode=verify-full sslrootcert=", "empty sslrootcert"),
            ("host=sql port={port} sslmode=verify-full sslrootcert=/ca", "the address goes nowhere"),
            ("host={host} hostaddr={host} port={port} sslmode=verify-full sslrootcert=/ca", "both"),
            ("hostaddr={host} port={port} sslmode=verify-full sslrootcert=/ca", "no name to verify"),
            ("host=x{host} hostaddr={host} port={port} sslmode=verify-full sslrootcert=/ca", "a half placeholder in the name"),
            ("host=sql hostaddr={host} port=5432 sslmode=verify-full sslrootcert=/ca", "a fixed port"),
            ("host=sql hostaddr={host} port={port} user={host} sslmode=verify-full sslrootcert=/ca", "a placeholder elsewhere"),
            ("host=sql hostaddr={host} port={port} sslmode=verify-full sslmode=disable sslrootcert=/ca", "set twice"),
            ("host=sql host=evil hostaddr={host} port={port} sslmode=verify-full sslrootcert=/ca", "host set twice"),
            ("postgres://u@{host}:{port}/db?sslmode=verify-full", "a URI"),
            ("host=sql hostaddr={host} port={port} sslmode=verify-full sslrootcert=/ca password=hunter2", "a password the role could read"),
            ("host={host} port={port} sslmode=verify-full sslrootcert=/ca password=''", "an empty password is a password keyword"),
            ("host=sql hostaddr=10.0.0.9 port={port} sslmode=verify-full sslrootcert=/ca", "a fixed hostaddr"),
            ("host={host} hostaddr=10.0.0.9 port={port} sslmode=verify-full sslrootcert=/ca", "a fixed hostaddr beside the placeholder host"),
            ("host=sql hostaddr={host} port={port} sslmode=prefer sslrootcert=/ca", "sslmode=prefer"),
            ("host=sql hostaddr={host} port={port} sslmode=allow sslrootcert=/ca", "sslmode=allow"),
            ("host=sql hostaddr={host} port={port} sslmode=disable sslrootcert=/ca", "sslmode=disable"),
        ] {
            assert!(FollowTemplate::parse(bad).is_err(), "{why}: {bad}");
        }
    }

    #[tokio::test]
    async fn replication_slots_are_validated_and_created_on_promote() {
        assert_eq!(
            parse_replication_slots(Some("sql_0, sql_1, sql_2, sql_0".into())).unwrap(),
            vec!["sql_0", "sql_1", "sql_2"]
        );
        assert!(parse_replication_slots(Some("bad-slot".into())).is_err());
        assert!(parse_replication_slots(Some("sql_0;DROP".into())).is_err());

        let f = fake(true, 100);
        let b = PgBackend::new(f.clone(), "ANY 1 (sql_0, sql_1, sql_2)", None)
            .with_replication_slots(vec!["sql_0".into(), "sql_1".into(), "sql_2".into()]);
        let c = Call {
            service: "pg".into(),
            epoch: 2,
            holder: "evo".into(),
            key: "/hanzo/ha/pg/writer".into(),
            follow: None,
            ttl_ms: Some(30_000),
            deadline_unix_ms: None,
            arch: None,
        };
        b.make_writable(&c).await.unwrap();
        let log = f.0.lock().unwrap().log.clone();
        for slot in ["sql_0", "sql_1", "sql_2"] {
            assert!(
                log.iter().any(|q| q == &format!("SELECT hanzo_ha.ensure_slot('{slot}')")),
                "missing slot creation for {slot}: {log:?}"
            );
        }
    }

    #[test]
    fn majority_sync_names_scales_from_3_to_5_nodes() {
        assert_eq!(majority_sync_names(&[]), "ANY 1 (*)");
        assert_eq!(
            majority_sync_names(&["sql_0".into(), "sql_1".into(), "sql_2".into()]),
            "ANY 1 (sql_0, sql_1, sql_2)"
        );
        assert_eq!(
            majority_sync_names(&[
                "sql_0".into(),
                "sql_1".into(),
                "sql_2".into(),
                "sql_3".into(),
                "sql_4".into(),
            ]),
            "ANY 2 (sql_0, sql_1, sql_2, sql_3, sql_4)"
        );
    }

    #[test]
    fn backup_label_parser_supports_basebackup_and_pg_rewind() {
        assert_eq!(parse_backup_label("").unwrap(), None);
        assert_eq!(
            parse_backup_label("11").unwrap(),
            Some(BackupLabel::BaseBackup { timeline: 11 })
        );
        assert_eq!(
            parse_backup_label("rewind:0x00000006:1797899246").unwrap(),
            Some(BackupLabel::Rewind {
                branch_timeline: 6,
                started_at_unix: Some(1797899246),
            })
        );
        assert_eq!(
            parse_backup_label("rewind:0x0000000a").unwrap(),
            Some(BackupLabel::Rewind {
                branch_timeline: 10,
                started_at_unix: None,
            })
        );
        assert_eq!(
            parse_backup_label("rewind:6:1797899246").unwrap(),
            Some(BackupLabel::Rewind {
                branch_timeline: 6,
                started_at_unix: Some(1797899246),
            })
        );
        assert!(parse_backup_label("0").is_err());
        assert!(parse_backup_label("rewind:0").is_err());
        assert!(parse_backup_label("rewind:0x00000006:not_ts").is_err());
    }

    #[test]
    fn arch_normalization_and_cross_arch_physical_guard() {
        assert_eq!(normalize_arch("aarch64"), "arm64");
        assert_eq!(normalize_arch("arm64"), "arm64");
        assert_eq!(normalize_arch("x86_64"), "amd64");
        assert_eq!(normalize_arch("amd64"), "amd64");
        assert_eq!(normalize_arch(""), "");

        // Same-arch (including Rust/Go aliases) allowed for physical replication.
        assert!(ensure_same_arch_for_physical(Some("aarch64"), "arm64").is_ok());
        assert!(ensure_same_arch_for_physical(Some("x86_64"), "amd64").is_ok());
        assert!(ensure_same_arch_for_physical(None, "arm64").is_err());
        assert!(ensure_same_arch_for_physical(Some(""), "arm64").is_err());
        assert!(ensure_same_arch_for_physical(Some("amd64"), "").is_err());
        assert!(ensure_same_arch_for_physical(Some("unknown"), "unknown").is_err());

        // Cross-arch MUST be refused with 501 Unsupported.
        for (writer, local) in [("arm64", "amd64"), ("aarch64", "x86_64"), ("amd64", "arm64"), ("x86_64", "aarch64")] {
            let err = ensure_same_arch_for_physical(Some(writer), local).unwrap_err();
            assert_eq!(err.status(), 501);
            assert!(err.message().contains("cross-architecture physical replication refused"), "{}", err.message());
        }
    }

    #[tokio::test]
    async fn cross_arch_follow_refuses_physical_primary_conninfo_and_switches_to_logical_mode() {
        for (writer_arch, local_arch) in [("arm64", "amd64"), ("amd64", "arm64")] {
            // Even when pg_is_in_recovery() == false, cross-arch follow MUST refuse physical
            // primary_conninfo and switch cleanly into ReplicationMode::Logical.
            let f = fake(false, 500);
            {
                let mut p = f.0.lock().unwrap();
                p.logical_active_subs = 2;
                p.logical_received_lsn = 900_000;
                p.logical_lag_bytes = 2048;
            }
            let b = PgBackend::new(f.clone(), "ANY 1 (evo_standby, van_standby)", Some(follow()))
                .with_arch(local_arch);

            assert_eq!(b.follow("10.0.0.57:5432").await.unwrap_err().status(), 501);
            // Direct physical follow MUST fail closed and touch zero settings.
            let err = b.follow_physical("10.0.0.57:5432", Some(writer_arch)).await.unwrap_err();
            assert_eq!(err.status(), 501);
            assert!(f.0.lock().unwrap().log.is_empty(), "cross-arch follow_physical must touch nothing");

            // follow_with_arch switches to ReplicationMode::Logical, keeps default_transaction_read_only=on,
            // NEVER sets primary_conninfo, and reads pg_stat_subscription lag/state.
            b.follow_with_arch("10.0.0.57:5432", Some(writer_arch)).await.unwrap();
            assert_eq!(b.replication_mode(), ReplicationMode::Logical);
            assert_eq!(b.logical_lag_bytes(), Some(2048));
            {
                let s = f.0.lock().unwrap();
                assert_eq!(s.live["default_transaction_read_only"], "on");
                assert_eq!(s.live["primary_conninfo"], "", "CROSS-ARCH VIOLATION: primary_conninfo written!");
                assert!(
                    !s.log.iter().any(|q| q.contains("primary_conninfo")),
                    "primary_conninfo must never be altered cross-arch: {:?}",
                    s.log
                );
            }

            // role_position uses pg_stat_subscription (NOT pg_is_in_recovery) -> reports Replica + logical LSN!
            let (role, pos, tl) = b.role_position().await.unwrap();
            assert_eq!((role, pos, tl), (Role::Replica, 900_000, Some(1)));
            assert_eq!(b.logical_lag_bytes(), Some(2048));

            // Neither a connected subscriber nor stopped workers prove replay.
            let before = f.0.lock().unwrap().log.len();
            for workers in [2, 0] {
                f.0.lock().unwrap().logical_active_subs = workers;
                assert_eq!(b.make_writable(&promotion()).await.unwrap_err().status(), 501);
                assert_eq!(b.logical_lag_bytes(), Some(2048));
            }
            assert!(b.follow_physical("10.0.0.57:5432", Some(local_arch)).await.is_err());
            let s = f.0.lock().unwrap();
            assert_eq!(s.live["default_transaction_read_only"], "on");
            assert_eq!(s.log.len(), before, "refusal must precede all engine writes");
        }
    }

    #[tokio::test]
    async fn logical_demotion_keeps_both_fences_without_reloading_on_every_follow() {
        let f = fake(false, 100);
        let b = PgBackend::new(f.clone(), "ANY 1 (*)", None).with_replication_mode(ReplicationMode::Logical);
        let addr = "10.0.0.57:5432";
        b.fence_writes().await.unwrap();
        b.follow(addr).await.unwrap();
        {
            let mut p = f.0.lock().unwrap();
            assert_eq!(p.live["default_transaction_read_only"], "on");
            assert_eq!(p.live["synchronous_standby_names"], FENCED_SYNC);
            assert_eq!(p.log.iter().filter(|q| q.starts_with("ALTER SYSTEM")).count(), 2);
            assert_eq!(p.log.iter().filter(|q| q.as_str() == "SELECT pg_reload_conf()").count(), 1);
            p.log.clear();
        }
        for _ in 0..2 {
            b.fence_writes().await.unwrap();
            b.follow(addr).await.unwrap();
        }
        assert_eq!(f.0.lock().unwrap().log, [DROP_WRITERS, DROP_WRITERS]);
        // Drift in the persistent synchronous fence must still be repaired.
        {
            let mut p = f.0.lock().unwrap();
            p.configured.insert("synchronous_standby_names".into(), "ANY 1 (*)".into());
            p.log.clear();
        }
        b.fence_writes().await.unwrap();
        b.follow(addr).await.unwrap();
        assert_eq!(b.make_writable(&promotion()).await.unwrap_err().status(), 501);
        let p = f.0.lock().unwrap();
        assert_eq!(p.configured["synchronous_standby_names"], FENCED_SYNC);
        assert_eq!(p.log.len(), 3);
        assert!(p.log[0].starts_with("ALTER SYSTEM SET synchronous_standby_names"));
        assert_eq!(p.log[1], "SELECT pg_reload_conf()");
        assert_eq!(p.log[2], DROP_WRITERS);
    }

    #[tokio::test]
    async fn logical_follow_distinguishes_effective_and_configured_defaults() {
        let addr = "10.0.0.57:5432";
        for (live, configured) in [("on", "off"), ("off", "on"), ("off", "off"), ("on", "on")] {
            let f = fake(false, 100);
            {
                let mut p = f.0.lock().unwrap();
                p.live.insert("default_transaction_read_only".into(), live.into());
                p.configured.insert("default_transaction_read_only".into(), configured.into());
            }
            let b = PgBackend::new(f.clone(), "ANY 1 (*)", None).with_replication_mode(ReplicationMode::Logical);
            b.follow(addr).await.unwrap();
            b.follow(addr).await.unwrap();
            let mut expected = Vec::new();
            if configured == "off" {
                expected.push("ALTER SYSTEM SET default_transaction_read_only = 'on'");
            }
            if configured == "off" || live == "off" {
                expected.push("SELECT pg_reload_conf()");
            }
            let p = f.0.lock().unwrap();
            assert_eq!(p.log, expected, "effective {live}, configured {configured}");
            assert!(p.unchecked.is_empty());
            assert_eq!(p.live["default_transaction_read_only"], "on");
            assert_eq!(p.configured["default_transaction_read_only"], "on");
        }
    }

    #[tokio::test]
    async fn logical_follow_checks_the_role_even_on_a_noop_or_between_statements() {
        for after in [0, 1] {
            let f = fake(false, 100);
            {
                let mut p = f.0.lock().unwrap();
                p.su_after = Some(after);
                if after == 0 {
                    p.live.insert("default_transaction_read_only".into(), "on".into());
                    p.configured = p.live.clone();
                }
            }
            let b = PgBackend::new(f.clone(), "ANY 1 (*)", None).with_replication_mode(ReplicationMode::Logical);
            let err = b.follow("10.0.0.57:5432").await.unwrap_err();
            assert!(err.message().contains("must not be a superuser"));
            assert_eq!(f.0.lock().unwrap().log.len(), after);
        }
    }

    #[tokio::test]
    async fn logical_lag_requires_complete_offsets_and_never_enables_subscriptions() {
        assert!(LOGICAL_POSITION.contains("s.worker_type = 'apply'"));
        assert!(LOGICAL_POSITION.contains("WHERE sub.subenabled"));
        let f = fake(false, 100);
        let b = PgBackend::new(f.clone(), "ANY 1 (*)", None).with_replication_mode(ReplicationMode::Logical);
        assert_eq!(b.logical_lag_bytes(), None);
        assert!(b.role_position().await.is_err(), "a writable logical follower is unsafe");
        b.follow("10.0.0.57:5432").await.unwrap();
        assert_eq!(b.role_position().await.unwrap(), (Role::Replica, 0, Some(1)));
        assert_eq!(b.logical_lag_bytes(), None);
        for (workers, missing, expected) in [(1, false, Some(0)), (2, true, None), (0, false, None)] {
            {
                let mut p = f.0.lock().unwrap();
                p.logical_active_subs = workers;
                p.logical_received_lsn = 100;
                p.logical_offsets_missing = missing;
            }
            b.follow("10.0.0.57:5432").await.unwrap();
            assert_eq!(b.logical_lag_bytes(), expected);
        }
        let p = f.0.lock().unwrap();
        assert_eq!(p.log, ["ALTER SYSTEM SET default_transaction_read_only = 'on'", "SELECT pg_reload_conf()"]);
    }

    #[tokio::test]
    async fn persisted_subscriptions_survive_physical_defaults_and_never_authorize_writes() {
        for disabled in [false, true] {
            let f = fake(false, 500);
            {
                let mut p = f.0.lock().unwrap();
                p.subscription_disabled = disabled;
                p.logical_active_subs = if disabled { 0 } else { 1 };
                p.logical_received_lsn = 21;
            }
            // Each entry point starts with a fresh backend, as after a restart.
            let backend = || PgBackend::new(f.clone(), "ANY 1 (*)", Some(follow()));
            let b = backend();
            assert_eq!(b.role_position().await.unwrap_err().status(), 501);
            assert_eq!(b.replication_mode(), ReplicationMode::Logical);
            assert_eq!(backend().make_writable(&promotion()).await.unwrap_err().status(), 501);
            assert_eq!(backend().restored_from().await.unwrap_err().status(), 501);
            assert!(f.0.lock().unwrap().log.is_empty());
            b.fence_writes().await.unwrap();
            let (role, pos, _) = b.role_position().await.unwrap();
            assert_eq!((role, pos), (Role::Replica, if disabled { 0 } else { 21 }));
            {
                let mut p = f.0.lock().unwrap();
                assert_eq!(p.live["default_transaction_read_only"], "on");
                assert_eq!(p.live["synchronous_standby_names"], FENCED_SYNC);
                assert!(p.log.iter().any(|q| q == DROP_WRITERS));
                p.recovery = true;
                p.log.clear();
            }
            assert_eq!(backend().follow_physical("192.0.2.1:5432", Some(&local_arch())).await.unwrap_err().status(), 501);
            assert_eq!(backend().make_writable(&promotion()).await.unwrap_err().status(), 501);
            let p = f.0.lock().unwrap();
            assert!(p.recovery && p.log.is_empty());
            assert_eq!(p.live["primary_conninfo"], "");
        }
    }

    #[tokio::test]
    async fn a_held_subscriber_with_a_backup_label_never_proves_physical_reseed() {
        use crate::ha::hooks::{Fence, FenceRecord, Hook};

        let d = tempfile::tempdir().unwrap();
        let fence = Fence::new(d.path().join("fence"));
        let record = FenceRecord { epoch: 1, holder: "a".into(), reseed_above: Some(1), fenced_at_unix: None };
        fence.persist(record.clone()).unwrap();
        let f = fake(true, 500);
        {
            let mut p = f.0.lock().unwrap();
            p.timeline = 2;
            p.backup = Some(2);
            p.subscription_disabled = true;
        }
        let h = Hook::new("evo", fence, PgBackend::new(f.clone(), "ANY 1 (*)", None));
        assert_eq!(h.position().await.unwrap_err().status(), 501);
        let p = h.position().await.unwrap();
        assert_eq!((p.role, p.replication_mode), (Role::Replica, ReplicationMode::Logical));
        assert!(!p.ready && !p.reseeded && p.timeline.is_none());
        let (_, _, timeline, label) = h.backend.role_position_and_backup().await.unwrap();
        assert!(timeline.is_none() && label.unwrap().is_none());
        assert_eq!(h.promote(&promotion()).await.unwrap_err().status(), 501);
        assert_eq!(h.read_fence().unwrap(), record);
        let p = f.0.lock().unwrap();
        assert_eq!(p.physical_queries, 1);
        assert!(p.recovery && p.log.is_empty());
    }

    #[tokio::test]
    async fn denied_subscription_catalog_blocks_promotion_but_never_blocks_the_fence() {
        let f = fake(false, 500);
        f.0.lock().unwrap().catalog_denied = true;
        let b = PgBackend::new(f.clone(), "ANY 1 (*)", None);
        assert!(b.role_position().await.is_err());
        assert!(b.make_writable(&promotion()).await.is_err());
        b.fence_writes().await.unwrap();
        let p = f.0.lock().unwrap();
        assert_eq!(p.live["default_transaction_read_only"], "on");
        assert_eq!(p.live["synchronous_standby_names"], FENCED_SYNC);
        assert_eq!(p.unchecked, p.log);
    }

    #[tokio::test]
    async fn same_arch_follow_continues_using_physical_primary_conninfo() {
        for arch in ["amd64", "arm64"] {
            let f = fake(true, 500);
            let b = PgBackend::new(f.clone(), "ANY 1 (evo_standby, van_standby)", Some(follow()))
                .with_arch(arch);
            b.follow_with_arch("10.0.0.57:5432", Some(arch)).await.unwrap();
            assert_eq!(b.replication_mode(), ReplicationMode::Physical);
            assert!(
                f.0.lock().unwrap().live["primary_conninfo"].contains("hostaddr='10.0.0.57' port='5432'"),
                "same-arch follow must continue setting primary_conninfo"
            );
        }
    }
}

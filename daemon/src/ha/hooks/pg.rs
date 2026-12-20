// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! PG hook. Fenced means two things at once: the server is read-only, and no
//! commit can be acknowledged (a synchronous standby that does not exist). A
//! session that turns read-only off still cannot get a commit acknowledged.

use super::{Backend, BoxFut, Call, HookError, Role};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

/// A synchronous standby that never exists: a commit waits for it forever.
const FENCED_SYNC: &str = "FIRST 1 (hanzo_fenced)";

/// What every SQL member pins its libpq to (the `OPENSSL_CONF` of the sql manifest):
/// ML-KEM-1024 alone, the one group the server accepts. libpq offers OpenSSL's own list
/// otherwise, which does not carry it, and a handshake the server cannot take ends there.
const PQ_GROUPS: &str = "openssl_conf = tls_conf\n[tls_conf]\nssl_conf = tls_sect\n[tls_sect]\nsystem_default = pq_groups\n[pq_groups]\nGroups = MLKEM1024\n";

/// One connection's worth of SQL. Each call runs on a fresh session so a
/// verification never reads a stale one.
pub trait Sql: Send + Sync {
    fn exec<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<(), HookError>>;
    fn rows<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<Vec<Vec<String>>, HookError>>;
}

/// Configuration for automated `pg_rewind` when a demoted primary rejoins a new writer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgRewindConfig {
    /// Local PostgreSQL data directory (`PGDATA`). Must contain `PG_VERSION`.
    pub pg_data_dir: PathBuf,
    /// Path or binary name for `pg_rewind` (default `pg_rewind`).
    pub pg_rewind_bin: PathBuf,
    /// Path or binary name for `pg_ctl` (default `pg_ctl`).
    pub pg_ctl_bin: PathBuf,
    /// Optional libpq conninfo template (`{host}`, `{port}`) for `pg_rewind --source-server`.
    /// Defaults to `PgBackend::follow_conninfo` when unset.
    pub source_conninfo: Option<String>,
    /// Maximum time allowed per `pg_ctl` / `pg_rewind` invocation.
    pub timeout: Duration,
    /// Where the OpenSSL config that pins the commands' libpq to ML-KEM-1024 is written.
    pub openssl_conf: PathBuf,
}

impl PgRewindConfig {
    pub fn new(pg_data_dir: impl Into<PathBuf>) -> Self {
        Self {
            pg_data_dir: pg_data_dir.into(),
            pg_rewind_bin: PathBuf::from("pg_rewind"),
            pg_ctl_bin: PathBuf::from("pg_ctl"),
            source_conninfo: None,
            timeout: Duration::from_secs(90),
            openssl_conf: crate::paths::data().join("pg-openssl.cnf"),
        }
    }

    pub fn from_env(get: &dyn Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let Some(dir) = get("HANZO_HA_PG_DATA_DIR").map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) else {
            return Ok(None);
        };
        let pg_rewind_bin = get("HANZO_HA_PG_REWIND_BIN")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "pg_rewind".into());
        let pg_ctl_bin = get("HANZO_HA_PG_CTL_BIN")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "pg_ctl".into());
        let source_conninfo = get("HANZO_HA_PG_REWIND_SOURCE_CONNINFO")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let timeout_secs = match get("HANZO_HA_PG_REWIND_TIMEOUT_SECS")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
        {
            Some(v) => v
                .parse::<u64>()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| format!("HANZO_HA_PG_REWIND_TIMEOUT_SECS={v:?} must be a positive integer"))?,
            None => 90,
        };
        Ok(Some(Self {
            pg_data_dir: PathBuf::from(dir),
            pg_rewind_bin: PathBuf::from(pg_rewind_bin),
            pg_ctl_bin: PathBuf::from(pg_ctl_bin),
            source_conninfo,
            timeout: Duration::from_secs(timeout_secs),
            openssl_conf: crate::paths::data().join("pg-openssl.cnf"),
        }))
    }
}

pub struct PgBackend<S: Sql> {
    pub sql: S,
    /// synchronous_standby_names once writable; the engine's own durability floor.
    pub sync_names: String,
    /// `primary_conninfo` for a standby following a new writer; `{host}` and `{port}` are filled.
    pub follow_conninfo: Option<String>,
    /// Optional `pg_rewind` configuration for demoted primaries rejoining a new writer.
    pub rewind: Option<PgRewindConfig>,
    /// Physical replication slots ensured on promotion (`HANZO_HA_PG_REPLICATION_SLOTS`).
    pub replication_slots: Vec<String>,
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

impl<S: Sql> PgBackend<S> {
    pub fn new(sql: S, sync_names: impl Into<String>, follow_conninfo: Option<String>) -> Self {
        PgBackend {
            sql,
            sync_names: sync_names.into(),
            follow_conninfo,
            rewind: None,
            replication_slots: Vec::new(),
            settle: Duration::from_secs(10),
        }
    }

    pub fn with_rewind(mut self, rewind: Option<PgRewindConfig>) -> Self {
        self.rewind = rewind;
        self
    }

    pub fn with_replication_slots(mut self, slots: Vec<String>) -> Self {
        self.replication_slots = slots;
        self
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

    async fn in_recovery(&self) -> Result<bool, HookError> {
        let r = self.sql.rows("SELECT pg_is_in_recovery()::text").await?;
        Ok(r.first().and_then(|r| r.first()).map(String::as_str) == Some("true"))
    }

    async fn wait_for_recovery(&self) -> Result<(), HookError> {
        let deadline = tokio::time::Instant::now() + self.settle;
        loop {
            match self.in_recovery().await {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    // Fail closed immediately if PG restarted as a primary instead of standby.
                    let _ = self.fence_writes().await;
                    return Err(HookError::Engine(
                        "post-rewind PostgreSQL started outside recovery; re-fenced".into(),
                    ));
                }
                Err(e) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(e);
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn rewind_and_follow(
        &self,
        rewind: &PgRewindConfig,
        source_ci: &str,
        follow_ci: &str,
    ) -> Result<(), HookError> {
        if !rewind.pg_data_dir.join("PG_VERSION").is_file() {
            return Err(HookError::Engine(format!(
                "pg_rewind refused: {} is not a PostgreSQL data directory (missing PG_VERSION)",
                rewind.pg_data_dir.display()
            )));
        }

        // pg_rewind and the walreceiver of the server pg_ctl starts are libpq clients of the
        // winning primary: they offer the one group it takes, or they are refused.
        tokio::fs::write(&rewind.openssl_conf, PQ_GROUPS)
            .await
            .map_err(|e| HookError::Engine(format!("write {}: {e}", rewind.openssl_conf.display())))?;
        let conf = rewind.openssl_conf.as_path();

        // Clean fast shutdown so PG writes its shutdown checkpoint before pg_rewind.
        let stop_args = pg_ctl_stop_args(&rewind.pg_data_dir);
        run_pg_cmd(&rewind.pg_ctl_bin, &stop_args, rewind.timeout, "pg_ctl stop", conf).await?;

        // Rewind diverged blocks from the winning primary.
        let rewind_args = pg_rewind_args(&rewind.pg_data_dir, source_ci);
        run_pg_cmd(&rewind.pg_rewind_bin, &rewind_args, rewind.timeout, "pg_rewind", conf).await?;

        // Mark as standby and point primary_conninfo at the winning primary.
        write_standby_config(&rewind.pg_data_dir, follow_ci).await?;

        // Restart PostgreSQL into streaming recovery.
        let start_args = pg_ctl_start_args(&rewind.pg_data_dir);
        run_pg_cmd(&rewind.pg_ctl_bin, &start_args, rewind.timeout, "pg_ctl start", conf).await?;

        // Verify PostgreSQL came back in recovery with the requested primary_conninfo.
        self.wait_for_recovery().await?;
        let want = follow_ci.to_string();
        self.settled("primary_conninfo", move |v| v == want).await
    }
}

pub(crate) fn quote_lit(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub(crate) fn quote_conf_lit(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "''"))
}

pub(crate) fn pg_ctl_stop_args(pg_data_dir: &Path) -> Vec<String> {
    vec![
        "-D".into(),
        pg_data_dir.to_string_lossy().into_owned(),
        "-m".into(),
        "fast".into(),
        "-w".into(),
        "stop".into(),
    ]
}

pub(crate) fn pg_ctl_start_args(pg_data_dir: &Path) -> Vec<String> {
    vec![
        "-D".into(),
        pg_data_dir.to_string_lossy().into_owned(),
        "-w".into(),
        "start".into(),
    ]
}

pub(crate) fn pg_rewind_args(pg_data_dir: &Path, source_server: &str) -> Vec<String> {
    vec![
        format!("--target-pgdata={}", pg_data_dir.to_string_lossy()),
        format!("--source-server={source_server}"),
    ]
}

async fn run_pg_cmd(
    bin: &Path,
    args: &[String],
    timeout: Duration,
    label: &str,
    openssl_conf: &Path,
) -> Result<(), HookError> {
    let fut = Command::new(bin).args(args).env("OPENSSL_CONF", openssl_conf).output();
    let out = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| HookError::Engine(format!("{label} timed out after {}s", timeout.as_secs())))?
        .map_err(|e| HookError::Engine(format!("{label} exec ({}): {e}", bin.display())))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = stderr.trim();
        let code = out.status.code().map(|c| c.to_string()).unwrap_or_else(|| "signal".into());
        return Err(HookError::Engine(if detail.is_empty() {
            format!("{label} failed (exit {code})")
        } else {
            format!("{label} failed (exit {code}): {detail}")
        }));
    }
    Ok(())
}

/// Write `standby.signal` and update `primary_conninfo` in `postgresql.auto.conf`,
/// preserving all other settings (including `synchronous_standby_names`).
pub(crate) async fn write_standby_config(pg_data_dir: &Path, primary_conninfo: &str) -> Result<(), HookError> {
    if primary_conninfo.contains('\n') || primary_conninfo.contains('\r') {
        return Err(HookError::Unsupported("primary_conninfo must not contain newlines".into()));
    }
    let signal_path = pg_data_dir.join("standby.signal");
    tokio::fs::write(&signal_path, b"")
        .await
        .map_err(|e| HookError::Engine(format!("write standby.signal: {e}")))?;

    let auto_conf = pg_data_dir.join("postgresql.auto.conf");
    let existing = match tokio::fs::read_to_string(&auto_conf).await {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(HookError::Engine(format!("read postgresql.auto.conf: {e}"))),
    };
    let mut lines: Vec<String> = existing
        .lines()
        .filter(|l| {
            let trimmed = l.trim_start();
            !trimmed.starts_with("primary_conninfo")
                || !trimmed["primary_conninfo".len()..]
                    .trim_start()
                    .starts_with('=')
        })
        .map(str::to_string)
        .collect();
    lines.push(format!("primary_conninfo = {}", quote_conf_lit(primary_conninfo)));
    let mut body = lines.join("\n");
    body.push('\n');

    let tmp_path = pg_data_dir.join("postgresql.auto.conf.hanzo-tmp");
    tokio::fs::write(&tmp_path, body.as_bytes())
        .await
        .map_err(|e| HookError::Engine(format!("write postgresql.auto.conf tmp: {e}")))?;
    tokio::fs::rename(&tmp_path, &auto_conf)
        .await
        .map_err(|e| HookError::Engine(format!("rename postgresql.auto.conf: {e}")))?;
    Ok(())
}

impl<S: Sql> Backend for PgBackend<S> {
    fn role_position(&self) -> BoxFut<'_, Result<(Role, u64), HookError>> {
        Box::pin(async move {
            let r = self
                .sql
                .rows(
                    "SELECT pg_is_in_recovery()::text, (CASE WHEN pg_is_in_recovery() \
                     THEN pg_last_wal_replay_lsn() ELSE pg_current_wal_flush_lsn() END - '0/0'::pg_lsn)::numeric::text",
                )
                .await?;
            let row = r.first().ok_or_else(|| HookError::Engine("no position row".into()))?;
            let role = if row[0] == "true" { Role::Replica } else { Role::Primary };
            let pos = row[1]
                .split('.')
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(|| HookError::Engine(format!("bad lsn {:?}", row[1])))?;
            Ok((role, pos))
        })
    }

    fn fence_writes(&self) -> BoxFut<'_, Result<(), HookError>> {
        Box::pin(async move {
            if self.in_recovery().await? {
                return Ok(()); // a standby refuses writes by being one
            }
            self.sql.exec("ALTER SYSTEM SET default_transaction_read_only = 'on'").await?;
            self.sql.exec(&format!("ALTER SYSTEM SET synchronous_standby_names = {}", quote_lit(FENCED_SYNC))).await?;
            self.sql.exec("SELECT pg_reload_conf()").await?;
            self.settled("default_transaction_read_only", |v| v == "on").await?;
            self.settled("synchronous_standby_names", |v| v.contains("hanzo_fenced")).await?;
            // Drop the writers already connected; walsenders are not client backends.
            self.sql
                .exec(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                     WHERE pid <> pg_backend_pid() AND backend_type = 'client backend'",
                )
                .await?;
            Ok(())
        })
    }

    fn make_writable<'a>(&'a self, _call: &'a Call) -> BoxFut<'a, Result<(), HookError>> {
        Box::pin(async move {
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
                let q = quote_lit(slot);
                let sql = format!(
                    "SELECT pg_create_physical_replication_slot({q}) \
                     WHERE NOT EXISTS (SELECT 1 FROM pg_replication_slots WHERE slot_name = {q})"
                );
                self.sql.exec(&sql).await?;
            }
            Ok(())
        })
    }

    fn follow<'a>(&'a self, addr: &'a str) -> BoxFut<'a, Result<(), HookError>> {
        Box::pin(async move {
            let tpl = self
                .follow_conninfo
                .as_ref()
                .ok_or_else(|| HookError::Unsupported("no follow conninfo configured".into()))?;
            let (h, p) = addr
                .rsplit_once(':')
                .filter(|(h, p)| !h.is_empty() && p.parse::<u16>().map(|n| n > 0).unwrap_or(false))
                .ok_or_else(|| HookError::Unsupported(format!("follow {addr:?}: want host:port")))?;
            let ci = tpl.replace("{host}", h).replace("{port}", p);
            if !self.in_recovery().await? {
                let Some(rewind) = &self.rewind else {
                    return Err(HookError::Unsupported(
                        "a demoted primary rejoins through pg_rewind, but HANZO_HA_PG_DATA_DIR is not configured".into(),
                    ));
                };
                let source_tpl = rewind.source_conninfo.as_deref().unwrap_or(tpl.as_str());
                let source_ci = source_tpl.replace("{host}", h).replace("{port}", p);
                return self.rewind_and_follow(rewind, &source_ci, &ci).await;
            }
            self.sql.exec(&format!("ALTER SYSTEM SET primary_conninfo = {}", quote_lit(&ci))).await?;
            self.sql.exec("SELECT pg_reload_conf()").await?;
            self.settled("primary_conninfo", move |v| v == ci).await
        })
    }
}

/// Real sessions over tokio-postgres, conninfo read from a file at each call.
pub struct PgSessions {
    pub conninfo_file: PathBuf,
    pub timeout: Duration,
}

impl PgSessions {
    async fn client(&self) -> Result<tokio_postgres::Client, HookError> {
        let ci = tokio::fs::read_to_string(&self.conninfo_file)
            .await
            .map_err(|e| HookError::Engine(format!("conninfo: {e}")))?;
        let mut cfg: tokio_postgres::Config =
            ci.trim().parse().map_err(|e| HookError::Engine(format!("conninfo: {e}")))?;
        cfg.connect_timeout(self.timeout);
        let (client, conn) = cfg
            .connect(tokio_postgres::NoTls)
            .await
            .map_err(|e| HookError::Engine(format!("pg connect: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(client)
    }
}

impl Sql for PgSessions {
    fn exec<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<(), HookError>> {
        Box::pin(async move {
            let c = self.client().await?;
            tokio::time::timeout(self.timeout * 12, c.simple_query(sql))
                .await
                .map_err(|_| HookError::Engine("pg timed out".into()))?
                // A terminated session answers with an error; that is the effect asked for.
                .or_else(|e| if sql.contains("pg_terminate_backend") { Ok(Vec::new()) } else { Err(e) })
                .map_err(|e| HookError::Engine(format!("pg: {e}")))?;
            Ok(())
        })
    }

    fn rows<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<Vec<Vec<String>>, HookError>> {
        Box::pin(async move {
            let c = self.client().await?;
            let msgs = tokio::time::timeout(self.timeout, c.simple_query(sql))
                .await
                .map_err(|_| HookError::Engine("pg timed out".into()))?
                .map_err(|e| HookError::Engine(format!("pg: {e}")))?;
            Ok(msgs
                .into_iter()
                .filter_map(|m| match m {
                    tokio_postgres::SimpleQueryMessage::Row(r) => {
                        Some((0..r.len()).map(|i| r.get(i).unwrap_or("").to_string()).collect())
                    }
                    _ => None,
                })
                .collect())
        })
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
        pub pending: Vec<(String, Option<String>)>,
        pub live: std::collections::HashMap<String, String>,
        pub log: Vec<String>,
    }

    #[derive(Clone)]
    pub struct Fake(pub Arc<Mutex<FakePg>>);

    pub fn fake(recovery: bool, lsn: u64) -> Fake {
        let mut p = FakePg { recovery, lsn, ..Default::default() };
        p.live.insert("default_transaction_read_only".into(), if recovery { "on".into() } else { "off".into() });
        p.live.insert("synchronous_standby_names".into(), "ANY 1 (*)".into());
        p.live.insert("primary_conninfo".into(), "".into());
        Fake(Arc::new(Mutex::new(p)))
    }

    fn lit(sql: &str) -> String {
        let a = sql.find('\'').unwrap() + 1;
        let b = sql.rfind('\'').unwrap();
        sql[a..b].replace("''", "'")
    }

    impl Sql for Fake {
        fn exec<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<(), HookError>> {
            Box::pin(async move {
                let mut p = self.0.lock().unwrap();
                p.log.push(sql.to_string());
                if let Some(rest) = sql.strip_prefix("ALTER SYSTEM SET ") {
                    let name = rest.split_whitespace().next().unwrap().to_string();
                    p.pending.push((name, Some(lit(sql))));
                } else if let Some(rest) = sql.strip_prefix("ALTER SYSTEM RESET ") {
                    p.pending.push((rest.trim().to_string(), None));
                } else if sql.starts_with("SELECT pg_reload_conf") {
                    let pend: Vec<_> = p.pending.drain(..).collect();
                    let reset = if p.recovery { "on" } else { "off" };
                    for (k, v) in pend {
                        match v {
                            Some(v) => p.live.insert(k, v),
                            None => p.live.insert(k, reset.to_string()),
                        };
                    }
                } else if sql.starts_with("SELECT pg_promote") {
                    p.recovery = false;
                }
                Ok(())
            })
        }

        fn rows<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<Vec<Vec<String>>, HookError>> {
            Box::pin(async move {
                let p = self.0.lock().unwrap();
                if sql.starts_with("SELECT current_setting('") {
                    let name = sql.split('\'').nth(1).unwrap();
                    let v = if name == "transaction_read_only" {
                        p.live.get("default_transaction_read_only").cloned().unwrap_or_default()
                    } else {
                        p.live.get(name).cloned().unwrap_or_default()
                    };
                    return Ok(vec![vec![v]]);
                }
                if sql.starts_with("SELECT pg_is_in_recovery()::text,") {
                    return Ok(vec![vec![p.recovery.to_string(), p.lsn.to_string()]]);
                }
                if sql.starts_with("SELECT pg_is_in_recovery()::text") {
                    return Ok(vec![vec![p.recovery.to_string()]]);
                }
                Err(HookError::Engine(format!("fake: unhandled {sql}")))
            })
        }
    }

    #[test]
    fn literals_are_quoted() {
        assert_eq!(quote_lit("a'b"), "'a''b'");
        assert_eq!(quote_conf_lit(r"a\b'c"), r"'a\\b''c'");
    }

    #[test]
    fn rewind_command_arguments_and_env_parsing() {
        let dir = Path::new("/var/lib/postgresql/16/main");
        assert_eq!(
            pg_ctl_stop_args(dir),
            vec!["-D", "/var/lib/postgresql/16/main", "-m", "fast", "-w", "stop"]
        );
        assert_eq!(
            pg_ctl_start_args(dir),
            vec!["-D", "/var/lib/postgresql/16/main", "-w", "start"]
        );
        assert_eq!(
            pg_rewind_args(dir, "host=10.0.0.57 port=5432 user=rewind"),
            vec![
                "--target-pgdata=/var/lib/postgresql/16/main",
                "--source-server=host=10.0.0.57 port=5432 user=rewind",
            ]
        );

        let empty = |_: &str| None;
        assert_eq!(PgRewindConfig::from_env(&empty).unwrap(), None);

        let cfg = PgRewindConfig::from_env(&|k| match k {
            "HANZO_HA_PG_DATA_DIR" => Some("/pgdata".into()),
            "HANZO_HA_PG_REWIND_BIN" => Some("/usr/lib/postgresql/16/bin/pg_rewind".into()),
            "HANZO_HA_PG_CTL_BIN" => Some("/usr/lib/postgresql/16/bin/pg_ctl".into()),
            "HANZO_HA_PG_REWIND_SOURCE_CONNINFO" => Some("host={host} port={port} user=postgres".into()),
            "HANZO_HA_PG_REWIND_TIMEOUT_SECS" => Some("45".into()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        assert_eq!(cfg.pg_data_dir, PathBuf::from("/pgdata"));
        assert_eq!(cfg.pg_rewind_bin, PathBuf::from("/usr/lib/postgresql/16/bin/pg_rewind"));
        assert_eq!(cfg.pg_ctl_bin, PathBuf::from("/usr/lib/postgresql/16/bin/pg_ctl"));
        assert_eq!(cfg.source_conninfo.as_deref(), Some("host={host} port={port} user=postgres"));
        assert_eq!(cfg.timeout, Duration::from_secs(45));
    }

    #[tokio::test]
    async fn write_standby_config_preserves_sync_standby_names_and_updates_primary_conninfo() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("postgresql.auto.conf"),
            "# Do not edit\nsynchronous_standby_names = 'ANY 1 (evo_standby, van_standby)'\nprimary_conninfo = 'host=10.0.0.19 port=5432'\n",
        )
        .unwrap();

        write_standby_config(d.path(), "host=10.0.0.57 port=5432 user=repl").await.unwrap();
        assert!(d.path().join("standby.signal").is_file());
        let conf = std::fs::read_to_string(d.path().join("postgresql.auto.conf")).unwrap();
        assert!(conf.contains("synchronous_standby_names = 'ANY 1 (evo_standby, van_standby)'"));
        assert!(!conf.contains("10.0.0.19"));
        assert!(conf.contains("primary_conninfo = 'host=10.0.0.57 port=5432 user=repl'"));

        assert!(write_standby_config(d.path(), "host=10.0.0.57\nport=5432").await.is_err());
    }

    #[tokio::test]
    async fn follow_refuses_cleanly_when_pg_data_dir_unconfigured_or_invalid() {
        let f = fake(false, 500);
        let b = PgBackend::new(
            f.clone(),
            "ANY 1 (evo_standby, van_standby)",
            Some("host={host} port={port} user=repl".into()),
        );
        let err = b.follow("10.0.0.57:5432").await.unwrap_err();
        assert_eq!(err.status(), 501);
        assert!(err.message().contains("HANZO_HA_PG_DATA_DIR"));

        // Empty directory missing PG_VERSION must be refused without executing pg_ctl/pg_rewind.
        let bad_dir = tempfile::tempdir().unwrap();
        let b2 = PgBackend::new(
            f,
            "ANY 1 (evo_standby, van_standby)",
            Some("host={host} port={port} user=repl".into()),
        )
        .with_rewind(Some(PgRewindConfig::new(bad_dir.path())));
        let err2 = b2.follow("10.0.0.57:5432").await.unwrap_err();
        assert_eq!(err2.status(), 502);
        assert!(err2.message().contains("PG_VERSION"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn follow_executes_pg_rewind_writes_standby_config_and_restarts_into_recovery() {
        use std::os::unix::fs::PermissionsExt;

        /// SQL stub that inspects PGDATA files after a simulated `pg_ctl start`.
        struct DiskBackedPg {
            pgdata: PathBuf,
            started_marker: PathBuf,
        }
        impl Sql for DiskBackedPg {
            fn exec<'a>(&'a self, _sql: &'a str) -> BoxFut<'a, Result<(), HookError>> {
                Box::pin(async { Ok(()) })
            }
            fn rows<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<Vec<Vec<String>>, HookError>> {
                Box::pin(async move {
                    let in_rec = self.started_marker.is_file() && self.pgdata.join("standby.signal").is_file();
                    if sql.starts_with("SELECT pg_is_in_recovery()::text") {
                        return Ok(vec![vec![in_rec.to_string()]]);
                    }
                    if sql == "SELECT current_setting('primary_conninfo')" {
                        let conf = std::fs::read_to_string(self.pgdata.join("postgresql.auto.conf"))
                            .unwrap_or_default();
                        let val = conf
                            .lines()
                            .rev()
                            .find_map(|l| l.trim().strip_prefix("primary_conninfo = "))
                            .map(|v| v.trim_matches('\'').replace("''", "'"))
                            .unwrap_or_default();
                        return Ok(vec![vec![val]]);
                    }
                    Err(HookError::Engine(format!("unhandled {sql}")))
                })
            }
        }

        let d = tempfile::tempdir().unwrap();
        let pgdata = d.path().join("pgdata");
        std::fs::create_dir_all(&pgdata).unwrap();
        std::fs::write(pgdata.join("PG_VERSION"), "16\n").unwrap();
        std::fs::write(
            pgdata.join("postgresql.auto.conf"),
            "synchronous_standby_names = 'ANY 1 (evo_standby, van_standby)'\n",
        )
        .unwrap();

        let log_file = d.path().join("cmd.log");
        let started_marker = d.path().join("pg.started");
        let pg_ctl_script = d.path().join("fake-pg_ctl");
        let pg_rewind_script = d.path().join("fake-pg_rewind");

        std::fs::write(
            &pg_ctl_script,
            format!(
                "#!/bin/sh\necho \"pg_ctl $*\" >> \"{}\"\ncase \"$*\" in\n  *stop*) rm -f \"{}\" ;;\n  *start*) touch \"{}\" ;;\nesac\nexit 0\n",
                log_file.display(),
                started_marker.display(),
                started_marker.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&pg_ctl_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::fs::write(
            &pg_rewind_script,
            format!(
                "#!/bin/sh\necho \"pg_rewind $*\" >> \"{}\"\ngrep -q '^Groups = MLKEM1024$' \"$OPENSSL_CONF\" || exit 7\nexit 0\n",
                log_file.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&pg_rewind_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let rewind_cfg = PgRewindConfig {
            pg_data_dir: pgdata.clone(),
            pg_rewind_bin: pg_rewind_script.clone(),
            pg_ctl_bin: pg_ctl_script.clone(),
            source_conninfo: Some("host={host} port={port} user=rewind".into()),
            timeout: Duration::from_secs(10),
            openssl_conf: d.path().join("pg-openssl.cnf"),
        };
        let backend = PgBackend::new(
            DiskBackedPg { pgdata: pgdata.clone(), started_marker: started_marker.clone() },
            "ANY 1 (evo_standby, van_standby)",
            Some("host={host} port={port} user=repl".into()),
        )
        .with_rewind(Some(rewind_cfg));

        backend.follow("10.0.0.57:5432").await.unwrap();

        let commands: Vec<String> = std::fs::read_to_string(&log_file)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(commands.len(), 3);
        assert_eq!(commands[0], format!("pg_ctl -D {} -m fast -w stop", pgdata.display()));
        assert_eq!(
            commands[1],
            format!(
                "pg_rewind --target-pgdata={} --source-server=host=10.0.0.57 port=5432 user=rewind",
                pgdata.display()
            )
        );
        assert_eq!(commands[2], format!("pg_ctl -D {} -w start", pgdata.display()));
        assert!(pgdata.join("standby.signal").is_file());
        // The fake pg_rewind exits non-zero unless its OPENSSL_CONF names ML-KEM-1024 alone.
        let pinned = std::fs::read_to_string(d.path().join("pg-openssl.cnf")).unwrap();
        assert!(pinned.contains("Groups = MLKEM1024\n") && !pinned.contains("X25519"), "{pinned}");
        let conf = std::fs::read_to_string(pgdata.join("postgresql.auto.conf")).unwrap();
        assert!(conf.contains("synchronous_standby_names = 'ANY 1 (evo_standby, van_standby)'"));
        assert!(conf.contains("primary_conninfo = 'host=10.0.0.57 port=5432 user=repl'"));

        // Failure path: if pg_rewind fails, pg_ctl start must NOT run (server stays fenced/stopped).
        std::fs::write(&log_file, "").unwrap();
        std::fs::remove_file(&started_marker).unwrap();
        std::fs::remove_file(pgdata.join("standby.signal")).unwrap();
        std::fs::write(&pg_rewind_script, "#!/bin/sh\necho 'diverged too far' >&2\nexit 1\n").unwrap();
        let err = backend.follow("10.0.0.57:5432").await.unwrap_err();
        assert_eq!(err.status(), 502);
        assert!(err.message().contains("pg_rewind failed"));
        assert!(!started_marker.exists(), "must remain stopped/fenced after pg_rewind failure");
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
        };
        b.make_writable(&c).await.unwrap();
        let log = f.0.lock().unwrap().log.clone();
        for slot in ["sql_0", "sql_1", "sql_2"] {
            assert!(
                log.iter().any(|q| q.contains(&format!("pg_create_physical_replication_slot('{slot}')"))),
                "missing slot creation for {slot}: {log:?}"
            );
        }
    }
}

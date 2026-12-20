// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! PG hook. Fenced means two things at once: the server is read-only, and no
//! commit can be acknowledged (a synchronous standby that does not exist). A
//! session that turns read-only off still cannot get a commit acknowledged.

use super::{Backend, BoxFut, Call, HookError, Role};
use crate::ha::pg_tls::{conninfo_of, pairs};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// A synchronous standby that never exists: a commit waits for it forever.
const FENCED_SYNC: &str = "FIRST 1 (hanzo_fenced)";

/// What the hook runs to read the timeline its volume's base backup began on. It calls the one function a
/// superuser provisions (`provision.sql`) rather than `pg_read_file`, which reads any file of the data directory
/// and which its role holds no `EXECUTE` on.
const BACKUP_TIMELINE: &str = "SELECT hanzo_ha.backup_label_timeline()";

/// The SQL a superuser runs to give the hook's role that function, and nothing else, on the engine.
#[cfg(test)]
pub(crate) const PROVISION: &str = include_str!("provision.sql");

/// One connection's worth of SQL. Each call runs on a fresh session so a
/// verification never reads a stale one.
pub trait Sql: Send + Sync {
    fn exec<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<(), HookError>>;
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
/// name). Nothing else in it is a placeholder.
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

pub struct PgBackend<S: Sql> {
    pub sql: S,
    /// synchronous_standby_names once writable; the engine's own durability floor.
    pub sync_names: String,
    /// `primary_conninfo` for a standby following a new writer.
    pub follow_conninfo: Option<FollowTemplate>,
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
    pub fn new(sql: S, sync_names: impl Into<String>, follow_conninfo: Option<FollowTemplate>) -> Self {
        PgBackend {
            sql,
            sync_names: sync_names.into(),
            follow_conninfo,
            replication_slots: Vec::new(),
            settle: Duration::from_secs(10),
        }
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
}

pub(crate) fn quote_lit(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

impl<S: Sql> Backend for PgBackend<S> {
    fn role_position(&self) -> BoxFut<'_, Result<(Role, u64, Option<u64>), HookError>> {
        Box::pin(async move {
            // The timeline is the newest one any WAL segment on disk carries: the
            // segment name leads with it, in hex. A checkpoint's timeline lags on a standby.
            let r = self
                .sql
                .rows(
                    "SELECT pg_is_in_recovery()::text, (CASE WHEN pg_is_in_recovery() \
                     THEN pg_last_wal_replay_lsn() ELSE pg_current_wal_flush_lsn() END - '0/0'::pg_lsn)::numeric::text, \
                     (SELECT coalesce(max(substr(name, 1, 8)), '') FROM pg_ls_waldir() WHERE name ~ '^[0-9A-F]{24}$')",
                )
                .await?;
            let row = r.first().filter(|r| r.len() == 3).ok_or_else(|| HookError::Engine("no position row".into()))?;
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

    /// A volume restored from a base backup keeps the label of it beside the data
    /// (`backup_label.old`), and the label names the timeline the backup began on. A
    /// volume that was never restored has none; a role that cannot call the function that
    /// reads it (`provision.sql`) gets an error.
    fn restored_from(&self) -> BoxFut<'_, Result<Option<u64>, HookError>> {
        Box::pin(async move {
            let r = self.sql.rows(BACKUP_TIMELINE).await?;
            let row = r.first().filter(|r| r.len() == 1).ok_or_else(|| HookError::Engine("no backup label row".into()))?;
            if row[0].is_empty() {
                return Ok(None);
            }
            row[0]
                .parse::<u64>()
                .ok()
                .filter(|t| *t > 0)
                .map(Some)
                .ok_or_else(|| HookError::Engine(format!("bad backup timeline {:?}", row[0])))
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
            let ci = tpl.render(addr).map_err(HookError::Unsupported)?;
            if !self.in_recovery().await? {
                return Err(HookError::Unsupported(
                    "a demoted primary stays fenced until its volume is re-seeded from the new writer".into(),
                ));
            }
            self.sql.exec(&format!("ALTER SYSTEM SET primary_conninfo = {}", quote_lit(&ci))).await?;
            self.sql.exec("SELECT pg_reload_conf()").await?;
            self.settled("primary_conninfo", move |v| v == ci).await
        })
    }
}

/// Real sessions over `pg_tls`, conninfo read from a file at each call.
pub struct PgSessions {
    pub conninfo_file: PathBuf,
    pub timeout: Duration,
}

impl PgSessions {
    async fn client(&self) -> Result<tokio_postgres::Client, HookError> {
        let ci = tokio::fs::read_to_string(&self.conninfo_file)
            .await
            .map_err(|e| HookError::Engine(format!("conninfo: {e}")))?;
        let (client, conn) = crate::ha::pg_tls::connect(&ci, self.timeout)
            .await
            .map_err(|e| HookError::Engine(e.to_string()))?;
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
        /// The newest timeline in `pg_wal`; a promotion starts the next one.
        pub timeline: u64,
        /// The timeline the volume's base backup began on, if the volume was restored from one.
        pub backup: Option<u64>,
        /// The role may not read the data directory's files.
        pub no_files: bool,
        /// The server does not answer.
        pub down: bool,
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

    impl Sql for Fake {
        fn exec<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<(), HookError>> {
            Box::pin(async move {
                let mut p = self.0.lock().unwrap();
                if p.down {
                    return Err(HookError::Engine("fake: down".into()));
                }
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
                    p.timeline += 1;
                }
                Ok(())
            })
        }

        fn rows<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<Vec<Vec<String>>, HookError>> {
            Box::pin(async move {
                let p = self.0.lock().unwrap();
                if p.down {
                    return Err(HookError::Engine("fake: down".into()));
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
                if sql == BACKUP_TIMELINE {
                    if p.no_files {
                        return Err(HookError::Engine("fake: permission denied for function backup_label_timeline".into()));
                    }
                    return Ok(vec![vec![p.backup.map(|t| t.to_string()).unwrap_or_default()]]);
                }
                if sql.starts_with("SELECT pg_is_in_recovery()::text,") {
                    return Ok(vec![vec![p.recovery.to_string(), p.lsn.to_string(), format!("{:08X}", p.timeline)]]);
                }
                if sql.starts_with("SELECT pg_is_in_recovery()::text") {
                    return Ok(vec![vec![p.recovery.to_string()]]);
                }
                Err(HookError::Engine(format!("fake: unhandled {sql}")))
            })
        }
    }

    #[test]
    fn the_hook_reads_the_data_directory_through_one_function_and_holds_no_grant_on_pg_read_file() {
        assert_eq!(BACKUP_TIMELINE, "SELECT hanzo_ha.backup_label_timeline()");
        assert!(!BACKUP_TIMELINE.contains("pg_read_file"));
        let code: String = PROVISION.lines().filter(|l| !l.trim_start().starts_with("--")).collect::<Vec<_>>().join("\n");
        assert!(code.contains("CREATE OR REPLACE FUNCTION hanzo_ha.backup_label_timeline() RETURNS text"));
        assert!(code.contains("SECURITY DEFINER"), "the function reads as its superuser owner");
        assert!(code.contains("SET search_path = pg_catalog"), "a definer's search_path is fixed");
        assert!(code.contains("ALTER FUNCTION hanzo_ha.backup_label_timeline() OWNER TO CURRENT_USER"));
        assert!(code.contains("REVOKE ALL ON FUNCTION hanzo_ha.backup_label_timeline() FROM PUBLIC"), "a function is executable by PUBLIC until revoked");
        assert!(code.contains("REVOKE ALL ON SCHEMA hanzo_ha FROM PUBLIC"));
        // The grants are the schema's USAGE and this function's EXECUTE, to the role named at run time.
        let grants: Vec<&str> = code.lines().map(str::trim).filter(|l| l.starts_with("GRANT")).collect();
        assert_eq!(
            grants,
            [
                "GRANT USAGE ON SCHEMA hanzo_ha TO :\"hook_role\";",
                "GRANT EXECUTE ON FUNCTION hanzo_ha.backup_label_timeline() TO :\"hook_role\";"
            ]
        );
        // The one read is of the one file, and only the timeline leaves the function.
        assert_eq!(code.matches("pg_read_file").count(), 1);
        assert!(code.contains("pg_catalog.pg_read_file('backup_label.old', 0, 4096, true)"));
        assert!(code.contains("'START TIMELINE: ([0-9]+)'"));
        assert!(code.contains("rolsuper"), "run as a superuser or not at all");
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
        let err = b.follow("10.0.0.57:5432").await.unwrap_err();
        assert_eq!(err.status(), 501);
        assert!(err.message().contains("re-seeded"));
        assert!(f.0.lock().unwrap().log.is_empty(), "a primary is not reconfigured in place");

        let f = fake(true, 500);
        let b = PgBackend::new(f.clone(), "ANY 1 (evo_standby, van_standby)", Some(follow()));
        b.follow("10.0.0.57:5432").await.unwrap();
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
            let err = b.follow(addr).await.unwrap_err();
            assert_eq!(err.status(), 501, "{addr:?}");
        }
        assert!(f.0.lock().unwrap().log.is_empty(), "nothing reached the engine");
    }

    #[tokio::test]
    async fn an_ipv4_and_an_ipv6_writer_round_trip_into_the_conninfo() {
        for (addr, ip) in [("10.0.0.57:5432", "10.0.0.57"), ("[2001:db8::1]:6432", "2001:db8::1")] {
            let f = fake(true, 500);
            let b = PgBackend::new(f.clone(), "ANY 1 (*)", Some(follow()));
            b.follow(addr).await.unwrap();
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

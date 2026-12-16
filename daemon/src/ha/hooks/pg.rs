// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! PG hook. Fenced means two things at once: the server is read-only, and no
//! commit can be acknowledged (a synchronous standby that does not exist). A
//! session that turns read-only off still cannot get a commit acknowledged.

use super::{Backend, BoxFut, Call, HookError, Role};
use std::path::PathBuf;
use std::time::Duration;

/// A synchronous standby that never exists: a commit waits for it forever.
const FENCED_SYNC: &str = "FIRST 1 (hanzo_fenced)";

/// One connection's worth of SQL. Each call runs on a fresh session so a
/// verification never reads a stale one.
pub trait Sql: Send + Sync {
    fn exec<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<(), HookError>>;
    fn rows<'a>(&'a self, sql: &'a str) -> BoxFut<'a, Result<Vec<Vec<String>>, HookError>>;
}

pub struct PgBackend<S: Sql> {
    pub sql: S,
    /// synchronous_standby_names once writable; the engine's own durability floor.
    pub sync_names: String,
    /// `primary_conninfo` for a standby following a new writer; `{host}` and `{port}` are filled.
    pub follow_conninfo: Option<String>,
    pub settle: Duration,
}

impl<S: Sql> PgBackend<S> {
    pub fn new(sql: S, sync_names: impl Into<String>, follow_conninfo: Option<String>) -> Self {
        PgBackend { sql, sync_names: sync_names.into(), follow_conninfo, settle: Duration::from_secs(10) }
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
            self.settled("transaction_read_only", |v| v == "off").await
        })
    }

    fn follow<'a>(&'a self, addr: &'a str) -> BoxFut<'a, Result<(), HookError>> {
        Box::pin(async move {
            if !self.in_recovery().await? {
                // A demoted primary may hold WAL the new writer never saw; it needs pg_rewind.
                return Err(HookError::Unsupported("a demoted primary rejoins through pg_rewind".into()));
            }
            let tpl = self
                .follow_conninfo
                .as_ref()
                .ok_or_else(|| HookError::Unsupported("no follow conninfo configured".into()))?;
            let (h, p) = addr
                .rsplit_once(':')
                .ok_or_else(|| HookError::Unsupported(format!("follow {addr:?}: want host:port")))?;
            let ci = tpl.replace("{host}", h).replace("{port}", p);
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
    }
}

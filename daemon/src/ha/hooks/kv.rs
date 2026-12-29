// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! KV hook: fence with `min-replicas-to-write`, promote with `REPLICAOF NO ONE`.

use super::{Backend, BackupLabel, BoxFut, Call, HookError, Reading, Role};
use crate::ha::kv_zap::{
    is_zap_kv_url, process_require_pq, resolve_kv_zap_config, split_follow_host_port,
    KvZapClientConfig, KvZapSession, ZapKvValue,
};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// A min-replicas-to-write no cluster can satisfy: every write is refused.
const REFUSE_ALL: &str = "99";
const FENCE_KEY: &str = "hanzo:fenced_epoch";
const PROBE_KEY: &str = "hanzo:fence_probe";
/// The longest a replica may go unheard and the floor still count it.
const MAX_LAG_SECS: u64 = 10;
/// Where a detached replica is pointed: a port nothing listens on.
const NOWHERE: (&str, &str) = ("127.0.0.1", "1");

#[derive(Debug, Clone)]
pub struct KvBackend {
    pub addr: String,
    pub password_file: Option<PathBuf>,
    /// ACL user for `AUTH <user> <password>`; none means the legacy single-argument form.
    pub user: Option<String>,
    /// min-replicas-to-write once writable (the engine's own durability floor).
    pub min_replicas: u32,
    pub timeout: Duration,
    /// When set, speak Pure-PQ mTLS 1.3 binary ZAP (`ZAP_MSG_KV_BIN = 302`) exclusively
    /// with zero plaintext RESP fallback.
    pub zap: Option<KvZapClientConfig>,
    /// Fail closed if Pure-PQ ZAP is required even without an explicit `zap` config.
    pub require_pq: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Resp {
    Simple(String),
    Err(String),
    Int(i64),
    Bulk(Option<Vec<u8>>),
    Array(Vec<Resp>),
}

impl KvBackend {
    pub fn new(addr: impl Into<String>, password_file: Option<PathBuf>, min_replicas: u32) -> Self {
        KvBackend {
            addr: addr.into(),
            password_file,
            user: None,
            min_replicas,
            timeout: Duration::from_secs(5),
            zap: None,
            require_pq: false,
        }
    }

    pub fn with_user(mut self, user: Option<String>) -> Self {
        self.user = user.filter(|u| !u.is_empty());
        self
    }

    pub fn with_zap(mut self, zap: KvZapClientConfig) -> Self {
        self.zap = Some(zap);
        self.require_pq = true;
        self
    }

    #[allow(dead_code)]
    pub fn with_require_pq(mut self, require_pq: bool) -> Self {
        self.require_pq = require_pq;
        self
    }

    fn zap_value_to_resp(status: u32, val: ZapKvValue) -> Result<Resp, HookError> {
        match val {
            ZapKvValue::Error(e) => Ok(Resp::Err(e)),
            _ if status != 200 => Err(HookError::Engine(format!(
                "kv zap: unexpected status {status} with reply {val:?}"
            ))),
            ZapKvValue::Null => Ok(Resp::Bulk(None)),
            ZapKvValue::String(b) => Ok(Resp::Bulk(Some(b))),
            ZapKvValue::Int64(n) => Ok(Resp::Int(n)),
            ZapKvValue::Bool(b) => Ok(Resp::Int(i64::from(b))),
            ZapKvValue::Double(d) => Ok(Resp::Bulk(Some(d.to_string().into_bytes()))),
            ZapKvValue::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::zap_value_to_resp(200, item)?);
                }
                Ok(Resp::Array(out))
            }
        }
    }

    async fn run_zap(
        &self,
        cfg: &KvZapClientConfig,
        cmds: &[Vec<&str>],
    ) -> Result<Vec<Resp>, HookError> {
        let fut = async {
            let mut session = KvZapSession::connect(cfg, self.timeout)
                .await
                .map_err(|e| HookError::Engine(format!("kv zap: {e}")))?;
            if let Some(p) = &self.password_file {
                let pw = tokio::fs::read_to_string(p)
                    .await
                    .map_err(|e| HookError::Engine(format!("kv zap: read password: {e}")))?;
                session
                    .auth(self.user.as_deref(), pw.trim())
                    .await
                    .map_err(|e| HookError::Engine(format!("kv zap: {e}")))?;
            }
            let mut out = Vec::with_capacity(cmds.len());
            for c in cmds {
                let Some((&op, rest)) = c.split_first() else {
                    return Err(HookError::Engine("kv zap: empty command".into()));
                };
                let args: Vec<&[u8]> = rest.iter().map(|s| s.as_bytes()).collect();
                let (status, val) = session
                    .command(op, &args)
                    .await
                    .map_err(|e| HookError::Engine(format!("kv zap: {e}")))?;
                out.push(Self::zap_value_to_resp(status, val)?);
            }
            Ok::<_, HookError>(out)
        };
        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| HookError::Engine("kv zap timed out".into()))?
    }

    async fn run(&self, cmds: &[Vec<&str>]) -> Result<Vec<Resp>, HookError> {
        if let Some(cfg) = &self.zap {
            return self.run_zap(cfg, cmds).await;
        }
        if is_zap_kv_url(&self.addr) || self.require_pq || process_require_pq() {
            let env_get = |k: &str| std::env::var(k).ok();
            let cfg = resolve_kv_zap_config("HANZO_HA_KV_PROBE_ADDR", &self.addr, true, &env_get)
                .map_err(|e| HookError::Engine(format!("kv zap: {e}")))?
                .ok_or_else(|| {
                    HookError::Engine("kv zap: Pure-PQ ZAP required (plaintext RESP disabled)".into())
                })?;
            return self.run_zap(&cfg, cmds).await;
        }
        let fut = async {
            let s = TcpStream::connect(&self.addr).await?;
            let (r, mut w) = s.into_split();
            let mut r = BufReader::new(r);
            if let Some(p) = &self.password_file {
                let pw = tokio::fs::read_to_string(p).await?;
                let auth = match &self.user {
                    Some(u) => encode(&["AUTH", u, pw.trim()]),
                    None => encode(&["AUTH", pw.trim()]),
                };
                w.write_all(&auth).await?;
                if !matches!(read_resp(&mut r).await?, Resp::Simple(_)) {
                    return Err(std::io::Error::other("AUTH refused"));
                }
            }
            let mut out = Vec::new();
            for c in cmds {
                w.write_all(&encode(c)).await?;
                out.push(read_resp(&mut r).await?);
            }
            Ok::<_, std::io::Error>(out)
        };
        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| HookError::Engine("kv timed out".into()))?
            .map_err(|e| HookError::Engine(format!("kv: {e}")))
    }

    async fn one(&self, cmd: &[&str]) -> Result<Resp, HookError> {
        Ok(self.run(&[cmd.to_vec()]).await?.remove(0))
    }

    async fn ok(&self, cmd: &[&str]) -> Result<(), HookError> {
        match self.one(cmd).await? {
            Resp::Simple(_) => Ok(()),
            Resp::Bulk(Some(b)) if b.eq_ignore_ascii_case(b"OK") => Ok(()),
            Resp::Err(e) => Err(HookError::Engine(format!("{}: {e}", cmd[0]))),
            other => Err(HookError::Engine(format!("{}: unexpected {other:?}", cmd[0]))),
        }
    }

    async fn info(&self) -> Result<Reading, HookError> {
        let cmds = [
            vec!["INFO", "replication"],
            vec!["CONFIG", "GET", "min-replicas-to-write"],
            vec!["CONFIG", "GET", "min-replicas-max-lag"],
        ];
        let mut replies = self.run(&cmds).await?.into_iter();
        let Some(Resp::Bulk(Some(b))) = replies.next() else {
            return Err(HookError::Engine("INFO replication: bad reply".into()));
        };
        // The floor is the configured one and nothing else; a setting that
        // cannot be read is off.
        let write = replies.next().and_then(|r| number(&r));
        let lag = replies.next().and_then(|r| number(&r));
        let text = String::from_utf8_lossy(&b);
        let reading = parse_info(&text)?;
        // A primary that does not say how many replicas it feeds has no floor.
        let replicas = match reading.role {
            Role::Primary => field(&text, "connected_slaves").and_then(|v| v.parse::<u64>().ok()),
            Role::Replica => Some(0),
        };
        let floor = self.min_replicas > 0
            && write == Some(u64::from(self.min_replicas))
            && lag.is_some_and(|l| (1..=MAX_LAG_SECS).contains(&l))
            && replicas.is_some();
        let sealed = write.is_some_and(|w| w.to_string() == REFUSE_ALL);
        Ok(Reading { floor, sealed, replicas: replicas.unwrap_or(0), ..reading })
    }
}

/// The number a `CONFIG GET` reply holds.
fn number(reply: &Resp) -> Option<u64> {
    let Resp::Array(v) = reply else { return None };
    let Some(Resp::Bulk(Some(b))) = v.get(1) else { return None };
    std::str::from_utf8(b).ok()?.parse().ok()
}

/// One `INFO` field.
fn field(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|l| l.strip_prefix(name).and_then(|v| v.strip_prefix(':')).map(|v| v.trim().to_string()))
}

pub(crate) fn parse_info(text: &str) -> Result<Reading, HookError> {
    let get = |k: &str| field(text, k);
    let role = match get("role").as_deref() {
        Some("master") => Role::Primary,
        Some("slave") | Some("replica") => Role::Replica,
        other => return Err(HookError::Engine(format!("unknown role {other:?}"))),
    };
    let key = if role == Role::Primary { "master_repl_offset" } else { "slave_repl_offset" };
    let off = get(key)
        .or_else(|| get("master_repl_offset"))
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or_else(|| HookError::Engine("no replication offset".into()))?;
    let linked = get("master_link_status").map(|v| v == "up");
    // The engine does not reload its offset from an AOF. A restarted replica
    // says 1 until it links, and a restarted primary says 0 until a replica
    // attaches: neither says anything about the data it holds.
    let unknown = match role {
        Role::Primary => off == 0,
        Role::Replica => linked != Some(true) && off <= 1,
    };
    let detached = get("master_host").as_deref() == Some(NOWHERE.0) && get("master_port").as_deref() == Some(NOWHERE.1);
    Ok(Reading { role, position: (!unknown).then_some(off), timeline: None, linked, floor: false, sealed: false, detached, standbys: Vec::new(), replicas: 0 })
}

impl Backend for KvBackend {
    fn role_position(&self) -> BoxFut<'_, Result<Reading, HookError>> {
        Box::pin(self.info())
    }

    /// A demoted master resyncs from the new one (`REPLICAOF`) and drops its tail.
    fn reseed_on_demotion(&self) -> bool {
        false
    }

    /// A master that resyncs is never marked, so no one asks.
    fn restored_from(&self) -> BoxFut<'_, Result<Option<BackupLabel>, HookError>> {
        Box::pin(async { Ok(None) })
    }

    fn fence_writes(&self) -> BoxFut<'_, Result<(), HookError>> {
        Box::pin(async move {
            self.ok(&["CONFIG", "SET", "min-replicas-to-write", REFUSE_ALL]).await?;
            // Verified by the engine itself: a write must now be refused.
            match self.one(&["SET", PROBE_KEY, "1"]).await? {
                Resp::Err(e) if e.starts_with("NOREPLICAS") || e.starts_with("READONLY") => {}
                Resp::Err(e) => return Err(HookError::Engine(format!("fence probe: {e}"))),
                _ => {
                    let _ = self.one(&["DEL", PROBE_KEY]).await;
                    return Err(HookError::Engine("write accepted after fence".into()));
                }
            }
            // Drop the writers already connected; replication links are not "normal".
            let _ = self.one(&["CLIENT", "KILL", "TYPE", "normal", "SKIPME", "yes"]).await;
            Ok(())
        })
    }

    fn make_writable<'a>(&'a self, call: &'a Call) -> BoxFut<'a, Result<(), HookError>> {
        Box::pin(async move {
            self.ok(&["REPLICAOF", "NO", "ONE"]).await?;
            // The epoch is written through the AOF before the durability floor
            // returns, so it is the first thing a restarted writer reloads.
            self.ok(&["CONFIG", "SET", "min-replicas-to-write", "0"]).await?;
            let rec = format!("{}:{}", call.epoch, call.holder);
            self.ok(&["SET", FENCE_KEY, &rec]).await?;
            self.ok(&["CONFIG", "SET", "min-replicas-to-write", &self.min_replicas.to_string()]).await?;
            if self.info().await?.role != Role::Primary {
                return Err(HookError::Engine("not a primary after REPLICAOF NO ONE".into()));
            }
            match self.one(&["CONFIG", "GET", "min-replicas-to-write"]).await? {
                Resp::Array(v) if matches!(v.get(1), Some(Resp::Bulk(Some(b))) if b == self.min_replicas.to_string().as_bytes()) => Ok(()),
                other => Err(HookError::Engine(format!("durability floor not applied: {other:?}"))),
            }
        })
    }

    /// The replica keeps its data and its offset, and its old writer loses it.
    fn detach(&self) -> BoxFut<'_, Result<(), HookError>> {
        Box::pin(async move {
            self.ok(&["REPLICAOF", NOWHERE.0, NOWHERE.1]).await?;
            if !self.info().await?.detached {
                return Err(HookError::Engine("still following a writer".into()));
            }
            Ok(())
        })
    }

    fn follow<'a>(&'a self, addr: &'a str) -> BoxFut<'a, Result<(), HookError>> {
        Box::pin(async move {
            let (h, p) = split_follow_host_port(addr)
                .map_err(|_| HookError::Unsupported(format!("follow {addr:?}: want host:port")))?;
            self.ok(&["REPLICAOF", &h, &p]).await?;
            if self.info().await?.role != Role::Replica {
                return Err(HookError::Engine("still a primary after REPLICAOF".into()));
            }
            Ok(())
        })
    }
}

fn encode(args: &[&str]) -> Vec<u8> {
    let mut b = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        b.extend(format!("${}\r\n", a.len()).as_bytes());
        b.extend(a.as_bytes());
        b.extend(b"\r\n");
    }
    b
}

fn read_resp<'a, R: AsyncBufReadExt + Unpin + Send>(
    r: &'a mut R,
) -> BoxFut<'a, std::io::Result<Resp>> {
    Box::pin(async move {
        let mut line = String::new();
        if r.read_line(&mut line).await? == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        let line = line.trim_end_matches(['\r', '\n']);
        let (t, rest) = line.split_at(1);
        let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "bad resp");
        Ok(match t {
            "+" => Resp::Simple(rest.into()),
            "-" => Resp::Err(rest.into()),
            ":" => Resp::Int(rest.parse().map_err(|_| bad())?),
            "$" => {
                let n: i64 = rest.parse().map_err(|_| bad())?;
                if n < 0 {
                    Resp::Bulk(None)
                } else {
                    let mut buf = vec![0u8; n as usize + 2];
                    r.read_exact(&mut buf).await?;
                    buf.truncate(n as usize);
                    Resp::Bulk(Some(buf))
                }
            }
            "*" => {
                let n: i64 = rest.parse().map_err(|_| bad())?;
                let mut v = Vec::new();
                for _ in 0..n.max(0) {
                    v.push(read_resp(r).await?);
                }
                Resp::Array(v)
            }
            _ => return Err(bad()),
        })
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    /// A minimal in-process KV: just the commands the hook issues.
    #[derive(Default)]
    pub struct FakeKv {
        pub master: bool,
        pub min_replicas: u32,
        pub offset: u64,
        pub data: HashMap<String, String>,
        pub following: Option<String>,
        /// A replica's link to its writer is down.
        pub link_down: bool,
        /// INFO commands answered.
        pub infos: u32,
        /// A `SET` of this key never answers.
        pub stalls: Option<&'static str>,
        /// `infos` when the engine was last told to refuse every write.
        pub infos_at_fence: Option<u32>,
        /// Replicas attached to this primary.
        pub replicas: u64,
        /// `min-replicas-max-lag` when it is not the engine's default of 10.
        pub max_lag: Option<u64>,
    }

    pub async fn fake(master: bool, offset: u64) -> (String, Arc<Mutex<FakeKv>>) {
        let st = Arc::new(Mutex::new(FakeKv { master, offset, ..Default::default() }));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let s2 = st.clone();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = l.accept().await else { return };
                let st = s2.clone();
                tokio::spawn(async move {
                    let (r, mut w) = sock.into_split();
                    let mut r = BufReader::new(r);
                    while let Ok(Resp::Array(a)) = read_resp(&mut r).await {
                        let a: Vec<String> = a
                            .into_iter()
                            .map(|x| match x {
                                Resp::Bulk(Some(b)) => String::from_utf8(b).unwrap(),
                                _ => String::new(),
                            })
                            .collect();
                        let up = |i: usize| a.get(i).map(|s| s.to_uppercase()).unwrap_or_default();
                        // Matches the key, or every key when it is "*".
                        let stalls = st.lock().unwrap().stalls;
                        if up(0) == "SET" && stalls.is_some_and(|k| k == "*" || k == a[1]) {
                            std::future::pending::<()>().await;
                        }
                        let reply: String = { let mut s = st.lock().unwrap(); match (up(0).as_str(), up(1).as_str()) {
                            ("CONFIG", "SET") => {
                                s.min_replicas = a[3].parse().unwrap();
                                if a[3] == REFUSE_ALL {
                                    s.infos_at_fence = Some(s.infos);
                                }
                                "+OK\r\n".into()
                            }
                            ("CONFIG", "GET") => {
                                let v = match a[2].as_str() {
                                    "min-replicas-max-lag" => s.max_lag.unwrap_or(10).to_string(),
                                    _ => s.min_replicas.to_string(),
                                };
                                format!("*2\r\n${}\r\n{}\r\n${}\r\n{}\r\n", a[2].len(), a[2], v.len(), v)
                            }
                            ("SET", _) if !s.master => "-READONLY You can't write against a read only replica.\r\n".into(),
                            ("SET", _) if s.min_replicas > 1 => "-NOREPLICAS Not enough good replicas to write.\r\n".into(),
                            ("SET", _) => {
                                s.data.insert(a[1].clone(), a[2].clone());
                                "+OK\r\n".into()
                            }
                            ("DEL", _) => {
                                s.data.remove(&a[1]);
                                ":1\r\n".into()
                            }
                            ("REPLICAOF", "NO") => {
                                s.master = true;
                                s.following = None;
                                "+OK\r\n".into()
                            }
                            ("REPLICAOF", _) => {
                                s.master = false;
                                s.following = Some(format!("{}:{}", a[1], a[2]));
                                "+OK\r\n".into()
                            }
                            ("CLIENT", _) => ":0\r\n".into(),
                            ("INFO", _) => {
                                s.infos += 1;
                                let t = if s.master {
                                    format!("role:master\r\nconnected_slaves:{}\r\nmaster_repl_offset:{}\r\n", s.replicas, s.offset)
                                } else {
                                    let link = if s.link_down { "down" } else { "up" };
                                    let to = s.following.as_deref().and_then(|f| f.rsplit_once(':'));
                                    let to = to.map(|(h, p)| format!("master_host:{h}\r\nmaster_port:{p}\r\n")).unwrap_or_default();
                                    format!("role:slave\r\n{to}master_link_status:{link}\r\nslave_repl_offset:{}\r\n", s.offset)
                                };
                                format!("${}\r\n{}\r\n", t.len(), t)
                            }
                            _ => "-ERR unknown\r\n".into(),
                        } };
                        if w.write_all(reply.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, st)
    }

    #[test]
    fn info_parses_role_and_offset() {
        let read = |t: &str| parse_info(t).map(|r| (r.role, r.position, r.linked)).unwrap();
        // Restarted on an AOF: no offset to report.
        assert_eq!(read("role:slave\r\nmaster_link_status:down\r\nslave_repl_offset:1\r\n"), (Role::Replica, None, Some(false)));
        assert_eq!(read("role:master\r\nmaster_repl_offset:0\r\n"), (Role::Primary, None, None));
        // A link that is down with a restored offset is a real position.
        assert_eq!(read("role:slave\r\nmaster_link_status:down\r\nslave_repl_offset:40\r\n").1, Some(40));
        assert_eq!(read("role:master\r\nmaster_repl_offset:42\r\n"), (Role::Primary, Some(42), None));
        assert_eq!(
            read("role:slave\r\nmaster_link_status:up\r\nmaster_repl_offset:1\r\nslave_repl_offset:40\r\n"),
            (Role::Replica, Some(40), Some(true))
        );
        assert!(parse_info("role:weird\r\n").is_err());
    }

    #[tokio::test]
    async fn kv_backend_speaks_pure_pq_binary_zap_for_promote_fence_and_follow() {
        use crate::ha::kv_zap::tests::{spawn_mock_pq_zap_kv, MockZapKvState};
        use crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki;
        use crate::ha::quasar_zap::QuasarZapTlsConfig;

        let pki = generate_ephemeral_pure_pq_pki("kv-hook-zap");
        let dir = tempfile::tempdir().unwrap();
        let pw_path = dir.path().join("ha.pass");
        std::fs::write(&pw_path, "hook-pq-pass\n").unwrap();

        let server_tls = QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem),
            key_pem: Some(pki.server_key_pem),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        };
        let (addr, st) = spawn_mock_pq_zap_kv(
            server_tls,
            MockZapKvState {
                master: false,
                offset: 512,
                require_auth: Some((Some("ha".into()), "hook-pq-pass".into())),
                ..Default::default()
            },
        )
        .await;

        let zap_cfg = KvZapClientConfig {
            addr: addr.clone(),
            server_name: "localhost".into(),
            tls: QuasarZapTlsConfig {
                enabled: true,
                require_client_cert: true,
                cert_pem: Some(pki.client_cert_pem),
                key_pem: Some(pki.client_key_pem),
                ca_pem: Some(pki.ca_cert_pem),
                ..Default::default()
            },
            db: 0,
        };

        let backend = KvBackend::new(format!("zap+pq://{addr}"), Some(pw_path), 1)
            .with_user(Some("ha".into()))
            .with_zap(zap_cfg);

        // 1. role_position over Pure-PQ ZAP
        let r = backend.role_position().await.unwrap();
        assert_eq!((r.role, r.position, r.timeline), (Role::Replica, Some(512), None));

        // 2. promote -> REPLICAOF NO ONE + durability floor + epoch fence key
        let call = Call {
            service: "kv".into(),
            epoch: 7,
            holder: "dgx".into(),
            key: "/hanzo/ha/kv/master".into(),
            follow: None,
            ttl_ms: None,
            unread: Vec::new(),
            detach: false,
            deadline_unix_ms: None,
        };
        backend.make_writable(&call).await.unwrap();
        {
            let s = st.lock().unwrap();
            assert!(s.master);
            assert_eq!(s.min_replicas, 1);
            assert_eq!(s.data.get(FENCE_KEY).map(String::as_str), Some("7:dgx"));
        }

        // 3. fence_writes -> min-replicas-to-write=99 + SET probe returns NOREPLICAS (status 400 TLV error)
        backend.fence_writes().await.unwrap();
        assert_eq!(st.lock().unwrap().min_replicas, 99);

        // 4. follow -> strips zap+pq:// scheme and issues REPLICAOF <host> <port>
        backend.follow("zap+pq://192.0.2.20:9653").await.unwrap();
        {
            let s = st.lock().unwrap();
            assert!(!s.master);
            assert_eq!(s.following.as_deref(), Some("192.0.2.20:9653"));
        }

        // 5. Fail closed when require_pq=true and no TLS config is available (zero RESP fallback).
        let (resp_addr, _) = fake(true, 10).await;
        let fail_closed = KvBackend::new(format!("zap+pq://{resp_addr}"), None, 1);
        assert!(fail_closed.role_position().await.is_err());
    }
}

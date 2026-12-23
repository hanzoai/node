// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! KV hook: fence with `min-replicas-to-write`, promote with `REPLICAOF NO ONE`.

use super::{Backend, BoxFut, Call, HookError, Role};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// A min-replicas-to-write no cluster can satisfy: every write is refused.
const REFUSE_ALL: &str = "99";
const FENCE_KEY: &str = "hanzo:fenced_epoch";
const PROBE_KEY: &str = "hanzo:fence_probe";

#[derive(Debug, Clone)]
pub struct KvBackend {
    pub addr: String,
    pub password_file: Option<PathBuf>,
    /// ACL user for `AUTH <user> <password>`; none means the legacy single-argument form.
    pub user: Option<String>,
    /// min-replicas-to-write once writable (the engine's own durability floor).
    pub min_replicas: u32,
    pub timeout: Duration,
    seen: Arc<Mutex<Seen>>,
}

/// What this hook has seen of the engine's replication since the engine's process started.
#[derive(Debug, Default)]
struct Seen {
    /// The engine's `run_id`: a new one is a new process, and what it was synced to is gone.
    run_id: Option<String>,
    /// The engine has been a master, or has had its link to one up, under this `run_id`.
    synced: bool,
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
            seen: Arc::default(),
        }
    }

    pub fn with_user(mut self, user: Option<String>) -> Self {
        self.user = user.filter(|u| !u.is_empty());
        self
    }

    async fn run(&self, cmds: &[Vec<&str>]) -> Result<Vec<Resp>, HookError> {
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
            Resp::Err(e) => Err(HookError::Engine(format!("{}: {e}", cmd[0]))),
            other => Err(HookError::Engine(format!("{}: unexpected {other:?}", cmd[0]))),
        }
    }

    async fn info(&self) -> Result<(Role, u64), HookError> {
        let Resp::Bulk(Some(b)) = self.one(&["INFO", "replication"]).await? else {
            return Err(HookError::Engine("INFO replication: bad reply".into()));
        };
        parse_info(&String::from_utf8_lossy(&b))
    }
}

fn field(text: &str, k: &str) -> Option<String> {
    text.lines().find_map(|l| l.strip_prefix(k).and_then(|v| v.strip_prefix(':')).map(|v| v.trim().to_string()))
}

/// The keys across every database in an `INFO keyspace` reply (`db0:keys=3,expires=0,avg_ttl=0`).
fn keys(text: &str) -> u64 {
    text.lines()
        .filter(|l| l.starts_with("db"))
        .filter_map(|l| l.split_once(':')?.1.split(',').find_map(|kv| kv.strip_prefix("keys=")?.parse::<u64>().ok()))
        .sum()
}

pub(crate) fn parse_info(text: &str) -> Result<(Role, u64), HookError> {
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
    Ok((role, off))
}

impl Backend for KvBackend {
    fn role_position(&self) -> BoxFut<'_, Result<(Role, u64, Option<u64>), HookError>> {
        Box::pin(async move {
            let r = self.run(&[vec!["INFO", "server"], vec!["INFO", "replication"]]).await?;
            let [Resp::Bulk(Some(server)), Resp::Bulk(Some(repl))] = r.as_slice() else {
                return Err(HookError::Engine(format!("INFO: unexpected {r:?}")));
            };
            let (server, repl) = (String::from_utf8_lossy(server), String::from_utf8_lossy(repl));
            let (role, offset) = parse_info(&repl)?;
            let mut seen = self.seen.lock().unwrap();
            let run_id = field(&server, "run_id");
            if seen.run_id != run_id {
                *seen = Seen { run_id, synced: false };
            }
            if role == Role::Primary || field(&repl, "master_link_status").as_deref() == Some("up") {
                seen.synced = true;
            }
            Ok((role, offset, None))
        })
    }

    /// A replica that has never had its link up since the engine started is not ready to be promoted.
    fn synced(&self) -> bool {
        self.seen.lock().unwrap().synced
    }

    /// A demoted master resyncs from the new one (`REPLICAOF`) and drops its tail.
    fn reseed_on_demotion(&self) -> bool {
        false
    }

    /// A master that resyncs is never marked, so no one asks.
    fn restored_from(&self) -> BoxFut<'_, Result<Option<u64>, HookError>> {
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
            let (role, _) = self.info().await?;
            if role != Role::Primary {
                return Err(HookError::Engine("not a primary after REPLICAOF NO ONE".into()));
            }
            match self.one(&["CONFIG", "GET", "min-replicas-to-write"]).await? {
                Resp::Array(v) if matches!(v.get(1), Some(Resp::Bulk(Some(b))) if b == self.min_replicas.to_string().as_bytes()) => Ok(()),
                other => Err(HookError::Engine(format!("durability floor not applied: {other:?}"))),
            }
        })
    }

    /// A master at the declared floor. A replica at that floor is not open, and neither is a master below it or
    /// above it.
    fn open(&self) -> BoxFut<'_, Result<bool, HookError>> {
        Box::pin(async move {
            let r = self.run(&[vec!["INFO", "replication"], vec!["CONFIG", "GET", "min-replicas-to-write"]]).await?;
            let [Resp::Bulk(Some(info)), floor] = r.as_slice() else {
                return Err(HookError::Engine(format!("open: unexpected {r:?}")));
            };
            let (role, _) = parse_info(&String::from_utf8_lossy(info))?;
            let want = self.min_replicas.to_string();
            let at_floor = matches!(floor, Resp::Array(v) if matches!(v.get(1), Some(Resp::Bulk(Some(b))) if b == want.as_bytes()));
            Ok(role == Role::Primary && at_floor)
        })
    }

    /// A restarted pod comes up on its template's floor: a master there is writable before any lease says it may be.
    fn fences_unarmed_opens(&self) -> bool {
        true
    }

    /// No key in any database but the two this hook writes. Read from the engine's keyspace, not from its files: a
    /// dump beside an append-only file that the engine did not load reads as empty, because it is.
    fn empty(&self) -> BoxFut<'_, Result<bool, HookError>> {
        Box::pin(async move {
            let r = self.run(&[vec!["INFO", "keyspace"], vec!["EXISTS", FENCE_KEY, PROBE_KEY]]).await?;
            let [Resp::Bulk(Some(keyspace)), Resp::Int(own)] = r.as_slice() else {
                return Err(HookError::Engine(format!("empty: unexpected {r:?}")));
            };
            let own = u64::try_from(*own).unwrap_or(0);
            Ok(keys(&String::from_utf8_lossy(keyspace)).saturating_sub(own) == 0)
        })
    }

    fn follow<'a>(&'a self, addr: &'a str) -> BoxFut<'a, Result<(), HookError>> {
        Box::pin(async move {
            let (h, p) = addr
                .rsplit_once(':')
                .ok_or_else(|| HookError::Unsupported(format!("follow {addr:?}: want host:port")))?;
            self.ok(&["REPLICAOF", h, p]).await?;
            self.seen.lock().unwrap().synced = false;
            let (role, _) = self.info().await?;
            if role != Role::Replica {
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
        /// How many times the engine was made a master (`REPLICAOF NO ONE`).
        pub opened: u32,
        /// The engine's process; a new one is a restart.
        pub run_id: String,
        /// A replica's link to its master is down.
        pub link_down: bool,
        /// Keys the engine holds beside those in `data`: what its volume carried when it started.
        pub keys: u64,
    }

    pub async fn fake(master: bool, offset: u64) -> (String, Arc<Mutex<FakeKv>>) {
        let st = Arc::new(Mutex::new(FakeKv { master, offset, run_id: "r1".into(), ..Default::default() }));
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
                        let reply: String = { let mut s = st.lock().unwrap(); match (up(0).as_str(), up(1).as_str()) {
                            ("CONFIG", "SET") => {
                                s.min_replicas = a[3].parse().unwrap();
                                "+OK\r\n".into()
                            }
                            ("CONFIG", "GET") => {
                                let v = s.min_replicas.to_string();
                                format!("*2\r\n$21\r\nmin-replicas-to-write\r\n${}\r\n{}\r\n", v.len(), v)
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
                                s.opened += 1;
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
                            ("EXISTS", _) => format!(":{}\r\n", a[1..].iter().filter(|k| s.data.contains_key(*k)).count()),
                            ("INFO", _) => {
                                let t = if up(1) == "KEYSPACE" {
                                    match s.keys + s.data.len() as u64 {
                                        0 => "# Keyspace\r\n".to_string(),
                                        n => format!("# Keyspace\r\ndb0:keys={n},expires=0,avg_ttl=0\r\n"),
                                    }
                                } else if up(1) == "SERVER" {
                                    format!("# Server\r\nrun_id:{}\r\n", s.run_id)
                                } else if s.master {
                                    format!("role:master\r\nmaster_repl_offset:{}\r\n", s.offset)
                                } else {
                                    let link = if s.link_down { "down" } else { "up" };
                                    format!("role:slave\r\nmaster_link_status:{link}\r\nslave_repl_offset:{}\r\n", s.offset)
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
    fn keys_are_summed_across_databases() {
        assert_eq!(keys("# Keyspace\r\n"), 0);
        assert_eq!(keys("# Keyspace\r\ndb0:keys=3,expires=0,avg_ttl=0\r\ndb2:keys=4,expires=1,avg_ttl=9\r\n"), 7);
        assert_eq!(keys("# Keyspace\r\ndb0:keys=3,expires=0,avg_ttl=0,subexpiry=0\r\n"), 3);
    }

    #[tokio::test]
    async fn an_engine_is_empty_when_it_holds_only_the_hooks_own_marks() {
        let (addr, st) = fake(true, 0).await;
        let kv = KvBackend::new(addr, None, 1);
        assert!(kv.empty().await.unwrap());
        st.lock().unwrap().data.insert(FENCE_KEY.into(), "7:evo".into());
        st.lock().unwrap().data.insert(PROBE_KEY.into(), "1".into());
        assert!(kv.empty().await.unwrap(), "the marks of the hook are not data");
        st.lock().unwrap().data.insert("a".into(), "1".into());
        assert!(!kv.empty().await.unwrap());
        st.lock().unwrap().data.clear();
        st.lock().unwrap().keys = 200;
        assert!(!kv.empty().await.unwrap(), "keys the volume carried count");
    }

    #[test]
    fn info_parses_role_and_offset() {
        assert_eq!(parse_info("role:master\r\nmaster_repl_offset:42\r\n").unwrap(), (Role::Primary, 42));
        assert_eq!(
            parse_info("role:slave\r\nmaster_repl_offset:1\r\nslave_repl_offset:40\r\n").unwrap(),
            (Role::Replica, 40)
        );
        assert!(parse_info("role:weird\r\n").is_err());
    }
}

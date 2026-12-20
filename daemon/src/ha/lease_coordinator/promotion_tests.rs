// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Promotion and fencing against fake engines that obey the hook contract:
//! a promote below the fenced epoch is refused (409), a demote fences at its
//! epoch, and an engine is writable only after a successful promote.

use super::tests::{local, single};
use super::*;
use crate::ha::promoter::Hook;
use std::collections::BTreeMap;
use std::sync::Mutex as StdMutexT;
use tokio::io::AsyncReadExt;

#[derive(Debug, Default, Clone)]
pub(crate) struct Eng {
    pub(crate) primary: bool,
    pub(crate) position: u64,
    pub(crate) fenced_epoch: u64,
    /// Epoch of the last successful promote; a keepalive above it is refused.
    pub(crate) promoted_epoch: u64,
    pub(crate) ready: bool,
    pub(crate) fail_promote: bool,
    pub(crate) promotes: Vec<u64>,
    pub(crate) demotes: Vec<u64>,
    pub(crate) demote_follows: Vec<Option<String>>,
    pub(crate) keepalives: Vec<u64>,
    /// Dead-man: when set, the engine stops being writable at this instant
    /// unless a keepalive or promote moves it.
    pub(crate) ttl: Option<Duration>,
    pub(crate) deadline: Option<std::time::Instant>,
}

impl Eng {
    pub(crate) fn writable(&self) -> bool {
        self.primary && self.deadline.is_none_or(|d| std::time::Instant::now() < d)
    }
}

pub(crate) type Shared = Arc<StdMutexT<Eng>>;

pub(crate) async fn serve(eng: Shared) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let eng = Arc::clone(&eng);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let (head_end, clen) = loop {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                        let clen = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                            .unwrap_or(0);
                        break (i + 4, clen);
                    }
                };
                while buf.len() < head_end + clen {
                    let n = s.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let line = head.lines().next().unwrap_or("").to_string();
                let body: serde_json::Value =
                    serde_json::from_slice(&buf[head_end..]).unwrap_or(serde_json::Value::Null);
                let epoch = body["epoch"].as_u64().unwrap_or(0);
                let (status, out) = {
                    let mut e = eng.lock().unwrap();
                    if line.starts_with("GET /position") {
                        (
                            200,
                            serde_json::json!({
                                "role": if e.primary { "primary" } else { "replica" },
                                "position": e.position,
                                "fenced_epoch": e.fenced_epoch,
                                "ready": e.ready,
                            })
                            .to_string(),
                        )
                    } else if line.starts_with("POST /promote") {
                        if epoch < e.fenced_epoch {
                            (409, String::new())
                        } else if e.fail_promote {
                            (500, String::new())
                        } else {
                            e.primary = true;
                            e.fenced_epoch = epoch;
                            e.promoted_epoch = epoch;
                            e.promotes.push(epoch);
                            e.deadline = e.ttl.map(|t| std::time::Instant::now() + t);
                            (200, "{}".into())
                        }
                    } else if line.starts_with("POST /demote") {
                        e.primary = false;
                        e.fenced_epoch = e.fenced_epoch.max(epoch);
                        e.demotes.push(epoch);
                        e.demote_follows.push(body["follow"].as_str().map(String::from));
                        (200, "{}".into())
                    } else if line.starts_with("POST /keepalive") {
                        if epoch < e.fenced_epoch || epoch > e.promoted_epoch {
                            (409, String::new())
                        } else {
                            e.keepalives.push(epoch);
                            let ms = body["ttl_ms"].as_u64().unwrap_or(0);
                            e.deadline = e.ttl.map(|_| std::time::Instant::now() + Duration::from_millis(ms));
                            (200, "{}".into())
                        }
                    } else {
                        (404, String::new())
                    }
                };
                let reason = if status == 200 { "OK" } else { "ERR" };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                    out.len()
                );
                let _ = tokio::io::AsyncWriteExt::write_all(&mut s, resp.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

struct Node {
    eng: Shared,
    elector: Elector,
}

async fn node(id: &str, dir: &std::path::Path, primary: bool, position: u64, ready: bool) -> Node {
    let eng: Shared = Arc::new(StdMutexT::new(Eng {
        primary,
        position,
        ready,
        ..Default::default()
    }));
    let base = serve(Arc::clone(&eng)).await;
    let token = dir.join(format!("token-{id}"));
    std::fs::write(&token, "t\n").unwrap();
    let mut hooks = BTreeMap::new();
    hooks.insert("pg".to_string(), Hook { base, token_file: token });
    let cfg = LeaseCoordinatorConfig {
        node_id: id.into(),
        services: vec![],
        lease_ttl: Duration::from_secs(30),
        renew_interval: Duration::from_secs(5),
        probe_timeout: Duration::from_secs(10),
        promotion: Promotion {
            members: ["a", "b", "c"].iter().map(|s| s.to_string()).collect(),
            hooks,
        },
    };
    let cell = Arc::clone(&eng);
    let verify: Verifier = Arc::new(move || {
        let v = if cell.lock().unwrap().primary { Verdict::Primary } else { Verdict::NotPrimary };
        Box::pin(async move { v })
    });
    let service = ServiceLease {
        name: "pg",
        key: CANONICAL_PG_WRITER_KEY,
        addr: format!("192.0.2.{}:5432", id.as_bytes()[0] - b'a' + 1),
        default_port: 5432,
        probe: Probe::Pg { conninfo_file: PathBuf::from("/unused") },
        takeover: true,
    };
    Node { eng, elector: Elector::with_verifier(&cfg, service, verify) }
}

async fn seed_lease(b: &Arc<dyn StorageBackend>, holder: &str, epoch: u64, at: SystemTime) {
    let l = HaWriterLease {
        key: CANONICAL_PG_WRITER_KEY.into(),
        node: holder.into(),
        addr: format!("192.0.2.{}:5432", holder.as_bytes()[0] - b'a' + 1),
        ip: String::new(),
        epoch,
        ttl_seconds: 30,
        updated_at: system_time_to_rfc3339(at),
        expires_at: system_time_to_rfc3339(at + Duration::from_secs(30)),
    };
    b.create(CANONICAL_PG_WRITER_KEY, serde_json::to_vec(&l).unwrap(), 0).await.unwrap();
}

async fn lease_of(b: &Arc<dyn StorageBackend>) -> HaWriterLease {
    let (_, kv) = b.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap();
    serde_json::from_slice(&kv.unwrap().value).unwrap()
}

struct Trio {
    _dir: tempfile::TempDir,
    _qdir: tempfile::TempDir,
    store: Arc<dyn StorageBackend>,
    a: Node,
    b: Node,
    c: Node,
}

/// a holds the lease at epoch 5 and is primary; b and c are replicas.
async fn trio(pos: (u64, u64, u64)) -> (Trio, SystemTime) {
    let dir = tempfile::tempdir().unwrap();
    let qdir = tempfile::tempdir().unwrap();
    let store = single(qdir.path()).await;
    let a = node("a", dir.path(), true, pos.0, true).await;
    let b = node("b", dir.path(), false, pos.1, true).await;
    let c = node("c", dir.path(), false, pos.2, true).await;
    let t0 = SystemTime::now();
    seed_lease(&store, "a", 5, t0).await;
    (Trio { _dir: dir, _qdir: qdir, store, a, b, c }, t0)
}

fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}

#[tokio::test]
async fn failover_promotes_the_best_placed_member_exactly_once() {
    let (t, t0) = trio((100, 100, 99)).await;
    // Healthy: a keeps its engine alive; the replicas are fenced at its epoch.
    let da = t.a.elector.reconcile(&t.store, t0 + s(1)).await;
    assert!(da.authorized, "{da:?}");
    for n in [&t.b, &t.c] {
        let d = n.elector.reconcile(&t.store, t0 + s(2)).await;
        assert_eq!(d.outcome, Outcome::Follower);
        assert_eq!(n.eng.lock().unwrap().fenced_epoch, 5);
    }
    {
        let a = t.a.eng.lock().unwrap();
        assert!(!a.keepalives.is_empty(), "holder keeps its engine alive");
        assert_eq!(a.promoted_epoch, 5, "an engine already primary is promoted at the lease epoch first");
    }

    // a dies: it is never stepped again. The lease ends at t0+30.
    let late = t0 + s(40);
    // b first: c's position is stale, so nobody may promote on a guess.
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
    // c publishes and sees b ahead: it yields.
    let d = t.c.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
    assert!(d.detail.contains("ahead"), "{d:?}");
    // b now sees every other member fresh and is the best placed.
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::TookOver, "{d:?}");
    assert!(d.authorized);
    let lease = lease_of(&t.store).await;
    assert_eq!((lease.node.as_str(), lease.epoch), ("b", 6));
    let e = t.b.eng.lock().unwrap().clone();
    assert!(e.primary && e.fenced_epoch == 6 && e.promotes == vec![6]);
    assert!(!t.c.eng.lock().unwrap().primary, "exactly one writable engine");
    // c now follows the new lease and stays fenced, receiving b's address as follow.
    let d = t.c.elector.reconcile(&t.store, late + s(1)).await;
    assert_eq!(d.outcome, Outcome::Follower);
    assert!(t.c.eng.lock().unwrap().promotes.is_empty());
    assert_eq!(
        t.c.eng.lock().unwrap().demote_follows.last().cloned(),
        Some(Some("192.0.2.2:5432".to_string())),
        "follower demote must repoint to newly promoted primary"
    );
}

#[tokio::test]
async fn no_promotion_while_the_old_holders_fencing_grace_runs() {
    let (t, t0) = trio((100, 100, 100)).await;
    t.c.elector.reconcile(&t.store, t0 + s(31)).await;
    // Expired at t0+30 but the grace (one renew interval) has not passed.
    let d = t.b.elector.reconcile(&t.store, t0 + s(32)).await;
    assert_eq!(d.outcome, Outcome::Expired);
    assert!(d.detail.contains("grace"), "{d:?}");
    assert!(t.b.eng.lock().unwrap().promotes.is_empty());
}

#[tokio::test]
async fn a_member_that_has_not_reported_blocks_promotion() {
    let (t, t0) = trio((100, 100, 100)).await;
    let late = t0 + s(40);
    for _ in 0..3 {
        let d = t.b.elector.reconcile(&t.store, late).await;
        assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
        assert!(d.detail.contains("no fresh position of member c"), "{d:?}");
    }
    assert!(t.b.eng.lock().unwrap().promotes.is_empty());
    assert_eq!(lease_of(&t.store).await.epoch, 5, "fail closed: the lease is untouched");
}

#[tokio::test]
async fn a_replica_that_is_not_ready_never_promotes() {
    let (t, t0) = trio((100, 100, 100)).await;
    t.b.eng.lock().unwrap().ready = false;
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
    assert!(t.b.eng.lock().unwrap().promotes.is_empty());
}

#[tokio::test]
async fn an_old_primary_is_demoted_when_it_meets_a_newer_lease() {
    let (t, t0) = trio((100, 100, 99)).await;
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::TookOver, "{d:?}");
    // a was only cut off, not dead: its engine is still writable.
    assert!(t.a.eng.lock().unwrap().primary);
    let d = t.a.elector.reconcile(&t.store, late + s(1)).await;
    assert_eq!(d.outcome, Outcome::Follower, "{d:?}");
    let e = t.a.eng.lock().unwrap().clone();
    assert!(!e.primary, "the stale primary was fenced");
    assert_eq!(e.fenced_epoch, 6);
    assert_eq!(
        e.demote_follows.last().cloned(),
        Some(Some("192.0.2.2:5432".to_string())),
        "stale primary demote must carry winning primary follow addr"
    );
    // And it cannot be promoted back at its old epoch.
    let hook = t.a.elector.hook().unwrap();
    assert_eq!(hook.promote("pg", 5, "a", CANONICAL_PG_WRITER_KEY).await, Err(crate::ha::promoter::HookError::Stale));
}

#[tokio::test]
async fn a_promote_refused_for_a_stale_epoch_rolls_back() {
    let (t, t0) = trio((100, 100, 99)).await;
    // The engine already holds a fence above any epoch this takeover can mint.
    t.b.eng.lock().unwrap().fenced_epoch = 9;
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::Withheld, "{d:?}");
    assert!(d.detail.contains("promote failed"), "{d:?}");
    let e = t.b.eng.lock().unwrap().clone();
    assert!(!e.primary && e.promotes.is_empty());
    assert!(e.demotes.contains(&6), "rolled back");
    assert_eq!(
        e.demote_follows.last().cloned(),
        Some(None),
        "pure rollback fence must not pass follow"
    );
}

#[tokio::test]
async fn a_failed_promote_is_demoted_and_never_left_writable() {
    let (t, t0) = trio((100, 100, 99)).await;
    t.b.eng.lock().unwrap().fail_promote = true;
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::Withheld, "{d:?}");
    assert!(!t.b.eng.lock().unwrap().primary);
}

#[tokio::test]
async fn without_a_hook_promotion_stays_an_operator_action() {
    let dir = tempfile::tempdir().unwrap();
    let store = single(dir.path()).await;
    let n = local("b", "192.0.2.2:5432", true, Verdict::NotPrimary);
    let t0 = SystemTime::now();
    seed_lease(&store, "a", 5, t0).await;
    let d = n.elector.reconcile(&store, t0 + s(60)).await;
    assert_eq!(d.outcome, Outcome::Expired);
    assert_eq!(lease_of(&store).await.epoch, 5);
}

#[test]
fn hook_configuration_is_paired_loopback_and_needs_three_members() {
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
    };
    let members: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
    let base: &[(&str, &str)] = &[("HANZO_HA_PG_ADDR", "10.0.0.1:5432"), ("HANZO_HA_PG_CONNINFO_FILE", "/x")];
    let good: &'static [(&'static str, &'static str)] = Box::leak(
        [base, &[("HANZO_HA_PG_HOOK_URL", "http://127.0.0.1:9731"), ("HANZO_HA_PG_HOOK_TOKEN_FILE", "/t")]]
            .concat()
            .into_boxed_slice(),
    );
    let cfg = LeaseCoordinatorConfig::from_lookup("a", &members, env(good)).unwrap().unwrap();
    assert!(cfg.promotion.hooks.contains_key("pg"));
    assert!(LeaseCoordinatorConfig::from_lookup("a", &members[..2], env(good)).is_err());
    let lone: &'static [(&'static str, &'static str)] =
        Box::leak([base, &[("HANZO_HA_PG_HOOK_URL", "http://127.0.0.1:9731")]].concat().into_boxed_slice());
    assert!(LeaseCoordinatorConfig::from_lookup("a", &members, env(lone)).is_err());
    let remote: &'static [(&'static str, &'static str)] = Box::leak(
        [base, &[("HANZO_HA_PG_HOOK_URL", "http://10.0.0.9:9731"), ("HANZO_HA_PG_HOOK_TOKEN_FILE", "/t")]]
            .concat()
            .into_boxed_slice(),
    );
    assert!(LeaseCoordinatorConfig::from_lookup("a", &members, env(remote)).is_err());
}

#[tokio::test]
async fn restarted_primary_hook_fenced_at_own_active_epoch_reopens_via_keepalive() {
    let dir = tempfile::tempdir().unwrap();
    let qdir = tempfile::tempdir().unwrap();
    let store = single(qdir.path()).await;
    let t0 = SystemTime::now();
    seed_lease(&store, "a", 5, t0).await;

    // Simulate a PG primary whose hook restarted: role is still primary and
    // fenced_epoch matches the active lease (5), but init() fenced writes so
    // the verifier initially reports NotPrimary until keepalive reopens it.
    let eng: Shared = Arc::new(StdMutexT::new(Eng {
        primary: true,
        position: 500,
        fenced_epoch: 5,
        promoted_epoch: 5,
        ready: true,
        ..Default::default()
    }));
    let base = serve(Arc::clone(&eng)).await;
    let token = dir.path().join("token-a");
    std::fs::write(&token, "t\n").unwrap();
    let mut hooks = BTreeMap::new();
    hooks.insert("pg".to_string(), Hook { base, token_file: token });
    let cfg = LeaseCoordinatorConfig {
        node_id: "a".into(),
        services: vec![],
        lease_ttl: Duration::from_secs(30),
        renew_interval: Duration::from_secs(5),
        probe_timeout: Duration::from_secs(10),
        promotion: Promotion {
            members: ["a", "b", "c"].iter().map(|s| s.to_string()).collect(),
            hooks,
        },
    };
    let cell = Arc::clone(&eng);
    let verify: Verifier = Arc::new(move || {
        let e = cell.lock().unwrap();
        // Fenced until keepalive has reopened it (keepalives non-empty).
        let v = if e.primary && !e.keepalives.is_empty() {
            Verdict::Primary
        } else {
            Verdict::NotPrimary
        };
        Box::pin(async move { v })
    });
    let service = ServiceLease {
        name: "pg",
        key: CANONICAL_PG_WRITER_KEY,
        addr: "192.0.2.1:5432".into(),
        default_port: 5432,
        probe: Probe::Pg { conninfo_file: PathBuf::from("/unused") },
        takeover: true,
    };
    let elector = Elector::with_verifier(&cfg, service, verify);

    let d = elector.reconcile(&store, t0 + s(1)).await;
    assert!(d.authorized, "active holder should reopen via keepalive: {d:?}");
    assert!(matches!(d.outcome, Outcome::Held | Outcome::Renewed), "{d:?}");
    assert!(!eng.lock().unwrap().keepalives.is_empty(), "keepalive must have been called");
}

/// Reports the first write to the lease as unknown. It reaches the store first
/// when `lands` is set (the reply was lost after the quorum had it) and never
/// does otherwise.
struct ForgetsTheReply {
    inner: Arc<dyn StorageBackend>,
    lands: bool,
    fired: std::sync::atomic::AtomicBool,
}

#[tonic::async_trait]
impl StorageBackend for ForgetsTheReply {
    async fn start(&self) -> Result<(), BackendError> {
        self.inner.start().await
    }
    async fn stop(&self) {
        self.inner.stop().await
    }
    async fn current_revision(&self) -> Result<i64, BackendError> {
        self.inner.current_revision().await
    }
    async fn get(
        &self,
        key: &str,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Option<crate::ha::backend::KeyValue>), BackendError> {
        self.inner.get(key, revision, keys_only).await
    }
    async fn list(
        &self,
        key: &str,
        end: &str,
        limit: i64,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Vec<crate::ha::backend::KeyValue>), BackendError> {
        self.inner.list(key, end, limit, revision, keys_only).await
    }
    async fn count(&self, key: &str, end: &str, revision: i64) -> Result<(i64, i64), BackendError> {
        self.inner.count(key, end, revision).await
    }
    async fn create(&self, key: &str, value: Vec<u8>, lease: i64) -> Result<i64, BackendError> {
        self.inner.create(key, value, lease).await
    }
    async fn update(
        &self,
        key: &str,
        value: Vec<u8>,
        revision: i64,
        lease: i64,
    ) -> Result<(i64, Option<crate::ha::backend::KeyValue>, bool), BackendError> {
        if key == CANONICAL_PG_WRITER_KEY && !self.fired.swap(true, std::sync::atomic::Ordering::SeqCst) {
            if self.lands {
                self.inner.update(key, value, revision, lease).await?;
            }
            return Err(BackendError::OutcomeUnknown("reply lost".into()));
        }
        self.inner.update(key, value, revision, lease).await
    }
    async fn delete(
        &self,
        key: &str,
        revision: i64,
    ) -> Result<(i64, Option<crate::ha::backend::KeyValue>, bool), BackendError> {
        self.inner.delete(key, revision).await
    }
    async fn compact(&self, revision: i64) -> Result<i64, BackendError> {
        self.inner.compact(revision).await
    }
    async fn commit_batch(
        &self,
        ops: Vec<crate::ha::backend::BatchOp>,
    ) -> Result<(i64, bool), BackendError> {
        self.inner.commit_batch(ops).await
    }
    async fn watch(&self, revision: i64) -> crate::ha::backend::WatchResult {
        self.inner.watch(revision).await
    }
    async fn db_size(&self) -> Result<i64, BackendError> {
        self.inner.db_size().await
    }
    fn status(&self) -> crate::ha::backend::BackendStatus {
        self.inner.status()
    }
}

#[tokio::test]
async fn a_takeover_whose_reply_was_lost_is_still_a_won_takeover() {
    let (t, t0) = trio((100, 100, 100)).await;
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    let lossy = Arc::new(ForgetsTheReply {
        inner: Arc::clone(&t.store),
        lands: true,
        fired: std::sync::atomic::AtomicBool::new(false),
    });
    let store: Arc<dyn StorageBackend> = lossy.clone();

    let d = t.b.elector.reconcile(&store, late).await;
    assert!(lossy.fired.load(std::sync::atomic::Ordering::SeqCst), "the lease write never lost its reply");
    assert_eq!((d.outcome, d.authorized), (Outcome::TookOver, true), "{d:?}");
    let lease = lease_of(&t.store).await;
    assert_eq!((lease.node.as_str(), lease.epoch), ("b", 6));
    let e = t.b.eng.lock().unwrap().clone();
    assert!(e.primary && e.promotes == vec![6], "the lease was won and the engine never promoted: {e:?}");
}

#[tokio::test]
async fn a_takeover_whose_write_did_not_land_is_not_claimed() {
    let (t, t0) = trio((100, 100, 100)).await;
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    let lossy = Arc::new(ForgetsTheReply {
        inner: Arc::clone(&t.store),
        lands: false,
        fired: std::sync::atomic::AtomicBool::new(false),
    });
    let store: Arc<dyn StorageBackend> = lossy.clone();

    let d = t.b.elector.reconcile(&store, late).await;
    assert!(lossy.fired.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!((d.outcome, d.authorized), (Outcome::QuorumLost, false), "{d:?}");
    assert_eq!(lease_of(&t.store).await.epoch, 5, "the lease moved without the write");
    assert!(t.b.eng.lock().unwrap().promotes.is_empty(), "an engine was promoted without the lease");
}

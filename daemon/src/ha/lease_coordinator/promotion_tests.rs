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
    pub(crate) timeline: Option<u64>,
    pub(crate) fenced_epoch: u64,
    /// Epoch of the last successful promote; a keepalive above it is refused.
    pub(crate) promoted_epoch: u64,
    pub(crate) ready: bool,
    pub(crate) fail_promote: bool,
    /// The node's probe of this engine cannot establish trust in it.
    pub(crate) misconfigured: bool,
    /// The hook cannot read the engine: `/position` answers 503.
    pub(crate) position_down: bool,
    pub(crate) promotes: Vec<u64>,
    pub(crate) demotes: Vec<u64>,
    pub(crate) demote_follows: Vec<Option<String>>,
    pub(crate) keepalives: Vec<u64>,
    /// How long each accepted keepalive left the engine writable, in milliseconds.
    pub(crate) keepalive_left: Vec<u64>,
    /// The same for each accepted promote.
    pub(crate) promote_left: Vec<u64>,
    /// Calls refused for a deadline that had already passed.
    pub(crate) late: usize,
    /// The hook finds every deadline it is sent already passed.
    pub(crate) answer_late: bool,
    /// Dead-man: when set, the engine stops being writable at this instant
    /// unless a keepalive or promote moves it.
    pub(crate) ttl: Option<Duration>,
    pub(crate) deadline: Option<std::time::Instant>,
    /// A Valkey: its hook reports whether the engine is open, and a demote that follows no one leaves a master.
    pub(crate) kv: bool,
    /// A master at the refuse-all floor: a restart leaves it so, and a demote returns it there.
    pub(crate) closed: bool,
    /// Keys the engine holds beside the hook's own marks.
    pub(crate) keys: u64,
}

impl Eng {
    pub(crate) fn writable(&self) -> bool {
        self.primary && !self.closed && self.deadline.is_none_or(|d| std::time::Instant::now() < d)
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
                // The deadline a call carries is on the boot clock; what is left of it is what the engine stays
                // writable for.
                let left = body["until_ms"].as_u64().unwrap_or(0).saturating_sub(crate::ha::hooks::boot_ms());
                let (status, out) = {
                    let mut e = eng.lock().unwrap();
                    if (line.starts_with("POST /promote") || line.starts_with("POST /keepalive")) && (left == 0 || e.answer_late) {
                        e.late += 1;
                        (408, String::new())
                    } else if line.starts_with("GET /position") && e.position_down {
                        (503, String::new())
                    } else if line.starts_with("GET /position") {
                        (
                            200,
                            serde_json::json!({
                                "role": if e.primary { "primary" } else { "replica" },
                                "position": e.position,
                                "timeline": e.timeline,
                                "fenced_epoch": e.fenced_epoch,
                                "ready": e.ready,
                                "reseeded": true,
                                "open": e.kv.then(|| e.writable()),
                                "empty": e.kv && e.keys == 0,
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
                            e.closed = false;
                            e.fenced_epoch = epoch;
                            e.promoted_epoch = epoch;
                            e.promotes.push(epoch);
                            e.promote_left.push(left);
                            e.deadline = e.ttl.map(|_| std::time::Instant::now() + Duration::from_millis(left));
                            (200, "{}".into())
                        }
                    } else if line.starts_with("POST /demote") {
                        // A Valkey fenced and following no one stays a master that refuses writes.
                        if e.kv && body["follow"].is_null() {
                            e.closed = true;
                        } else {
                            e.primary = false;
                        }
                        e.fenced_epoch = e.fenced_epoch.max(epoch);
                        e.demotes.push(epoch);
                        e.demote_follows.push(body["follow"].as_str().map(String::from));
                        (200, "{}".into())
                    } else if line.starts_with("POST /keepalive") {
                        if epoch < e.fenced_epoch || epoch > e.promoted_epoch {
                            (409, String::new())
                        } else {
                            e.closed = false;
                            e.keepalives.push(epoch);
                            e.keepalive_left.push(left);
                            e.deadline = e.ttl.map(|_| std::time::Instant::now() + Duration::from_millis(left));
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

fn lease_config(id: &str, hook: Hook) -> LeaseCoordinatorConfig {
    let mut hooks = BTreeMap::new();
    hooks.insert("pg".to_string(), hook);
    LeaseCoordinatorConfig {
        node_id: id.into(),
        services: vec![],
        lease_ttl: Duration::from_secs(30),
        renew_interval: Duration::from_secs(5),
        probe_timeout: Duration::from_secs(10),
        promotion: Promotion {
            members: ["a", "b", "c"].iter().map(|s| s.to_string()).collect(),
            hooks,
        },
    }
}

fn pg_service(id: &str) -> ServiceLease {
    ServiceLease {
        name: "pg",
        key: CANONICAL_PG_WRITER_KEY,
        addr: format!("192.0.2.{}:5432", id.as_bytes()[0] - b'a' + 1),
        default_port: 5432,
        probe: Probe::Pg { conninfo_file: PathBuf::from("/unused") },
        takeover: true,
    }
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
    let cfg = lease_config(id, Hook { base, token_file: token });
    let cell = Arc::clone(&eng);
    let verify: Verifier = Arc::new(move || {
        let e = cell.lock().unwrap();
        let v = match (e.misconfigured, e.primary) {
            (true, _) => Verdict::Misconfigured,
            (false, true) => Verdict::Primary,
            (false, false) => Verdict::NotPrimary,
        };
        Box::pin(async move { v })
    });
    Node { eng, elector: Elector::with_verifier(&cfg, pg_service(id), verify) }
}

async fn seed_lease(b: &Arc<dyn StorageBackend>, holder: &str, epoch: u64, at: SystemTime) {
    seed_lease_for(b, holder, epoch, at, s(30)).await
}

async fn seed_lease_for(b: &Arc<dyn StorageBackend>, holder: &str, epoch: u64, at: SystemTime, ttl: Duration) {
    let l = HaWriterLease {
        key: CANONICAL_PG_WRITER_KEY.into(),
        node: holder.into(),
        addr: format!("192.0.2.{}:5432", holder.as_bytes()[0] - b'a' + 1),
        ip: String::new(),
        epoch,
        ttl_seconds: ttl.as_secs(),
        updated_at: system_time_to_rfc3339(at),
        expires_at: system_time_to_rfc3339(at + ttl),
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
    {
        let mut e = a.eng.lock().unwrap();
        e.fenced_epoch = 5;
        e.promoted_epoch = 5;
    }
    // What a published while it held the lease: the primary at the lease's epoch.
    let rec = PositionRecord {
        node: "a".into(),
        role: "primary".into(),
        position: pos.0,
        timeline: None,
        fenced_epoch: 5,
        ready: true,
        reseeded: Some(true),
        open: None,
        empty: false,
        updated_at: system_time_to_rfc3339(t0),
    };
    let key = format!("{}a", positions_prefix(CANONICAL_PG_WRITER_KEY));
    store.create(&key, serde_json::to_vec(&rec).unwrap(), 0).await.unwrap();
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
async fn a_misconfigured_probe_fences_no_engine_and_elects_no_one() {
    let (t, t0) = trio((100, 100, 100)).await;
    // The holder cannot verify its own engine: the lease and the engine stay as they are.
    assert!(t.a.elector.reconcile(&t.store, t0 + s(1)).await.authorized, "healthy first");
    t.a.eng.lock().unwrap().misconfigured = true;
    let d = t.a.elector.reconcile(&t.store, t0 + s(2)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Misconfigured, true), "{d:?}");
    {
        let a = t.a.eng.lock().unwrap();
        assert!(a.primary && a.demotes.is_empty(), "no fencing");
        assert!(!a.keepalives.is_empty(), "the engine is kept alive on the lease it still holds");
    }
    // A replica that cannot verify its engine does not promote it, lease lapsed or not.
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    t.b.eng.lock().unwrap().misconfigured = true;
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Misconfigured, false), "{d:?}");
    let b = t.b.eng.lock().unwrap().clone();
    assert!(b.promotes.is_empty() && b.demotes.is_empty());
    assert_eq!(lease_of(&t.store).await.epoch, 5, "no election");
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
    assert_eq!(hook.promote("pg", 5, "a", CANONICAL_PG_WRITER_KEY, crate::ha::hooks::boot_ms() + 10_000).await, Err(crate::ha::promoter::HookError::Stale));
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

/// A holder whose hook restarted: the engine is still the primary at the lease's epoch, but `init` fenced it, so
/// the probe reads it as no primary until a keepalive has reopened it. `takeover` is the service's policy.
async fn fenced_holder(
    takeover: bool,
) -> (Arc<dyn StorageBackend>, Shared, Elector, SystemTime, (tempfile::TempDir, tempfile::TempDir)) {
    let dir = tempfile::tempdir().unwrap();
    let qdir = tempfile::tempdir().unwrap();
    let store = single(qdir.path()).await;
    let t0 = SystemTime::now();
    seed_lease(&store, "a", 5, t0).await;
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
    let cfg = lease_config("a", Hook { base, token_file: token });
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
    let service = ServiceLease { takeover, ..pg_service("a") };
    (store, eng, Elector::with_verifier(&cfg, service, verify), t0, (dir, qdir))
}

#[tokio::test]
async fn restarted_primary_hook_fenced_at_own_active_epoch_reopens_via_keepalive() {
    let (store, eng, elector, t0, _dir) = fenced_holder(true).await;
    let d = elector.reconcile(&store, t0 + s(1)).await;
    assert!(d.authorized, "active holder should reopen via keepalive: {d:?}");
    assert!(matches!(d.outcome, Outcome::Held | Outcome::Renewed), "{d:?}");
    assert!(!eng.lock().unwrap().keepalives.is_empty(), "keepalive must have been called");
}

#[tokio::test]
async fn a_holder_that_restarts_inside_its_lease_reopens_whatever_the_takeover_policy_says() {
    let (store, eng, elector, t0, _dir) = fenced_holder(false).await;
    let d = elector.reconcile(&store, t0 + s(1)).await;
    assert!(d.authorized, "{d:?}");
    assert!(matches!(d.outcome, Outcome::Held | Outcome::Renewed), "{d:?}");
    assert!(!eng.lock().unwrap().keepalives.is_empty());
    assert_eq!(lease_of(&store).await.epoch, 5, "the same epoch: nothing was taken");
}

/// What the probe reads of a Postgres whose hook fenced it: no primary until a keepalive or a promote has reopened it.
fn fenced_until_reopened(cell: Shared) -> Verifier {
    Arc::new(move || {
        let e = cell.lock().unwrap();
        let v = if e.primary && (!e.keepalives.is_empty() || !e.promotes.is_empty()) {
            Verdict::Primary
        } else {
            Verdict::NotPrimary
        };
        Box::pin(async move { v })
    })
}

/// What the probe reads of a Valkey fenced by `min-replicas-to-write`: still a master.
fn master_while_primary(cell: Shared) -> Verifier {
    Arc::new(move || {
        let v = if cell.lock().unwrap().primary { Verdict::Primary } else { Verdict::NotPrimary };
        Box::pin(async move { v })
    })
}

/// The engine of node a (primary, fenced at epoch 5, timeline 8), the lease it held at epoch 5 now lapsed, and an
/// elector for a that reads the engine through `probe`.
async fn lapsed_holder(
    probe: fn(Shared) -> Verifier,
    takeover: bool,
) -> (Arc<dyn StorageBackend>, Shared, Elector, Elector, SystemTime, (tempfile::TempDir, tempfile::TempDir)) {
    let dir = tempfile::tempdir().unwrap();
    let qdir = tempfile::tempdir().unwrap();
    let store = single(qdir.path()).await;
    let t0 = SystemTime::now();
    seed_lease(&store, "a", 5, t0).await;
    let eng: Shared = Arc::new(StdMutexT::new(Eng {
        primary: true,
        position: 500,
        timeline: Some(8),
        fenced_epoch: 5,
        promoted_epoch: 5,
        ready: true,
        ..Default::default()
    }));
    let base = serve(Arc::clone(&eng)).await;
    let token = dir.path().join("token-a");
    std::fs::write(&token, "t\n").unwrap();
    let cfg = lease_config("a", Hook { base, token_file: token });
    let service = ServiceLease { takeover, ..pg_service("a") };
    let one = Elector::with_verifier(&cfg, service.clone(), probe(Arc::clone(&eng)));
    let other = Elector::with_verifier(&cfg, service, probe(Arc::clone(&eng)));
    (store, eng, one, other, t0, (dir, qdir))
}

/// A position another member published, `age` seconds before `t0 + 40`.
async fn publish(store: &Arc<dyn StorageBackend>, t0: SystemTime, node: &str, role: &str, position: u64, timeline: Option<u64>, age: u64) {
    let rec = PositionRecord {
        node: node.into(),
        role: role.into(),
        position,
        timeline,
        fenced_epoch: 5,
        ready: true,
        reseeded: Some(true),
        open: None,
        empty: false,
        updated_at: system_time_to_rfc3339(t0 + s(40 - age.min(40))),
    };
    let key = format!("{}{}", positions_prefix(CANONICAL_PG_WRITER_KEY), node);
    store.create(&key, serde_json::to_vec(&rec).unwrap(), 0).await.unwrap();
}

async fn untouched(store: &Arc<dyn StorageBackend>, eng: &Shared, why: &str) {
    let e = eng.lock().unwrap();
    assert!(e.promotes.is_empty() && e.keepalives.is_empty(), "{why}: the engine was reopened: {e:?}");
    drop(e);
    assert_eq!(lease_of(store).await.epoch, 5, "{why}: the lease was taken");
}

#[tokio::test]
async fn a_lapsed_holder_takes_its_own_lease_back_and_reopens_its_engine_whether_it_is_fenced_or_a_master() {
    // pg reads a fenced engine as no primary; kv reads a fenced master as a master. Both end the same way.
    for (kind, probe) in [("pg", fenced_until_reopened as fn(Shared) -> Verifier), ("kv", master_while_primary)] {
        for takeover in [true, false] {
            let (store, eng, elector, _, t0, _dirs) = lapsed_holder(probe, takeover).await;
            let d = elector.reconcile(&store, t0 + s(40)).await;
            assert_eq!((d.outcome, d.authorized), (Outcome::Reacquired, true), "{kind} takeover={takeover}: {d:?}");
            let l = lease_of(&store).await;
            assert_eq!((l.node.as_str(), l.epoch), ("a", 6), "{kind} takeover={takeover}");
            let e = eng.lock().unwrap();
            assert_eq!(e.promotes, vec![6], "{kind} takeover={takeover}: promoted once, at the new epoch");
            assert_eq!(e.promote_left.len(), 1, "{kind} takeover={takeover}: the promote carried the deadline");
            assert!(e.writable(), "{kind} takeover={takeover}");
            drop(e);
            let again = elector.reconcile(&store, t0 + s(45)).await;
            assert!(again.authorized, "{kind} takeover={takeover}: {again:?}");
            assert_eq!(lease_of(&store).await.epoch, 6, "{kind} takeover={takeover}: kept, not re-taken");
        }
    }
}

#[tokio::test]
async fn a_node_that_took_the_lease_in_between_is_not_overwritten_and_nothing_is_reopened() {
    let dir = tempfile::tempdir().unwrap();
    let qdir = tempfile::tempdir().unwrap();
    let store = single(qdir.path()).await;
    let t0 = SystemTime::now();
    seed_lease(&store, "a", 5, t0).await;
    let eng: Shared = Arc::new(StdMutexT::new(Eng {
        primary: true,
        position: 500,
        timeline: Some(8),
        fenced_epoch: 5,
        promoted_epoch: 5,
        ready: true,
        ..Default::default()
    }));
    let base = serve(Arc::clone(&eng)).await;
    let token = dir.path().join("token-a");
    std::fs::write(&token, "t\n").unwrap();
    let cfg = lease_config("a", Hook { base, token_file: token });
    // The probe is read after the lease is, and before the swap: b takes the lease in that gap.
    let cell = Arc::clone(&eng);
    let at = t0 + s(40);
    let st = Arc::clone(&store);
    let verify: Verifier = Arc::new(move || {
        let cell = Arc::clone(&cell);
        let st = Arc::clone(&st);
        Box::pin(async move {
            let (_, kv) = st.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap();
            let kv = kv.unwrap();
            let mut l: HaWriterLease = serde_json::from_slice(&kv.value).unwrap();
            if l.node == "a" {
                l.node = "b".into();
                l.addr = "192.0.2.2:5432".into();
                l.epoch = 6;
                l.updated_at = system_time_to_rfc3339(at);
                l.expires_at = system_time_to_rfc3339(at + Duration::from_secs(30));
                let (_, _, ok) = st.update(CANONICAL_PG_WRITER_KEY, serde_json::to_vec(&l).unwrap(), kv.mod_revision, 0).await.unwrap();
                assert!(ok);
            }
            let e = cell.lock().unwrap();
            if e.primary && !e.keepalives.is_empty() { Verdict::Primary } else { Verdict::NotPrimary }
        })
    });
    let elector = Elector::with_verifier(&cfg, ServiceLease { takeover: true, ..pg_service("a") }, verify);
    let d = elector.reconcile(&store, at).await;
    assert!(!d.authorized, "{d:?}");
    assert_eq!(d.outcome, Outcome::Lost, "{d:?}");
    let l = lease_of(&store).await;
    assert_eq!((l.node.as_str(), l.epoch), ("b", 6), "b's lease stands");
    let e = eng.lock().unwrap();
    assert!(e.promotes.is_empty() && e.keepalives.is_empty(), "the engine stays fenced: {e:?}");
}

#[tokio::test]
async fn a_lapsed_holder_does_not_reopen_while_another_member_says_it_may_not_be_the_writer() {
    // Takeover is off so that only this check decides: with it on, a promotion by the group may still be eligible.
    // (what the other member's record says, its role, position, timeline, age in seconds)
    let cases: [(&str, &str, u64, Option<u64>, u64); 3] = [
        ("promoted elsewhere: a later timeline", "replica", 10, Some(9), 3),
        ("a primary too", "primary", 10, Some(8), 3),
        ("further on at this timeline", "replica", 900, Some(8), 3),
    ];
    for (why, role, position, timeline, age) in cases {
        let (store, eng, elector, _, t0, _dirs) = lapsed_holder(fenced_until_reopened, false).await;
        publish(&store, t0, "b", role, position, timeline, age).await;
        publish(&store, t0, "c", "replica", 10, Some(8), 3).await;
        let d = elector.reconcile(&store, t0 + s(40)).await;
        assert!(!d.authorized, "{why}: {d:?}");
        untouched(&store, &eng, why).await;
    }
    // A member that has not reported for long, on an earlier timeline, is no reason not to.
    let (store, eng, elector, _, t0, _dirs) = lapsed_holder(fenced_until_reopened, false).await;
    publish(&store, t0, "b", "primary", 900, Some(7), 39).await;
    let d = elector.reconcile(&store, t0 + s(40)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Reacquired, true), "{d:?}");
    // And one that is later on a stale record still stops it: a timeline never goes back.
    let (store, eng2, elector2, _, t0, _dirs2) = lapsed_holder(fenced_until_reopened, false).await;
    publish(&store, t0, "b", "replica", 10, Some(9), 39).await;
    let d = elector2.reconcile(&store, t0 + s(40)).await;
    assert!(!d.authorized, "{d:?}");
    untouched(&store, &eng2, "a stale record on a later timeline").await;
    drop(eng);
}

#[tokio::test]
async fn two_coordinators_that_race_to_retake_a_lapsed_lease_leave_one_writer() {
    let (store, eng, one, two, t0, _dirs) = lapsed_holder(fenced_until_reopened, true).await;
    let late = t0 + s(40);
    let (x, y) = tokio::join!(one.reconcile(&store, late), two.reconcile(&store, late));
    // One wins the swap; the other loses it, or reads the new lease and keeps it. Neither authorizes another epoch.
    assert!(x.authorized || y.authorized, "{x:?} {y:?}");
    for d in [&x, &y].into_iter().filter(|d| d.authorized) {
        assert_eq!(d.lease.as_ref().map(|l| l.epoch), Some(6), "{d:?}");
    }
    let l = lease_of(&store).await;
    assert_eq!((l.node.as_str(), l.epoch), ("a", 6), "one new epoch, not two");
    let e = eng.lock().unwrap();
    assert_eq!(e.promotes, vec![6], "the engine was promoted once, at the one new epoch");
}

/// A node whose engine is a real hook over a fake Postgres, so the position it
/// publishes and the promote it accepts are the hook's own.
struct PgNode {
    pg: crate::ha::hooks::fixture::Fake,
    elector: Elector,
}

async fn pg_node(id: &str, dir: &std::path::Path, recovery: bool, lsn: u64) -> PgNode {
    use crate::ha::hooks::{fixture, Api, Fence, Hook as Engine, HookConfig, PgBackend};
    let pg = fixture::fake(recovery, lsn);
    let token = dir.join(format!("token-{id}"));
    std::fs::write(&token, "t\n").unwrap();
    let hook = HookConfig {
        service: "pg",
        bind: "127.0.0.1:0".parse().unwrap(),
        token_file: token.clone(),
        node: id.into(),
        fence_file: dir.join(format!("fence-{id}")),
    };
    let api: Arc<dyn Api> = Arc::new(Engine::new(id, Fence::new(&hook.fence_file), PgBackend::new(pg.clone(), "ANY 1 (*)", None)));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(fixture::serve_on(l, hook, api));
    let cfg = lease_config(id, Hook { base, token_file: token });
    let cell = pg.clone();
    let verify: Verifier = Arc::new(move || {
        let p = cell.0.lock().unwrap();
        let writable = !p.recovery && p.live.get("default_transaction_read_only").map(String::as_str) == Some("off");
        let v = if writable { Verdict::Primary } else { Verdict::NotPrimary };
        Box::pin(async move { v })
    });
    PgNode { pg, elector: Elector::with_verifier(&cfg, pg_service(id), verify) }
}

struct Split {
    _dir: tempfile::TempDir,
    _qdir: tempfile::TempDir,
    store: Arc<dyn StorageBackend>,
    a: PgNode,
    b: PgNode,
    c: PgNode,
    /// When a rejoined and met b's lease.
    rejoined: SystemTime,
}

/// a holds epoch 5 and has written past what b and c ever saw; it is cut off,
/// b takes over at epoch 6, and a rejoins to find the newer lease. Postgres
/// keeps a demoted primary a primary, fenced and read-only, with its tail.
async fn split() -> Split {
    let dir = tempfile::tempdir().unwrap();
    let qdir = tempfile::tempdir().unwrap();
    let store = single(qdir.path()).await;
    let a = pg_node("a", dir.path(), false, 120).await;
    let b = pg_node("b", dir.path(), true, 100).await;
    let c = pg_node("c", dir.path(), true, 100).await;
    let t0 = SystemTime::now();
    seed_lease(&store, "a", 5, t0).await;

    let d = a.elector.reconcile(&store, t0 + s(1)).await;
    assert!(d.authorized, "{d:?}");
    // The step after the promote publishes a primary fenced at the lease's epoch.
    let d = a.elector.reconcile(&store, t0 + s(2)).await;
    assert!(d.authorized, "{d:?}");
    // a is cut off. b and c see the lease lapse; b is best placed (ties go to the lowest id).
    let late = t0 + s(40);
    let d = c.elector.reconcile(&store, late).await;
    assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
    let d = b.elector.reconcile(&store, late).await;
    assert_eq!(d.outcome, Outcome::TookOver, "{d:?}");
    assert_eq!(lease_of(&store).await.epoch, 6);
    b.pg.0.lock().unwrap().lsn = 130;
    // One more step of b publishes it as the primary at the lease's epoch.
    let d = b.elector.reconcile(&store, late + Duration::from_millis(500)).await;
    assert!(d.authorized, "{d:?}");

    let rejoined = late + s(1);
    let d = a.elector.reconcile(&store, rejoined).await;
    assert_eq!(d.outcome, Outcome::Follower, "{d:?}");
    {
        let p = a.pg.0.lock().unwrap();
        assert!(!p.recovery, "a demoted primary is still a primary");
        assert_eq!(p.live.get("default_transaction_read_only").map(String::as_str), Some("on"), "and fenced");
    }
    Split { _dir: dir, _qdir: qdir, store, a, b, c, rejoined }
}

#[tokio::test]
async fn a_superseded_primary_never_wins_the_next_election() {
    let t = split().await;
    // b dies right after promoting and is never stepped again; its lease lapses.
    let later = t.rejoined + s(100);
    let d = t.c.elector.reconcile(&t.store, later).await;
    assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
    // a is the only other member, ahead of c by raw position, on a tail b never saw.
    let d = t.a.elector.reconcile(&t.store, later).await;
    assert_eq!(d.outcome, Outcome::Expired, "a superseded primary must not take over: {d:?}");
    assert_eq!(lease_of(&t.store).await.epoch, 6, "the lease is untouched");
    let live = t.a.pg.0.lock().unwrap().live.clone();
    assert_eq!(live.get("default_transaction_read_only").map(String::as_str), Some("on"), "a stays fenced");
}

#[tokio::test]
async fn the_survivor_takes_over_when_the_superseded_primary_is_ahead_of_it() {
    let t = split().await;
    let later = t.rejoined + s(100);
    t.c.elector.reconcile(&t.store, later).await;
    let d = t.a.elector.reconcile(&t.store, later).await;
    assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
    assert!(d.detail.contains("re-seeded"), "{d:?}");
    // a's tail does not make it ahead: c, which holds only what was acknowledged, promotes.
    let d = t.c.elector.reconcile(&t.store, later + s(1)).await;
    assert_eq!(d.outcome, Outcome::TookOver, "{d:?}");
    let lease = lease_of(&t.store).await;
    assert_eq!((lease.node.as_str(), lease.epoch), ("c", 7));
    assert!(!t.c.pg.0.lock().unwrap().recovery);
    let live = t.a.pg.0.lock().unwrap().live.clone();
    assert_eq!(live.get("default_transaction_read_only").map(String::as_str), Some("on"), "a stays fenced");
}

#[tokio::test]
async fn a_reseeded_old_primary_is_eligible_again() {
    let t = split().await;
    // a's volume is rebuilt from b: a standby on b's timeline, with b's data.
    {
        let mut p = t.a.pg.0.lock().unwrap();
        p.recovery = true;
        p.timeline = t.b.pg.0.lock().unwrap().timeline;
        p.backup = Some(p.timeline);
        p.lsn = 130;
    }
    let later = t.rejoined + s(100);
    t.c.elector.reconcile(&t.store, later).await;
    let d = t.a.elector.reconcile(&t.store, later).await;
    assert_eq!(d.outcome, Outcome::TookOver, "{d:?}");
    assert_eq!(lease_of(&t.store).await.node, "a");
    assert!(!t.a.pg.0.lock().unwrap().recovery, "promoted");
    let pos = t.a.elector.hook().unwrap().position().await.unwrap();
    assert_eq!((pos.role.as_str(), pos.reseeded), ("primary", Some(true)));
}

#[tokio::test]
async fn a_primary_that_never_learned_of_the_new_lease_does_not_take_over() {
    // a was down for b's whole tenure; it comes back still a primary at its old
    // epoch, and meets a lease that already lapsed. It was never demoted.
    let t = split().await;
    let later = t.rejoined + s(100);
    {
        // Undo what the demote recorded: a starts from an empty fence record.
        std::fs::remove_file(t._dir.path().join("fence-a")).unwrap();
        let mut p = t.a.pg.0.lock().unwrap();
        p.live.insert("default_transaction_read_only".into(), "on".into());
    }
    t.c.elector.reconcile(&t.store, later).await;
    let d = t.a.elector.reconcile(&t.store, later).await;
    assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
    assert!(d.detail.contains("below the lease epoch"), "{d:?}");
}

/// A holder whose probe is misconfigured, its engine promoted at the lease epoch.
async fn blind_holder() -> (Trio, SystemTime) {
    let (t, t0) = trio((100, 100, 100)).await;
    assert!(t.a.elector.reconcile(&t.store, t0 + s(1)).await.authorized, "healthy first");
    t.a.eng.lock().unwrap().misconfigured = true;
    (t, t0)
}

#[tokio::test]
async fn a_holder_whose_probe_is_misconfigured_keeps_the_lease_only_while_its_hook_reads_a_primary_at_the_epoch() {
    // Something answers where the engine should, and the hook cannot read the engine through it.
    let (t, t0) = blind_holder().await;
    let d = t.a.elector.reconcile(&t.store, t0 + s(2)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Misconfigured, true), "{d:?}");
    t.a.eng.lock().unwrap().position_down = true;
    let d = t.a.elector.reconcile(&t.store, t0 + s(3)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{d:?}");
    assert!(d.detail.contains("cannot confirm"), "{}", d.detail);
    assert_eq!(t.a.eng.lock().unwrap().demotes, vec![5], "an engine that cannot be confirmed is fenced");

    // The hook reads the engine, and it is no primary at this epoch.
    let (t, t0) = blind_holder().await;
    t.a.eng.lock().unwrap().fenced_epoch = 7;
    let d = t.a.elector.reconcile(&t.store, t0 + s(2)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{d:?}");
    assert!(d.detail.contains("not a primary at epoch 5"), "{}", d.detail);

    let (t, t0) = blind_holder().await;
    t.a.eng.lock().unwrap().ready = false;
    let d = t.a.elector.reconcile(&t.store, t0 + s(2)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{d:?}");
}

/// Steps the holder every `every` seconds over `from..to` (seconds after t0), each of which must hold.
async fn hold(t: &Trio, t0: SystemTime, from: u64, to: u64, every: u64) {
    let mut at = from;
    while at < to {
        let d = t.a.elector.reconcile(&t.store, t0 + s(at)).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Misconfigured, true), "at +{at}s: {d:?}");
        at += every;
    }
}

#[tokio::test]
async fn the_hold_on_a_misconfigured_probe_ends_after_five_minutes_whatever_the_hook_says() {
    let (t, t0) = blind_holder().await;
    // The probe first fails at +2s; the hook confirms the engine at every step.
    hold(&t, t0, 2, 300, 5).await;
    let d = t.a.elector.reconcile(&t.store, t0 + s(303)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{d:?}");
    assert!(d.detail.contains("longer than the lease is held unverified"), "{}", d.detail);
    assert_eq!(t.a.eng.lock().unwrap().demotes, vec![5]);
}

#[tokio::test]
async fn a_probe_that_works_again_restarts_the_hold() {
    let (t, t0) = blind_holder().await;
    hold(&t, t0, 2, 250, 5).await;
    t.a.eng.lock().unwrap().misconfigured = false;
    let d = t.a.elector.reconcile(&t.store, t0 + s(250)).await;
    assert!(d.authorized && d.outcome != Outcome::Misconfigured, "{d:?}");
    t.a.eng.lock().unwrap().misconfigured = true;
    // 450s after the first failure, 200s after the latest one.
    hold(&t, t0, 255, 455, 5).await;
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

/// Holds the first write to a key for `delay` after it lands in the store: a store that stalls.
struct Stalls {
    inner: Arc<dyn StorageBackend>,
    delay: Duration,
    /// The first write to a key that starts with this stalls.
    at: String,
    fired: std::sync::atomic::AtomicBool,
}

#[tonic::async_trait]
impl StorageBackend for Stalls {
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
        if key.starts_with(&self.at) && !self.fired.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let landed = self.inner.create(key, value, lease).await;
            tokio::time::sleep(self.delay).await;
            return landed;
        }
        self.inner.create(key, value, lease).await
    }
    async fn update(
        &self,
        key: &str,
        value: Vec<u8>,
        revision: i64,
        lease: i64,
    ) -> Result<(i64, Option<crate::ha::backend::KeyValue>, bool), BackendError> {
        if key.starts_with(&self.at) && !self.fired.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let landed = self.inner.update(key, value, revision, lease).await;
            tokio::time::sleep(self.delay).await;
            return landed;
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

/// Node a at epoch 5 on a 4 s lease config (the margin a renewal needs is 2 s), an engine that reads as a primary,
/// and the lease record it holds, seeded for `seeded` from t0. The first write to a key that starts with `at`
/// stalls for `delay`. With `fenced` the engine is a primary whose dead-man has lapsed: the probe reads it as no
/// primary, and its hook reports a primary at epoch 5.
async fn short_lease_holder(
    delay: Duration,
    at: &str,
    seeded: Duration,
    fenced: bool,
) -> (Arc<dyn StorageBackend>, Shared, Elector, SystemTime, (tempfile::TempDir, tempfile::TempDir)) {
    let dir = tempfile::tempdir().unwrap();
    let qdir = tempfile::tempdir().unwrap();
    let inner = single(qdir.path()).await;
    let t0 = SystemTime::now();
    seed_lease_for(&inner, "a", 5, t0, seeded).await;
    let eng: Shared = Arc::new(StdMutexT::new(Eng {
        primary: true,
        position: 500,
        timeline: Some(8),
        fenced_epoch: 5,
        promoted_epoch: 5,
        ready: true,
        ttl: Some(Duration::from_secs(1)),
        deadline: fenced.then(std::time::Instant::now),
        ..Default::default()
    }));
    let base = serve(Arc::clone(&eng)).await;
    let token = dir.path().join("token-a");
    std::fs::write(&token, "t\n").unwrap();
    let mut cfg = lease_config("a", Hook { base, token_file: token });
    cfg.lease_ttl = s(4);
    cfg.renew_interval = s(1);
    let cell = Arc::clone(&eng);
    let verify: Verifier = Arc::new(move || {
        let e = cell.lock().unwrap();
        let v = if (fenced && e.writable()) || (!fenced && e.primary) { Verdict::Primary } else { Verdict::NotPrimary };
        Box::pin(async move { v })
    });
    let elector = Elector::with_verifier(&cfg, pg_service("a"), verify);
    let store: Arc<dyn StorageBackend> = Arc::new(Stalls {
        inner,
        delay,
        at: at.to_string(),
        fired: std::sync::atomic::AtomicBool::new(false),
    });
    (store, eng, elector, t0, (dir, qdir))
}

fn positions() -> String {
    positions_prefix(CANONICAL_PG_WRITER_KEY)
}

/// The real instant the lease in the store ends, for a step that began at `began` on the clock `now`.
async fn real_end(store: &Arc<dyn StorageBackend>, began: std::time::Instant, now: SystemTime) -> std::time::Instant {
    let l = lease_of(store).await;
    began + parse_rfc3339_utc(&l.expires_at).unwrap().duration_since(now).unwrap()
}

#[tokio::test]
async fn a_keepalive_carries_what_is_left_of_the_lease_less_the_margin() {
    let (store, eng, elector, t0, _dirs) = short_lease_holder(Duration::ZERO, CANONICAL_PG_WRITER_KEY, s(30), false).await;
    let d = elector.reconcile(&store, t0 + s(10)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Renewed, true), "{d:?}");
    let left = eng.lock().unwrap().keepalive_left.clone();
    assert_eq!(left.len(), 1, "{left:?}");
    assert!((1000..=2000).contains(&left[0]), "a 4 s lease less a 2 s margin, not the 4 s ttl: {left:?}");
}

#[tokio::test]
async fn a_renewal_that_commits_after_its_lease_ended_authorizes_nothing_and_reopens_nothing() {
    // The commit lands, and returns 2.5 s later: the lease it wrote (4 s from when it was sent) has under the margin left.
    let (store, eng, elector, t0, _dirs) = short_lease_holder(Duration::from_millis(2500), CANONICAL_PG_WRITER_KEY, s(30), false).await;
    let d = elector.reconcile(&store, t0 + s(10)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{d:?}");
    assert!(d.detail.contains("returned after the lease"), "{d:?}");
    let e = eng.lock().unwrap();
    assert!(e.keepalives.is_empty() && e.promotes.is_empty(), "the engine was kept open on an ended lease: {e:?}");
    assert_eq!(e.demotes, vec![5], "it is fenced at the epoch the lease is at: {e:?}");
    drop(e);
    assert_eq!(lease_of(&store).await.epoch, 5, "the record is the quorum's; the epoch did not move");
}

#[tokio::test]
async fn a_reacquire_that_commits_after_its_lease_ended_promotes_nothing() {
    let (store, eng, elector, t0, _dirs) = short_lease_holder(Duration::from_millis(2500), CANONICAL_PG_WRITER_KEY, s(30), false).await;
    // t0 + 40: the seeded 30 s lease has lapsed and the engine reads as a primary: the node re-takes it.
    let d = elector.reconcile(&store, t0 + s(40)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{d:?}");
    let e = eng.lock().unwrap();
    assert!(e.promotes.is_empty() && e.keepalives.is_empty(), "the engine was opened on an ended lease: {e:?}");
}

#[tokio::test]
async fn a_stalled_position_write_does_not_stretch_the_engine_past_the_lease() {
    // The step publishes its position first, and that write takes 2.5 s: the lease is dated from after it.
    let (store, eng, elector, t0, _dirs) = short_lease_holder(Duration::from_millis(2500), &positions(), s(30), false).await;
    let (now, began) = (t0 + s(10), std::time::Instant::now());
    let d = elector.reconcile(&store, now).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Renewed, true), "{d:?}");
    let end = real_end(&store, began, now).await;
    let e = eng.lock().unwrap();
    assert_eq!(e.keepalive_left.len(), 1, "the renewal is kept alive: {e:?}");
    assert!((1000..=2000).contains(&e.keepalive_left[0]), "{:?}", e.keepalive_left);
    let until = e.deadline.unwrap();
    assert!(until + COMMIT_MARGIN <= end + Duration::from_millis(150), "writable until {until:?}, the lease ends {end:?}");
}

#[tokio::test]
async fn a_fenced_primary_is_not_reopened_on_a_lease_a_stalled_step_has_run_into_its_margin() {
    // The lease ends 4 s after t0; the step starts at t0 + 1 and its position write stalls 1.5 s, so less than the
    // margin is left when it reads the lease.
    let (store, eng, elector, t0, _dirs) = short_lease_holder(Duration::from_millis(1500), &positions(), s(4), true).await;
    let d = elector.reconcile(&store, t0 + s(1)).await;
    assert!(!d.authorized, "{d:?}");
    let e = eng.lock().unwrap();
    assert!(e.keepalives.is_empty() && e.keepalive_left.is_empty(), "the engine was reopened with the lease about to end: {e:?}");
    assert!(!e.writable());
}

#[tokio::test]
async fn a_lapsed_lease_after_a_stalled_position_write_is_retaken_with_a_deadline_inside_the_new_lease() {
    // The step starts at t0 + 0.5 with 3.5 s of the lease left, and its position write stalls for all of it.
    let (store, eng, elector, t0, _dirs) = short_lease_holder(Duration::from_millis(3500), &positions(), s(4), true).await;
    let (now, began) = (t0 + Duration::from_millis(500), std::time::Instant::now());
    let d = elector.reconcile(&store, now).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Reacquired, true), "{d:?}");
    let end = real_end(&store, began, now).await;
    let e = eng.lock().unwrap();
    assert!(!e.keepalives.contains(&5), "the lapsed epoch was kept alive: {e:?}");
    assert_eq!(e.promotes, vec![6], "{e:?}");
    assert!((1000..=2100).contains(&e.promote_left[0]), "{:?}", e.promote_left);
    assert!(e.deadline.unwrap() + COMMIT_MARGIN <= end + Duration::from_millis(150));
}

#[tokio::test]
async fn a_step_with_nothing_left_of_the_lease_fences_the_engine() {
    let (store, eng, elector, t0, _dirs) = short_lease_holder(Duration::ZERO, CANONICAL_PG_WRITER_KEY, s(30), false).await;
    let mut lease = lease_of(&store).await;
    lease.expires_at = system_time_to_rfc3339(t0 + Duration::from_millis(1500));
    let d = Decision { service: "pg", outcome: Outcome::Renewed, authorized: true, lease: Some(lease), detail: String::new() };
    elector.fence(&elector.hook().unwrap(), &d, Cycle::start(t0)).await;
    let e = eng.lock().unwrap();
    assert!(e.keepalives.is_empty() && e.promotes.is_empty(), "{e:?}");
    assert_eq!(e.demotes, vec![5], "{e:?}");
    assert!(!e.primary);
}

#[tokio::test]
async fn a_keepalive_the_hook_finds_late_fences_the_engine() {
    let (store, eng, elector, t0, _dirs) = short_lease_holder(Duration::ZERO, CANONICAL_PG_WRITER_KEY, s(30), false).await;
    eng.lock().unwrap().answer_late = true;
    let mut lease = lease_of(&store).await;
    lease.expires_at = system_time_to_rfc3339(t0 + s(30));
    let d = Decision { service: "pg", outcome: Outcome::Renewed, authorized: true, lease: Some(lease), detail: String::new() };
    elector.fence(&elector.hook().unwrap(), &d, Cycle::start(t0)).await;
    let e = eng.lock().unwrap();
    assert_eq!((e.late, e.demotes.clone()), (1, vec![5]), "{e:?}");
    assert!(!e.primary);
}

#[tokio::test]
async fn a_promote_that_fails_reads_the_engine_back_to_read_only() {
    let (store, eng, elector, t0, _dirs) = short_lease_holder(Duration::ZERO, CANONICAL_PG_WRITER_KEY, s(30), false).await;
    eng.lock().unwrap().fail_promote = true;
    // The lease lapsed and the engine reads as a primary: re-taken at epoch 6, and the promote that follows fails.
    let d = elector.reconcile(&store, t0 + s(40)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Reacquired, true), "{d:?}");
    let e = eng.lock().unwrap();
    assert!(e.promotes.is_empty(), "{e:?}");
    assert_eq!(e.demotes, vec![6], "{e:?}");
    assert!(!e.primary, "the engine was left writable");
}

#[tokio::test]
async fn a_fence_below_the_lease_epoch_is_this_nodes_own_and_the_lease_is_retaken() {
    let (store, eng, elector, t0, _dirs) = short_lease_holder(Duration::ZERO, CANONICAL_PG_WRITER_KEY, s(30), true).await;
    {
        let mut e = eng.lock().unwrap();
        e.fenced_epoch = 4;
        e.promoted_epoch = 4;
    }
    let d = elector.reconcile(&store, t0 + s(40)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Reacquired, true), "{d:?}");
    assert_eq!(eng.lock().unwrap().promotes, vec![6]);
}

#[tokio::test]
async fn a_fence_above_the_lease_epoch_is_not_this_nodes_and_the_lease_is_not_retaken() {
    let (store, eng, elector, t0, _dirs) = short_lease_holder(Duration::ZERO, CANONICAL_PG_WRITER_KEY, s(30), true).await;
    {
        let mut e = eng.lock().unwrap();
        e.fenced_epoch = 7;
        e.promoted_epoch = 7;
    }
    let d = elector.reconcile(&store, t0 + s(40)).await;
    assert!(!d.authorized, "{d:?}");
    assert!(eng.lock().unwrap().promotes.is_empty());
}

#[tokio::test]
async fn a_position_published_before_the_lease_ended_does_not_let_a_member_take_over() {
    let (t, t0) = trio((100, 100, 99)).await;
    // c published while a still held the lease, and nothing since.
    t.c.elector.reconcile(&t.store, t0 + s(20)).await;
    let late = t0 + s(40);
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Expired, false), "{d:?}");
    assert!(d.detail.contains("no fresh position of member c"), "{d:?}");
    assert!(t.b.eng.lock().unwrap().promotes.is_empty());
    // Once c has published after the lease ended, b takes over.
    t.c.elector.reconcile(&t.store, late).await;
    let d = t.b.elector.reconcile(&t.store, late + s(1)).await;
    assert_eq!(d.outcome, Outcome::TookOver, "{d:?}");
}

#[tokio::test]
async fn a_holder_that_never_published_blocks_a_takeover() {
    let (t, t0) = trio((100, 100, 99)).await;
    let key = format!("{}a", positions_prefix(CANONICAL_PG_WRITER_KEY));
    t.store.delete(&key, 0).await.unwrap();
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Expired, false), "{d:?}");
    assert!(d.detail.contains("no fresh position of member a"), "{d:?}");
}

#[tokio::test]
async fn a_takeover_winner_that_died_before_it_published_as_the_primary_blocks_the_next_takeover() {
    let (t, t0) = trio((100, 100, 99)).await;
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::TookOver, "{d:?}");
    // a meets b's lease while it runs, and is demoted by it.
    t.a.elector.reconcile(&t.store, late + s(1)).await;
    // b's last record was published before it promoted: a standby. It may alone hold the last acknowledged commit.
    let later = late + s(100);
    t.a.elector.reconcile(&t.store, later).await;
    t.c.elector.reconcile(&t.store, later).await;
    let d = t.c.elector.reconcile(&t.store, later + s(1)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Expired, false), "{d:?}");
    assert!(d.detail.contains("no fresh position of member b"), "{d:?}");
    assert_eq!(lease_of(&t.store).await.epoch, 6);
}

// A Valkey group whose engines restarted: each is a master at the refuse-all floor, so each answers ROLE master and
// accepts no write, and the pod reads no lease. Only the hook opens an engine, and the loop decides which.

fn kv_service(id: &str) -> ServiceLease {
    ServiceLease { probe: Probe::Kv { addr: "127.0.0.1:1".into(), password_file: None }, ..pg_service(id) }
}

async fn restarted(id: &str, dir: &std::path::Path, keys: u64, fenced_epoch: u64) -> Node {
    let eng: Shared = Arc::new(StdMutexT::new(Eng {
        primary: true,
        closed: true,
        kv: true,
        keys,
        fenced_epoch,
        promoted_epoch: fenced_epoch,
        ready: true,
        ..Default::default()
    }));
    let base = serve(Arc::clone(&eng)).await;
    let token = dir.join(format!("token-{id}"));
    std::fs::write(&token, "t\n").unwrap();
    let cfg = lease_config(id, Hook { base, token_file: token });
    Node { eng: Arc::clone(&eng), elector: Elector::with_verifier(&cfg, kv_service(id), master_while_primary(eng)) }
}

struct Group {
    _dirs: (tempfile::TempDir, tempfile::TempDir),
    store: Arc<dyn StorageBackend>,
    nodes: Vec<Node>,
    t0: SystemTime,
}

impl Group {
    /// The lease is `holder`'s at `epoch`, issued at `t0` for 30 s. `fences` and `keys` are those of a, b and c.
    async fn restarted(holder: &str, epoch: u64, fences: [u64; 3], keys: [u64; 3]) -> Group {
        let (dir, qdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let store = single(qdir.path()).await;
        let t0 = SystemTime::now();
        seed_lease(&store, holder, epoch, t0).await;
        let mut nodes = Vec::new();
        for (i, id) in ["a", "b", "c"].into_iter().enumerate() {
            nodes.push(restarted(id, dir.path(), keys[i], fences[i]).await);
        }
        Group { _dirs: (dir, qdir), store, nodes, t0 }
    }

    /// Each member in `order` takes one step at `at` seconds after the lease was issued.
    async fn step(&self, order: &[usize], at: u64) {
        for &i in order {
            self.nodes[i].elector.reconcile(&self.store, self.t0 + s(at)).await;
        }
    }

    fn writers(&self) -> Vec<usize> {
        (0..3).filter(|&i| self.nodes[i].eng.lock().unwrap().writable()).collect()
    }

    fn promoted(&self) -> Vec<(usize, Vec<u64>)> {
        (0..3)
            .map(|i| (i, self.nodes[i].eng.lock().unwrap().promotes.clone()))
            .filter(|(_, p)| !p.is_empty())
            .collect()
    }
}

#[tokio::test]
async fn a_restarted_fenced_master_with_data_follows_the_holder_and_is_never_opened() {
    let g = Group::restarted("a", 5, [5, 5, 5], [200, 200, 200]).await;
    let d = g.nodes[1].elector.reconcile(&g.store, g.t0 + s(2)).await;
    assert_eq!(d.outcome, Outcome::Follower, "{d:?}");
    let e = g.nodes[1].eng.lock().unwrap();
    assert_eq!(e.demote_follows, vec![Some("192.0.2.1:5432".to_string())], "{e:?}");
    assert!(e.promotes.is_empty() && e.keepalives.is_empty() && !e.writable() && !e.primary, "{e:?}");
}

#[tokio::test]
async fn a_holder_whose_volume_is_gone_is_neither_reopened_nor_renewed_but_one_with_data_is() {
    for (keys, reopened) in [(200, true), (0, false)] {
        let g = Group::restarted("a", 5, [5, 5, 5], [keys, 200, 200]).await;
        let d = g.nodes[0].elector.reconcile(&g.store, g.t0 + s(2)).await;
        let e = g.nodes[0].eng.lock().unwrap();
        assert_eq!(d.authorized, reopened, "keys={keys}: {d:?}");
        assert_eq!((!e.keepalives.is_empty(), e.writable()), (reopened, reopened), "keys={keys}: {e:?}");
        assert!(e.promotes.is_empty(), "keys={keys}: {e:?}");
        if !reopened {
            assert_eq!(d.outcome, Outcome::Withheld, "{d:?}");
        }
    }
}

#[tokio::test]
async fn a_holder_whose_volume_is_gone_does_not_retake_its_lapsed_lease_but_one_with_data_does() {
    for (keys, retaken) in [(200, true), (0, false)] {
        let g = Group::restarted("a", 5, [5, 5, 5], [keys, 200, 200]).await;
        let d = g.nodes[0].elector.reconcile(&g.store, g.t0 + s(40)).await;
        let l = lease_of(&g.store).await;
        let e = g.nodes[0].eng.lock().unwrap();
        assert_eq!(d.authorized, retaken, "keys={keys}: {d:?}");
        assert_eq!((l.epoch, e.promotes.clone(), e.writable()), if retaken { (6, vec![6], true) } else { (5, vec![], false) }, "keys={keys}: {e:?}");
    }
}

#[tokio::test]
async fn all_three_restarted_inside_the_lease_leave_the_holder_primary_and_the_others_following() {
    for order in [[0, 1, 2], [2, 1, 0], [1, 0, 2]] {
        let g = Group::restarted("a", 5, [5, 5, 5], [300, 280, 280]).await;
        g.step(&order, 2).await;
        g.step(&order, 4).await;
        assert_eq!(g.writers(), vec![0], "{order:?}: exactly one primary");
        assert!(g.promoted().is_empty(), "{order:?}: the lease epoch was kept: {:?}", g.promoted());
        assert_eq!(lease_of(&g.store).await.epoch, 5);
        for i in [1, 2] {
            let e = g.nodes[i].eng.lock().unwrap();
            assert_eq!(e.demote_follows.first(), Some(&Some("192.0.2.1:5432".to_string())), "{order:?} {i}: {e:?}");
            assert!(!e.primary && e.keepalives.is_empty(), "{order:?} {i}: {e:?}");
        }
    }
}

#[tokio::test]
async fn all_three_restarted_after_the_lease_lapsed_the_last_holder_retakes_it_and_no_one_else() {
    for order in [[1, 2, 0], [0, 1, 2], [2, 0, 1]] {
        let g = Group::restarted("a", 5, [5, 5, 5], [300, 280, 280]).await;
        g.step(&order, 40).await;
        g.step(&order, 41).await;
        let l = lease_of(&g.store).await;
        assert_eq!((l.node.as_str(), l.epoch), ("a", 6), "{order:?}");
        assert_eq!(g.writers(), vec![0], "{order:?}: exactly one primary");
        assert_eq!(g.promoted(), vec![(0, vec![6])], "{order:?}: only the last holder promoted");
        for i in [1, 2] {
            let e = g.nodes[i].eng.lock().unwrap();
            assert!(!e.primary && e.keepalives.is_empty(), "{order:?} {i}: it follows the one primary: {e:?}");
        }
    }
}

#[tokio::test]
async fn all_three_restarted_after_the_lease_lapsed_an_empty_last_holder_leaves_no_one_elected() {
    for order in [[1, 2, 0], [0, 1, 2]] {
        let g = Group::restarted("a", 5, [5, 5, 5], [0, 280, 280]).await;
        for at in [40, 41, 60] {
            g.step(&order, at).await;
        }
        assert_eq!(lease_of(&g.store).await.epoch, 5, "{order:?}: no lease was taken");
        assert!(g.writers().is_empty() && g.promoted().is_empty(), "{order:?}: {:?}", g.promoted());
    }
}

#[tokio::test]
async fn all_three_restarted_after_the_lease_lapsed_a_last_holder_that_is_missing_leaves_no_one_elected() {
    for order in [[1, 2], [2, 1]] {
        let g = Group::restarted("a", 5, [5, 5, 5], [300, 280, 280]).await;
        for at in [40, 41, 60] {
            g.step(&order, at).await;
        }
        assert_eq!(lease_of(&g.store).await.epoch, 5, "{order:?}: no lease was taken");
        assert!(g.writers().is_empty() && g.promoted().is_empty(), "{order:?}: {:?}", g.promoted());
    }
}

#[tokio::test]
async fn a_higher_epoch_granted_elsewhere_leaves_only_that_member_to_retake_it() {
    for order in [[0, 2, 1], [1, 0, 2], [2, 1, 0]] {
        // The lease is b's at epoch 6, lapsed; a's engine was last fenced at epoch 5.
        let g = Group::restarted("b", 6, [5, 6, 6], [300, 280, 280]).await;
        g.step(&order, 40).await;
        g.step(&order, 41).await;
        let l = lease_of(&g.store).await;
        assert_eq!((l.node.as_str(), l.epoch), ("b", 7), "{order:?}");
        assert_eq!(g.writers(), vec![1], "{order:?}");
        assert_eq!(g.promoted(), vec![(1, vec![7])], "{order:?}");
    }
}

#[tokio::test]
async fn an_operator_grant_opens_an_empty_engine_and_the_loop_then_keeps_it() {
    let g = Group::restarted("a", 5, [0, 0, 0], [0, 0, 0]).await;
    // A cluster that was never granted has no lease; the loop does not make one.
    g.store.delete(CANONICAL_PG_WRITER_KEY, 0).await.unwrap();
    let d = g.nodes[0].elector.reconcile(&g.store, g.t0 + s(40)).await;
    assert_eq!(d.outcome, Outcome::NoGrant, "{d:?}");
    assert!(g.writers().is_empty());
    // The operator has looked at the engine and grants it.
    let d = g.nodes[0].elector.grant(&g.store, g.t0 + s(41)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Granted, true), "{d:?}");
    g.nodes[0].elector.reconcile(&g.store, g.t0 + s(42)).await;
    assert_eq!(g.writers(), vec![0], "the grant opened the empty engine");
    // It holds no data yet, but it is open, so the loop renews what the grant made.
    let d = g.nodes[0].elector.reconcile(&g.store, g.t0 + s(50)).await;
    assert!(d.authorized, "{d:?}");
    assert_eq!(g.writers(), vec![0]);
}

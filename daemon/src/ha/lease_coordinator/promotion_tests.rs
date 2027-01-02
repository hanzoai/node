// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Promotion and fencing against fake engines that obey the hook contract:
//! a promote below the fenced epoch is refused (409), a demote fences at its
//! epoch, and an engine is writable only after a successful promote.

use super::tests::{local, primary, rewrite, single};
use super::*;
use crate::ha::promoter::Hook;
use std::collections::BTreeMap;
use std::sync::Mutex as StdMutexT;
use tokio::io::AsyncReadExt;

#[derive(Debug, Default, Clone)]
pub(crate) struct Eng {
    pub(crate) primary: bool,
    pub(crate) logical: bool,
    pub(crate) arch: Option<String>,
    pub(crate) position: u64,
    pub(crate) fenced_epoch: u64,
    /// Epoch of the last successful promote; a keepalive above it is refused.
    pub(crate) promoted_epoch: u64,
    pub(crate) ready: bool,
    pub(crate) fail_promote: bool,
    /// The node's probe of this engine cannot establish trust in it.
    pub(crate) misconfigured: bool,
    /// The hook cannot read the engine: `/position` answers 503.
    pub(crate) position_down: bool,
    pub(crate) position_delay: Option<Duration>,
    pub(crate) last_deadline_ms: Option<u64>,
    pub(crate) promotes: Vec<u64>,
    pub(crate) demotes: Vec<u64>,
    pub(crate) demote_follows: Vec<Option<String>>,
    pub(crate) demote_arch: Option<String>,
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
                if line.starts_with("GET /position") {
                    let delay = eng.lock().unwrap().position_delay;
                    if let Some(delay) = delay {
                        tokio::time::sleep(delay).await;
                    }
                }
                let (status, out) = {
                    let mut e = eng.lock().unwrap();
                    if line.starts_with("GET /position") && e.position_down {
                        (503, String::new())
                    } else if line.starts_with("GET /position") {
                        (
                            200,
                            serde_json::json!({
                                "role": if e.primary { "primary" } else { "replica" },
                                "position": e.position,
                                "fenced_epoch": e.fenced_epoch,
                                "ready": e.ready,
                                "reseeded": true,
                                "arch": e.arch.clone().unwrap_or_else(crate::ha::hooks::local_arch),
                                "replication_mode": if e.logical { "logical" } else { "physical" },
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
                        e.demote_arch = body["arch"].as_str().map(String::from);
                        (200, "{}".into())
                    } else if line.starts_with("POST /keepalive") {
                        if epoch < e.fenced_epoch || epoch > e.promoted_epoch {
                            (409, String::new())
                        } else {
                            e.keepalives.push(epoch);
                            e.last_deadline_ms = body["deadline_unix_ms"].as_u64();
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
    let l = HaWriterLease {
        key: CANONICAL_PG_WRITER_KEY.into(),
        node: holder.into(),
        addr: format!("192.0.2.{}:5432", holder.as_bytes()[0] - b'a' + 1),
        ip: String::new(),
        arch: crate::ha::hooks::local_arch(),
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
async fn an_early_writer_tick_waits_only_until_the_original_renewal_boundary() {
    let (t, _) = trio((100, 100, 99)).await;
    let el = &t.a.elector;
    let lease = lease_of(&t.store).await;
    let sent = parse_rfc3339_utc(&lease.updated_at).unwrap();
    // The previous position publication consumed 2s before the writer probe.
    // A fast follow-up at the normal 5s cadence finds a lease only 3s old.
    let start = sent + s(3);
    let mut held = el.reconcile(&t.store, start).await;
    assert_eq!(held.outcome, Outcome::Held);
    assert_eq!(lease_of(&t.store).await, lease);
    let work = Duration::from_millis(500);
    let delay = held.next_delay(start, work, s(5));
    assert_eq!(work + delay, s(2));
    assert_eq!(held.next_delay(start, s(3), s(5)), Duration::ZERO);
    assert_eq!(held.next_delay(sent - s(1), work, s(5)), s(5) - work);
    let renewed = el.reconcile(&t.store, start + work + delay).await;
    assert_eq!(renewed.outcome, Outcome::Renewed);
    assert_eq!(lease_of(&t.store).await.epoch, lease.epoch);
    assert_eq!(renewed.next_delay(start, work, s(5)), s(5) - work);
    held.authorized = false;
    assert_eq!(held.next_delay(start, work, s(5)), s(5) - work);
}

#[tokio::test]
async fn stalled_position_publication_is_bounded_and_charged_to_renewal() {
    let (t, t0) = trio((100, 100, 99)).await;
    let el = &t.a.elector;
    let mut policy = el.current_policy();
    policy.renew_interval_ms = 500;
    el.apply_policy(&policy);
    t.a.eng.lock().unwrap().position_delay = Some(s(6));
    let (d, wait) = tokio::time::timeout(s(2), latency::measure(el.reconcile(&t.store, t0 + s(1)))).await.unwrap();
    assert_eq!(wait.unwrap().phase, "position-hook");
    assert_eq!(d.outcome, Outcome::Renewed, "{d:?}");
    let lease = lease_of(&t.store).await;
    let expiry = lease.expiry().unwrap();
    let deadline_ms = t.a.eng.lock().unwrap().last_deadline_ms.unwrap();
    assert!(UNIX_EPOCH + Duration::from_millis(deadline_ms) <= expiry);
    assert!(deadline_ms > 0);
    // No advisory position reached quorum. The next delayed publication
    // uses the last 100ms of slack above the required commit margin.
    let near = expiry - COMMIT_MARGIN - Duration::from_millis(100);
    let d = el.reconcile(&t.store, near).await;
    assert_eq!(d.outcome, Outcome::Withheld, "{d:?}");
    assert!(!d.authorized);
    assert_eq!(lease_of(&t.store).await, lease);
}

#[tokio::test]
async fn logical_offsets_neither_vote_nor_win_a_physical_writer_lease() {
    let (t, t0) = trio((100, 200, 300)).await;
    let late = t0 + s(40);
    t.c.eng.lock().unwrap().logical = true;
    t.c.elector.reconcile(&t.store, late).await;
    let before = lease_of(&t.store).await;
    let d = t.b.elector.reconcile(&t.store, late).await;
    assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
    assert!(d.detail.contains("majority"), "{d:?}");
    // A subscriber can report an engine primary even while applying writes.
    // Neither that signal nor a high received offset proves an eligible writer.
    for primary in [false, true] {
        t.c.eng.lock().unwrap().primary = primary;
        let d = t.c.elector.reconcile(&t.store, late).await;
        assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
        assert!(!d.authorized);
        assert_eq!(lease_of(&t.store).await, before);
        assert!(t.c.eng.lock().unwrap().promotes.is_empty());
    }
    let grant = t.c.elector.grant(&t.store, late).await;
    assert_eq!(grant.outcome, Outcome::Refused, "{grant:?}");
    assert_eq!(lease_of(&t.store).await, before);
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
        assert!(d.detail.contains("need majority quorum 2"), "{d:?}");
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
async fn without_a_hook_a_probe_never_authorizes_a_new_sql_epoch() {
    let dir = tempfile::tempdir().unwrap();
    let store = single(dir.path()).await;
    let t0 = SystemTime::now();
    let writer = local("a", &pg_service("a").addr, true, Verdict::Primary);
    assert_eq!(writer.elector.grant(&store, t0).await.outcome, Outcome::Refused);
    seed_lease(&store, "a", 5, t0).await;
    let late = t0 + s(60);
    for n in [
        writer,
        local("b", &pg_service("b").addr, true, Verdict::Primary),
        local("c", &pg_service("c").addr, true, Verdict::NotPrimary),
    ] {
        let d = n.elector.reconcile(&store, late).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Expired, false));
        assert_eq!(n.elector.grant(&store, late).await.outcome, Outcome::Refused);
        assert_eq!(lease_of(&store).await.epoch, 5);
    }
}

#[tokio::test]
async fn a_follower_fences_without_an_address_until_the_writer_reports_arch() {
    let (t, t0) = trio((100, 99, 98)).await;
    let mut lease = lease_of(&t.store).await;
    lease.arch.clear();
    rewrite(&t.store, &lease).await;
    let follower = &t.b.elector;
    assert_eq!(follower.reconcile(&t.store, t0 + s(1)).await.outcome, Outcome::Follower);
    {
        let eng = t.b.eng.lock().unwrap();
        assert_eq!(eng.fenced_epoch, lease.epoch);
        assert_eq!(eng.demote_follows, [None]);
        assert!(eng.demote_arch.is_none());
    }
    lease.arch = if crate::ha::hooks::local_arch() == "arm64" { "amd64" } else { "arm64" }.into();
    rewrite(&t.store, &lease).await;
    assert_eq!(follower.reconcile(&t.store, t0 + s(2)).await.outcome, Outcome::Follower);
    {
        let mut eng = t.b.eng.lock().unwrap();
        assert_eq!(eng.demote_follows, [None, Some(lease.addr.clone())]);
        assert_eq!(eng.demote_arch.as_ref(), Some(&lease.arch));
        eng.logical = true;
    }
    assert_eq!(follower.reconcile(&t.store, t0 + s(3)).await.outcome, Outcome::Follower);
    assert_eq!(t.b.eng.lock().unwrap().demotes.len(), 2);
}

#[tokio::test]
async fn stale_keepalive_cannot_promote_a_logical_hook() {
    let (t, t0) = trio((100, 99, 98)).await;
    t.a.eng.lock().unwrap().logical = true;
    t.a.elector.reconcile(&t.store, t0 + s(1)).await;
    assert!(t.a.eng.lock().unwrap().promotes.is_empty());
}

#[tokio::test]
async fn a_hook_with_the_wrong_arch_cannot_be_granted_or_follow_physically() {
    let (t, t0) = trio((100, 100, 98)).await;
    let other = if crate::ha::hooks::local_arch() == "arm64" { "amd64" } else { "arm64" };
    let before = lease_of(&t.store).await;
    for arch in ["", "unknown", other] {
        {
            let mut eng = t.b.eng.lock().unwrap();
            eng.primary = true;
            eng.arch = Some(arch.to_owned());
        }
        let follower = t.b.elector.reconcile(&t.store, t0 + s(1)).await;
        assert_eq!(follower.outcome, Outcome::Follower);
        assert_eq!(t.b.eng.lock().unwrap().demote_follows.last(), Some(&None));
        t.b.eng.lock().unwrap().primary = true;
        let late = t0 + s(60);
        assert_eq!(t.b.elector.reconcile(&t.store, late).await.outcome, Outcome::Expired);
        assert_eq!(t.b.elector.grant(&t.store, late).await.outcome, Outcome::Refused);
        assert_eq!(lease_of(&t.store).await, before);
        assert!(t.b.eng.lock().unwrap().promotes.is_empty());
    }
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
    let good_zap: &'static [(&'static str, &'static str)] = Box::leak(
        [
            base,
            &[
                ("HANZO_HA_PG_HOOK_URL", "zap+unix:///run/hanzo/pg-ha-hook.sock"),
                ("HANZO_HA_PG_HOOK_TOKEN_FILE", "/t"),
            ],
        ]
        .concat()
        .into_boxed_slice(),
    );
    let cfg_zap = LeaseCoordinatorConfig::from_lookup("a", &members, env(good_zap)).unwrap().unwrap();
    assert_eq!(
        cfg_zap.promotion.hooks["pg"].base,
        "zap+unix:///run/hanzo/pg-ha-hook.sock"
    );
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

/// A node whose engine is a real hook over a fake Postgres, so the position it
/// publishes and the promote it accepts are the hook's own.
struct PgNode {
    pg: crate::ha::hooks::fixture::Fake,
    elector: Elector,
}

async fn pg_node(id: &str, dir: &std::path::Path, recovery: bool, lsn: u64) -> PgNode {
    use crate::ha::hooks::{fixture, Api, Fence, Hook as Engine, HookBind, HookConfig, PgBackend};
    let pg = fixture::fake(recovery, lsn);
    let token = dir.join(format!("token-{id}"));
    std::fs::write(&token, "t\n").unwrap();
    let hook = HookConfig {
        service: "pg",
        bind: HookBind::Http("127.0.0.1:0".parse().unwrap()),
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
    // a is cut off. b and c see the lease lapse; b is best placed (ties go to the lowest id).
    let late = t0 + s(40);
    let d = c.elector.reconcile(&store, late).await;
    assert_eq!(d.outcome, Outcome::Expired, "{d:?}");
    let d = b.elector.reconcile(&store, late).await;
    assert_eq!(d.outcome, Outcome::TookOver, "{d:?}");
    assert_eq!(lease_of(&store).await.epoch, 6);
    b.pg.0.lock().unwrap().lsn = 130;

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
async fn a_position_reply_crossing_the_blind_hold_deadline_cannot_renew() {
    let (t, t0) = blind_holder().await;
    let el = &t.a.elector;
    let before = lease_of(&t.store).await;
    let now = t0 + s(6);
    let since = now - BLIND_HOLD + Duration::from_millis(100);
    el.state.lock().await.blind_since = Some((before.epoch, since));
    t.a.eng.lock().unwrap().position_delay = Some(Duration::from_millis(200));
    // Enter after advisory publication so only the confirmation is delayed.
    let d = el.reconcile_core(&t.store, now, el.runtime_policy(), &mut None).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{d:?}");
    assert!(d.detail.contains("longer than the lease is held unverified"));
    assert_eq!(lease_of(&t.store).await, before);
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
    write_reply_delay: Option<Duration>,
    lands: bool,
    fired: std::sync::atomic::AtomicBool,
    hold_reads: Option<Arc<Notify>>,
    hold_ledger: Option<Arc<StorageGate>>,
    hold_position: Option<Arc<StorageGate>>,
}

#[derive(Default)]
struct StorageGate {
    entered: Notify,
    read: bool,
    attempts: std::sync::atomic::AtomicUsize,
    release: Notify,
}

impl ForgetsTheReply {
    async fn wait_position(&self, key: &str, read: bool) {
        if let Some(gate) = &self.hold_position {
            if gate.read == read && key.starts_with(&positions_prefix(CANONICAL_PG_WRITER_KEY)) {
                gate.attempts.fetch_add(1, Ordering::SeqCst);
                gate.release.notified().await;
            }
        }
    }
}

#[async_trait::async_trait]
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
        self.wait_position(key, true).await;
        if key == crate::ha::state_ledger::LEDGER_HEAD_KEY {
            if let Some(gate) = self.hold_ledger.as_ref().filter(|g| g.read) {
                gate.attempts.fetch_add(1, Ordering::SeqCst);
                gate.entered.notify_one();
                gate.release.notified().await;
            }
        }
        if let Some(gate) = &self.hold_reads {
            if key == CANONICAL_PG_WRITER_KEY && self.fired.load(Ordering::SeqCst) {
                gate.notified().await;
            }
        }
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
        if let Some(gate) = &self.hold_reads {
            if key == positions_prefix(CANONICAL_PG_WRITER_KEY) {
                gate.notified().await;
            }
        }
        self.inner.list(key, end, limit, revision, keys_only).await
    }
    async fn count(&self, key: &str, end: &str, revision: i64) -> Result<(i64, i64), BackendError> {
        self.inner.count(key, end, revision).await
    }
    async fn create(&self, key: &str, value: Vec<u8>, lease: i64) -> Result<i64, BackendError> {
        self.wait_position(key, false).await;
        let revision = self.inner.create(key, value, lease).await?;
        if key.starts_with(crate::ha::state_ledger::LEDGER_BLOCKS_PREFIX) {
            if let Some(gate) = self.hold_ledger.as_ref().filter(|g| !g.read) {
                gate.entered.notify_one();
                gate.attempts.fetch_add(1, Ordering::SeqCst);
                gate.release.notified().await;
            }
        }
        if key == CANONICAL_PG_WRITER_KEY {
            if let Some(delay) = self.write_reply_delay {
                tokio::time::sleep(delay).await;
            }
        }
        Ok(revision)
    }
    async fn update(
        &self,
        key: &str,
        value: Vec<u8>,
        revision: i64,
        lease: i64,
    ) -> Result<(i64, Option<crate::ha::backend::KeyValue>, bool), BackendError> {
        self.wait_position(key, false).await;
        if key == CANONICAL_PG_WRITER_KEY && !self.fired.swap(true, std::sync::atomic::Ordering::SeqCst) {
            if self.lands {
                self.inner.update(key, value, revision, lease).await?;
            }
            return Err(BackendError::OutcomeUnknown("reply lost".into()));
        }
        let answer = self.inner.update(key, value, revision, lease).await;
        if key == CANONICAL_PG_WRITER_KEY {
            if let Some(delay) = self.write_reply_delay {
                tokio::time::sleep(delay).await;
            }
        }
        answer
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
    fn members(&self) -> Vec<String> {
        self.inner.members()
    }
    fn ledger_position(&self) -> (u64, i64) {
        self.inner.ledger_position()
    }
    fn status(&self) -> crate::ha::backend::BackendStatus {
        panic!("lease transitions must not measure journal size")
    }
}

#[tokio::test]
async fn a_takeover_whose_reply_was_lost_is_still_a_won_takeover() {
    let (t, t0) = trio((100, 100, 100)).await;
    let late = t0 + s(40);
    t.c.elector.reconcile(&t.store, late).await;
    let lossy = Arc::new(ForgetsTheReply {
        write_reply_delay: None,
        inner: Arc::clone(&t.store),
        lands: true,
        fired: std::sync::atomic::AtomicBool::new(false),
        hold_reads: None,
        hold_ledger: None,
        hold_position: None,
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
        write_reply_delay: None,
        inner: Arc::clone(&t.store),
        lands: false,
        fired: std::sync::atomic::AtomicBool::new(false),
        hold_reads: None,
        hold_ledger: None,
        hold_position: None,
    });
    let store: Arc<dyn StorageBackend> = lossy.clone();

    let d = t.b.elector.reconcile(&store, late).await;
    assert!(lossy.fired.load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!((d.outcome, d.authorized), (Outcome::QuorumLost, false), "{d:?}");
    assert_eq!(lease_of(&t.store).await.epoch, 5, "the lease moved without the write");
    assert!(t.b.eng.lock().unwrap().promotes.is_empty(), "an engine was promoted without the lease");
}

#[tokio::test]
async fn a_failed_pg_probe_records_and_fences_without_journal_size_io() {
    let (t, t0) = trio((100, 100, 99)).await;
    let before = t.store.status();
    assert_eq!(t.store.ledger_position(), (before.term, before.current_revision));
    assert_eq!(t.store.members(), before.members);
    let store: Arc<dyn StorageBackend> = Arc::new(ForgetsTheReply {
        write_reply_delay: None,
        inner: Arc::clone(&t.store),
        lands: false,
        fired: std::sync::atomic::AtomicBool::new(true),
        hold_reads: None,
        hold_ledger: None,
        hold_position: None,
    });
    t.a.eng.lock().unwrap().primary = false;
    let d = t.a.elector.reconcile(&store, t0 + s(5)).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false), "{d:?}");
    assert_eq!(t.a.eng.lock().unwrap().demotes, vec![5]);
    let entries = StateLedger::list(&store, 1, 10).await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action, "withheld");
    assert_eq!(entries[0].quorum_term, before.term);
    assert_eq!(entries[0].quorum_revision, before.current_revision);
}

#[tokio::test]
async fn withheld_writer_is_demoted_before_a_blocked_head_read_or_durable_append() {
    for read in [true, false] {
        let (t, t0) = trio((100, 100, 99)).await;
        let gate = Arc::new(StorageGate { read, ..Default::default() });
        let blocked: Arc<dyn StorageBackend> = Arc::new(ForgetsTheReply {
            inner: Arc::clone(&t.store),
            write_reply_delay: None,
            lands: true,
            fired: AtomicBool::new(true),
            hold_reads: None,
            hold_ledger: Some(Arc::clone(&gate)),
            hold_position: None,
        });
        t.a.eng.lock().unwrap().primary = false;
        let e = &t.a.elector;
        let step = e.reconcile(&blocked, t0 + s(5));
        tokio::pin!(step);
        tokio::select! {
            _ = gate.entered.notified() => {}
            d = &mut step => panic!("withheld report did not reach the ledger: {d:?}"),
            _ = tokio::time::sleep(s(8)) => panic!("missing ledger observation"),
        }
        assert_eq!(t.a.eng.lock().unwrap().demotes, vec![5]);
        assert!(e.state.try_lock().is_err());
        assert_eq!(e.read_slots.available_permits(), 2);
        tokio::time::pause();
        tokio::time::advance(s(20)).await;
        if read {
            let d = tokio::time::timeout(s(1), &mut step).await.unwrap();
            assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false));
            assert!(e.state.try_lock().unwrap().last_recorded.is_none());
            assert_eq!(e.expiry_slot.available_permits(), 0);
            gate.release.notify_one();
            drop(tokio::time::timeout(s(1), e.expiry_slot.acquire()).await.unwrap().unwrap());
        } else {
            assert!(futures_util::poll!(&mut step).is_pending());
            gate.release.notify_one();
            let d = step.await;
            assert_eq!((d.outcome, d.authorized), (Outcome::Withheld, false));
            assert_eq!(e.state.try_lock().unwrap().last_recorded, Some((Outcome::Withheld, 5)));
        }
        tokio::time::resume();
        assert_eq!(gate.attempts.load(Ordering::SeqCst), 1);
        assert_eq!(t.a.eng.lock().unwrap().demotes, vec![5]);
        let entries = StateLedger::list(&t.store, 1, 10).await.unwrap();
        if read {
            assert!(entries.is_empty(), "a late read initiated a mutation");
        } else {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].action, "withheld");
            assert_eq!(StateLedger::verify(&t.store).await.unwrap().verified_blocks, 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn slow_quorum_reads_release_the_elector_and_bound_outstanding_work() {
    let dir = tempfile::tempdir().unwrap();
    let inner = single(dir.path()).await;
    let gate = Arc::new(Notify::new());
    let blocked: Arc<dyn StorageBackend> = Arc::new(ForgetsTheReply {
        write_reply_delay: None,
        inner: Arc::clone(&inner),
        lands: true,
        fired: AtomicBool::new(true),
        hold_reads: Some(Arc::clone(&gate)),
        hold_ledger: None,
        hold_position: None,
    });
    let a = local("a", &pg_service("a").addr, true, Verdict::Primary);
    let mut policy = a.elector.current_policy();
    policy.renew_interval_ms = 500;
    a.elector.apply_policy(&policy);
    let now = SystemTime::now();
    let started = Instant::now();
    let (d, wait) = latency::measure(a.elector.reconcile(&blocked, now)).await;
    assert_eq!(wait.unwrap(), latency::Wait { phase: "lease-read", elapsed: Duration::from_millis(500) });
    assert_eq!((d.outcome, d.authorized), (Outcome::QuorumLost, false));
    assert!(d.detail.contains("lease-read: quorum read timed out"), "{d:?}");
    assert_eq!(started.elapsed(), Duration::from_millis(500));
    assert_eq!(a.elector.read_slots.available_permits(), 1);
    assert!(a.elector.state.try_lock().is_ok());
    let d = a.elector.grant(&blocked, now).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::QuorumLost, false));
    assert_eq!(a.elector.read_slots.available_permits(), 0);
    let d = a.elector.reconcile(&blocked, now).await;
    assert!(d.detail.contains("prior quorum reads still running"), "{d:?}");
    assert!(!d.authorized);
    assert_eq!(started.elapsed(), s(1));
    gate.notify_waiters();
    let permits = tokio::time::timeout(s(1), a.elector.read_slots.acquire_many(2)).await.unwrap().unwrap();
    drop(permits);
    assert!(inner.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap().1.is_none());
    assert_eq!(a.elector.reconcile(&inner, now).await.outcome, Outcome::NoGrant);

    let held = a.elector.state.lock().await;
    let d = a.elector.reconcile(&inner, now).await;
    assert!(!d.authorized && d.detail.contains("state lock timed out"), "{d:?}");
    drop(held);
    let err = a.elector.read_positions(&blocked, now, s(30)).await.unwrap_err();
    assert!(err.to_string().contains("positions-read: quorum read timed out"));
    gate.notify_waiters();
    let _done = tokio::time::timeout(s(1), a.elector.read_slots.acquire_many(2)).await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_late_grant_reply_retains_the_committed_epoch_without_authority() {
    let dir = tempfile::tempdir().unwrap();
    let inner = single(dir.path()).await;
    let a = primary(dir.path(), "a", &pg_service("a").addr, false).await;
    let ttl = a.elector.runtime_policy().lease_ttl;
    let delayed: Arc<dyn StorageBackend> = Arc::new(ForgetsTheReply {
        write_reply_delay: Some(ttl),
        inner: Arc::clone(&inner),
        lands: true,
        fired: AtomicBool::new(false),
        hold_reads: None,
        hold_ledger: None,
        hold_position: None,
    });
    let now = SystemTime::now();
    let (d, wait) = latency::measure(a.elector.grant(&delayed, now)).await;
    assert_eq!(wait.unwrap(), latency::Wait { phase: "lease-create", elapsed: ttl });
    assert_eq!((d.outcome, d.authorized), (Outcome::Expired, false), "{d:?}");
    let kv = inner.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap().1.unwrap();
    let lease: HaWriterLease = serde_json::from_slice(&kv.value).unwrap();
    assert_eq!(lease.epoch, 1);
    assert_eq!(d.lease.as_ref(), Some(&lease));
    let next = a.elector.grant(&inner, now + ttl + s(1)).await;
    assert_eq!((next.outcome, next.authorized), (Outcome::Granted, true), "{next:?}");
    assert_eq!(next.lease.unwrap().epoch, 2);
}

#[tokio::test]
async fn a_late_readback_never_authorizes_or_replays_a_committed_renewal() {
    let dir = tempfile::tempdir().unwrap();
    let inner = single(dir.path()).await;
    let a = primary(dir.path(), "a", &pg_service("a").addr, true).await;
    let mut policy = a.elector.current_policy();
    policy.renew_interval_ms = 500;
    a.elector.apply_policy(&policy);
    let t0 = SystemTime::now();
    assert!(a.elector.grant(&inner, t0).await.authorized);
    let gate = Arc::new(Notify::new());
    let lossy: Arc<dyn StorageBackend> = Arc::new(ForgetsTheReply {
        write_reply_delay: None,
        inner: Arc::clone(&inner),
        lands: true,
        fired: AtomicBool::new(false),
        hold_reads: Some(Arc::clone(&gate)),
        hold_ledger: None,
        hold_position: None,
    });
    let at = t0 + s(2);
    let d = tokio::time::timeout(s(3), a.elector.reconcile(&lossy, at)).await.unwrap();
    assert_eq!((d.outcome, d.authorized), (Outcome::QuorumLost, false), "{d:?}");
    assert!(d.detail.contains("outcome unknown"), "{d:?}");
    let committed = inner.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap().1.unwrap();
    let lease: HaWriterLease = serde_json::from_slice(&committed.value).unwrap();
    assert_eq!(lease.epoch, 1);
    assert!(parse_rfc3339_utc(&lease.updated_at).unwrap() >= at);
    assert_eq!(a.elector.read_slots.available_permits(), 1);
    // A fresh tick can still read the committed lease while the old reply stalls.
    let d = a.elector.reconcile(&inner, at).await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Held, true), "{d:?}");
    gate.notify_waiters();
    let _done = tokio::time::timeout(s(1), a.elector.read_slots.acquire_many(2)).await.unwrap().unwrap();
    let after = inner.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap().1.unwrap();
    assert_eq!(after.mod_revision, committed.mod_revision);
}

#[tokio::test]
async fn expired_publication_wait_preserves_one_storage_operation_without_late_authority() {
    // A delayed read must never start a write. An already dispatched create
    // or update completes once, retaining the original observation time.
    for (read, seed) in [(true, false), (false, false), (false, true)] {
        let (t, t0) = trio((100, 99, 98)).await;
        let el = &t.b.elector;
        let mut policy = el.current_policy();
        policy.renew_interval_ms = 500;
        el.apply_policy(&policy);
        if seed {
            assert_eq!(el.reconcile(&t.store, t0).await.outcome, Outcome::Follower);
        }
        let gate = Arc::new(StorageGate { read, ..Default::default() });
        let store: Arc<dyn StorageBackend> = Arc::new(ForgetsTheReply {
            write_reply_delay: None,
            inner: Arc::clone(&t.store),
            lands: true,
            fired: AtomicBool::new(true),
            hold_reads: None,
            hold_ledger: None,
            hold_position: Some(Arc::clone(&gate)),
        });
        let original = lease_of(&t.store).await;
        let at = t0 + s(1);
        for tick in [at, at + s(1)] {
            let step = tokio::time::timeout(s(3), el.reconcile(&store, tick)).await.unwrap();
            assert_eq!((step.outcome, step.authorized), (Outcome::Follower, false));
            assert_eq!(gate.attempts.load(Ordering::SeqCst), 1);
            assert_eq!(el.position_slot.available_permits(), 0);
        }
        gate.release.notify_one();
        let permit = tokio::time::timeout(s(2), el.position_slot.acquire()).await.unwrap().unwrap();
        drop(permit);
        let positions = el.read_positions(&t.store, at + s(40), s(30)).await.unwrap();
        if read {
            assert!(positions.is_empty());
        } else {
            assert_eq!(positions.len(), 1);
            assert_eq!(positions[0].0.updated_at, system_time_to_rfc3339(at));
            assert!(!positions[0].1, "the late write must already be stale");
        }
        assert_eq!(lease_of(&t.store).await, original);
        assert!(t.b.eng.lock().unwrap().promotes.is_empty());
        assert!(t.b.eng.lock().unwrap().keepalives.is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn slow_committed_cas_is_attributed_without_extending_or_replaying_it() {
    let dir = tempfile::tempdir().unwrap();
    let inner = single(dir.path()).await;
    let a = local("a", &pg_service("a").addr, false, Verdict::Primary);
    let now = SystemTime::now();
    seed_lease(&inner, "a", 1, now).await;
    let ttl = a.elector.runtime_policy().lease_ttl;
    let delay = ttl + s(30);
    let delayed: Arc<dyn StorageBackend> = Arc::new(ForgetsTheReply {
        write_reply_delay: Some(delay),
        inner: Arc::clone(&inner),
        lands: true,
        fired: AtomicBool::new(true),
        hold_reads: None,
        hold_ledger: None,
        hold_position: None,
    });
    let before = inner.current_revision().await.unwrap();
    let at = now + a.elector.runtime_policy().renew_interval;
    let (decision, wait) = latency::measure(a.elector.reconcile(&delayed, at)).await;
    assert_eq!(wait.unwrap(), latency::Wait { phase: "lease-cas", elapsed: delay });
    assert_eq!((decision.authorized, decision.outcome), (false, Outcome::Expired));
    let committed = inner.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap().1.unwrap();
    assert_eq!(committed.mod_revision, before + 1);
    let lease: HaWriterLease = serde_json::from_slice(&committed.value).unwrap();
    assert_eq!(lease.epoch, 1);
    assert!(lease.is_expired(at + delay));
}

#[tokio::test(start_paused = true)]
async fn expired_ledger_read_cannot_strand_the_elector_after_quorum_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let store = single(dir.path()).await;
    let first = primary(dir.path(), "a", &pg_service("a").addr, false).await;
    let follower = local("b", &pg_service("b").addr, false, Verdict::NotPrimary);
    let next = primary(dir.path(), "c", &pg_service("c").addr, false).await;
    let at = SystemTime::now();
    let grant = first.elector.grant(&store, at).await;
    assert!(grant.authorized);
    let expired = grant.lease.unwrap();
    let rev = store.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap().1.unwrap().mod_revision;
    let gate = Arc::new(StorageGate { read: true, ..Default::default() });
    let blocked: Arc<dyn StorageBackend> = Arc::new(ForgetsTheReply {
        inner: Arc::clone(&store),
        write_reply_delay: None,
        lands: true,
        fired: AtomicBool::new(true),
        hold_reads: None,
        hold_ledger: Some(Arc::clone(&gate)),
        hold_position: None,
    });
    // The original append waited directly for this exact quorum read under
    // the elector lock. Keep it pending throughout an entire sync transfer.
    let original = StateLedger::read_head(&blocked);
    tokio::pin!(original);
    assert!(futures_util::poll!(&mut original).is_pending());
    let e = &follower.elector;
    let now = at + s(30);
    let began = Instant::now();
    let decision = tokio::time::timeout(s(6), e.reconcile(&blocked, now)).await.unwrap();
    assert_eq!((decision.outcome, decision.authorized), (Outcome::Expired, false));
    assert_eq!(began.elapsed(), s(4));
    assert_eq!(e.expiry_slot.available_permits(), 0);
    assert_eq!(e.read_slots.available_permits(), 2);
    assert!(e.state.try_lock().unwrap().last_recorded.is_none());
    for _ in 0..3 {
        let d = e.reconcile(&blocked, now).await;
        assert_eq!((d.outcome, d.authorized), (Outcome::Expired, false));
    }
    tokio::time::advance(s(180)).await;
    assert!(futures_util::poll!(&mut original).is_pending());
    let recovered = now + s(184);
    let fresh = next.elector.grant(&store, recovered).await;
    assert!(fresh.authorized);
    let observed = e.reconcile(&blocked, recovered + s(1)).await;
    assert_eq!((observed.outcome, observed.authorized), (Outcome::Follower, false));
    assert_eq!(observed.lease, fresh.lease);
    assert_eq!(gate.attempts.load(Ordering::SeqCst), 2); // control + one bounded read
    gate.release.notify_waiters();
    original.await.unwrap();
    drop(tokio::time::timeout(s(1), e.expiry_slot.acquire()).await.unwrap().unwrap());
    // Even a fresh attempt to append the stale expiration cannot remove
    // the new owner's service from the immutable ledger.
    assert!(e.expiry_head(&store, &expired, rev, e.read_deadline()).await.unwrap_err()
        .contains("lease revision"));
    let state = StateLedger::current_state(&store).await.unwrap();
    assert_eq!(state.height, 2);
    assert_eq!(state.services[CANONICAL_PG_WRITER_KEY].owner, "c");
    assert_eq!(StateLedger::verify(&store).await.unwrap().verified_blocks, 2);
}

#[tokio::test(start_paused = true)]
async fn expiry_read_rejects_a_same_epoch_renewal_without_a_new_ledger_block() {
    let dir = tempfile::tempdir().unwrap();
    let store = single(dir.path()).await;
    let writer = primary(dir.path(), "a", &pg_service("a").addr, false).await;
    let t0 = SystemTime::now();
    let old = writer.elector.grant(&store, t0).await.lease.unwrap();
    let rev = store.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap().1.unwrap().mod_revision;
    let renewed = writer.elector.reconcile(&store, t0 + s(6)).await;
    assert_eq!(renewed.outcome, Outcome::Renewed);
    assert_eq!(renewed.lease.unwrap().epoch, old.epoch);
    let e = &writer.elector;
    assert!(e.expiry_head(&store, &old, rev, e.read_deadline()).await.unwrap_err()
        .contains("lease revision"));
    assert_eq!(StateLedger::verify(&store).await.unwrap().verified_blocks, 1);
}

#[tokio::test(start_paused = true)]
async fn expiry_deadline_does_not_cancel_a_committed_block_awaiting_its_reply() {
    let dir = tempfile::tempdir().unwrap();
    let store = single(dir.path()).await;
    let writer = primary(dir.path(), "a", &pg_service("a").addr, false).await;
    let follower = local("b", &pg_service("b").addr, false, Verdict::NotPrimary);
    let t0 = SystemTime::now();
    assert!(writer.elector.grant(&store, t0).await.authorized);
    let gate = Arc::new(StorageGate::default());
    let slow: Arc<dyn StorageBackend> = Arc::new(ForgetsTheReply {
        inner: Arc::clone(&store),
        write_reply_delay: None,
        lands: true,
        fired: AtomicBool::new(true),
        hold_reads: None,
        hold_ledger: Some(Arc::clone(&gate)),
        hold_position: None,
    });
    let step = follower.elector.reconcile(&slow, t0 + s(30));
    tokio::pin!(step);
    tokio::select! {
        _ = gate.entered.notified() => {}
        d = &mut step => panic!("expiry returned before a durable write: {d:?}"),
    }
    tokio::time::advance(s(20)).await;
    assert!(futures_util::poll!(&mut step).is_pending());
    assert_eq!(gate.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(StateLedger::current_state(&store).await.unwrap().height, 1);
    gate.release.notify_one();
    let d = step.await;
    assert_eq!((d.outcome, d.authorized), (Outcome::Expired, false));
    assert_eq!(StateLedger::verify(&store).await.unwrap().verified_blocks, 2);
    assert_eq!(gate.attempts.load(Ordering::SeqCst), 1);
}

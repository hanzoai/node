// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The check's conditions, one failure at a time, and the drain and restart
//! against three nodes: real electors over a shared store, hook engines that
//! obey the contract, a clock the guard's own waiting advances, and the service
//! action mocked.

use super::check::{evaluate, safe, Condition, Opts, Stage, State};
use super::guard::{self, Options};
use super::snapshot::{Cluster, Health, Snapshot};
use super::*;
use crate::ha::cluster::{QuasarBackend, QuasarConfig};
use crate::ha::lease_coordinator::promotion_tests::{serve, Eng, Shared};
use crate::ha::lease_coordinator::{
    Elector, HaWriterLease, LeaseCoordinatorConfig, Probe, ServiceHaPolicy, ServiceLease, Verdict, Verifier,
    CANONICAL_KV_MASTER_KEY, CANONICAL_PG_WRITER_KEY,
};
use crate::ha::promoter::{positions_prefix, Hook, PositionRecord, Promotion};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const NODES: [&str; 3] = ["a", "b", "c"];
const SERVICES: [(&str, &str); 2] = [("pg", CANONICAL_PG_WRITER_KEY), ("kv", CANONICAL_KV_MASTER_KEY)];

/// One instant ahead of the real clock for the whole run: the hook client
/// refuses a lease that has ended by the real clock.
fn t0() -> SystemTime {
    static T0: std::sync::LazyLock<SystemTime> = std::sync::LazyLock::new(|| {
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
        SystemTime::UNIX_EPOCH + Duration::from_secs(now.as_secs() + 3600)
    });
    *T0
}

fn at(secs: u64) -> String {
    system_time_to_rfc3339(t0() + Duration::from_secs(secs))
}

fn declared() -> Vec<Declared> {
    SERVICES.iter().map(|(n, k)| Declared { name: (*n).into(), key: (*k).into(), hooked: true }).collect()
}

fn lease(key: &str, node: &str, epoch: u64, expires: u64) -> HaWriterLease {
    HaWriterLease {
        key: key.into(),
        node: node.into(),
        addr: "192.0.2.1:1".into(),
        ip: String::new(),
        epoch,
        ttl_seconds: 30,
        updated_at: at(0),
        expires_at: at(expires),
    }
}

// ---- the check ----

fn position(node: &str, role: &str, position: u64, updated: u64) -> PositionRecord {
    PositionRecord {
        node: node.into(),
        role: role.into(),
        position,
        timeline: Some(1),
        fenced_epoch: 7,
        ready: true,
        reseeded: Some(true),
        draining: false,
        floor: Some(true),
        detached: false,
        linked: None,
        updated_at: at(updated),
    }
}

/// b writes pg and kv; the server under judgement is c.
fn reading(secs: u64, offset: u64) -> Snapshot {
    let health = Health {
        node_id: "c".into(),
        members: NODES.map(String::from).into(),
        alive_peers: NODES.map(String::from).into(),
        has_quorum: true,
        quorum: 2,
    };
    let mut s = Snapshot { health, ..Default::default() };
    for n in NODES {
        let host = HostRecord { node: n.into(), started_at: at(0), updated_at: at(secs), services: declared() };
        s.hosts.insert(n.into(), host);
    }
    for (svc, key) in SERVICES {
        s.leases.insert(svc.into(), lease(key, "b", 7, secs + 30));
        for n in NODES {
            let role = if n == "b" { "primary" } else { "replica" };
            s.positions.insert((svc.into(), n.into()), position(n, role, offset, secs));
        }
    }
    s
}

fn opts(stage: Stage, accept: &[&str]) -> Opts {
    Opts {
        now: t0() + Duration::from_secs(3610),
        min_age: Duration::from_secs(900),
        accept: accept.iter().map(|s| s.to_string()).collect(),
        stage,
    }
}

fn pair() -> (Snapshot, Snapshot) {
    (reading(3600, 100), reading(3610, 110))
}

fn failures(c: &[Condition]) -> Vec<(String, String)> {
    c.iter().filter(|c| c.state == State::Fail).map(|c| (c.name.clone(), c.detail.clone())).collect()
}

fn pos<'a>(s: &'a mut Snapshot, svc: &str, node: &str) -> &'a mut PositionRecord {
    s.positions.get_mut(&(svc.to_string(), node.to_string())).unwrap()
}

#[test]
fn a_healthy_cluster_passes() {
    let (a, b) = pair();
    let got = evaluate(&a, &b, &opts(Stage::Now, &[]));
    assert!(safe(&got), "{got:#?}");
    assert!(got.iter().all(|c| !c.to_string().is_empty()));
}

/// Each condition, broken alone, fails the check with its own line.
#[test]
fn every_condition_fails_alone_with_its_own_message() {
    type Break = fn(&mut Snapshot, &mut Snapshot);
    let cases: &[(&str, Break, &str, &str)] = &[
        ("no quorum", |_, b| b.health.has_quorum = false, "quorum", "no quorum"),
        ("a member not alive", |_, b| b.health.alive_peers.retain(|n| n != "a"), "quorum", "not alive: a"),
        (
            "two members only",
            |_, b| {
                b.health.members.retain(|n| n != "a");
                b.health.alive_peers.retain(|n| n != "a");
            },
            "quorum",
            "at least 3",
        ),
        (
            "a silent peer",
            |a, b| b.hosts.get_mut("a").unwrap().updated_at = a.hosts["a"].updated_at.clone(),
            "peer:a",
            "no heartbeat",
        ),
        (
            "a peer without a record",
            |_, b| {
                b.hosts.remove("a");
            },
            "peer:a",
            "no host record",
        ),
        (
            "a peer just started",
            |_, b| b.hosts.get_mut("a").unwrap().started_at = at(3500),
            "peer:a",
            "one server at a time",
        ),
        (
            "this server holds a lease",
            |a, b| {
                for s in [a, b] {
                    s.leases.get_mut("kv").unwrap().node = "c".into();
                    for n in NODES {
                        pos(s, "kv", n).role = if n == "c" { "primary" } else { "replica" }.into();
                    }
                }
            },
            "lease:kv",
            "this server holds it",
        ),
        (
            "an expired lease of another service",
            |_, b| {
                b.leases.insert("s3".into(), lease("/hanzo/ha/s3/master", "s3-0", 3, 10));
            },
            "lease:s3",
            "no live writer",
        ),
        (
            "a git writer here",
            |_, b| {
                b.leases.insert("git".into(), lease("/hanzo/ha/git/writer", "c", 3, 4000));
            },
            "lease:git",
            "this server holds it",
        ),
        ("primary not ready", |_, b| pos(b, "pg", "b").ready = false, "primary:pg", "ready=false"),
        ("primary at another epoch", |_, b| pos(b, "pg", "b").fenced_epoch = 6, "primary:pg", "lease epoch 7"),
        (
            "primary position unreadable",
            |_, b| {
                b.positions.remove(&("kv".into(), "b".into()));
            },
            "primary:kv",
            "cannot be read",
        ),
        (
            "primary position stale",
            |a, b| pos(b, "kv", "b").updated_at = pos(a, "kv", "b").updated_at.clone(),
            "primary:kv",
            "stale",
        ),
        (
            "replica position unreadable",
            |_, b| {
                b.positions.remove(&("kv".into(), "a".into()));
            },
            "replica:kv@a",
            "cannot be read",
        ),
        (
            "replica not attached",
            |a, b| pos(b, "pg", "a").position = pos(a, "pg", "a").position,
            "replica:pg@a",
            "not proven attached",
        ),
        (
            "replica behind",
            |a, b| {
                pos(a, "pg", "a").position = 50;
                pos(b, "pg", "a").position = 99;
            },
            "replica:pg@a",
            "behind",
        ),
        ("replica on another timeline", |_, b| pos(b, "pg", "a").timeline = Some(0), "replica:pg@a", "timeline"),
        ("replica detached", |_, b| pos(b, "pg", "a").detached = true, "replica:pg@a", "follows no writer"),
        ("replica link down", |_, b| pos(b, "kv", "a").linked = Some(false), "replica:kv@a", "link to the writer is down"),
        (
            "an unfenced record",
            |_, b| b.unfenced.push("/hanzo/ha/pg/unfenced/a".into()),
            "unfenced:pg@a",
            "not confirmed fenced",
        ),
        (
            "an unfenced record of this server",
            |_, b| b.unfenced.push("/hanzo/ha/kv/unfenced/c".into()),
            "unfenced:kv@c",
            "not confirmed fenced",
        ),
        ("replica superseded", |_, b| pos(b, "pg", "a").reseeded = Some(false), "replica:pg@a", "not re-seeded"),
        ("replica not saying", |_, b| pos(b, "pg", "a").reseeded = None, "replica:pg@a", "not re-seeded"),
        (
            "replica is a second primary",
            |_, b| pos(b, "kv", "a").role = "primary".into(),
            "replica:kv@a",
            "it is primary",
        ),
        (
            "another is restarting",
            |_, b| {
                b.lock = Some(RestartLock {
                    holder: "a".into(),
                    by: "x".into(),
                    why: "restart".into(),
                    checks: vec![],
                    until: at(4000),
                });
            },
            "hold:restart",
            "a is restarting",
        ),
        (
            "another is draining",
            |_, b| {
                b.drains.insert("a".into(), DrainOrder { services: vec!["kv".into()], until: at(4000) });
            },
            "hold:drain",
            "a is draining",
        ),
        ("a permit left behind", |_, b| b.permit = true, "hold:permit", "guard is open"),
        (
            "a rolling upgrade",
            |_, b| b.upgrade = Some("a rolling upgrade is in flight".into()),
            "hold:upgrade",
            "rolling upgrade",
        ),
        (
            "takeover switched off",
            |_, b| {
                let mut p = ServiceHaPolicy::default_for("kv", true, Duration::from_secs(30), Duration::from_secs(5));
                p.takeover = false;
                b.policies.insert("kv".into(), p);
            },
            "hold:policy:kv",
            "takeover=false",
        ),
    ];
    for (what, spoil, name, message) in cases {
        let (mut a, mut b) = pair();
        spoil(&mut a, &mut b);
        let got = failures(&evaluate(&a, &b, &opts(Stage::Now, &[])));
        assert_eq!(got.len(), 1, "{what}: {got:?}");
        assert_eq!(&got[0].0, name, "{what}");
        assert!(got[0].1.contains(message), "{what}: {got:?}");
    }
}

#[test]
fn a_lapsed_hold_is_no_hold() {
    let (a, mut b) = pair();
    b.lock =
        Some(RestartLock { holder: "a".into(), by: "x".into(), why: "restart".into(), checks: vec![], until: at(1) });
    b.drains.insert("a".into(), DrainOrder { services: vec![], until: at(1) });
    assert!(safe(&evaluate(&a, &b, &opts(Stage::Now, &[]))));
}

#[test]
fn before_a_drain_a_held_lease_must_be_movable_or_accepted() {
    let held = |svc: &str| {
        let (mut a, mut b) = pair();
        for s in [&mut a, &mut b] {
            if svc == "git" {
                s.leases.insert("git".into(), lease("/hanzo/ha/git/writer", "c", 3, 4000));
            } else {
                s.leases.get_mut(svc).unwrap().node = "c".into();
                for n in NODES {
                    pos(s, svc, n).role = if n == "c" { "primary" } else { "replica" }.into();
                }
            }
        }
        (a, b)
    };
    for (svc, plain, accepted) in [("kv", true, true), ("pg", false, true), ("git", false, true)] {
        let (a, b) = held(svc);
        assert_eq!(safe(&evaluate(&a, &b, &opts(Stage::BeforeDrain, &[]))), plain, "{svc}");
        assert_eq!(safe(&evaluate(&a, &b, &opts(Stage::BeforeDrain, &[svc]))), accepted, "{svc} accepted");
    }
    // Accepting pg lets it move; it does not let it stay.
    let (a, b) = held("pg");
    assert!(!safe(&evaluate(&a, &b, &opts(Stage::Now, &["pg"]))));
}

/// Production on 29 Dec 2026: one live copy of the database and no floor.
#[test]
fn one_live_copy_with_the_floor_off_is_refused_in_plain_words() {
    let (mut a, mut b) = pair();
    for s in [&mut a, &mut b] {
        s.leases.get_mut("pg").unwrap().node = "c".into();
        s.positions.retain(|(svc, n), _| svc != "pg" || n == "c");
        let writer = pos(s, "pg", "c");
        (writer.role, writer.floor) = ("primary".into(), Some(false));
    }
    let lines = |stage, accept: &[&str]| -> Vec<String> {
        let got = evaluate(&a, &b, &opts(stage, accept));
        got.iter().filter(|c| c.name.contains("pg")).map(Condition::to_string).collect()
    };
    assert_eq!(
        lines(Stage::Now, &[]),
        [
            "FAIL lease:pg: this server holds it at epoch 7; drain first",
            "ok   primary:pg: c at 110",
            "FAIL replica:pg@a: its position cannot be read",
            "FAIL replica:pg@b: its position cannot be read",
            "FAIL standbys:pg: this server holds the only live copy of the database: no standby is attached and caught up. Repair or re-seed a standby before any restart",
            "FAIL floor:pg: off: commits are acknowledged without a standby, and a hand-over can lose them. Turn the floor on, or take the loss with --accept pg-floor",
        ]
    );
    // Accepting the re-seed does not accept the floor, and nothing accepts the missing standby.
    let drain = lines(Stage::BeforeDrain, &["pg"]);
    assert!(drain.iter().any(|l| l.starts_with("FAIL floor:pg: off")), "{drain:?}");
    let drain = lines(Stage::BeforeDrain, &["pg", "pg-floor"]);
    assert!(drain.iter().any(|l| l.starts_with("note floor:pg: accepted: off")), "{drain:?}");
    assert!(drain.iter().any(|l| l.starts_with("FAIL standbys:pg")), "{drain:?}");
}

#[test]
fn the_floor_is_reported_on_off_or_unknown() {
    let said = |floor: Option<bool>, holder: &str| {
        let (mut a, mut b) = pair();
        for s in [&mut a, &mut b] {
            s.leases.get_mut("pg").unwrap().node = holder.into();
            for n in NODES {
                let p = pos(s, "pg", n);
                (p.role, p.floor) = (if n == holder { "primary" } else { "replica" }.into(), floor);
            }
        }
        let got = evaluate(&a, &b, &opts(Stage::BeforeDrain, &["pg"]));
        let line = got.iter().find(|c| c.name == "floor:pg").expect("always reported");
        (line.state, line.detail.split(':').next().unwrap().to_string())
    };
    for holder in ["b", "c"] {
        assert_eq!(said(Some(true), holder), (State::Ok, "on".into()));
    }
    // Held elsewhere it is said; held here it refuses the drain.
    assert_eq!(said(Some(false), "b"), (State::Note, "off".into()));
    assert_eq!(said(None, "b"), (State::Note, "unknown".into()));
    assert_eq!(said(Some(false), "c"), (State::Fail, "off".into()));
    assert_eq!(said(None, "c"), (State::Fail, "unknown".into()));
}

#[test]
fn a_draining_member_loses_ties_and_still_blocks_those_behind() {
    let record = |node: &str, position: u64, draining: bool| {
        let mut r = self::position(node, "replica", position, 0);
        r.draining = draining;
        (r, true)
    };
    let members: Vec<String> = NODES.map(String::from).into();
    let eligible = |records: &[(PositionRecord, bool)]| crate::ha::promoter::eligible("b", "a", 7, &members, records);
    assert!(eligible(&[record("a", 10, false), record("b", 10, false), record("c", 10, false)]).is_err());
    assert!(eligible(&[record("a", 10, true), record("b", 10, false), record("c", 10, false)]).is_ok());
    assert!(eligible(&[record("a", 11, true), record("b", 10, false), record("c", 10, false)]).is_err());
}

#[test]
fn an_upgrade_in_flight_is_a_hold() {
    let hold = |v: Value| super::live::upgrade_hold(&v);
    assert_eq!(hold(json!({"lock": null, "local_decision": {"action": "no_plan"}})), Ok(None));
    assert!(hold(json!({"lock": {"node_id": "a"}, "local_decision": {"action": "no_plan"}})).unwrap().is_some());
    assert!(hold(json!({"lock": null, "local_decision": {"action": "waiting_for_peer"}})).unwrap().is_some());
    assert!(hold(json!({"error": "down"})).is_err());
}

// ---- three nodes ----

struct Node {
    electors: Vec<Arc<Elector>>,
    started: SystemTime,
    down_until: Option<SystemTime>,
}

struct World {
    now: SystemTime,
    nodes: BTreeMap<&'static str, Node>,
    restarts: u32,
    journal: Vec<String>,
    /// Per step: (time, whether the restarted node was down, writable engines per service).
    seen: Vec<(SystemTime, bool, Vec<usize>)>,
    offset: u64,
}

/// The guard runs on `me`.
struct Sim {
    _dir: tempfile::TempDir,
    store: Arc<dyn StorageBackend>,
    engines: BTreeMap<(&'static str, &'static str), Shared>,
    hooks: BTreeMap<(&'static str, &'static str), Hook>,
    world: Mutex<World>,
    me: &'static str,
    outage: Duration,
}

impl Sim {
    /// a holds pg and kv at epoch 5; b and c are its replicas. Everyone has
    /// been up an hour.
    async fn new(me: &'static str) -> Sim {
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn StorageBackend> = Arc::new(
            QuasarBackend::open(QuasarConfig {
                data_dir: dir.path().join("store"),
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
            })
            .await
            .unwrap(),
        );
        let token = dir.path().join("token");
        std::fs::write(&token, "t\n").unwrap();
        let (mut engines, mut hooks) = (BTreeMap::new(), BTreeMap::new());
        for n in NODES {
            for (svc, _) in SERVICES {
                let eng: Shared =
                    Arc::new(Mutex::new(Eng { primary: n == "a", position: 100, ready: true, floor: true, ..Default::default() }));
                let base = serve(Arc::clone(&eng)).await;
                engines.insert((n, svc), eng);
                hooks.insert((n, svc), Hook { base, token_file: token.clone() });
            }
        }
        for (_, key) in SERVICES {
            let l = lease(key, "a", 5, 30);
            store.create(key, serde_json::to_vec(&l).unwrap(), 0).await.unwrap();
        }
        let now = t0() + Duration::from_secs(1);
        let world = World { now, nodes: BTreeMap::new(), restarts: 0, journal: vec![], seen: vec![], offset: 100 };
        let sim =
            Sim { _dir: dir, store, engines, hooks, world: Mutex::new(world), me, outage: Duration::from_secs(90) };
        for n in NODES {
            let node = Node { electors: sim.electors(n), started: t0() - Duration::from_secs(3600), down_until: None };
            sim.world.lock().unwrap().nodes.insert(n, node);
        }
        sim.run(20).await;
        sim
    }

    fn electors(&self, n: &'static str) -> Vec<Arc<Elector>> {
        SERVICES
            .iter()
            .map(|(svc, key)| {
                let cfg = LeaseCoordinatorConfig {
                    node_id: n.into(),
                    services: vec![],
                    lease_ttl: Duration::from_secs(30),
                    renew_interval: Duration::from_secs(5),
                    probe_timeout: Duration::from_secs(10),
                    promotion: Promotion {
                        members: NODES.map(String::from).into(),
                        hooks: [(svc.to_string(), self.hooks[&(n, *svc)].clone())].into(),
                    },
                };
                let service = ServiceLease {
                    name: svc,
                    key,
                    addr: "192.0.2.1:1".into(),
                    default_port: 1,
                    probe: Probe::Http { url: "http://unused".into() },
                    takeover: true,
                };
                let eng = Arc::clone(&self.engines[&(n, *svc)]);
                let verify: Verifier = Arc::new(move || {
                    let v = if eng.lock().unwrap().primary { Verdict::Primary } else { Verdict::NotPrimary };
                    Box::pin(async move { v })
                });
                Arc::new(Elector::with_verifier(&cfg, service, verify))
            })
            .collect()
    }

    /// One turn of every live daemon, then replication.
    async fn step(&self) {
        let (now, up) = {
            let mut w = self.world.lock().unwrap();
            let now = w.now;
            let back: Vec<&'static str> =
                NODES.into_iter().filter(|n| w.nodes[n].down_until.is_some_and(|t| now >= t)).collect();
            for n in back {
                let node = w.nodes.get_mut(n).unwrap();
                node.down_until = None;
                node.started = now;
                node.electors = self.electors(n);
            }
            let up: Vec<_> = w
                .nodes
                .iter()
                .filter(|(_, n)| n.down_until.is_none())
                .map(|(id, n)| (*id, n.started, n.electors.clone()))
                .collect();
            (now, up)
        };
        for (id, started, electors) in &up {
            assert!(publish(&self.store, id, &declared(), *started, now).await);
            for e in electors {
                e.reconcile(&self.store, now).await;
            }
        }
        let mut w = self.world.lock().unwrap();
        w.offset += 10;
        let offset = w.offset;
        let mut writable = Vec::new();
        for (svc, _) in SERVICES {
            let mut n_writable = 0;
            for (id, _, _) in &up {
                let mut e = self.engines[&(*id, svc)].lock().unwrap();
                n_writable += usize::from(e.writable());
                // The writer advances; every attached replica receives it.
                e.position = offset;
            }
            writable.push(n_writable);
        }
        let down = w.nodes.values().any(|n| n.down_until.is_some());
        w.seen.push((now, down, writable));
    }

    async fn run(&self, secs: u64) {
        for _ in 0..secs / 2 {
            self.sleep(Duration::from_secs(2)).await;
        }
    }

    async fn holder(&self, key: &str) -> (String, u64) {
        let (_, kv) = self.store.get(key, 0, false).await.unwrap();
        let l: HaWriterLease = serde_json::from_slice(&kv.unwrap().value).unwrap();
        (l.node, l.epoch)
    }

    async fn rev(&self, key: &str) -> Option<i64> {
        self.store.get(key, 0, false).await.unwrap().1.map(|kv| kv.mod_revision)
    }

    fn writable(&self, svc: &str) -> Vec<&'static str> {
        NODES
            .into_iter()
            .filter(|n| self.engines.iter().any(|((id, s), e)| id == n && *s == svc && e.lock().unwrap().writable()))
            .collect()
    }

    fn restarts(&self) -> u32 {
        self.world.lock().unwrap().restarts
    }
}

impl Cluster for Sim {
    async fn health(&self) -> Result<Health, String> {
        let w = self.world.lock().unwrap();
        if w.nodes[self.me].down_until.is_some() {
            return Err("connection refused".into());
        }
        Ok(Health {
            node_id: self.me.into(),
            members: NODES.map(String::from).into(),
            alive_peers: NODES.iter().filter(|n| w.nodes[*n].down_until.is_none()).map(|n| n.to_string()).collect(),
            has_quorum: true,
            quorum: 2,
        })
    }
    async fn read(&self, key: &str) -> Result<Option<(i64, Value)>, String> {
        let (_, kv) = self.store.get(key, 0, false).await.map_err(|e| e.to_string())?;
        match kv {
            None => Ok(None),
            Some(kv) => Ok(Some((kv.mod_revision, serde_json::from_slice(&kv.value).map_err(|e| e.to_string())?))),
        }
    }
    async fn keys(&self, prefix: &str) -> Result<Vec<String>, String> {
        let end = crate::ha::promoter::prefix_end(prefix);
        let (_, kvs) = self.store.list(prefix, &end, 0, 0, false).await.map_err(|e| e.to_string())?;
        Ok(kvs.into_iter().map(|kv| kv.key).collect())
    }

    async fn write(&self, key: &str, value: &Value, rev: Option<i64>) -> Result<bool, String> {
        let v = serde_json::to_vec(value).unwrap();
        Ok(match rev {
            None => self.store.create(key, v, 0).await.is_ok(),
            Some(r) => self.store.update(key, v, r, 0).await.map_err(|e| e.to_string())?.2,
        })
    }
    async fn upgrade(&self) -> Result<Option<String>, String> {
        Ok(None)
    }
    fn permit_open(&self) -> bool {
        false
    }
    fn now(&self) -> SystemTime {
        self.world.lock().unwrap().now
    }
    async fn sleep(&self, d: Duration) {
        self.world.lock().unwrap().now += d;
        self.step().await;
    }
    fn service_marker(&self) -> Result<String, String> {
        Ok(self.restarts().to_string())
    }
    async fn restart_service(&self) -> Result<(), String> {
        let mut w = self.world.lock().unwrap();
        w.restarts += 1;
        let back = w.now + self.outage;
        w.nodes.get_mut(self.me).unwrap().down_until = Some(back);
        for (svc, _) in SERVICES {
            let mut e = self.engines[&(self.me, svc)].lock().unwrap();
            e.primary = false;
        }
        Ok(())
    }
    fn journal(&self, line: &str) {
        self.world.lock().unwrap().journal.push(line.into());
    }
}

fn options(accept: &[&str]) -> Options {
    Options {
        accept: accept.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>(),
        by: "user=test".into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn a_drain_hands_both_writers_over_and_a_second_run_writes_nothing() {
    let sim = Sim::new("a").await;
    let moved = guard::drain(&sim, &options(&["pg"])).await.unwrap();
    assert_eq!(
        moved.iter().map(|m| (m.service.as_str(), m.from.as_str(), m.to.as_str())).collect::<Vec<_>>(),
        [("kv", "a", "b"), ("pg", "a", "b")]
    );
    for (svc, key) in SERVICES {
        assert_eq!(sim.holder(key).await.0, "b");
        assert_eq!(sim.writable(svc), ["b"]);
    }
    let before = (sim.rev(RESTART_KEY).await, sim.rev(&format!("{DRAIN_PREFIX}a")).await);
    assert_eq!(guard::drain(&sim, &options(&["pg"])).await.unwrap(), vec![]);
    assert_eq!(before, (sim.rev(RESTART_KEY).await, sim.rev(&format!("{DRAIN_PREFIX}a")).await));
}

#[tokio::test]
async fn a_hand_over_that_does_not_complete_ends_in_an_error_and_the_old_writer_returns() {
    let sim = Sim::new("a").await;
    for n in ["b", "c"] {
        for (svc, _) in SERVICES {
            sim.engines[&(n, svc)].lock().unwrap().fail_promote = true;
        }
    }
    let err = guard::drain(&sim, &options(&["pg"])).await.unwrap_err();
    assert!(err.why.contains("did not complete in 180s"), "{err:?}");
    let order = sim.rev(&format!("{DRAIN_PREFIX}a")).await;
    let right = sim.rev(RESTART_KEY).await;
    sim.run(120).await;
    assert_eq!(order, sim.rev(&format!("{DRAIN_PREFIX}a")).await, "nothing further written");
    assert_eq!(right, sim.rev(RESTART_KEY).await);
    for (svc, key) in SERVICES {
        assert_eq!(sim.holder(key).await.0, "a", "{svc}: the order lapsed");
        assert_eq!(sim.writable(svc), ["a"]);
    }
    assert_eq!(sim.restarts(), 0);
}

#[tokio::test]
async fn restarting_the_writers_server_keeps_one_writer_and_waits_for_it_to_rejoin() {
    let sim = Sim::new("a").await;
    let began = sim.now();
    guard::restart(&sim, &options(&["pg"])).await.unwrap();
    assert_eq!(sim.restarts(), 1);
    let w = sim.world.lock().unwrap();
    let during: Vec<_> = w.seen.iter().filter(|s| s.0 > began).collect();
    assert!(during.iter().all(|s| s.2.iter().all(|n| *n <= 1)), "never two writers");
    let away: Vec<_> = during.iter().filter(|s| s.1).collect();
    assert!(away.len() > 30, "the server was away: {}", away.len());
    assert!(away.iter().all(|s| s.2 == [1, 1]), "a primary of each stayed writable while it was away");
    // The hand-over itself pauses writes while the old lease runs out; bounded.
    let (mut since, mut longest) = (None, Duration::ZERO);
    for s in &during {
        if s.2.contains(&0) {
            let from = *since.get_or_insert(s.0);
            longest = longest.max(s.0.duration_since(from).unwrap());
        } else {
            since = None;
        }
    }
    assert!(longest <= Duration::from_secs(45), "{longest:?}");
    assert!(
        w.journal.iter().any(|l| l.starts_with("restart of a by user=test") && l.contains("ok   quorum")),
        "{:?}",
        w.journal
    );
    assert!(w.journal.last().unwrap().contains("rejoined"));
}

#[tokio::test]
async fn a_server_that_does_not_come_back_is_an_error_and_keeps_the_restart_right() {
    let mut sim = Sim::new("c").await;
    sim.outage = Duration::from_secs(100_000);
    let err = guard::restart(&sim, &options(&[])).await.unwrap_err();
    assert!(err.why.contains("has not rejoined"), "{err:?}");
    let (_, v) = sim.read(RESTART_KEY).await.unwrap().unwrap();
    let l: RestartLock = serde_json::from_value(v).unwrap();
    assert!(l.holder == "c" && l.by == "user=test" && l.checks.iter().any(|c| c.contains("quorum")));
}

#[tokio::test]
async fn one_server_at_a_time_and_a_refusal_changes_nothing() {
    let sim = Sim::new("a").await;
    // Another server holds the right.
    let other = RestartLock {
        holder: "b".into(),
        by: "other".into(),
        why: "restart".into(),
        checks: vec![],
        until: system_time_to_rfc3339(sim.now() + Duration::from_secs(600)),
    };
    assert!(sim.write(RESTART_KEY, &json!(other), None).await.unwrap());
    assert!(guard::lock(&sim, "a", &options(&[]), "restart", &[]).await.is_err());
    assert!(restart_held_by_other(&sim.store, "a", sim.now()).await, "a rolling upgrade waits too");
    let err = guard::restart(&sim, &options(&["pg"])).await.unwrap_err();
    assert!(err.checks.iter().any(|c| c.name == "hold:restart" && c.state == State::Fail), "{err:?}");
    // pg is held here and nobody accepted its cost.
    let err = guard::drain(&sim, &options(&[])).await.unwrap_err();
    assert!(err.checks.iter().any(|c| c.name == "lease:pg" && c.state == State::Fail), "{err:?}");
    assert_eq!(sim.rev(&format!("{DRAIN_PREFIX}a")).await, None);
    assert_eq!(sim.restarts(), 0);
    assert_eq!(sim.writable("kv"), ["a"]);
}

#[tokio::test]
async fn a_record_that_cannot_be_read_fails_the_check() {
    let sim = Sim::new("c").await;
    let key = format!("{}b", positions_prefix(CANONICAL_KV_MASTER_KEY));
    let (_, kv) = sim.store.get(&key, 0, false).await.unwrap();
    sim.store.update(&key, b"{\"node\":1}".to_vec(), kv.unwrap().mod_revision, 0).await.unwrap();
    let got = guard::assess(&sim, &BTreeSet::new(), Duration::from_secs(900), Stage::Now).await;
    assert!(failures(&got.1).iter().any(|(n, d)| n == "state" && d.contains("cannot read")), "{:?}", got.1);
}

#[tokio::test]
async fn force_needs_a_reason_and_is_journalled() {
    let sim = Sim::new("a").await;
    assert!(guard::force(&sim, &options(&[]), "  ").await.is_err());
    assert_eq!(sim.restarts(), 0);
    guard::force(&sim, &options(&[]), "everything is down").await.unwrap();
    assert_eq!(sim.restarts(), 1);
    let w = sim.world.lock().unwrap();
    assert!(
        w.journal.iter().any(|l| l.starts_with("FORCED restart by user=test: everything is down")),
        "{:?}",
        w.journal
    );
}

#[tokio::test]
async fn a_start_is_ledgered_as_guarded_or_not() {
    let sim = Sim::new("a").await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger");
    let ledger = Ledger::open(path.clone());
    record_start(&sim.store, &ledger, "a", sim.now()).await;
    guard::lock(&sim, "a", &options(&[]), "restart", &[]).await.unwrap();
    record_start(&sim.store, &ledger, "a", sim.now()).await;
    let text = std::fs::read_to_string(path).unwrap();
    assert!(text.contains("ha.host.start") && text.contains("no guarded restart"), "{text}");
    assert!(text.contains("ha.host.restart") && text.contains("user=test"), "{text}");
}

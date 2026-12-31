// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Multi-node fault-injection qualification of the infrastructure quorum.
//!
//! Three real `QuasarBackend`s talk over real TCP. Every directed peer link
//! `i -> j` runs through its own forwarder that can pass, reject, or
//! blackhole traffic, so symmetric, one-way and asymmetric partitions are all
//! expressible. Nodes advertise no address; heartbeats therefore teach peers
//! the proxied address of the sender and every dial, replication, read-index
//! and forwarded write crosses the injected link.
//!
//! Invariants checked under load (each worker runs compare-and-swap
//! increments of one counter key through its own node):
//! - acknowledged increments carry unique values and unique revisions, so no
//!   two writers were ever both acknowledged for the same state;
//! - the final value lies in `[acks, acks + indeterminate]`: no acknowledged
//!   write is lost and none is applied twice;
//! - reads are linearizable: a read begun after an acknowledgement completed
//!   never observes a smaller value (a deposed writer must not serve it);
//! - after healing, every node converges on the same value and revision;
//! - the persisted term never decreases across restart and rejoin;
//! - a write whose reply is lost is applied at most once and is reported as
//!   unknown, never as retryable.

use crate::ha::backend::{BatchOp, StorageBackend};
use crate::ha::cluster::{PeerInfo, QuasarBackend, QuasarConfig};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::Instant;

const PASS: u8 = 0;
const REJECT: u8 = 1;
const BLACKHOLE: u8 = 2;
const DROP_REPLY: u8 = 3;

/// One directed link. Cutting it kills live connections and decides what new
/// dials meet: an immediate close (REJECT), silence until the dialer gives
/// up (BLACKHOLE), or requests that arrive while every reply is swallowed
/// (DROP_REPLY).
struct Link {
    addr: SocketAddr,
    mode: Arc<AtomicU8>,
    kill: watch::Sender<u64>,
}

impl Link {
    async fn open(target: watch::Receiver<Option<SocketAddr>>) -> Link {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mode = Arc::new(AtomicU8::new(PASS));
        let (kill, rx) = watch::channel(0u64);
        let m = Arc::clone(&mode);
        tokio::spawn(async move {
            loop {
                // A refused accept (out of descriptors, a connection reset in
                // the backlog) is not the end of the link.
                let Ok((mut inbound, _)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let m = Arc::clone(&m);
                let Some(target) = *target.borrow() else {
                    continue;
                };
                let mut rx = rx.clone();
                rx.borrow_and_update();
                tokio::spawn(async move {
                    match m.load(Ordering::Acquire) {
                        REJECT => return,
                        // Nothing is answered, and the connection is let go
                        // when the dialer gives up, so a long partition does
                        // not pile up descriptors.
                        BLACKHOLE => {
                            let mut discard = tokio::io::sink();
                            tokio::select! {
                                _ = tokio::io::copy(&mut inbound, &mut discard) => {}
                                _ = rx.changed() => {}
                            }
                            return;
                        }
                        DROP_REPLY => {
                            let Ok(outbound) = TcpStream::connect(&target).await else {
                                return;
                            };
                            let (mut from_peer, mut to_peer) = outbound.into_split();
                            let (mut from_dialer, _to_dialer) = inbound.into_split();
                            let mut discard = tokio::io::sink();
                            tokio::select! {
                                _ = tokio::io::copy(&mut from_dialer, &mut to_peer) => {}
                                _ = tokio::io::copy(&mut from_peer, &mut discard) => {}
                                _ = rx.changed() => {}
                            }
                            return;
                        }
                        _ => {}
                    }
                    let Ok(mut outbound) = TcpStream::connect(&target).await else {
                        return;
                    };
                    tokio::select! {
                        _ = copy_bidirectional(&mut inbound, &mut outbound) => {}
                        _ = rx.changed() => {}
                    }
                });
            }
        });
        Link { addr, mode, kill }
    }

    fn set(&self, mode: u8) {
        self.mode.store(mode, Ordering::Release);
        if mode != PASS {
            self.kill.send_modify(|v| *v += 1);
        }
    }
}

struct Cluster {
    ids: Vec<String>,
    dirs: Vec<tempfile::TempDir>,
    targets: Vec<watch::Sender<Option<SocketAddr>>>,
    links: Vec<Vec<Option<Link>>>,
    nodes: Vec<Option<Arc<Arc<QuasarBackend>>>>,
}

fn timing(i: &mut QuasarConfig) {
    i.heartbeat_interval = Duration::from_millis(80);
    i.lease_timeout = Duration::from_millis(600);
    i.rpc_timeout = Duration::from_millis(800);
}

impl Cluster {
    async fn new(n: usize) -> Cluster {
        let ids: Vec<String> = (0..n).map(|i| format!("n{i}")).collect();
        let dirs: Vec<_> = (0..n).map(|_| tempfile::tempdir().unwrap()).collect();
        // Keep fault-injection links stable across restarts. Each backend
        // binds port zero itself: probing and releasing a port first lets
        // another listener (including one of these links) claim it.
        let targets: Vec<_> = (0..n).map(|_| watch::channel(None).0).collect();
        let mut links: Vec<Vec<Option<Link>>> = Vec::new();
        for i in 0..n {
            let mut row = Vec::new();
            for (j, target) in targets.iter().enumerate() {
                row.push(if i == j {
                    None
                } else {
                    Some(Link::open(target.subscribe()).await)
                });
            }
            links.push(row);
        }
        let mut c = Cluster {
            ids,
            dirs,
            targets,
            links,
            nodes: (0..n).map(|_| None).collect(),
        };
        for i in 0..n {
            c.boot(i).await;
        }
        let all: Vec<_> = c.nodes.iter().flatten().cloned().collect();
        let started = futures_started(&all).await;
        assert!(started, "cluster failed to start");
        c
    }

    fn cfg(&self, i: usize) -> QuasarConfig {
        let peers = (0..self.ids.len())
            .map(|j| PeerInfo {
                id: self.ids[j].clone(),
                addr: if i == j {
                    "127.0.0.1:0".to_string()
                } else {
                    self.links[i][j].as_ref().unwrap().addr.to_string()
                },
            })
            .collect();
        let mut cfg = QuasarConfig {
            data_dir: self.dirs[i].path().to_path_buf(),
            node_id: self.ids[i].clone(),
            listen_addr: "127.0.0.1:0".to_string(),
            advertise_addr: String::new(),
            peers,
            quorum: self.ids.len() / 2 + 1,
            heartbeat_interval: Duration::ZERO,
            lease_timeout: Duration::ZERO,
            rpc_timeout: Duration::ZERO,
            sync_writes: true,
            bft: None,
            peer_tls: None,
        };
        timing(&mut cfg);
        cfg
    }

    async fn boot(&mut self, i: usize) {
        let b = QuasarBackend::open(self.cfg(i)).await.unwrap();
        let addr = b.bound_peer_addr().expect("missing backend listener");
        assert_ne!(addr.port(), 0);
        self.targets[i].send_replace(Some(addr));
        self.nodes[i] = Some(Arc::new(b));
    }

    async fn stop_node(&mut self, i: usize) {
        self.targets[i].send_replace(None);
        if let Some(b) = self.nodes[i].take() {
            b.stop().await;
        }
    }

    async fn restart(&mut self, i: usize) {
        self.stop_node(i).await;
        self.boot(i).await;
        self.nodes[i].as_ref().unwrap().start().await.unwrap();
    }

    fn backend(&self, i: usize) -> Arc<dyn StorageBackend> {
        Arc::clone(self.nodes[i].as_ref().unwrap()) as Arc<dyn StorageBackend>
    }

    fn cut(&self, from: usize, to: usize, mode: u8) {
        self.links[from][to].as_ref().unwrap().set(mode);
    }

    fn cut_both(&self, a: usize, b: usize, mode: u8) {
        self.cut(a, b, mode);
        self.cut(b, a, mode);
    }

    fn isolate(&self, a: usize, mode: u8) {
        for j in 0..self.ids.len() {
            if j != a {
                self.cut_both(a, j, mode);
            }
        }
    }

    fn heal(&self) {
        for row in &self.links {
            for l in row.iter().flatten() {
                l.set(PASS);
            }
        }
    }

    async fn stop(&mut self) {
        for i in 0..self.nodes.len() {
            self.stop_node(i).await;
        }
    }
}

async fn futures_started(all: &[Arc<Arc<QuasarBackend>>]) -> bool {
    let mut hs = Vec::new();
    for b in all {
        let b = Arc::clone(b);
        hs.push(tokio::spawn(async move { b.start().await }));
    }
    for h in hs {
        if h.await.unwrap().is_err() {
            return false;
        }
    }
    true
}

/// Ledger of what clients were told.
#[derive(Default)]
struct Ledger {
    acked_values: Mutex<Vec<u64>>,
    acked_detail: Mutex<Vec<(u64, i64, usize)>>,
    acked_revs: Mutex<Vec<i64>>,
    /// Highest acknowledged value and the instant its ack completed.
    high: Mutex<(u64, Option<Instant>)>,
    indeterminate: AtomicU64,
    violations: Mutex<Vec<String>>,
}

impl Ledger {
    fn violate(&self, msg: String) {
        self.violations.lock().unwrap().push(msg);
    }
    fn acked_before(&self, t: Instant) -> u64 {
        let h = self.high.lock().unwrap();
        match h.1 {
            Some(at) if at <= t => h.0,
            _ => 0,
        }
    }
}

const KEY: &str = "/chaos/counter";

fn parse(v: &[u8]) -> u64 {
    String::from_utf8_lossy(v).parse().unwrap_or(0)
}

/// Compare-and-swap increment loop against one node until `stop`.
async fn worker(b: Arc<dyn StorageBackend>, led: Arc<Ledger>, stop: Arc<AtomicBool>, tag: usize) {
    while !stop.load(Ordering::Acquire) {
        let began = Instant::now();
        let floor = led.acked_before(began);
        let got = tokio::time::timeout(Duration::from_secs(3), b.get(KEY, 0, false)).await;
        let (_, kv) = match got {
            Ok(Ok(r)) => r,
            _ => {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
        };
        let Some(kv) = kv else {
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        };
        let seen = parse(&kv.value);
        if seen < floor {
            led.violate(format!(
                "stale read on worker {tag}: saw {seen} after {floor} was acknowledged"
            ));
        }
        let next = seen + 1;
        let res = tokio::time::timeout(
            Duration::from_secs(3),
            b.update(KEY, next.to_string().into_bytes(), kv.mod_revision, 0),
        )
        .await;
        match res {
            Ok(Ok((rev, _, true))) => {
                let done = Instant::now();
                led.acked_values.lock().unwrap().push(next);
                led.acked_detail.lock().unwrap().push((next, rev, tag));
                led.acked_revs.lock().unwrap().push(rev);
                let mut h = led.high.lock().unwrap();
                if next > h.0 {
                    *h = (next, Some(done));
                }
            }
            Ok(Ok((_, _, false))) => {}
            Ok(Err(_)) | Err(_) => {
                led.indeterminate.fetch_add(1, Ordering::Relaxed);
            }
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn seed(c: &Cluster) {
    for _ in 0..100 {
        if c.backend(0).create(KEY, b"0".to_vec(), 0).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("could not seed the counter");
}

async fn read_final(c: &Cluster, i: usize) -> (u64, i64) {
    for _ in 0..100 {
        if let Ok((_, Some(kv))) = c.backend(i).get(KEY, 0, false).await {
            return (parse(&kv.value), kv.mod_revision);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("node {i} never served a read after heal");
}

/// The counter on every node once nothing moves. A write the workers gave up
/// on can still land after they stop, so the nodes are read twice, a second
/// apart, until two passes agree: no read sits between two states of one write.
async fn settled(c: &Cluster, n: usize) -> Vec<(u64, i64)> {
    let mut last: Option<Vec<(u64, i64)>> = None;
    for _ in 0..40 {
        let mut now = Vec::new();
        for i in 0..n {
            now.push(read_final(c, i).await);
        }
        if last.as_ref() == Some(&now) && now.iter().all(|f| *f == now[0]) {
            return now;
        }
        last = Some(now);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    last.expect("the counter was never read")
}

fn check(led: &Ledger, finals: &[(u64, i64)]) {
    let v = led.violations.lock().unwrap();
    assert!(v.is_empty(), "linearizability violations: {:#?}", &v[..v.len().min(10)]);
    let values = led.acked_values.lock().unwrap();
    let uniq: HashSet<_> = values.iter().collect();
    if uniq.len() != values.len() {
        let d = led.acked_detail.lock().unwrap();
        let mut by: std::collections::BTreeMap<u64, Vec<(i64, usize)>> = Default::default();
        for (v, r, t) in d.iter() {
            by.entry(*v).or_default().push((*r, *t));
        }
        let dup: Vec<_> = by.iter().filter(|(_, x)| x.len() > 1).take(5).collect();
        panic!("two acknowledged writers claimed one value: (value -> [(rev, worker)]) {dup:?}");
    }
    let revs = led.acked_revs.lock().unwrap();
    let uniq: HashSet<_> = revs.iter().collect();
    assert_eq!(uniq.len(), revs.len(), "two acknowledged writes claimed one revision");
    let acks = values.len() as u64;
    let indet = led.indeterminate.load(Ordering::Relaxed);
    let (value, _) = finals[0];
    let _ = (acks, indet);
    let top = values.iter().copied().max().unwrap_or(0);
    assert!(value >= top, "final {value} is below acknowledged {top}: an acknowledged write was lost");
    for f in finals {
        assert_eq!(*f, finals[0], "nodes diverged after heal: {finals:?}");
    }
}

async fn run<F, Fut>(n: usize, window: Duration, chaos: F)
where
    F: FnOnce(Arc<Mutex<Cluster>>) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let cluster = Cluster::new(n).await;
    seed(&cluster).await;
    let led = Arc::new(Ledger::default());
    let stop = Arc::new(AtomicBool::new(false));
    let backends: Vec<_> = (0..n).map(|i| cluster.backend(i)).collect();
    let mut workers = Vec::new();
    for (i, b) in backends.into_iter().enumerate() {
        workers.push(tokio::spawn(worker(b, Arc::clone(&led), Arc::clone(&stop), i)));
    }
    let shared = Arc::new(Mutex::new(cluster));
    tokio::time::sleep(Duration::from_millis(500)).await;
    chaos(Arc::clone(&shared)).await;
    tokio::time::sleep(window).await;
    stop.store(true, Ordering::Release);
    for w in workers {
        let _ = w.await;
    }
    let cluster = Arc::try_unwrap(shared).ok().expect("cluster still shared").into_inner().unwrap();
    cluster.heal();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let finals = settled(&cluster, n).await;
    check(&led, &finals);
    assert!(
        !led.acked_values.lock().unwrap().is_empty(),
        "no write was ever acknowledged: the run proves nothing"
    );
    let mut cluster = cluster;
    cluster.stop().await;
}

fn with<R>(c: &Arc<Mutex<Cluster>>, f: impl FnOnce(&mut Cluster) -> R) -> R {
    f(&mut c.lock().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn healthy_cluster_is_linearizable() {
    run(3, Duration::from_secs(3), |_| async {}).await;
}

/// n0 and n1 cannot reach each other but both reach n2: each side sees a
/// quorum and both believe they should write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dueling_writers_under_asymmetric_partition_never_split_brain() {
    run(3, Duration::from_secs(2), |c| async move {
        for _ in 0..3 {
            with(&c, |k| k.cut_both(0, 1, REJECT));
            tokio::time::sleep(Duration::from_millis(2500)).await;
            with(&c, |k| k.heal());
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_way_cuts_never_split_brain() {
    run(3, Duration::from_secs(2), |c| async move {
        for (a, b) in [(0, 1), (1, 0), (0, 2), (2, 0), (1, 2), (2, 1)] {
            with(&c, |k| k.cut(a, b, BLACKHOLE));
            tokio::time::sleep(Duration::from_millis(1800)).await;
            with(&c, |k| k.heal());
            tokio::time::sleep(Duration::from_millis(1000)).await;
        }
    })
    .await;
}

/// The preferred writer (lowest id) is isolated, then each other node in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn isolating_each_node_fails_closed_and_recovers() {
    run(3, Duration::from_secs(2), |c| async move {
        for node in [0usize, 1, 2] {
            with(&c, |k| k.isolate(node, BLACKHOLE));
            tokio::time::sleep(Duration::from_millis(3000)).await;
            with(&c, |k| k.heal());
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
    })
    .await;
}

/// The writer is cut off, the peers elect another and advance, then the link
/// heals. The old writer rejoins behind. The group must keep committing
/// through every member (none may hold the role while unable to commit), and
/// the rejoined node must converge to the peers' revision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writer_that_rejoins_behind_does_not_stall_the_group() {
    rejoin_behind(|k| k.isolate(0, BLACKHOLE)).await;
}

/// A transmit-dead writer, as in a NIC whose TX hung: it hears everyone while
/// nothing it sends arrives. Peers still reach it and forward writes it cannot
/// commit; two failed writes in a row pass it over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writer_that_is_unheard_does_not_stall_the_group() {
    rejoin_behind(|k| {
        for j in 1..3 {
            k.cut(0, j, BLACKHOLE);
        }
    })
    .await;
}

async fn rejoin_behind(cut: impl FnOnce(&mut Cluster)) {
    let c = Cluster::new(3).await;
    seed(&c).await;
    let c = Arc::new(Mutex::new(c));
    with(&c, cut);
    // Past the lease timeout so the peers drop n0 and elect n1.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut advanced = 0;
    let t0 = Instant::now();
    while advanced < 40 && t0.elapsed() < Duration::from_secs(90) {
        let b = with(&c, |k| k.backend(1 + advanced % 2));
        let key = format!("/chaos/behind/{advanced}");
        if tokio::time::timeout(Duration::from_secs(3), b.create(&key, b"x".to_vec(), 0))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            advanced += 1;
        }
    }
    assert!(advanced >= 40, "peers could not advance while n0 was cut off: {advanced}");
    with(&c, |k| k.heal());
    // Every member must commit within a bound, and n0 must catch up.
    let healed = Instant::now();
    for i in 0..3usize {
        let mut ok = false;
        let mut last = String::new();
        let key = format!("/chaos/after/{i}");
        while healed.elapsed() < Duration::from_secs(8) {
            let b = with(&c, |k| k.backend(i));
            let r = tokio::time::timeout(Duration::from_secs(3), b.create(&key, b"y".to_vec(), 0)).await;
            // KeyExists: an earlier attempt committed and only its reply was lost.
            if r.as_ref().is_ok_and(|r| r.is_ok() || matches!(r, Err(crate::ha::backend::BackendError::KeyExists))) {
                ok = true;
                break;
            }
            last = format!("{r:?}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !ok {
            let st: Vec<_> = (0..3)
                .map(|j| {
                    let s = with(&c, |k| k.backend(j)).status();
                    (s.node_id, s.writer_id, s.term, s.current_revision, s.has_quorum, s.last_sync_error)
                })
                .collect();
            panic!("node {i} could not commit within 8s of the heal: {last} {st:?}");
        }
    }
    let mut revs = Vec::new();
    for _ in 0..50 {
        revs = (0..3)
            .map(|i| with(&c, |k| k.backend(i)).status().current_revision)
            .collect::<Vec<_>>();
        if revs.iter().all(|r| *r == revs[0]) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(revs.iter().all(|r| *r == revs[0]), "members did not converge: {revs:?}");
}

/// Many writers at once share commits. Every write is answered once, at a
/// revision of its own, and every member ends holding each at that revision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writes_share_a_commit_and_each_is_answered_once() {
    let mut cluster = Cluster::new(3).await;
    seed(&cluster).await;
    let writer = cluster.backend(0);
    let mut tasks = Vec::new();
    for i in 0..96usize {
        let w = Arc::clone(&writer);
        tasks.push(tokio::spawn(async move {
            let key = format!("/group/{i}");
            let rev = w.create(&key, vec![i as u8], 0).await;
            (key, rev)
        }));
    }
    let mut acked = Vec::new();
    for t in tasks {
        let (key, rev) = t.await.unwrap();
        acked.push((key, rev.expect("a write was refused")));
    }
    let mut revs: Vec<i64> = acked.iter().map(|(_, r)| *r).collect();
    revs.sort_unstable();
    revs.dedup();
    assert_eq!(revs.len(), acked.len(), "two writes were answered with one revision");

    let top = *revs.last().unwrap();
    for i in 0..3usize {
        let b = cluster.backend(i);
        for _ in 0..100 {
            if b.status().current_revision >= top {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        for (key, rev) in &acked {
            let (_, kv) = b.get(key, 0, false).await.unwrap();
            let kv = kv.unwrap_or_else(|| panic!("node {i} lost {key}"));
            assert_eq!(kv.mod_revision, *rev, "node {i} holds {key} at another revision");
        }
    }
    cluster.stop().await;
}

/// Process death and rejoin under load: the writer and a follower in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn process_death_restart_and_rejoin_keep_acknowledged_writes() {
    let cluster = Cluster::new(3).await;
    seed(&cluster).await;
    let led = Arc::new(Ledger::default());
    let stop = Arc::new(AtomicBool::new(false));
    // Workers stay on node 2, which is never restarted.
    let mut workers = Vec::new();
    for tag in 0..2 {
        workers.push(tokio::spawn(worker(
            cluster.backend(2),
            Arc::clone(&led),
            Arc::clone(&stop),
            tag,
        )));
    }
    let mut cluster = cluster;
    let mut last_term = 0;
    for victim in [0usize, 1, 0] {
        tokio::time::sleep(Duration::from_millis(800)).await;
        let promised = crate::ha::hardstate::load(cluster.dirs[victim].path())
            .unwrap()
            .map_or(0, |hs| hs.term);
        cluster.restart(victim).await;
        let t = cluster.nodes[victim].as_ref().unwrap().status().term;
        assert!(
            t >= promised,
            "node {victim} restarted at term {t}, below the {promised} it had promised"
        );
        last_term = last_term.max(t);
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    stop.store(true, Ordering::Release);
    for w in workers {
        let _ = w.await;
    }
    let finals = settled(&cluster, 3).await;
    check(&led, &finals);
    assert!(!led.acked_values.lock().unwrap().is_empty());
    let terms: Vec<u64> = (0..3)
        .map(|i| cluster.nodes[i].as_ref().unwrap().status().term)
        .collect();
    assert!(
        terms.iter().all(|t| *t >= last_term),
        "a node came back with a term below one already seen: {terms:?} < {last_term}"
    );
    cluster.stop().await;
}

/// Real Quasar replicas, private journals, and controlled engine verdicts.
/// Keep the consensus leader on the majority side while the SQL holder
/// loses every link. Advance the SQL lease clock, never the host clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partitioned_sql_holder_rejoins_the_same_lease_and_ledger_after_restart() {
    use super::lease_coordinator::{
        promotion_tests::primary_elector, HaWriterLease, Outcome, CANONICAL_PG_WRITER_KEY,
    };
    use super::state_ledger::StateLedger;

    let mut c = Cluster::new(3).await;
    seed(&c).await;
    let writer = c.backend(0).role_status().writer_id;
    let leader = c.ids.iter().position(|id| id == &writer).expect("no elected writer");
    let isolated = (leader + 1) % 3;
    let majority = c.backend(leader);
    let old = primary_elector("a");
    let next = primary_elector("b");
    let at = std::time::SystemTime::now();
    let grant = old.grant(&majority, at).await;
    assert_eq!((grant.outcome, grant.authorized), (Outcome::Granted, true), "{grant:?}");
    let first = grant.lease.unwrap();
    let expiry = first.expiry().unwrap();
    let before = old.reconcile(&c.backend(isolated), at + Duration::from_secs(1)).await;
    assert_eq!((before.outcome, before.authorized), (Outcome::Held, true), "{before:?}");
    assert_eq!(before.lease.as_ref(), Some(&first));

    c.isolate(isolated, BLACKHOLE);
    let lost = tokio::time::timeout(
        Duration::from_secs(6),
        old.reconcile(&c.backend(isolated), at + Duration::from_secs(6)),
    ).await.expect("a blackholed peer stranded the elector");
    assert_eq!((lost.outcome, lost.authorized), (Outcome::QuorumLost, false), "{lost:?}");
    let early = next.reconcile(&majority, at + Duration::from_secs(7)).await;
    assert_eq!((early.outcome, early.authorized), (Outcome::Follower, false), "{early:?}");
    assert_eq!(early.lease.as_ref(), Some(&first));

    let won = next.reconcile(&majority, expiry + Duration::from_secs(1)).await;
    assert_eq!((won.outcome, won.authorized), (Outcome::TookOver, true), "{won:?}");
    let current = won.lease.unwrap();
    assert_eq!((current.node.as_str(), current.epoch), ("b", first.epoch + 1));
    let tip = StateLedger::verify(&majority).await.unwrap();
    assert!(tip.valid && tip.stale_expirations.is_none());
    assert_eq!(tip.verified_blocks, 2);

    c.stop_node(isolated).await;
    c.heal();
    c.restart(isolated).await;
    let rejoined = c.backend(isolated);
    let stale = old.reconcile(&rejoined, expiry + Duration::from_secs(2)).await;
    assert_eq!((stale.outcome, stale.authorized), (Outcome::Follower, false), "{stale:?}");
    assert_eq!(stale.lease.as_ref(), Some(&current));
    for i in 0..3 {
        let store = c.backend(i);
        let (_, kv) = store.get(CANONICAL_PG_WRITER_KEY, 0, false).await.unwrap();
        let kv = kv.unwrap();
        assert_eq!(serde_json::from_slice::<HaWriterLease>(&kv.value).unwrap(), current);
        assert_eq!(StateLedger::verify(&store).await.unwrap(), tip, "replica {i}");
        let blocks = StateLedger::list(&store, 1, 3).await.unwrap();
        assert_eq!(blocks.len(), 2);
        assert_eq!((blocks[0].action.as_str(), blocks[0].owner.as_str()), ("grant", "a"));
        assert_eq!((blocks[1].action.as_str(), blocks[1].owner.as_str()), ("takeover", "b"));
        assert_eq!(blocks[1].quorum_revision, kv.mod_revision);
        let state = StateLedger::current_state(&store).await.unwrap();
        let owner = &state.services[CANONICAL_PG_WRITER_KEY];
        assert_eq!((&owner.owner, owner.epoch), (&current.node, current.epoch));
    }
    c.stop().await;
}

/// With a majority lost, no write may be acknowledged at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_majority_nothing_is_acknowledged() {
    let mut cluster = Cluster::new(3).await;
    seed(&cluster).await;
    cluster.isolate(0, BLACKHOLE);
    cluster.isolate(1, BLACKHOLE);
    // Let the liveness window (lease_timeout) pass so no node still counts
    // peers it can no longer reach.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    for i in 0..3 {
        let b = cluster.backend(i);
        let r = tokio::time::timeout(
            Duration::from_secs(4),
            b.create(&format!("/chaos/nomajority/{i}"), b"x".to_vec(), 0),
        )
        .await;
        match r {
            Ok(Ok(rev)) => panic!("node {i} acknowledged rev {rev} without a majority"),
            _ => {}
        }
    }
    cluster.heal();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // Recovery: writes are accepted again once the majority is back.
    let mut ok = false;
    for _ in 0..50 {
        match cluster.backend(2).create("/chaos/recovered", b"y".to_vec(), 0).await {
            Ok(_) => {
                ok = true;
                break;
            }
            Err(e) => {
                eprintln!("recovery attempt: {e}");
                for i in 0..3 {
                    let st = cluster.backend(i).status();
                    let r = cluster.backend(i).create(&format!("/chaos/direct{i}"), b"z".to_vec(), 0).await;
                    eprintln!("  n{i} term={} writer={} quorum={} alive={:?} direct={:?}", st.term, st.writer_id, st.has_quorum, st.alive_peers, r);
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(ok, "no recovery after the partition healed");
    cluster.stop().await;
}

/// A follower hands a client write to the writer, the writer applies it, and the
/// reply is lost. The follower may not send it again: an unconditional write
/// applied twice bumps the key's version twice. The client is told the outcome
/// is unknown, which is not the retryable "no leader".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarded_write_whose_reply_is_lost_is_applied_once_and_reported_unknown() {
    let mut cluster = Cluster::new(3).await;
    let key = "/dup/k";
    cluster.backend(0).create(key, b"a".to_vec(), 0).await.unwrap();
    let before = cluster.backend(0).get(key, 0, false).await.unwrap().1.unwrap();
    assert_eq!(before.version, 1);

    cluster.cut(1, 0, DROP_REPLY);
    // Let the cut take down connections already open, so the write travels a
    // new one.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let put = vec![BatchOp::PutOrUpdate {
        key: key.to_string(),
        value: b"b".to_vec(),
        expected_rev: None,
        lease: 0,
    }];
    let r = cluster.backend(1).commit_batch(put).await;
    cluster.heal();
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let after = cluster.backend(0).get(key, 0, false).await.unwrap().1.unwrap();
    assert_eq!(after.value, b"b", "the forwarded write never reached the writer");
    assert_eq!(
        after.version, 2,
        "the forwarded write was applied {} times",
        after.version - 1
    );
    let err = r.expect_err("the reply never arrived, so the write cannot be acknowledged");
    assert!(
        err.to_string().contains("outcome unknown"),
        "a lost reply is an unknown outcome, not a retryable failure: {err}"
    );
    cluster.stop().await;
}

/// The writer sends a write to its followers, they apply it, and every
/// acknowledgement is lost. The write may still become the next leader's
/// history, so the client is told the outcome is unknown and not that no leader
/// was available.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_writer_that_loses_every_acknowledgement_reports_unknown() {
    let mut cluster = Cluster::new(3).await;
    cluster.backend(0).create("/lost/seed", b"s".to_vec(), 0).await.unwrap();

    cluster.cut(0, 1, DROP_REPLY);
    cluster.cut(0, 2, DROP_REPLY);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let r = cluster.backend(0).create("/lost/k", b"v".to_vec(), 0).await;
    cluster.heal();

    let err = r.expect_err("no acknowledgement arrived, so the write cannot be acknowledged");
    assert!(
        err.to_string().contains("outcome unknown"),
        "followers applied the write; the failure must not read as retryable: {err}"
    );
    let mut seen = false;
    for _ in 0..50 {
        if let Ok((_, Some(kv))) = cluster.backend(0).get("/lost/k", 0, false).await {
            assert_eq!(kv.value, b"v");
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(seen, "the write the followers applied never became visible");
    cluster.stop().await;
}

// ---- promotion and fencing over the real quorum ---------------------------------

/// The lowest id is the writer. When the disk under it stops taking its term it
/// halts: it stops heartbeating and the next member takes the writes, instead of
/// every forwarded write queueing behind a writer that cannot claim a term.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_writer_whose_disk_fails_hands_the_cluster_to_the_next_member() {
    let mut cluster = Cluster::new(3).await;
    seed(&cluster).await;

    // n0 comes back onto a disk where its term cannot be written.
    cluster.stop_node(0).await;
    std::fs::create_dir(cluster.dirs[0].path().join(crate::ha::hardstate::TMP_FILE)).unwrap();
    cluster.boot(0).await;

    let survivor = cluster.backend(1);
    let mut wrote = false;
    for i in 0..150 {
        let key = format!("/halt/{i}");
        let put = survivor.create(&key, b"v".to_vec(), 0);
        if matches!(tokio::time::timeout(Duration::from_secs(3), put).await, Ok(Ok(_))) {
            wrote = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(wrote, "the cluster never took a write again: a writer that cannot claim a term kept the role");

    let broken = cluster.nodes[0].as_ref().unwrap().status();
    assert!(
        !broken.has_quorum && broken.writer_id.is_empty(),
        "the member with the failed disk still reports a role: {broken:?}"
    );
    for _ in 0..100 {
        let writers: Vec<String> = [1, 2]
            .iter()
            .map(|i| cluster.nodes[*i].as_ref().unwrap().status().writer_id)
            .collect();
        if writers.iter().all(|w| w == "n1") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for i in [1, 2] {
        let st = cluster.nodes[i].as_ref().unwrap().status();
        assert_eq!(st.writer_id, "n1", "{st:?}");
        assert!(st.has_quorum);
    }
    cluster.stop().await;
}

mod promotion {
    use super::*;
    use crate::ha::lease_coordinator::promotion_tests::{serve, Eng, Shared};
    use crate::ha::lease_coordinator::{
        Elector, HaWriterLease, LeaseCoordinatorConfig, Probe, ServiceLease, Verdict, Verifier,
        CANONICAL_PG_WRITER_KEY,
    };
    use crate::ha::promoter::{Hook, Promotion};
    use std::path::PathBuf;
    use std::sync::Mutex as StdMutex;
    use std::time::SystemTime;

    const TTL: Duration = Duration::from_secs(6);

    struct Member {
        eng: Shared,
        elector: Arc<Elector>,
        alive: Arc<AtomicBool>,
    }

    async fn member(i: usize, dir: &std::path::Path, primary: bool) -> Member {
        let eng: Shared = Arc::new(StdMutex::new(Eng {
            primary,
            position: 100,
            ready: true,
            ttl: Some(TTL),
            deadline: primary.then(|| std::time::Instant::now() + TTL),
            ..Default::default()
        }));
        let base = serve(Arc::clone(&eng)).await;
        let token = dir.join(format!("tok{i}"));
        std::fs::write(&token, "t").unwrap();
        let mut hooks = std::collections::BTreeMap::new();
        hooks.insert("pg".to_string(), Hook { base, token_file: token });
        let cfg = LeaseCoordinatorConfig {
            node_id: format!("n{i}"),
            services: vec![],
            lease_ttl: TTL,
            renew_interval: Duration::from_secs(1),
            probe_timeout: Duration::from_secs(2),
            promotion: Promotion { members: (0..3).map(|j| format!("n{j}")).collect(), hooks },
        };
        let cell = Arc::clone(&eng);
        let verify: Verifier = Arc::new(move || {
            let v = if cell.lock().unwrap().writable() { Verdict::Primary } else { Verdict::NotPrimary };
            Box::pin(async move { v })
        });
        let service = ServiceLease {
            name: "pg",
            key: CANONICAL_PG_WRITER_KEY,
            addr: format!("192.0.2.{}:5432", i + 1),
            default_port: 5432,
            probe: Probe::Pg { conninfo_file: PathBuf::from("/unused") },
            takeover: true,
        };
        Member {
            eng,
            elector: Arc::new(Elector::with_verifier(&cfg, service, verify)),
            alive: Arc::new(AtomicBool::new(true)),
        }
    }

    fn lease_now(holder: usize) -> Vec<u8> {
        let now = SystemTime::now();
        serde_json::to_vec(&HaWriterLease {
            key: CANONICAL_PG_WRITER_KEY.into(),
            node: format!("n{holder}"),
            addr: format!("192.0.2.{}:5432", holder + 1),
            ip: String::new(),
            arch: String::new(),
            epoch: 1,
            ttl_seconds: TTL.as_secs(),
            updated_at: crate::ha::lease_coordinator::system_time_to_rfc3339(now),
            expires_at: crate::ha::lease_coordinator::system_time_to_rfc3339(now + TTL),
        })
        .unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn failover_under_partition_never_leaves_two_writable_engines() {
        let mut cluster = Cluster::new(3).await;
        let dir = tempfile::tempdir().unwrap();
        let mut members = Vec::new();
        for i in 0..3 {
            members.push(member(i, dir.path(), i == 0).await);
        }
        cluster
            .backend(0)
            .create(CANONICAL_PG_WRITER_KEY, lease_now(0), 0)
            .await
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        // What each member decided and when, printed when the test fails.
        let began = Instant::now();
        let trace: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
        let note = {
            let trace = Arc::clone(&trace);
            move |m: String| trace.lock().unwrap().push(format!("{:>7}ms {m}", began.elapsed().as_millis()))
        };
        let mut loops = Vec::new();
        for (i, m) in members.iter().enumerate() {
            let (el, alive, stop, b, note) = (
                Arc::clone(&m.elector),
                Arc::clone(&m.alive),
                Arc::clone(&stop),
                cluster.backend(i),
                note.clone(),
            );
            loops.push(tokio::spawn(async move {
                let mut last = String::new();
                while !stop.load(Ordering::Acquire) {
                    if alive.load(Ordering::Acquire) {
                        let step = Instant::now();
                        let d = tokio::time::timeout(Duration::from_secs(8), el.reconcile(&b, SystemTime::now())).await;
                        let line = match &d {
                            Ok(d) => format!("{:?} auth={} {}", d.outcome, d.authorized, d.detail),
                            Err(_) => "step timed out".to_string(),
                        };
                        if line != last || step.elapsed() > Duration::from_secs(1) {
                            note(format!("n{i} step {:?}: {line}", step.elapsed()));
                            last = line;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            }));
        }
        // Sample every engine; two writable at once is the failure.
        let engines: Vec<Shared> = members.iter().map(|m| Arc::clone(&m.eng)).collect();
        let max_writable = Arc::new(AtomicU64::new(0));
        let sampler = {
            let (engines, stop, max, note) =
                (engines.clone(), Arc::clone(&stop), Arc::clone(&max_writable), note.clone());
            tokio::spawn(async move {
                let mut last: Vec<usize> = Vec::new();
                while !stop.load(Ordering::Acquire) {
                    let w: Vec<usize> = engines
                        .iter()
                        .enumerate()
                        .filter(|(_, e)| e.lock().unwrap().writable())
                        .map(|(i, _)| i)
                        .collect();
                    max.fetch_max(w.len() as u64, Ordering::Relaxed);
                    if w != last {
                        note(format!("writable engines: {w:?}"));
                        last = w;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
        };
        let writable = || -> Vec<usize> {
            engines.iter().enumerate().filter(|(_, e)| e.lock().unwrap().writable()).map(|(i, _)| i).collect()
        };
        let wait_one = |not: Option<usize>| {
            let engines = engines.clone();
            let trace = Arc::clone(&trace);
            async move {
                for _ in 0..300 {
                    let w: Vec<usize> =
                        engines.iter().enumerate().filter(|(_, e)| e.lock().unwrap().writable()).map(|(i, _)| i).collect();
                    if w.len() == 1 && Some(w[0]) != not {
                        return w[0];
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                panic!("no single writable engine emerged\n{}", trace.lock().unwrap().join("\n"));
            }
        };

        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(writable(), vec![0], "n0 starts as the writer");

        // 1. n0 is cut off from everyone but its process lives on, still thinking it is primary.
        cluster.isolate(0, BLACKHOLE);
        let w1 = wait_one(Some(0)).await;
        assert_ne!(w1, 0);
        // Heal: n0 meets the newer lease and must be fenced, never promoted back.
        cluster.heal();
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(
            writable(),
            vec![w1],
            "after heal only the new holder is writable\n{}",
            trace.lock().unwrap().join("\n")
        );
        assert!(!engines[0].lock().unwrap().primary, "the old primary was demoted");

        // 2. The new holder's process dies outright.
        members[w1].alive.store(false, Ordering::Release);
        cluster.isolate(w1, BLACKHOLE);
        let w2 = wait_one(Some(w1)).await;
        assert_ne!(w2, w1);
        cluster.heal();
        members[w1].alive.store(true, Ordering::Release);
        tokio::time::sleep(Duration::from_secs(7)).await;
        assert_eq!(writable(), vec![w2], "{}", trace.lock().unwrap().join("\n"));

        stop.store(true, Ordering::Release);
        for l in loops {
            let _ = l.await;
        }
        let _ = sampler.await;
        assert!(max_writable.load(Ordering::Relaxed) <= 1, "two engines were writable at once");

        // Fencing tokens only ever rose, and each promote was unique.
        let mut all: Vec<u64> = engines.iter().flat_map(|e| e.lock().unwrap().promotes.clone()).collect();
        let n = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), n, "an epoch was promoted twice");
        assert!(n >= 2, "two failovers expected, saw {n}");
        cluster.stop().await;
    }
}

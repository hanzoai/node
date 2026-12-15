//! In-process cluster with a fault-injecting wire, for the conformance suite.
//!
//! Real tasks and real (short) timers, a real store on disk per member; only
//! the network is simulated. Faults are per link and direction.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::net::Wire;
use super::node::{Node, NodeConfig, ProposeError};
use super::types::{Op, Reply};
use crate::ha::store::MvccStore;

#[derive(Default)]
struct Faults {
    /// Requests from `.0` to `.1` never arrive.
    drop_req: HashSet<(u64, u64)>,
    /// Requests arrive and run, but the answer from `.1` to `.0` is lost.
    drop_resp: HashSet<(u64, u64)>,
    /// Every request is delivered twice.
    duplicate: bool,
    /// Per-request delay.
    delay: Duration,
}

pub struct SimNet {
    nodes: Mutex<HashMap<u64, Arc<Node>>>,
    faults: Mutex<Faults>,
    pub delivered: AtomicU64,
}

pub struct SimWire {
    net: Arc<SimNet>,
    me: u64,
}

#[tonic::async_trait]
impl Wire for SimWire {
    async fn call(&self, to: u64, req: Vec<u8>) -> io::Result<Vec<u8>> {
        let (drop_req, drop_resp, dup, delay) = {
            let f = self.net.faults.lock().unwrap();
            (
                f.drop_req.contains(&(self.me, to)),
                f.drop_resp.contains(&(to, self.me)),
                f.duplicate,
                f.delay,
            )
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        if drop_req {
            tokio::time::sleep(Duration::from_millis(20)).await;
            return Err(io::Error::new(io::ErrorKind::TimedOut, "sim: request dropped"));
        }
        let node = self.net.nodes.lock().unwrap().get(&to).cloned();
        let Some(node) = node else {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "sim: member down"));
        };
        self.net.delivered.fetch_add(1, Ordering::Relaxed);
        if dup {
            let _ = node.serve(self.me, &req).await;
        }
        let out = node.serve(self.me, &req).await;
        if drop_resp {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "sim: response dropped"));
        }
        Ok(out)
    }
}

pub struct Member {
    pub id: u64,
    pub dir: PathBuf,
    pub node: Option<Arc<Node>>,
    pub store: Option<Arc<MvccStore>>,
}

pub struct Cluster {
    pub net: Arc<SimNet>,
    pub members: Vec<Member>,
    ids: Vec<u64>,
    _root: tempfile::TempDir,
    pub down: AtomicBool,
}

pub fn fast(id: u64, ids: &[u64]) -> NodeConfig {
    let mut c = NodeConfig::new(id, ids.to_vec());
    c.heartbeat = Duration::from_millis(40);
    c.election_min = Duration::from_millis(250);
    c.election_max = Duration::from_millis(500);
    c.propose_deadline = Duration::from_secs(8);
    c
}

impl Cluster {
    pub async fn start(ids: &[u64]) -> Self {
        let root = tempfile::tempdir().unwrap();
        let net = Arc::new(SimNet {
            nodes: Mutex::new(HashMap::new()),
            faults: Mutex::new(Faults::default()),
            delivered: AtomicU64::new(0),
        });
        let mut c = Self {
            net,
            members: ids
                .iter()
                .map(|id| Member {
                    id: *id,
                    dir: root.path().join(format!("m{id}")),
                    node: None,
                    store: None,
                })
                .collect(),
            ids: ids.to_vec(),
            _root: root,
            down: AtomicBool::new(false),
        };
        for id in ids.to_vec() {
            c.boot(id).await;
        }
        c
    }

    /// Boot members from directories `m<id>` under `root` that already hold data.
    pub async fn from_dirs(ids: &[u64], root: tempfile::TempDir) -> Self {
        let net = Arc::new(SimNet {
            nodes: Mutex::new(HashMap::new()),
            faults: Mutex::new(Faults::default()),
            delivered: AtomicU64::new(0),
        });
        let mut c = Self {
            net,
            members: ids
                .iter()
                .map(|id| Member { id: *id, dir: root.path().join(format!("m{id}")), node: None, store: None })
                .collect(),
            ids: ids.to_vec(),
            _root: root,
            down: AtomicBool::new(false),
        };
        for id in ids.to_vec() {
            c.boot(id).await;
        }
        c
    }

    fn idx(&self, id: u64) -> usize {
        self.members.iter().position(|m| m.id == id).expect("member")
    }

    /// Open (or reopen) a member from whatever its directory holds.
    pub async fn boot(&mut self, id: u64) {
        let i = self.idx(id);
        let dir = self.members[i].dir.clone();
        let store = MvccStore::open(&dir, true).unwrap();
        let wire = Arc::new(SimWire { net: self.net.clone(), me: id });
        let node = Node::start(fast(id, &self.ids), store.clone(), wire).await.unwrap();
        self.net.nodes.lock().unwrap().insert(id, node.clone());
        self.members[i].node = Some(node);
        self.members[i].store = Some(store);
    }

    /// Stop a member. Everything Raft promised is already on disk by then.
    pub async fn crash(&mut self, id: u64) {
        let i = self.idx(id);
        self.net.nodes.lock().unwrap().remove(&id);
        if let Some(n) = self.members[i].node.take() {
            n.shutdown().await;
        }
        if let Some(s) = self.members[i].store.take() {
            let _ = s.close_async().await;
        }
    }

    pub fn node(&self, id: u64) -> Arc<Node> {
        self.members[self.idx(id)].node.clone().expect("member is down")
    }

    pub fn store(&self, id: u64) -> Arc<MvccStore> {
        self.members[self.idx(id)].store.clone().expect("member is down")
    }

    pub fn live(&self) -> Vec<u64> {
        self.members.iter().filter(|m| m.node.is_some()).map(|m| m.id).collect()
    }

    pub fn cut(&self, from: u64, to: u64) {
        self.net.faults.lock().unwrap().drop_req.insert((from, to));
    }

    pub fn lose_replies(&self, from: u64, to: u64) {
        self.net.faults.lock().unwrap().drop_resp.insert((from, to));
    }

    /// Cut both directions between every member of `a` and every member of `b`.
    pub fn partition(&self, a: &[u64], b: &[u64]) {
        for x in a {
            for y in b {
                self.cut(*x, *y);
                self.cut(*y, *x);
            }
        }
    }

    pub fn heal(&self) {
        let mut f = self.net.faults.lock().unwrap();
        f.drop_req.clear();
        f.drop_resp.clear();
        f.duplicate = false;
        f.delay = Duration::ZERO;
    }

    pub fn duplicate_everything(&self, on: bool) {
        self.net.faults.lock().unwrap().duplicate = on;
    }

    pub fn delay_everything(&self, d: Duration) {
        self.net.faults.lock().unwrap().delay = d;
    }

    /// The member every live member agrees leads, once there is one.
    pub async fn leader(&self) -> u64 {
        for _ in 0..400 {
            let mut seen = HashSet::new();
            for id in self.live() {
                if let Some(l) = self.node(id).raft().current_leader().await {
                    seen.insert(l);
                }
            }
            if seen.len() == 1 {
                let l = *seen.iter().next().unwrap();
                if self.live().contains(&l) {
                    return l;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("no stable leader among {:?}", self.live());
    }

    /// Propose through member `via`.
    pub async fn put(&self, via: u64, key: &str, val: &str) -> Result<Reply, ProposeError> {
        self.node(via)
            .propose(Op::Create {
                key: key.into(),
                value: val.as_bytes().to_vec(),
                lease: 0,
            })
            .await
    }

    /// Wait until every live member has applied through `index`.
    pub async fn settle(&self) {
        let target = {
            let mut t = 0;
            for id in self.live() {
                t = t.max(self.node(id).machine().last_applied_index().await);
            }
            t
        };
        for _ in 0..400 {
            let mut all = true;
            for id in self.live() {
                if self.node(id).machine().last_applied_index().await < target {
                    all = false;
                }
            }
            if all {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("members did not converge");
    }

    pub fn revision(&self, id: u64) -> i64 {
        self.store(id).current_revision()
    }
}

impl Cluster {
    /// Every live member's view of the store, key -> (value, mod_revision).
    pub fn dump(&self, id: u64) -> Vec<(String, Vec<u8>, i64)> {
        let (_, kvs) = self.store(id).list("", "", 0, 0, false).unwrap();
        kvs.into_iter().map(|k| (k.key, k.value, k.mod_revision)).collect()
    }

    pub fn assert_converged(&self) {
        let live = self.live();
        let first = self.dump(live[0]);
        for id in &live[1..] {
            assert_eq!(first, self.dump(*id), "member {id} diverged from {}", live[0]);
        }
    }
}

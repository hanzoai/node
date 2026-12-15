//! `StorageBackend` over a Raft member: writes are committed log entries,
//! reads pass a ReadIndex barrier (SPEC 9.1). Lease reads are not offered.

use std::sync::Arc;

use openraft::type_config::async_runtime::WatchReceiver;
use tokio::sync::mpsc;

use super::node::{Node, ProposeError};
use super::types::{Kv, Op, Reply};
use crate::ha::backend::{
    BackendError, BackendStatus, BatchOp, EventBatch, KeyValue, StorageBackend, WatchResult,
};
use crate::ha::store::MvccStore;

pub struct RaftBackend {
    node: Arc<Node>,
    store: Arc<MvccStore>,
    reaper: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    server: std::sync::Mutex<Option<super::tcp::TcpServer>>,
}

fn kv(k: Kv) -> KeyValue {
    KeyValue {
        key: k.key,
        value: k.value,
        create_revision: k.create_revision,
        mod_revision: k.mod_revision,
        version: k.version,
        lease: k.lease,
    }
}

/// The outcome is unknown: it MUST NOT surface as a definitive failure
/// (SPEC 8.5), so it keeps its own message and the caller may retry.
fn unknown(why: String) -> BackendError {
    BackendError::Internal(format!("outcome unknown, safe to retry: {why}"))
}

fn err(e: ProposeError) -> BackendError {
    match e {
        ProposeError::NoLeader => BackendError::NoLeader,
        ProposeError::Unknown(why) => unknown(why),
    }
}

fn shape(r: &Reply) -> BackendError {
    BackendError::Internal(format!("unexpected reply {r:?}"))
}

impl RaftBackend {
    pub fn new(node: Arc<Node>, store: Arc<MvccStore>) -> Arc<Self> {
        Arc::new(Self {
            node,
            store,
            reaper: std::sync::Mutex::new(None),
            server: std::sync::Mutex::new(None),
        })
    }

    /// Tie the peer server to this backend's life: `stop` closes it.
    pub fn attach_server(&self, s: super::tcp::TcpServer) {
        *self.server.lock().unwrap() = Some(s);
    }

    pub fn node(&self) -> &Arc<Node> {
        &self.node
    }

    async fn barrier(&self) -> Result<(), BackendError> {
        self.node.read_barrier().await.map_err(err)
    }

    async fn run(&self, op: Op) -> Result<Reply, BackendError> {
        self.node.propose(op).await.map_err(err)
    }

    fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&MvccStore) -> T + Send + 'static,
    ) -> impl std::future::Future<Output = Result<T, BackendError>> {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || f(&store))
                .await
                .map_err(|e| BackendError::Internal(format!("raft read join: {e}")))
        }
    }
}

#[tonic::async_trait]
impl StorageBackend for RaftBackend {
    async fn start(&self) -> Result<(), BackendError> {
        let mut slot = self.reaper.lock().unwrap();
        if slot.is_none() {
            *slot = Some(tokio::spawn(reap_leases(self.node.clone(), self.store.clone())));
        }
        Ok(())
    }

    async fn stop(&self) {
        if let Some(h) = self.reaper.lock().unwrap().take() {
            h.abort();
        }
        if let Some(s) = self.server.lock().unwrap().take() {
            s.stop();
        }
        self.node.shutdown().await;
        let _ = self.store.close_async().await;
    }

    async fn current_revision(&self) -> Result<i64, BackendError> {
        self.barrier().await?;
        Ok(self.store.current_revision())
    }

    async fn get(
        &self,
        key: &str,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Option<KeyValue>), BackendError> {
        self.barrier().await?;
        let key = key.to_string();
        self.blocking(move |s| s.get(&key, revision, keys_only)).await?
    }

    async fn list(
        &self,
        key: &str,
        end: &str,
        limit: i64,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Vec<KeyValue>), BackendError> {
        self.barrier().await?;
        let (key, end) = (key.to_string(), end.to_string());
        self.blocking(move |s| s.list(&key, &end, limit, revision, keys_only)).await?
    }

    async fn count(&self, key: &str, end: &str, revision: i64) -> Result<(i64, i64), BackendError> {
        self.barrier().await?;
        let (key, end) = (key.to_string(), end.to_string());
        self.blocking(move |s| s.count(&key, &end, revision)).await?
    }

    async fn create(&self, key: &str, value: Vec<u8>, lease: i64) -> Result<i64, BackendError> {
        match self.run(Op::Create { key: key.into(), value, lease }).await? {
            Reply::Created { revision } => Ok(revision),
            Reply::KeyExists => Err(BackendError::KeyExists),
            r => Err(shape(&r)),
        }
    }

    async fn update(
        &self,
        key: &str,
        value: Vec<u8>,
        revision: i64,
        lease: i64,
    ) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
        match self.run(Op::Update { key: key.into(), value, revision, lease }).await? {
            Reply::Changed { revision, kv: k, ok } => Ok((revision, k.map(kv), ok)),
            r => Err(shape(&r)),
        }
    }

    async fn delete(
        &self,
        key: &str,
        revision: i64,
    ) -> Result<(i64, Option<KeyValue>, bool), BackendError> {
        match self.run(Op::Delete { key: key.into(), revision }).await? {
            Reply::Changed { revision, kv: k, ok } => Ok((revision, k.map(kv), ok)),
            r => Err(shape(&r)),
        }
    }

    async fn compact(&self, revision: i64) -> Result<i64, BackendError> {
        match self.run(Op::Compact { revision }).await? {
            Reply::Compacted { revision } => Ok(revision),
            Reply::FutureRev => Err(BackendError::FutureRev),
            Reply::Compacted_ { compact_revision } => {
                Err(BackendError::Compacted { compact_rev: compact_revision })
            }
            r => Err(shape(&r)),
        }
    }

    async fn commit_batch(&self, ops: Vec<BatchOp>) -> Result<(i64, bool), BackendError> {
        match self.run(Op::Batch(ops)).await? {
            Reply::Batch { revision, ok } => Ok((revision, ok)),
            r => Err(shape(&r)),
        }
    }

    async fn watch(&self, revision: i64) -> WatchResult {
        if revision == 0 || revision > self.store.current_revision() {
            let _ = self.barrier().await;
        }
        let (tx, rx) = mpsc::channel::<EventBatch>(100);
        let (init, cur, compact_rev, init_err) = if revision == 0 {
            let cur = self.store.current_revision();
            (EventBatch { events: Vec::new(), current_rev: cur }, cur, 0, None)
        } else {
            match self.store.after(revision - 1) {
                Ok((batch, _)) => {
                    let cur = batch.current_rev;
                    (batch, cur, 0, None)
                }
                Err((batch, crev, e)) => {
                    let cur = batch.current_rev;
                    let compacted = matches!(e, BackendError::Compacted { .. });
                    (batch, cur, if compacted { crev } else { 0 }, Some(e))
                }
            }
        };
        let _ = tx.try_send(init);
        if init_err.is_none() {
            let store = self.store.clone();
            let mut rev_rx = store.subscribe_rev();
            let mut polled = cur;
            tokio::spawn(async move {
                loop {
                    if store.current_revision() <= polled {
                        tokio::select! {
                            r = rev_rx.changed() => if r.is_err() { return },
                            _ = tx.closed() => return,
                        }
                    }
                    match store.after(polled) {
                        Ok((batch, _)) => {
                            if batch.current_rev > polled {
                                polled = batch.current_rev;
                                if tx.send(batch).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Err((_, crev, BackendError::Compacted { .. })) => {
                            polled = if crev > 0 { crev - 1 } else { store.current_revision() };
                        }
                        Err(_) => return,
                    }
                }
            });
        }
        WatchResult {
            current_revision: cur,
            compact_revision: compact_rev,
            events: rx,
            error: init_err,
        }
    }

    async fn db_size(&self) -> Result<i64, BackendError> {
        self.blocking(|s| s.db_size()).await
    }

    fn status(&self) -> BackendStatus {
        let m = self.node.raft().metrics().borrow_watched().clone();
        let (_, current_revision, _, compact_revision) = self.store.meta();
        BackendStatus {
            backend: "raft".into(),
            storage_engine: "zapdb-3".into(),
            node_id: self.node.id().to_string(),
            writer_id: m.current_leader.map(|l| l.to_string()).unwrap_or_default(),
            has_quorum: m.current_leader.is_some(),
            term: m.current_term,
            current_revision,
            compact_revision,
            alive_peers: Vec::new(),
            db_size: self.store.db_size(),
        }
    }
}

/// Key TTLs (etcd leases): the leader deletes a key once its lease has run
/// out, through the log like any other write, compare-and-set on the revision
/// it saw. The deadline is a leader-local heuristic; safety rests on the CAS.
async fn reap_leases(node: Arc<Node>, store: Arc<MvccStore>) {
    use std::collections::HashMap;
    use std::time::Duration;
    use tokio::time::Instant;

    let mut leases: HashMap<String, (i64, Instant)> = HashMap::new();
    let mut last_rev = 0i64;
    if let Ok((rev, kvs)) = store.list("", "", 0, 0, true) {
        last_rev = rev;
        let now = Instant::now();
        for kv in kvs.into_iter().filter(|kv| kv.lease > 0) {
            leases.insert(kv.key, (kv.mod_revision, now + Duration::from_secs(kv.lease as u64)));
        }
    }
    let mut rev_rx = store.subscribe_rev();
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut streaks: HashMap<String, u32> = HashMap::new();
    loop {
        tokio::select! {
            _ = rev_rx.changed() => {}
            _ = tick.tick() => {}
        }
        if let Ok((batch, _)) = store.after(last_rev) {
            let now = Instant::now();
            for ev in batch.events {
                if ev.delete || ev.kv.lease <= 0 {
                    leases.remove(&ev.kv.key);
                    streaks.remove(&ev.kv.key);
                } else {
                    let dl = now + Duration::from_secs(ev.kv.lease as u64);
                    leases
                        .entry(ev.kv.key)
                        .and_modify(|(mr, d)| {
                            if *mr != ev.kv.mod_revision {
                                *mr = ev.kv.mod_revision;
                                *d = dl;
                            }
                        })
                        .or_insert((ev.kv.mod_revision, dl));
                }
            }
            if batch.current_rev > last_rev {
                last_rev = batch.current_rev;
            }
        }
        if node.raft().current_leader().await != Some(node.id()) {
            continue;
        }
        let now = Instant::now();
        let due: Vec<(String, i64)> = leases
            .iter()
            .filter(|(_, (_, dl))| *dl <= now)
            .map(|(k, (mr, _))| (k.clone(), *mr))
            .collect();
        for (key, revision) in due {
            match node.propose(Op::Delete { key: key.clone(), revision }).await {
                Ok(_) => {
                    leases.remove(&key);
                    streaks.remove(&key);
                }
                Err(_) => {
                    let n = streaks.entry(key.clone()).or_insert(0);
                    *n = n.saturating_add(1);
                    let back = (1u64 << (*n - 1).min(4)).min(15);
                    if let Some((_, d)) = leases.get_mut(&key) {
                        *d = Instant::now() + Duration::from_secs(back);
                    }
                }
            }
        }
    }
}

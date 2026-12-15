//! One Raft member: the engine, the client path and the read path.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openraft::error::{ClientWriteError, RaftError};
use openraft::{Config, Raft, ReadPolicy};
use tokio::sync::Mutex;

use super::log::LogStore;
use super::machine::Machine;
use super::net::{NetFactory, Refusal, Req, Resp, Wire};
use super::types::{Command, Op, Reply, TypeConfig};
use crate::ha::store::MvccStore;

/// What a caller learns about a proposal (SPEC 8.5). There is deliberately no
/// "rejected": a proposal that reached any log may yet commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposeError {
    /// No answer within the deadline, or the leader changed under it. The
    /// write may or may not have taken effect; retrying the same command is
    /// safe.
    Unknown(String),
    /// The member is not a leader and knows none. Nothing was proposed.
    NoLeader,
}

pub struct NodeConfig {
    pub id: u64,
    pub members: Vec<u64>,
    pub heartbeat: Duration,
    pub election_min: Duration,
    pub election_max: Duration,
    /// How long a proposal keeps retrying before reporting `Unknown`.
    pub propose_deadline: Duration,
}

impl NodeConfig {
    pub fn new(id: u64, members: Vec<u64>) -> Self {
        Self {
            id,
            members,
            heartbeat: Duration::from_millis(250),
            election_min: Duration::from_millis(1000),
            election_max: Duration::from_millis(2000),
            propose_deadline: Duration::from_secs(10),
        }
    }
}

pub struct Node {
    id: u64,
    raft: Raft<TypeConfig, Machine>,
    machine: Machine,
    wire: Arc<dyn Wire>,
    client_id: u64,
    next_request: AtomicU64,
    last_ts: AtomicU64,
    registered: Mutex<bool>,
    deadline_ms: AtomicU64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl Node {
    pub async fn start(cfg: NodeConfig, store: Arc<MvccStore>, wire: Arc<dyn Wire>) -> io::Result<Arc<Self>> {
        let raft_cfg = Config {
            heartbeat_interval: cfg.heartbeat.as_millis() as u64,
            election_timeout_min: cfg.election_min.as_millis() as u64,
            election_timeout_max: cfg.election_max.as_millis() as u64,
            enable_pre_vote: Some(true),
            ..Default::default()
        }
        .validate()
        .map_err(io::Error::other)?;
        let machine = Machine::open(store.clone()).await?;
        let raft = Raft::new(
            cfg.id,
            Arc::new(raft_cfg),
            NetFactory::new(wire.clone()),
            LogStore::new(store),
            machine.clone(),
        )
        .await
        .map_err(io::Error::other)?;
        // Membership is the configured set; initialization is a no-op once the
        // log or a snapshot already carries one.
        let members: std::collections::BTreeMap<u64, openraft::EmptyNode> =
            cfg.members.iter().map(|m| (*m, openraft::EmptyNode {})).collect();
        let _ = raft.initialize(members).await;
        Ok(Arc::new(Self {
            id: cfg.id,
            raft,
            machine,
            wire,
            client_id: random_u64() | 1,
            next_request: AtomicU64::new(1),
            last_ts: AtomicU64::new(0),
            registered: Mutex::new(false),
            deadline_ms: AtomicU64::new(cfg.propose_deadline.as_millis() as u64),
        }))
    }

    fn deadline(&self) -> Duration {
        Duration::from_millis(self.deadline_ms.load(Ordering::Relaxed))
    }

    /// How long a call keeps retrying before it reports `Unknown`.
    pub fn set_deadline(&self, d: Duration) {
        self.deadline_ms.store(d.as_millis() as u64, Ordering::Relaxed);
    }

    pub fn term(&self) -> u64 {
        use openraft::type_config::async_runtime::WatchReceiver;
        self.raft.metrics().borrow_watched().current_term
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn raft(&self) -> &Raft<TypeConfig, Machine> {
        &self.raft
    }

    pub fn machine(&self) -> &Machine {
        &self.machine
    }

    pub async fn shutdown(&self) {
        let _ = self.raft.shutdown().await;
    }

    /// Entry point for requests that arrived over the wire from member `from`.
    pub async fn serve(&self, from: u64, req: &[u8]) -> Vec<u8> {
        super::net::serve(&self.raft, from, req).await
    }

    fn stamp(&self) -> u64 {
        let now = now_ms();
        let mut prev = self.last_ts.load(Ordering::Acquire);
        loop {
            let next = now.max(prev);
            match self.last_ts.compare_exchange(prev, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return next,
                Err(p) => prev = p,
            }
        }
    }

    /// Build a command with a fresh identity. Retries of the SAME command
    /// reuse it (SPEC 8.1).
    pub fn command(&self, op: Op) -> Command {
        Command {
            client_id: self.client_id,
            request_id: self.next_request.fetch_add(1, Ordering::AcqRel),
            ts: self.stamp(),
            op,
        }
    }

    async fn ensure_registered(&self) -> Result<(), ProposeError> {
        let mut done = self.registered.lock().await;
        if *done {
            return Ok(());
        }
        let cmd = Command {
            client_id: self.client_id,
            request_id: 0,
            ts: self.stamp(),
            op: Op::Register,
        };
        self.deliver(&cmd).await?;
        *done = true;
        Ok(())
    }

    /// Propose `op` and wait for its committed, applied result.
    pub async fn propose(&self, op: Op) -> Result<Reply, ProposeError> {
        self.ensure_registered().await?;
        let cmd = self.command(op);
        self.retry(cmd).await
    }

    /// Re-send an existing command; the state machine applies it once.
    pub async fn retry(&self, cmd: Command) -> Result<Reply, ProposeError> {
        match self.deliver(&cmd).await? {
            Reply::Expired => {
                // The session is gone. The entry was refused unexecuted, but an
                // earlier copy of this pid may have run before the session was
                // dropped, so the caller must treat it as unknown.
                *self.registered.lock().await = false;
                Err(ProposeError::Unknown("session expired".into()))
            }
            r => Ok(r),
        }
    }

    /// Send `cmd` to the leader until answered or the deadline passes.
    async fn deliver(&self, cmd: &Command) -> Result<Reply, ProposeError> {
        let deadline = tokio::time::Instant::now() + self.deadline();
        let mut last = ProposeError::NoLeader;
        loop {
            let leader = self.raft.current_leader().await;
            // A proposal on a leader that lost its quorum waits for ever; the
            // deadline bounds it, and the answer then is Unknown, not failure.
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let timed = |why: &str| Some(Err(Refusal::Unknown(why.to_string())));
            let attempt = match leader {
                Some(l) if l == self.id => {
                    match tokio::time::timeout(left, propose_local(&self.raft, cmd.clone())).await {
                        Ok(r) => Some(r),
                        Err(_) => timed("no commit before the deadline"),
                    }
                }
                Some(l) => match tokio::time::timeout(left, self.forward(l, cmd)).await {
                    Ok(r) => r,
                    Err(_) => timed("no answer before the deadline"),
                },
                None => None,
            };
            match attempt {
                Some(Ok(reply)) => return Ok(reply),
                Some(Err(Refusal::NotLeader(_))) | None => {}
                Some(Err(Refusal::Unknown(why))) => last = ProposeError::Unknown(why),
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(last);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn forward(&self, leader: u64, cmd: &Command) -> Option<Result<Reply, Refusal>> {
        let bytes = serde_json::to_vec(&Req::Propose(cmd.clone())).ok()?;
        match self.wire.call(leader, bytes).await {
            Err(e) => Some(Err(Refusal::Unknown(e.to_string()))),
            Ok(out) => match serde_json::from_slice::<Resp>(&out) {
                Ok(Resp::Proposed(r)) => Some(r),
                Ok(_) | Err(_) => Some(Err(Refusal::Unknown("bad response".into()))),
            },
        }
    }

    /// ReadIndex (SPEC 9.1): returns once this member has applied everything a
    /// linearizable read must see. Serve the read from the store afterwards.
    pub async fn read_barrier(&self) -> Result<(), ProposeError> {
        let deadline = tokio::time::Instant::now() + self.deadline();
        loop {
            let leader = self.raft.current_leader().await;
            let idx = match leader {
                Some(l) if l == self.id => read_index_local(&self.raft).await,
                Some(l) => match self.wire.call(l, serde_json::to_vec(&Req::ReadIndex).unwrap_or_default()).await {
                    Ok(out) => match serde_json::from_slice::<Resp>(&out) {
                        Ok(Resp::ReadIndex(r)) => r,
                        _ => Err(Refusal::Unknown("bad response".into())),
                    },
                    Err(e) => Err(Refusal::Unknown(e.to_string())),
                },
                None => Err(Refusal::NotLeader(None)),
            };
            if let Ok(idx) = idx {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                return self
                    .raft
                    .wait(Some(left.max(Duration::from_millis(1))))
                    .applied_index_at_least(Some(idx), "read barrier")
                    .await
                    .map(|_| ())
                    .map_err(|e| ProposeError::Unknown(e.to_string()));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(ProposeError::NoLeader);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

pub(crate) async fn propose_local(raft: &Raft<TypeConfig, Machine>, cmd: Command) -> Result<Reply, Refusal> {
    match raft.client_write(cmd).await {
        Ok(resp) => Ok(resp.data),
        Err(RaftError::APIError(ClientWriteError::ForwardToLeader(f))) => {
            Err(Refusal::NotLeader(f.leader_id))
        }
        Err(e) => Err(Refusal::Unknown(e.to_string())),
    }
}

pub(crate) async fn read_index_local(raft: &Raft<TypeConfig, Machine>) -> Result<u64, Refusal> {
    match raft.ensure_linearizable(ReadPolicy::ReadIndex).await {
        Ok(read_log_id) => Ok(read_log_id.log_id().index),
        Err(RaftError::APIError(openraft::error::LinearizableReadError::ForwardToLeader(f))) => {
            Err(Refusal::NotLeader(f.leader_id))
        }
        Err(e) => Err(Refusal::Unknown(e.to_string())),
    }
}

/// A session id: unguessability is not needed, only that two processes (or
/// two runs of one) never share it. `RandomState` is seeded from the OS.
fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(now_ms());
    h.write_u32(std::process::id());
    h.finish()
}

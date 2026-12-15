//! Raft RPCs over an authenticated request/response `Wire`.
//!
//! The wire tells the receiver WHO sent a request (the transport binds the id
//! to the peer certificate, SPEC 11.2); a request whose own sender field
//! disagrees is dropped. A transport error is never a Raft event: it only
//! makes the RPC fail, and leadership changes only through terms and votes
//! (SPEC I13).

use std::future::Future;
use std::io;
use std::sync::Arc;

use openraft::AnyError;
use openraft::alias::{SnapshotOf, VoteOf};
use openraft::error::{RPCError, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::v2::RaftNetworkV2;
use openraft::network::{RPCOption, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendError, AppendResult, SnapshotResponse, VoteRequest, VoteResponse,
};
use openraft::{OptionalSend, Raft};
use serde::{Deserialize, Serialize};

use super::machine::Machine;
use super::types::{Command, Reply, TypeConfig};

/// A byte-level request/response channel to one member.
#[tonic::async_trait]
pub trait Wire: Send + Sync + 'static {
    /// Deliver `req` to member `to`; the answer or a transport error.
    async fn call(&self, to: u64, req: Vec<u8>) -> io::Result<Vec<u8>>;
}

#[derive(Serialize, Deserialize)]
pub enum Req {
    Append(AppendEntriesRequest<TypeConfig>),
    Vote(VoteRequest<TypeConfig>),
    PreVote(VoteRequest<TypeConfig>),
    Snapshot {
        vote: VoteOf<TypeConfig>,
        meta: openraft::alias::SnapshotMetaOf<TypeConfig>,
        data: Vec<u8>,
    },
    /// A follower forwards a client command; the pair inside is its identity.
    Propose(Command),
    /// A follower asks the leader for a linearizable read position (ReadIndex).
    ReadIndex,
}

#[derive(Serialize, Deserialize)]
pub enum Resp {
    /// The log index a read must wait to have applied.
    ReadIndex(Result<u64, Refusal>),
    Append(WireAppend),
    Vote(VoteResponse<TypeConfig>),
    Snapshot(SnapshotResponse<TypeConfig>),
    /// `Ok(reply)` the entry was committed and applied. `NotLeader(hint)` is
    /// a hint, not an outcome (SPEC 8.3).
    Proposed(Result<Reply, Refusal>),
    /// The receiver refused the request unprocessed.
    Refused(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    NotLeader(Option<u64>),
    /// The proposal may or may not have been committed.
    Unknown(String),
}

/// `AppendResult` has no serde; this is its wire form. The conflict hint is
/// not carried, which openraft allows.
#[derive(Serialize, Deserialize)]
pub enum WireAppend {
    Accepted(Option<openraft::alias::LogIdOf<TypeConfig>>),
    Conflict(openraft::alias::LogIdOf<TypeConfig>),
    HigherVote(VoteOf<TypeConfig>),
}

impl From<AppendResult<TypeConfig>> for WireAppend {
    fn from(r: AppendResult<TypeConfig>) -> Self {
        match r {
            Ok(l) => Self::Accepted(l),
            Err(AppendError::Conflict { log_id, hint: _ }) => Self::Conflict(log_id),
            Err(AppendError::HigherVote(v)) => Self::HigherVote(v),
        }
    }
}

impl From<WireAppend> for AppendResult<TypeConfig> {
    fn from(w: WireAppend) -> Self {
        match w {
            WireAppend::Accepted(l) => Ok(l),
            WireAppend::Conflict(log_id) => Err(AppendError::Conflict { log_id, hint: None }),
            WireAppend::HigherVote(v) => Err(AppendError::HigherVote(v)),
        }
    }
}

fn unreachable_err<E: std::fmt::Display>(e: E) -> Unreachable<TypeConfig> {
    Unreachable::new(&AnyError::error(e.to_string()))
}

pub struct NetFactory {
    wire: Arc<dyn Wire>,
}

impl NetFactory {
    pub fn new(wire: Arc<dyn Wire>) -> Self {
        Self { wire }
    }
}

impl RaftNetworkFactory<TypeConfig> for NetFactory {
    type Network = Link;

    async fn new_client(&mut self, target: u64, _node: &openraft::impls::EmptyNode) -> Link {
        Link {
            wire: self.wire.clone(),
            target,
        }
    }
}

pub struct Link {
    wire: Arc<dyn Wire>,
    target: u64,
}

impl Link {
    async fn rpc(&self, req: &Req) -> Result<Resp, Unreachable<TypeConfig>> {
        let bytes = serde_json::to_vec(req).map_err(unreachable_err)?;
        let out = self.wire.call(self.target, bytes).await.map_err(unreachable_err)?;
        serde_json::from_slice(&out).map_err(unreachable_err)
    }
}

impl RaftNetworkV2<TypeConfig> for Link {
    type SnapshotData = std::io::Cursor<Vec<u8>>;

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        match self.rpc(&Req::Append(rpc)).await? {
            Resp::Append(r) => Ok(r.into()),
            other => Err(RPCError::Unreachable(unreachable_err(unexpected(&other)))),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        match self.rpc(&Req::Vote(rpc)).await? {
            Resp::Vote(r) => Ok(r),
            other => Err(RPCError::Unreachable(unreachable_err(unexpected(&other)))),
        }
    }

    async fn pre_vote(
        &mut self,
        rpc: VoteRequest<TypeConfig>,
        _option: RPCOption,
    ) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        match self.rpc(&Req::PreVote(rpc)).await? {
            Resp::Vote(r) => Ok(r),
            other => Err(RPCError::Unreachable(unreachable_err(unexpected(&other)))),
        }
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, Self::SnapshotData>,
        cancel: impl Future<Output = ReplicationClosed> + OptionalSend + 'static,
        _option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        let req = Req::Snapshot {
            vote,
            meta: snapshot.meta,
            data: snapshot.snapshot.into_inner(),
        };
        let call = self.rpc(&req);
        tokio::select! {
            closed = cancel => Err(StreamingError::Closed(closed)),
            res = call => match res {
                Ok(Resp::Snapshot(r)) => Ok(r),
                Ok(other) => Err(StreamingError::Unreachable(unreachable_err(unexpected(&other)))),
                Err(e) => Err(StreamingError::Unreachable(e)),
            },
        }
    }
}

fn unexpected(r: &Resp) -> String {
    match r {
        Resp::Refused(why) => format!("peer refused: {why}"),
        _ => "unexpected response".into(),
    }
}

/// The receiving side: decode one request from member `from` and run it.
/// `from` comes from the transport, never from the message.
pub async fn serve(raft: &Raft<TypeConfig, Machine>, from: u64, req: &[u8]) -> Vec<u8> {
    let out = match serde_json::from_slice::<Req>(req) {
        Err(e) => Resp::Refused(format!("undecodable: {e}")),
        Ok(r) => dispatch(raft, from, r).await,
    };
    serde_json::to_vec(&out).unwrap_or_else(|_| b"{\"Refused\":\"encode\"}".to_vec())
}

fn vote_sender(v: &VoteOf<TypeConfig>) -> u64 {
    v.leader_id().voted_for
}

async fn dispatch(raft: &Raft<TypeConfig, Machine>, from: u64, r: Req) -> Resp {
    let bound = |claimed: u64| -> Option<Resp> {
        (claimed != from).then(|| Resp::Refused(format!("sender {claimed} is not the authenticated peer")))
    };
    match r {
        Req::Append(a) => {
            if let Some(refuse) = bound(vote_sender(&a.vote)) {
                return refuse;
            }
            match raft.append_entries(a).await {
                Ok(r) => Resp::Append(r.into()),
                Err(e) => Resp::Refused(e.to_string()),
            }
        }
        Req::Vote(v) => {
            if let Some(refuse) = bound(vote_sender(&v.vote)) {
                return refuse;
            }
            match raft.vote(v).await {
                Ok(r) => Resp::Vote(r),
                Err(e) => Resp::Refused(e.to_string()),
            }
        }
        Req::PreVote(v) => {
            if let Some(refuse) = bound(vote_sender(&v.vote)) {
                return refuse;
            }
            match raft.pre_vote(v).await {
                Ok(r) => Resp::Vote(r),
                Err(e) => Resp::Refused(e.to_string()),
            }
        }
        Req::Snapshot { vote, meta, data } => {
            if let Some(refuse) = bound(vote_sender(&vote)) {
                return refuse;
            }
            let snap = openraft::storage::Snapshot {
                meta,
                snapshot: std::io::Cursor::new(data),
            };
            match raft.install_full_snapshot(vote, snap).await {
                Ok(r) => Resp::Snapshot(r),
                Err(e) => Resp::Refused(e.to_string()),
            }
        }
        Req::Propose(cmd) => Resp::Proposed(super::node::propose_local(raft, cmd).await),
        Req::ReadIndex => Resp::ReadIndex(super::node::read_index_local(raft).await),
    }
}

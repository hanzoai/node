//! Commands, replies and the openraft type configuration.

use crate::ha::backend::BatchOp;
use serde::{Deserialize, Serialize};

/// A key-value pair as the state machine stores and replies with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kv {
    pub key: String,
    pub value: Vec<u8>,
    pub create_revision: i64,
    pub mod_revision: i64,
    pub version: i64,
    pub lease: i64,
}

/// One state-machine operation. Revisions are assigned when the entry is
/// applied, never by the proposer, so every member computes the same ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    Create { key: String, value: Vec<u8>, lease: i64 },
    /// Compare-and-set on the key's mod revision.
    Update { key: String, value: Vec<u8>, revision: i64, lease: i64 },
    Delete { key: String, revision: i64 },
    Compact { revision: i64 },
    /// Entries committed together or not at all.
    Batch(Vec<BatchOp>),
    /// Creates the sender's session. Requests from a client with no session
    /// are refused unexecuted (SPEC 8.2).
    Register,
    /// Writer lease, SPEC 10.2: succeeds iff the lease is vacant or its expiry
    /// is at or before the entry timestamp. Increments the epoch by one.
    Acquire { name: String, holder: String, ttl_ms: u64 },
    /// Succeeds iff the lease is held at exactly this epoch. Vacates it.
    Expire { name: String, epoch: u64 },
    /// Extends the lease for its holder at the same epoch; never changes it.
    Renew { name: String, holder: String, epoch: u64, ttl_ms: u64 },
}

/// A client proposal. `(client_id, request_id)` is the idempotency key: a
/// retry of the same pair returns the recorded outcome and applies nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Command {
    pub client_id: u64,
    pub request_id: u64,
    /// Leader-stamped milliseconds (SPEC 10.2.1). The only clock the state
    /// machine ever reads; it is clamped to be non-decreasing at apply.
    pub ts: u64,
    pub op: Op,
}

impl std::fmt::Display for Command {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cmd({}:{})", self.client_id, self.request_id)
    }
}

/// The deterministic outcome of applying one command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    Created { revision: i64 },
    /// Update or delete. `ok` is false when the compare failed; `kv` is the
    /// current value (after the change when ok, otherwise the one that
    /// defeated the compare).
    Changed { revision: i64, kv: Option<Kv>, ok: bool },
    Compacted { revision: i64 },
    Batch { revision: i64, ok: bool },
    /// A lease operation. `ok` false means the precondition did not hold and
    /// nothing changed; `epoch` and `holder` are the lease after the entry.
    Lease { ok: bool, epoch: u64, holder: Option<String> },
    Registered,
    KeyExists,
    Compacted_ { compact_revision: i64 },
    FutureRev,
    /// A request id older than the client's last applied one: its outcome is
    /// no longer recorded.
    Expired,
}

impl std::fmt::Display for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

openraft::declare_raft_types!(
    pub TypeConfig:
        D = Command,
        R = Reply,
        Node = openraft::EmptyNode,
        // Standard Raft: one vote per term, so one leader per term (SPEC I1).
        // The default "adv" id lets several leaders share a term.
        LeaderId = openraft::impls::leader_id_std::LeaderId<Self::Term, Self::NodeId>,
);

pub type RaftNodeId = u64;

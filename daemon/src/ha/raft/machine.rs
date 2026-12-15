//! The replicated state machine: the MVCC store plus the session and lease
//! tables, all a deterministic function of the committed log prefix.
//!
//! Each applied entry commits its effect, `last_applied`, the session record
//! and any lease change in ONE atomic batch (SPEC 3.4, 8.2), so a restart can
//! neither repeat nor lose an effect.

use std::collections::BTreeMap;
use std::io::{self, Cursor};
use std::sync::Arc;

use futures_util::{Stream, TryStreamExt};
use openraft::alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf};
use openraft::storage::{EntryResponder, RaftSnapshotBuilder, RaftStateMachine};
use openraft::{EntryPayload, OptionalSend};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use super::keys;
use super::types::{Command, Kv, Op, Reply, TypeConfig};
use crate::ha::backend::{BackendError, KeyValue};
use crate::ha::store::MvccStore;
use crate::ha::zap::{decode_snapshot_payload, encode_snapshot_payload, WalRecord};
use crate::ha::zapdb_store::RaftWrite;

/// Distinct request ids remembered per client; an older one is `Expired`.
const WINDOW: usize = 128;
/// Sessions kept; the least recently used is dropped, deterministically.
const MAX_CLIENTS: usize = 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Session {
    /// Request ids at or below this are no longer remembered.
    floor: u64,
    recent: BTreeMap<u64, Reply>,
    /// Log index of the last entry from this client.
    touched: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub epoch: u64,
    pub holder: Option<String>,
    /// Entry-timestamp milliseconds after which the lease may be taken over.
    pub expires_ms: u64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Applied {
    pub(super) last_applied: Option<LogIdOf<TypeConfig>>,
    pub(super) membership: StoredMembershipOf<TypeConfig>,
}

struct State {
    applied: Applied,
    clock: u64,
    sessions: BTreeMap<u64, Session>,
    leases: BTreeMap<String, Lease>,
}

#[derive(Clone)]
pub struct Machine {
    store: Arc<MvccStore>,
    st: Arc<Mutex<State>>,
}

fn dec<T: serde::de::DeserializeOwned>(b: &[u8]) -> io::Result<T> {
    serde_json::from_slice(b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn enc<T: Serialize>(v: &T) -> io::Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn kv_of(k: KeyValue) -> Kv {
    Kv {
        key: k.key,
        value: k.value,
        create_revision: k.create_revision,
        mod_revision: k.mod_revision,
        version: k.version,
        lease: k.lease,
    }
}

impl Machine {
    /// Load the applied state. A snapshot install that did not finish leaves
    /// the data half-replaced; the state is then discarded and the member
    /// starts empty so the leader sends it again.
    pub async fn open(store: Arc<MvccStore>) -> io::Result<Self> {
        let s2 = store.clone();
        let state = tokio::task::spawn_blocking(move || Self::load(&s2))
            .await
            .map_err(io::Error::other)??;
        Ok(Self {
            store,
            st: Arc::new(Mutex::new(state)),
        })
    }

    fn load(store: &Arc<MvccStore>) -> io::Result<State> {
        let wal = store.wal();
        if wal.raft_get(keys::INSTALLING)?.is_some() {
            let empty = crate::ha::zap::SnapshotData {
                term: 0,
                compact_revision: 0,
                current_revision: 0,
                last_entry_term: 0,
                floor_entries: vec![],
                log_entries: vec![],
            };
            let (slo, shi) = keys::session_range();
            let (llo, lhi) = keys::lease_range();
            let end = RaftWrite {
                dels: vec![keys::INSTALLING.to_vec(), keys::APPLIED.to_vec(), keys::CLOCK.to_vec()],
                del_ranges: vec![(slo, shi), (llo, lhi)],
                ..Default::default()
            };
            store
                .install_snapshot_with(&empty, None, Some(&end))
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        let applied = match wal.raft_get(keys::APPLIED)? {
            Some(v) => dec(&v)?,
            None => Applied {
                last_applied: None,
                membership: StoredMembershipOf::<TypeConfig>::default(),
            },
        };
        let clock = match wal.raft_get(keys::CLOCK)? {
            Some(v) => dec(&v)?,
            None => 0,
        };
        let (slo, shi) = keys::session_range();
        let mut sessions = BTreeMap::new();
        for (k, v) in wal.raft_scan(&slo, &shi)? {
            let id = u64::from_be_bytes(k[1..9].try_into().map_err(|_| io::Error::other("bad session key"))?);
            sessions.insert(id, dec::<Session>(&v)?);
        }
        let (llo, lhi) = keys::lease_range();
        let mut leases = BTreeMap::new();
        for (k, v) in wal.raft_scan(&llo, &lhi)? {
            let name = String::from_utf8(k[1..].to_vec()).map_err(io::Error::other)?;
            leases.insert(name, dec::<Lease>(&v)?);
        }
        Ok(State {
            applied,
            clock,
            sessions,
            leases,
        })
    }

    pub fn store(&self) -> &Arc<MvccStore> {
        &self.store
    }

    /// The lease table as of the last applied entry.
    pub async fn leases(&self) -> BTreeMap<String, Lease> {
        self.st.lock().await.leases.clone()
    }

    pub async fn last_applied_index(&self) -> u64 {
        self.st.lock().await.applied.last_applied.map_or(0, |l| l.index)
    }
}

/// The effect of one command, before it is committed.
struct Effect {
    reply: Reply,
    records: Vec<WalRecord>,
}

impl State {
    /// Run `op` against the store and the lease table. Pure in the committed
    /// log: the only clock is `ts`, the only revision source the store.
    fn execute(&mut self, store: &MvccStore, term: u64, ts: u64, op: &Op, w: &mut RaftWrite) -> io::Result<Effect> {
        let mut records = Vec::new();
        let reply = match op {
            Op::Register => Reply::Registered,
            Op::Create { key, value, lease } => match store.prepare_create(term, key, value.clone(), *lease) {
                Ok((rec, _, _)) => {
                    let revision = rec.revision;
                    records.push(rec);
                    Reply::Created { revision }
                }
                Err((_, BackendError::KeyExists)) => Reply::KeyExists,
                Err((_, e)) => return Err(io::Error::other(e.to_string())),
            },
            Op::Update { key, value, revision, lease } => {
                let (rec, cur, _, kv, ok) = store.prepare_update(term, key, value.clone(), *revision, *lease);
                match rec {
                    Some(rec) if ok => {
                        let revision = rec.revision;
                        records.push(rec);
                        Reply::Changed { revision, kv: kv.map(kv_of), ok: true }
                    }
                    _ => Reply::Changed { revision: cur, kv: kv.map(kv_of), ok: false },
                }
            }
            Op::Delete { key, revision } => {
                let (rec, cur, _, kv, ok) = store.prepare_delete(term, key, *revision);
                match rec {
                    Some(rec) if ok => {
                        let revision = rec.revision;
                        records.push(rec);
                        Reply::Changed { revision, kv: kv.map(kv_of), ok: true }
                    }
                    _ => Reply::Changed { revision: cur, kv: kv.map(kv_of), ok: false },
                }
            }
            Op::Compact { revision } => match store.prepare_compact(term, *revision) {
                Ok((rec, cur, _)) => {
                    records.push(rec);
                    Reply::Compacted { revision: cur }
                }
                Err(BackendError::FutureRev) => Reply::FutureRev,
                Err(BackendError::Compacted { compact_rev }) => Reply::Compacted_ { compact_revision: compact_rev },
                Err(e) => return Err(io::Error::other(e.to_string())),
            },
            Op::Batch(ops) => match store.prepare_batch(term, ops) {
                Ok((recs, start, _, ok)) => {
                    let revision = recs.last().map_or(start, |r| r.revision);
                    if ok {
                        records = recs;
                    }
                    Reply::Batch { revision: if ok { revision } else { start }, ok }
                }
                Err(e) => return Err(io::Error::other(e.to_string())),
            },
            Op::Acquire { name, holder, ttl_ms } => {
                let l = self.leases.entry(name.clone()).or_default();
                let vacant = l.holder.is_none() || ts >= l.expires_ms;
                if vacant {
                    l.epoch += 1;
                    l.holder = Some(holder.clone());
                    l.expires_ms = ts.saturating_add(*ttl_ms);
                    w.puts.push((keys::lease(name), enc(l)?));
                }
                Reply::Lease { ok: vacant, epoch: l.epoch, holder: l.holder.clone() }
            }
            Op::Expire { name, epoch } => {
                let l = self.leases.entry(name.clone()).or_default();
                let ok = l.holder.is_some() && l.epoch == *epoch;
                if ok {
                    l.holder = None;
                    l.expires_ms = 0;
                    w.puts.push((keys::lease(name), enc(l)?));
                }
                Reply::Lease { ok, epoch: l.epoch, holder: l.holder.clone() }
            }
            Op::Renew { name, holder, epoch, ttl_ms } => {
                let l = self.leases.entry(name.clone()).or_default();
                let ok = l.epoch == *epoch && l.holder.as_ref() == Some(holder);
                if ok {
                    l.expires_ms = ts.saturating_add(*ttl_ms);
                    w.puts.push((keys::lease(name), enc(l)?));
                }
                Reply::Lease { ok, epoch: l.epoch, holder: l.holder.clone() }
            }
        };
        Ok(Effect { reply, records })
    }

    /// Apply one command: session lookup, effect, session record. Returns the
    /// reply the client sees and the records to commit.
    fn apply_command(
        &mut self,
        store: &MvccStore,
        index: u64,
        term: u64,
        cmd: &Command,
        w: &mut RaftWrite,
    ) -> io::Result<(Reply, Vec<WalRecord>)> {
        let ts = cmd.ts.max(self.clock);
        if ts != self.clock {
            self.clock = ts;
            w.puts.push((keys::CLOCK.to_vec(), enc(&ts)?));
        }
        if matches!(cmd.op, Op::Register) {
            let s = self.sessions.entry(cmd.client_id).or_default();
            s.touched = index;
            w.puts.push((keys::session(cmd.client_id), enc(s)?));
            self.evict(cmd.client_id, w);
            return Ok((Reply::Registered, vec![]));
        }
        let Some(sess) = self.sessions.get(&cmd.client_id) else {
            return Ok((Reply::Expired, vec![]));
        };
        if cmd.request_id <= sess.floor {
            return Ok((Reply::Expired, vec![]));
        }
        if let Some(r) = sess.recent.get(&cmd.request_id) {
            return Ok((r.clone(), vec![]));
        }
        let effect = self.execute(store, term, ts, &cmd.op, w)?;
        let sess = self.sessions.get_mut(&cmd.client_id).expect("session checked above");
        sess.recent.insert(cmd.request_id, effect.reply.clone());
        while sess.recent.len() > WINDOW {
            if let Some((&oldest, _)) = sess.recent.iter().next() {
                sess.recent.remove(&oldest);
                sess.floor = sess.floor.max(oldest);
            }
        }
        sess.touched = index;
        w.puts.push((keys::session(cmd.client_id), enc(sess)?));
        Ok((effect.reply, effect.records))
    }

    fn evict(&mut self, keep: u64, w: &mut RaftWrite) {
        while self.sessions.len() > MAX_CLIENTS {
            let victim = self
                .sessions
                .iter()
                .filter(|(id, _)| **id != keep)
                .min_by_key(|(id, s)| (s.touched, **id))
                .map(|(id, _)| *id);
            match victim {
                Some(id) => {
                    self.sessions.remove(&id);
                    w.dels.push(keys::session(id));
                }
                None => break,
            }
        }
    }
}

impl RaftStateMachine<TypeConfig> for Machine {
    type SnapshotData = Cursor<Vec<u8>>;
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogIdOf<TypeConfig>>, StoredMembershipOf<TypeConfig>), io::Error> {
        let st = self.st.lock().await;
        Ok((st.applied.last_applied, st.applied.membership.clone()))
    }

    async fn apply<Strm>(&mut self, mut entries: Strm) -> Result<(), io::Error>
    where
        Strm: Stream<Item = Result<EntryResponder<TypeConfig>, io::Error>> + Unpin + OptionalSend,
    {
        while let Some((entry, responder)) = entries.try_next().await? {
            let mut st = self.st.lock().await;
            let log_id = entry.log_id;
            let term = log_id.leader_id.term;
            let mut w = RaftWrite::default();
            let (reply, records) = match &entry.payload {
                EntryPayload::Blank => (Reply::Registered, vec![]),
                EntryPayload::Membership(m) => {
                    st.applied.membership = StoredMembershipOf::<TypeConfig>::new(Some(log_id), m.clone());
                    (Reply::Registered, vec![])
                }
                EntryPayload::Normal(cmd) => st.apply_command(&self.store, log_id.index, term, cmd, &mut w)?,
            };
            st.applied.last_applied = Some(log_id);
            w.puts.push((keys::APPLIED.to_vec(), enc(&st.applied)?));
            let store = self.store.clone();
            tokio::task::spawn_blocking(move || {
                store
                    .commit_records_with(&records, Some(&w))
                    .map_err(|e| io::Error::other(e.to_string()))
            })
            .await
            .map_err(io::Error::other)??;
            drop(st);
            if let Some(r) = responder {
                r.send(reply);
            }
        }
        Ok(())
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMetaOf<TypeConfig>,
        snapshot: Self::SnapshotData,
    ) -> Result<(), io::Error> {
        let (mvcc, sessions, leases, clock) = unpack(snapshot.get_ref())?;
        let mut st = self.st.lock().await;
        let applied = Applied {
            last_applied: meta.last_log_id,
            membership: meta.last_membership.clone(),
        };
        let (slo, shi) = keys::session_range();
        let (llo, lhi) = keys::lease_range();
        let begin = RaftWrite {
            puts: vec![(keys::INSTALLING.to_vec(), vec![1])],
            ..Default::default()
        };
        let mut end = RaftWrite {
            dels: vec![keys::INSTALLING.to_vec()],
            del_ranges: vec![(slo, shi), (llo, lhi)],
            ..Default::default()
        };
        end.puts.push((keys::APPLIED.to_vec(), enc(&applied)?));
        end.puts.push((keys::CLOCK.to_vec(), enc(&clock)?));
        for (id, s) in &sessions {
            end.puts.push((keys::session(*id), enc(s)?));
        }
        for (n, l) in &leases {
            end.puts.push((keys::lease(n), enc(l)?));
        }
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            store
                .install_snapshot_with(&mvcc, Some(&begin), Some(&end))
                .map_err(|e| io::Error::other(e.to_string()))
        })
        .await
        .map_err(io::Error::other)??;
        st.applied = applied;
        st.clock = clock;
        st.sessions = sessions;
        st.leases = leases;
        Ok(())
    }

    async fn get_current_snapshot(&mut self) -> Result<Option<SnapshotOf<TypeConfig, Self::SnapshotData>>, io::Error> {
        let snap = self.clone().build_snapshot().await?;
        Ok(snap.meta.last_log_id.map(|_| snap))
    }
}

fn pack(
    mvcc: &crate::ha::zap::SnapshotData,
    sessions: &BTreeMap<u64, Session>,
    leases: &BTreeMap<String, Lease>,
    clock: u64,
) -> io::Result<Vec<u8>> {
    let head = enc(&(sessions, leases, clock))?;
    let body = encode_snapshot_payload(mvcc);
    let mut out = Vec::with_capacity(8 + head.len() + body.len());
    out.extend_from_slice(&(head.len() as u64).to_be_bytes());
    out.extend_from_slice(&head);
    out.extend_from_slice(&body);
    Ok(out)
}

#[allow(clippy::type_complexity)]
fn unpack(
    b: &[u8],
) -> io::Result<(crate::ha::zap::SnapshotData, BTreeMap<u64, Session>, BTreeMap<String, Lease>, u64)> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "short snapshot");
    let n = u64::from_be_bytes(b.get(..8).ok_or_else(bad)?.try_into().map_err(|_| bad())?) as usize;
    let head = b.get(8..8 + n).ok_or_else(bad)?;
    let (sessions, leases, clock) = dec(head)?;
    let mvcc = decode_snapshot_payload(&b[8 + n..])?;
    Ok((mvcc, sessions, leases, clock))
}

impl RaftSnapshotBuilder<TypeConfig> for Machine {
    type SnapshotData = Cursor<Vec<u8>>;

    async fn build_snapshot(&mut self) -> Result<SnapshotOf<TypeConfig, Cursor<Vec<u8>>>, io::Error> {
        // The lock excludes apply, so store, sessions and `last_applied` are
        // read at one and the same log index.
        let st = self.st.lock().await;
        let store = self.store.clone();
        let mvcc = tokio::task::spawn_blocking(move || store.snapshot())
            .await
            .map_err(io::Error::other)?;
        let data = pack(&mvcc, &st.sessions, &st.leases, st.clock)?;
        let meta = SnapshotMetaOf::<TypeConfig> {
            last_log_id: st.applied.last_applied,
            last_membership: st.applied.membership.clone(),
        };
        Ok(SnapshotOf::<TypeConfig, Cursor<Vec<u8>>> {
            meta,
            snapshot: Cursor::new(data),
        })
    }
}

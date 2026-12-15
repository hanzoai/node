//! Raft log, vote and commit index on the store's zapdb database.
//!
//! Every mutation is committed and `fsync`ed before the call reports
//! completion (SPEC 3.1): a vote that is not on disk is not granted, an entry
//! that is not on disk is not acknowledged, whatever `sync_writes` says.

use std::fmt::Debug;
use std::io;
use std::ops::{Bound, RangeBounds};
use std::sync::Arc;

use openraft::alias::{EntryOf, LogIdOf, VoteOf};
use openraft::entry::RaftEntry;
use openraft::storage::{IOFlushed, LogState, RaftLogReader, RaftLogStorage};
use openraft::OptionalSend;

use super::keys;
use super::types::TypeConfig;
use crate::ha::store::MvccStore;
use crate::ha::zapdb_store::RaftWrite;

fn enc<T: serde::Serialize>(v: &T) -> io::Result<Vec<u8>> {
    serde_json::to_vec(v).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn dec<T: serde::de::DeserializeOwned>(b: &[u8]) -> io::Result<T> {
    serde_json::from_slice(b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> impl std::future::Future<Output = io::Result<T>> {
    async move {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(io::Error::other)?
    }
}

#[derive(Clone)]
pub struct LogStore {
    store: Arc<MvccStore>,
}

impl LogStore {
    pub fn new(store: Arc<MvccStore>) -> Self {
        Self { store }
    }

    fn entry_range<RB: RangeBounds<u64>>(range: &RB) -> (Vec<u8>, Vec<u8>) {
        let lo = match range.start_bound() {
            Bound::Included(i) => *i,
            Bound::Excluded(i) => i.saturating_add(1),
            Bound::Unbounded => 0,
        };
        let hi = match range.end_bound() {
            Bound::Included(i) => i.saturating_add(1),
            Bound::Excluded(i) => *i,
            Bound::Unbounded => u64::MAX,
        };
        (keys::log(lo), keys::log(hi))
    }

    fn last_entry(&self) -> io::Result<Option<EntryOf<TypeConfig>>> {
        match self.store.wal().raft_last(&keys::log(0), &keys::log(u64::MAX))? {
            None => Ok(None),
            Some((_, v)) => Ok(Some(dec(&v)?)),
        }
    }
}

impl RaftLogReader<TypeConfig> for LogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<EntryOf<TypeConfig>>, io::Error> {
        let (lo, hi) = Self::entry_range(&range);
        let store = self.store.clone();
        blocking(move || {
            store
                .wal()
                .raft_scan(&lo, &hi)?
                .into_iter()
                .map(|(_, v)| dec(&v))
                .collect()
        })
        .await
    }

    async fn read_vote(&mut self) -> Result<Option<VoteOf<TypeConfig>>, io::Error> {
        match self.store.wal().raft_get(keys::VOTE)? {
            None => Ok(None),
            Some(v) => Ok(Some(dec(&v)?)),
        }
    }
}

impl RaftLogStorage<TypeConfig> for LogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, io::Error> {
        let purged: Option<LogIdOf<TypeConfig>> = match self.store.wal().raft_get(keys::PURGED)? {
            None => None,
            Some(v) => Some(dec(&v)?),
        };
        let last = match self.last_entry()? {
            Some(e) => Some(e.log_id()),
            None => purged,
        };
        Ok(LogState {
            last_purged_log_id: purged,
            last_log_id: last,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &VoteOf<TypeConfig>) -> Result<(), io::Error> {
        let w = RaftWrite {
            puts: vec![(keys::VOTE.to_vec(), enc(vote)?)],
            ..Default::default()
        };
        let store = self.store.clone();
        blocking(move || store.wal().raft_commit_durable(&w)).await
    }

    async fn save_committed(&mut self, committed: Option<LogIdOf<TypeConfig>>) -> Result<(), io::Error> {
        let w = match committed {
            Some(c) => RaftWrite {
                puts: vec![(keys::COMMITTED.to_vec(), enc(&c)?)],
                ..Default::default()
            },
            None => RaftWrite {
                dels: vec![keys::COMMITTED.to_vec()],
                ..Default::default()
            },
        };
        let store = self.store.clone();
        blocking(move || store.wal().raft_commit_durable(&w)).await
    }

    async fn read_committed(&mut self) -> Result<Option<LogIdOf<TypeConfig>>, io::Error> {
        match self.store.wal().raft_get(keys::COMMITTED)? {
            None => Ok(None),
            Some(v) => Ok(Some(dec(&v)?)),
        }
    }

    async fn append<I>(&mut self, entries: I, callback: IOFlushed<TypeConfig>) -> Result<(), io::Error>
    where
        I: IntoIterator<Item = EntryOf<TypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut w = RaftWrite::default();
        for e in entries {
            w.puts.push((keys::log(e.index()), enc(&e)?));
        }
        let store = self.store.clone();
        let done = blocking(move || store.wal().raft_commit_durable(&w)).await;
        // Completion is reported only after the fsync returned.
        callback.io_completed(done);
        Ok(())
    }

    async fn truncate_after(&mut self, last: Option<LogIdOf<TypeConfig>>) -> Result<(), io::Error> {
        let from = last.map_or(0, |l| l.index() + 1);
        let w = RaftWrite {
            del_ranges: vec![(keys::log(from), keys::log(u64::MAX))],
            ..Default::default()
        };
        let store = self.store.clone();
        blocking(move || store.wal().raft_commit_durable(&w)).await
    }

    async fn purge(&mut self, upto: LogIdOf<TypeConfig>) -> Result<(), io::Error> {
        let w = RaftWrite {
            puts: vec![(keys::PURGED.to_vec(), enc(&upto)?)],
            del_ranges: vec![(keys::log(0), keys::log(upto.index() + 1))],
            ..Default::default()
        };
        let store = self.store.clone();
        blocking(move || store.wal().raft_commit_durable(&w)).await
    }
}

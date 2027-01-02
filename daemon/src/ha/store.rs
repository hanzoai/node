// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! In-memory MVCC B-tree index backed by ZAPDB v3 (`zapdb/`).
//! Semantics match `pkg/drivers/quasar/store.go` with atomic LSM compaction.

use crate::ha::backend::{
    below, key_in_range, BackendError, BatchOp, Event, EventBatch, KeyValue,
};
use crate::ha::hardstate::{self, Fault, MAX_TERM};
use crate::ha::wal::ReplayStats;
use crate::ha::zap::{SnapshotData, SyncResp, WalRecord, MSG_COMPACT, MSG_LOG_ENTRY};
use crate::ha::zapdb_store::ZapdbWal;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock, Weak};
use tokio::sync::watch;

/// Minimum payload size (bytes) for offloading compacted floor values out of RAM
/// onto `zapdb.floor` (`HANZO_HA_FLOOR_OFFLOAD_MIN_BYTES`, 0 disables offloading).
const DEFAULT_FLOOR_OFFLOAD_MIN_BYTES: usize = 64;

fn floor_offload_min_bytes() -> usize {
    static CACHED: OnceLock<usize> = OnceLock::new();
    *CACHED.get_or_init(|| {
        std::env::var("HANZO_HA_FLOOR_OFFLOAD_MIN_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_FLOOR_OFFLOAD_MIN_BYTES)
    })
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub term: u64,
    pub revision: i64,
    pub key: String,
    pub value: Option<Vec<u8>>,
    /// True when this compacted floor entry's value payload lives durably in `zapdb.floor`
    /// rather than inline in `self.value`.
    pub value_on_disk: bool,
    pub create_revision: i64,
    pub version: i64,
    pub lease: i64,
    pub created: bool,
    pub deleted: bool,
    pub prev: Option<Weak<Entry>>,
}

impl Entry {
    pub fn resolve_value(&self, wal: &ZapdbWal) -> Option<Vec<u8>> {
        if self.value_on_disk {
            wal.read_floor_value(&self.key).ok().flatten()
        } else {
            self.value.clone()
        }
    }

    pub fn to_key_value_with(&self, wal: &ZapdbWal, keys_only: bool) -> KeyValue {
        KeyValue {
            key: self.key.clone(),
            value: if keys_only {
                Vec::new()
            } else {
                self.resolve_value(wal).unwrap_or_default()
            },
            create_revision: self.create_revision,
            mod_revision: self.revision,
            version: self.version,
            lease: self.lease,
        }
    }

    pub fn to_wal_record(&self) -> WalRecord {
        WalRecord {
            rec_type: MSG_LOG_ENTRY,
            term: self.term,
            revision: self.revision,
            create_revision: self.create_revision,
            version: self.version,
            lease: self.lease,
            created: self.created,
            deleted: self.deleted,
            key: self.key.clone(),
            value: self.value.clone(),
            compact_revision: 0,
        }
    }

    /// The record of a key's oldest kept version: nothing precedes it.
    fn to_floor_record(&self) -> WalRecord {
        WalRecord {
            created: !self.deleted,
            ..self.to_wal_record()
        }
    }

    pub fn to_wal_record_with(&self, wal: &ZapdbWal) -> WalRecord {
        WalRecord {
            rec_type: MSG_LOG_ENTRY,
            term: self.term,
            revision: self.revision,
            create_revision: self.create_revision,
            version: self.version,
            lease: self.lease,
            created: self.created,
            deleted: self.deleted,
            key: self.key.clone(),
            value: self.resolve_value(wal),
            compact_revision: 0,
        }
    }

    fn from_record(rec: &WalRecord, prev: Option<Weak<Entry>>) -> Arc<Self> {
        Self::from_record_offloaded(rec, prev, false)
    }

    fn into_record_offloaded(
        rec: WalRecord,
        prev: Option<Weak<Entry>>,
        value_on_disk: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            term: rec.term,
            revision: rec.revision,
            key: rec.key,
            value: if value_on_disk { None } else { rec.value },
            value_on_disk,
            create_revision: rec.create_revision,
            version: rec.version,
            lease: rec.lease,
            created: rec.created,
            deleted: rec.deleted,
            prev,
        })
    }

    fn from_record_offloaded(
        rec: &WalRecord,
        prev: Option<Weak<Entry>>,
        value_on_disk: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            term: rec.term,
            revision: rec.revision,
            key: rec.key.clone(),
            value: if value_on_disk { None } else { rec.value.clone() },
            value_on_disk,
            create_revision: rec.create_revision,
            version: rec.version,
            lease: rec.lease,
            created: rec.created,
            deleted: rec.deleted,
            prev,
        })
    }
}

/// The longest key the log database holds: its key length is a `u16`.
pub const MAX_KEY_LEN: usize = u16::MAX as usize;

/// A key the log database can hold as a floor entry: 1 to 65535 bytes.
pub(crate) fn key_fits(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_KEY_LEN
}

fn check_key(key: &str) -> Result<(), BackendError> {
    if key_fits(key) {
        return Ok(());
    }
    Err(BackendError::Unsupported(format!(
        "key of {} bytes is outside 1..={MAX_KEY_LEN}",
        key.len()
    )))
}

/// Every log entry in `records` carries a key the log database can hold.
/// Compaction marks carry no key.
pub(crate) fn records_fit(records: &[WalRecord]) -> bool {
    records
        .iter()
        .all(|r| r.rec_type != MSG_LOG_ENTRY || key_fits(&r.key))
}

/// Every entry a snapshot carries holds a key the log database can hold.
pub(crate) fn snapshot_fits(snap: &SnapshotData) -> bool {
    snap.floor_entries
        .iter()
        .chain(&snap.log_entries)
        .all(|r| key_fits(&r.key))
}

const SOUND: u8 = 0;
const FULL: u8 = 1;
const BROKEN: u8 = 2;

struct StoreInner {
    // Local only. A repaired fork may reuse an existing revision for a different key.
    generation: u64,
    log: Vec<Arc<Entry>>,
    keys: BTreeMap<String, Vec<Arc<Entry>>>,
    // The newest entries compaction dropped from `log`, for replication alone.
    // Reads never see them; a restart or an installed snapshot empties them.
    tail: VecDeque<Arc<WalRecord>>,
    tail_bytes: usize,
}

const TAIL_ENTRIES: usize = 8_192;
const TAIL_BYTES: usize = 16 << 20;

/// The most one message of a catch-up carries.
pub(super) const SYNC_PIECE: usize = 1 << 20;

fn record_bytes(rec: &WalRecord) -> usize {
    rec.key.len() + rec.value.as_ref().map_or(0, Vec::len)
}

/// Where a log ends: logs are ordered by the term of their last entry, then by
/// its revision. An empty log has no term.
pub(super) fn position(last_entry_term: u64, revision: i64) -> (u64, i64) {
    if revision <= 0 {
        (0, 0)
    } else {
        (last_entry_term, revision)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct LeaseCursor {
    pub(super) generation: u64,
    revision: i64,
}

pub struct MvccStore {
    commit_mu: Mutex<()>,
    inner: RwLock<StoreInner>,
    current_revision: AtomicI64,
    compact_revision: AtomicI64,
    /// See [`Self::serves_from`].
    serves_from: AtomicI64,
    term: AtomicU64,
    last_entry_term: AtomicU64,
    closed: AtomicBool,
    /// `SOUND`, `FULL` or `BROKEN`. A write the disk refused for want of room
    /// sets `FULL`, which `recover` clears once the log reopens with every
    /// acknowledged entry in it; any other refusal, and a panic under the
    /// commit lock, set `BROKEN`, which only a restart clears.
    fault: AtomicU8,
    /// The keys [`Self::children`] has looked at.
    #[cfg(test)]
    pub(crate) steps: AtomicU64,
    dir: PathBuf,
    wal: ZapdbWal,
    notify_tx: watch::Sender<i64>,
    pub replay_stats: ReplayStats,
}

/// Result of comparing incoming log entries against this store's retained log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogCheck {
    Ok,
    CompactedPast {
        compact_rev: i64,
    },
    Conflict {
        reason: &'static str,
        rev: i64,
        local_rev: i64,
        compact_rev: i64,
        log_len: usize,
        local_term: u64,
        peer_term: u64,
    },
}

impl MvccStore {
    pub fn open(dir: &Path, sync_writes: bool) -> io::Result<Arc<Self>> {
        let wal = ZapdbWal::open(dir, sync_writes)?;
        let (snap, replay_stats, offloaded) = wal.replay_index(floor_offload_min_bytes())?;
        // A key the log database cannot store would stop the member at the
        // next compaction, and every member holds the same log. It is refused
        // here, with the revision, so nothing is lost silently.
        if let Some(bad) = snap
            .floor_entries
            .iter()
            .chain(&snap.log_entries)
            .find(|r| !key_fits(&r.key))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "quasar store: the log holds a key the log database cannot store (revision {}, {} bytes, limit 1..={MAX_KEY_LEN}); it is not opened",
                    bad.revision,
                    bad.key.len()
                ),
            ));
        }
        let loaded = Loaded::from_owned(snap, Some(&offloaded));
        trim_allocator();
        let (notify_tx, _) = watch::channel(loaded.cur_rev);

        Ok(Arc::new(Self {
            commit_mu: Mutex::new(()),
            inner: RwLock::new(loaded.inner),
            current_revision: AtomicI64::new(loaded.cur_rev),
            compact_revision: AtomicI64::new(loaded.compact_rev),
            serves_from: AtomicI64::new(loaded.compact_rev),
            term: AtomicU64::new(loaded.term),
            last_entry_term: AtomicU64::new(loaded.last_entry_term),
            closed: AtomicBool::new(false),
            fault: AtomicU8::new(SOUND),
            #[cfg(test)]
            steps: AtomicU64::new(0),
            dir: dir.to_path_buf(),
            wal,
            notify_tx,
            replay_stats,
        }))
    }

    pub fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::SeqCst);
        let _guard = self.commit_lock()?;
        self.wal.close()
    }

    /// Offload synchronous `PersistMode::SyncAll` close onto Tokio's blocking pool
    /// so async runtime worker threads never stall on slow NVMe/SATA flushes.
    pub async fn close_async(self: &Arc<Self>) -> io::Result<()> {
        let store = Arc::clone(self);
        tokio::task::spawn_blocking(move || store.close())
            .await
            .map_err(io::Error::other)?
    }

    pub fn db_size(&self) -> i64 {
        self.wal.size()
    }

    /// True while a write to the log has failed and not been recovered. The
    /// log may then hold less than the store has acknowledged, so the member
    /// above it stops serving.
    pub fn failed(&self) -> bool {
        self.fault.load(Ordering::Acquire) != SOUND
    }

    pub(crate) fn fault(&self) -> Option<Fault> {
        match self.fault.load(Ordering::Acquire) {
            SOUND => None,
            FULL => Some(Fault::Full),
            _ => Some(Fault::Broken),
        }
    }

    pub(crate) fn log_failed(&self, e: &std::io::Error) {
        match hardstate::fault_of(e) {
            None => {}
            // A database that stopped itself does not say why. Met first, it is
            // a fault this store never saw the cause of, and a reopened log
            // that reads back whole proves nothing about writes the disk lost;
            // only after the store saw the disk run out of room is it that
            // again.
            Some(Fault::Full) if hardstate::db_stopped(e) => {
                if self.fault.load(Ordering::Acquire) != FULL {
                    self.broke();
                }
            }
            Some(Fault::Full) => {
                let _ =
                    self.fault
                        .compare_exchange(SOUND, FULL, Ordering::AcqRel, Ordering::Acquire);
            }
            Some(Fault::Broken) => self.fault.store(BROKEN, Ordering::Release),
        }
    }

    fn broke(&self) {
        self.fault.store(BROKEN, Ordering::Release);
    }

    /// The commit lock. A panic under it leaves the log in an unknown state:
    /// the store is marked broken and every later commit is refused.
    fn commit_lock(&self) -> Result<MutexGuard<'_, ()>, io::Error> {
        self.commit_mu.lock().map_err(|_| {
            self.broke();
            io::Error::other("quasar store: a commit panicked under the commit lock")
        })
    }

    /// Brings a store that stopped for want of room back without a restart.
    /// Succeeds only when a probe write fits, the log reopens, and the reopened
    /// log holds every entry this store has acknowledged. The in-memory index is
    /// rebuilt from the reopened log, so it is exactly what a restart would
    /// load. A store that is not out of room is left as it is.
    pub fn recover(&self) -> io::Result<()> {
        if self.fault() != Some(Fault::Full) {
            return Ok(());
        }
        hardstate::room(&self.dir)?;
        let _cguard = self.commit_lock()?;
        self.wal.reopen()?;
        let (snap, _, offloaded) = self.wal.replay_index(floor_offload_min_bytes())?;
        let loaded = Loaded::from_owned(snap, Some(&offloaded));
        let mut inner = self.inner.write().unwrap();
        let held_rev = self.current_revision.load(Ordering::Acquire);
        let held_term = self.last_entry_term.load(Ordering::Acquire);
        if loaded.cur_rev < held_rev
            || (loaded.cur_rev == held_rev && loaded.last_entry_term != held_term)
        {
            drop(inner);
            self.broke();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "quasar store: the reopened log lacks an acknowledged entry",
            ));
        }
        let generation = inner.generation.wrapping_add(1);
        *inner = loaded.inner;
        inner.generation = generation;
        self.set_term(loaded.term);
        self.compact_revision
            .store(loaded.compact_rev, Ordering::Release);
        self.serves_from
            .store(loaded.compact_rev, Ordering::Release);
        self.current_revision
            .store(loaded.cur_rev, Ordering::Release);
        self.last_entry_term
            .store(loaded.last_entry_term, Ordering::Release);
        let rev = loaded.cur_rev;
        self.fault.store(SOUND, Ordering::Release);
        drop(inner);
        drop(_cguard);
        let _ = self.notify_tx.send(rev);
        trim_allocator();
        Ok(())
    }

    pub fn current_revision(&self) -> i64 {
        self.current_revision.load(Ordering::Acquire)
    }

    pub fn compact_revision(&self) -> i64 {
        self.compact_revision.load(Ordering::Acquire)
    }

    /// The oldest revision [`Self::sync_payload`] holds an entry for. Takes no
    /// lock, so a heartbeat never waits for a compaction or an install.
    pub fn serves_from(&self) -> i64 {
        self.serves_from.load(Ordering::Acquire)
    }

    /// Moves each time the store's contents are replaced.
    pub(super) fn generation(&self) -> u64 {
        self.inner.read().unwrap().generation
    }

    /// The term of the entry at `revision`, or 0 when it is no longer held.
    pub(super) fn term_at(&self, revision: i64) -> u64 {
        let inner = self.inner.read().unwrap();
        if let Ok(i) = inner.log.binary_search_by_key(&revision, |e| e.revision) {
            return inner.log[i].term;
        }
        inner
            .tail
            .binary_search_by_key(&revision, |r| r.revision)
            .map_or(0, |i| inner.tail[i].term)
    }

    pub fn meta(&self) -> (u64, i64, u64, i64) {
        (
            self.term.load(Ordering::Acquire),
            self.current_revision.load(Ordering::Acquire),
            self.last_entry_term.load(Ordering::Acquire),
            self.compact_revision.load(Ordering::Acquire),
        )
    }

    /// Revision and entry term are published separately. Only an idle,
    /// healthy store can prove a durable tip without waiting on a write.
    pub(super) fn matches_durable_tip(&self, revision: i64, term: u64, compact: i64) -> bool {
        if self.current_revision() != revision {
            return false;
        }
        let Ok(_stable) = self.commit_mu.try_lock() else {
            return false;
        };
        let (local_term, rev, last, compacted) = self.meta();
        self.durable()
            && !self.failed()
            && !self.closed.load(Ordering::Acquire)
            && local_term == term
            && rev == revision
            && last == term
            && compacted >= compact
    }

    pub fn set_term(&self, new_term: u64) {
        let mut cur = self.term.load(Ordering::Relaxed);
        while new_term > cur {
            match self.term.compare_exchange_weak(
                cur,
                new_term,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn subscribe_rev(&self) -> watch::Receiver<i64> {
        self.notify_tx.subscribe()
    }

    /// Changes since the last applied revision, or just live leases when
    /// starting up or catching up across compaction. Never load value bytes.
    pub(super) fn lease_changes(
        &self,
        since: Option<LeaseCursor>,
    ) -> (LeaseCursor, bool, Vec<Arc<Entry>>) {
        let inner = self.inner.read().unwrap();
        let rev = self.current_revision.load(Ordering::Acquire);
        let cursor = LeaseCursor { generation: inner.generation, revision: rev };
        let floor = self.compact_revision.load(Ordering::Acquire);
        if let Some(idx) = since
            .filter(|c| c.generation == cursor.generation && c.revision <= rev)
            .and_then(|c| log_index_after(c.revision, floor).ok())
        {
            if let Some(delta) = inner.log.get(idx..) {
                return (cursor, false, delta.to_vec());
            }
        }
        let live = inner.keys.values()
            .filter_map(|hist| hist.last())
            .filter(|e| !e.deleted && e.lease > 0)
            .cloned()
            .collect();
        (cursor, true, live)
    }

    // ── Write Preparation (caller holds cluster write_mu) ────────────────────

    pub fn prepare_create(
        &self,
        term: u64,
        key: &str,
        value: Vec<u8>,
        lease: i64,
    ) -> Result<(WalRecord, i64, u64), (i64, BackendError)> {
        let inner = self.inner.read().unwrap();
        let cur_rev = self.current_revision.load(Ordering::Acquire);
        let prev_term = self.last_entry_term.load(Ordering::Acquire);
        check_key(key).map_err(|e| (cur_rev, e))?;
        if let Some(latest) = latest_in(&inner, key) {
            if !latest.deleted {
                return Err((cur_rev, BackendError::KeyExists));
            }
        }
        let next_rev = cur_rev + 1;
        let rec = WalRecord {
            rec_type: MSG_LOG_ENTRY,
            term,
            revision: next_rev,
            create_revision: next_rev,
            version: 1,
            lease,
            created: true,
            deleted: false,
            key: key.to_string(),
            value: Some(value),
            compact_revision: 0,
        };
        Ok((rec, cur_rev, prev_term))
    }

    pub fn prepare_update(
        &self,
        term: u64,
        key: &str,
        value: Vec<u8>,
        revision: i64,
        lease: i64,
    ) -> (Option<WalRecord>, i64, u64, Option<KeyValue>, bool) {
        let inner = self.inner.read().unwrap();
        let cur_rev = self.current_revision.load(Ordering::Acquire);
        let prev_term = self.last_entry_term.load(Ordering::Acquire);
        let Some(latest) = latest_in(&inner, key) else {
            return (None, cur_rev, prev_term, None, false);
        };
        if latest.deleted {
            return (None, cur_rev, prev_term, None, false);
        }
        if latest.revision != revision {
            return (
                None,
                cur_rev,
                prev_term,
                Some(latest.to_key_value_with(&self.wal, false)),
                false,
            );
        }
        let next_rev = cur_rev + 1;
        let rec = WalRecord {
            rec_type: MSG_LOG_ENTRY,
            term,
            revision: next_rev,
            create_revision: latest.create_revision,
            version: latest.version + 1,
            lease,
            created: false,
            deleted: false,
            key: key.to_string(),
            value: Some(value.clone()),
            compact_revision: 0,
        };
        let new_kv = KeyValue {
            key: rec.key.clone(),
            value,
            create_revision: rec.create_revision,
            mod_revision: rec.revision,
            version: rec.version,
            lease: rec.lease,
        };
        (Some(rec), cur_rev, prev_term, Some(new_kv), true)
    }

    pub fn prepare_delete(
        &self,
        term: u64,
        key: &str,
        revision: i64,
    ) -> (Option<WalRecord>, i64, u64, Option<KeyValue>, bool) {
        let inner = self.inner.read().unwrap();
        let cur_rev = self.current_revision.load(Ordering::Acquire);
        let prev_term = self.last_entry_term.load(Ordering::Acquire);
        let Some(latest) = latest_in(&inner, key) else {
            return (None, cur_rev, prev_term, None, false);
        };
        if latest.deleted {
            return (None, cur_rev, prev_term, None, false);
        }
        if revision != 0 && latest.revision != revision {
            return (
                None,
                cur_rev,
                prev_term,
                Some(latest.to_key_value_with(&self.wal, false)),
                false,
            );
        }
        let next_rev = cur_rev + 1;
        let rec = WalRecord {
            rec_type: MSG_LOG_ENTRY,
            term,
            revision: next_rev,
            create_revision: latest.create_revision,
            version: latest.version,
            lease: latest.lease,
            created: false,
            deleted: true,
            key: key.to_string(),
            value: None,
            compact_revision: 0,
        };
        (
            Some(rec),
            cur_rev,
            prev_term,
            Some(latest.to_key_value_with(&self.wal, false)),
            true,
        )
    }

    /// Prepares many independent writes as one batch. Each write sees the
    /// effect of the ones before it, and fails or succeeds on its own: a
    /// rejected write consumes no revision and does not abort the batch. The
    /// caller holds the cluster write lock and replicates all returned records
    /// together, so the whole batch pays for one quorum round and one fsync per
    /// member. Returns (records, revision before the batch, term of the last
    /// entry before it, one result per op in order).
    pub fn prepare_group(
        &self,
        term: u64,
        ops: &[GroupOp],
    ) -> (Vec<WalRecord>, i64, u64, Vec<GroupResult>) {
        #[derive(Clone)]
        struct Cur {
            revision: i64,
            create_revision: i64,
            version: i64,
            lease: i64,
            deleted: bool,
            value: Option<Vec<u8>>,
        }
        fn kv(key: &str, c: &Cur) -> KeyValue {
            KeyValue {
                key: key.to_string(),
                value: c.value.clone().unwrap_or_default(),
                create_revision: c.create_revision,
                mod_revision: c.revision,
                version: c.version,
                lease: c.lease,
            }
        }
        let inner = self.inner.read().unwrap();
        let start_rev = self.current_revision.load(Ordering::Acquire);
        let prev_term = self.last_entry_term.load(Ordering::Acquire);
        let mut rev = start_rev;
        let mut seen: BTreeMap<String, Option<Cur>> = BTreeMap::new();
        let mut records = Vec::with_capacity(ops.len());
        let mut results = Vec::with_capacity(ops.len());
        let current = |seen: &mut BTreeMap<String, Option<Cur>>, key: &str| -> Option<Cur> {
            seen.entry(key.to_string())
                .or_insert_with(|| {
                    latest_in(&inner, key).map(|e| Cur {
                        revision: e.revision,
                        create_revision: e.create_revision,
                        version: e.version,
                        lease: e.lease,
                        deleted: e.deleted,
                        value: e.resolve_value(&self.wal),
                    })
                })
                .clone()
        };
        for op in ops {
            match op {
                GroupOp::Create { key, value, lease } => {
                    if let Err(e) = check_key(key) {
                        results.push(Err(e));
                        continue;
                    }
                    if current(&mut seen, key).is_some_and(|c| !c.deleted) {
                        results.push(Err(BackendError::KeyExists));
                        continue;
                    }
                    rev += 1;
                    records.push(WalRecord {
                        rec_type: MSG_LOG_ENTRY,
                        term,
                        revision: rev,
                        create_revision: rev,
                        version: 1,
                        lease: *lease,
                        created: true,
                        deleted: false,
                        key: key.clone(),
                        value: Some(value.clone()),
                        compact_revision: 0,
                    });
                    seen.insert(
                        key.clone(),
                        Some(Cur {
                            revision: rev,
                            create_revision: rev,
                            version: 1,
                            lease: *lease,
                            deleted: false,
                            value: Some(value.clone()),
                        }),
                    );
                    results.push(Ok(GroupOut::Created(rev)));
                }
                GroupOp::Update { key, value, revision, lease } => {
                    let Some(c) = current(&mut seen, key).filter(|c| !c.deleted) else {
                        results.push(Ok(GroupOut::Changed(rev, None, false)));
                        continue;
                    };
                    if c.revision != *revision {
                        results.push(Ok(GroupOut::Changed(rev, Some(kv(key, &c)), false)));
                        continue;
                    }
                    rev += 1;
                    let next = Cur {
                        revision: rev,
                        create_revision: c.create_revision,
                        version: c.version + 1,
                        lease: *lease,
                        deleted: false,
                        value: Some(value.clone()),
                    };
                    records.push(WalRecord {
                        rec_type: MSG_LOG_ENTRY,
                        term,
                        revision: rev,
                        create_revision: next.create_revision,
                        version: next.version,
                        lease: *lease,
                        created: false,
                        deleted: false,
                        key: key.clone(),
                        value: Some(value.clone()),
                        compact_revision: 0,
                    });
                    results.push(Ok(GroupOut::Changed(rev, Some(kv(key, &next)), true)));
                    seen.insert(key.clone(), Some(next));
                }
                // A queued expiry can outlive a snapshot installed during
                // writer catch-up. Check its origin under the same read lock
                // as the revision comparison before preparing any deletion.
                GroupOp::Expire { generation, .. } if *generation != inner.generation => {
                    results.push(Ok(GroupOut::Changed(rev, None, false)));
                }
                GroupOp::Delete { key, revision } | GroupOp::Expire { key, revision, .. } => {
                    let Some(c) = current(&mut seen, key).filter(|c| !c.deleted) else {
                        results.push(Ok(GroupOut::Changed(rev, None, false)));
                        continue;
                    };
                    if *revision != 0 && c.revision != *revision {
                        results.push(Ok(GroupOut::Changed(rev, Some(kv(key, &c)), false)));
                        continue;
                    }
                    rev += 1;
                    records.push(WalRecord {
                        rec_type: MSG_LOG_ENTRY,
                        term,
                        revision: rev,
                        create_revision: c.create_revision,
                        version: c.version,
                        lease: c.lease,
                        created: false,
                        deleted: true,
                        key: key.clone(),
                        value: None,
                        compact_revision: 0,
                    });
                    results.push(Ok(GroupOut::Changed(rev, Some(kv(key, &c)), true)));
                    seen.insert(
                        key.clone(),
                        Some(Cur { revision: rev, deleted: true, value: None, ..c }),
                    );
                }
            }
        }
        (records, start_rev, prev_term, results)
    }

    pub fn prepare_compact(
        &self,
        term: u64,
        target_rev: i64,
    ) -> Result<(WalRecord, i64, u64), BackendError> {
        let _inner = self.inner.read().unwrap();
        let cur_rev = self.current_revision.load(Ordering::Acquire);
        let prev_term = self.last_entry_term.load(Ordering::Acquire);
        let compact_rev = self.compact_revision.load(Ordering::Acquire);
        if target_rev > cur_rev {
            return Err(BackendError::FutureRev);
        }
        if target_rev <= compact_rev {
            return Err(BackendError::Compacted { compact_rev });
        }
        let rec = WalRecord {
            rec_type: MSG_COMPACT,
            term,
            revision: cur_rev,
            compact_revision: target_rev,
            ..Default::default()
        };
        Ok((rec, cur_rev, prev_term))
    }

    /// Atomically prepares an ordered multi-op batch against an isolated overlay.
    /// Returns `(records, prev_rev, prev_term, succeeded)`. If any precondition fails
    /// (`KeyExists`, version/revision mismatch, missing key on delete), `succeeded` is
    /// `false` and `records` is empty (no partial mutation).
    pub fn prepare_batch(
        &self,
        term: u64,
        ops: &[BatchOp],
    ) -> Result<(Vec<WalRecord>, i64, u64, bool), BackendError> {
        let inner = self.inner.read().unwrap();
        let start_rev = self.current_revision.load(Ordering::Acquire);
        let prev_term = self.last_entry_term.load(Ordering::Acquire);
        let mut next_rev = start_rev;

        // Track live state per touched key within the batch so later ops see earlier ones.
        #[derive(Clone)]
        struct Overlay {
            revision: i64,
            create_revision: i64,
            version: i64,
            deleted: bool,
        }
        let mut overlay: BTreeMap<String, Option<Overlay>> = BTreeMap::new();
        let resolve = |overlay: &mut BTreeMap<String, Option<Overlay>>,
                       key: &str|
         -> Option<Overlay> {
            if let Some(cached) = overlay.get(key) {
                return cached.clone();
            }
            let val = latest_in(&inner, key).map(|e| Overlay {
                revision: e.revision,
                create_revision: e.create_revision,
                version: e.version,
                deleted: e.deleted,
            });
            overlay.insert(key.to_string(), val.clone());
            val
        };

        let mut records = Vec::with_capacity(ops.len());
        for op in ops {
            match op {
                BatchOp::CheckRev { key, expected_rev } => {
                    let cur = resolve(&mut overlay, key);
                    let live_rev = cur.filter(|o| !o.deleted).map_or(0, |o| o.revision);
                    if live_rev != *expected_rev {
                        return Ok((Vec::new(), start_rev, prev_term, false));
                    }
                }
                BatchOp::Create { key, value, lease } => {
                    check_key(key)?;
                    let cur = resolve(&mut overlay, key);
                    if cur.as_ref().is_some_and(|o| !o.deleted) {
                        return Err(BackendError::KeyExists);
                    }
                    next_rev += 1;
                    let rec = WalRecord {
                        rec_type: MSG_LOG_ENTRY,
                        term,
                        revision: next_rev,
                        create_revision: next_rev,
                        version: 1,
                        lease: *lease,
                        created: true,
                        deleted: false,
                        key: key.clone(),
                        value: Some(value.clone()),
                        compact_revision: 0,
                    };
                    overlay.insert(
                        key.clone(),
                        Some(Overlay {
                            revision: next_rev,
                            create_revision: next_rev,
                            version: 1,
                            deleted: false,
                        }),
                    );
                    records.push(rec);
                }
                BatchOp::PutOrUpdate {
                    key,
                    value,
                    expected_rev,
                    lease,
                } => {
                    check_key(key)?;
                    let cur = resolve(&mut overlay, key);
                    match (expected_rev, cur) {
                        (Some(exp), Some(o)) if !o.deleted => {
                            if o.revision != *exp {
                                return Ok((Vec::new(), start_rev, prev_term, false));
                            }
                            next_rev += 1;
                            let rec = WalRecord {
                                rec_type: MSG_LOG_ENTRY,
                                term,
                                revision: next_rev,
                                create_revision: o.create_revision,
                                version: o.version + 1,
                                lease: *lease,
                                created: false,
                                deleted: false,
                                key: key.clone(),
                                value: Some(value.clone()),
                                compact_revision: 0,
                            };
                            overlay.insert(
                                key.clone(),
                                Some(Overlay {
                                    revision: next_rev,
                                    create_revision: o.create_revision,
                                    version: o.version + 1,
                                    deleted: false,
                                }),
                            );
                            records.push(rec);
                        }
                        (Some(exp), _) if *exp != 0 => {
                            return Ok((Vec::new(), start_rev, prev_term, false));
                        }
                        (None, Some(o)) if !o.deleted => {
                            next_rev += 1;
                            let rec = WalRecord {
                                rec_type: MSG_LOG_ENTRY,
                                term,
                                revision: next_rev,
                                create_revision: o.create_revision,
                                version: o.version + 1,
                                lease: *lease,
                                created: false,
                                deleted: false,
                                key: key.clone(),
                                value: Some(value.clone()),
                                compact_revision: 0,
                            };
                            overlay.insert(
                                key.clone(),
                                Some(Overlay {
                                    revision: next_rev,
                                    create_revision: o.create_revision,
                                    version: o.version + 1,
                                    deleted: false,
                                }),
                            );
                            records.push(rec);
                        }
                        _ => {
                            next_rev += 1;
                            let rec = WalRecord {
                                rec_type: MSG_LOG_ENTRY,
                                term,
                                revision: next_rev,
                                create_revision: next_rev,
                                version: 1,
                                lease: *lease,
                                created: true,
                                deleted: false,
                                key: key.clone(),
                                value: Some(value.clone()),
                                compact_revision: 0,
                            };
                            overlay.insert(
                                key.clone(),
                                Some(Overlay {
                                    revision: next_rev,
                                    create_revision: next_rev,
                                    version: 1,
                                    deleted: false,
                                }),
                            );
                            records.push(rec);
                        }
                    }
                }
                BatchOp::Delete { key, expected_rev } => {
                    let cur = resolve(&mut overlay, key);
                    let Some(o) = cur.filter(|o| !o.deleted) else {
                        return Ok((Vec::new(), start_rev, prev_term, false));
                    };
                    if let Some(exp) = expected_rev {
                        if *exp != 0 && o.revision != *exp {
                            return Ok((Vec::new(), start_rev, prev_term, false));
                        }
                    }
                    next_rev += 1;
                    let rec = WalRecord {
                        rec_type: MSG_LOG_ENTRY,
                        term,
                        revision: next_rev,
                        create_revision: o.create_revision,
                        version: o.version,
                        lease: 0,
                        created: false,
                        deleted: true,
                        key: key.clone(),
                        value: None,
                        compact_revision: 0,
                    };
                    overlay.insert(
                        key.clone(),
                        Some(Overlay {
                            revision: next_rev,
                            create_revision: o.create_revision,
                            version: o.version,
                            deleted: true,
                        }),
                    );
                    records.push(rec);
                }
            }
        }
        Ok((records, start_rev, prev_term, true))
    }

    // ── Durable Commit & Snapshot Install ────────────────────────────────────

    /// Lets a write through to the log, under the commit lock: a write that
    /// waited there while another failed is refused as well. Only `recover`
    /// brings back a store that ran out of room, and only its owner calls it.
    fn admit(&self) -> Result<(), BackendError> {
        match self.fault() {
            None => Ok(()),
            Some(Fault::Full) => Err(BackendError::Internal(
                "quasar store: out of room; refused until the member has recovered".into(),
            )),
            Some(Fault::Broken) => Err(BackendError::Internal(
                "quasar store: the log failed; restart the member".into(),
            )),
        }
    }

    pub fn commit_records(self: &Arc<Self>, records: &[WalRecord]) -> Result<(), BackendError> {
        if records.is_empty() {
            return Ok(());
        }
        if let Some(rec) = records.iter().find(|r| r.term > MAX_TERM) {
            return Err(BackendError::Internal(format!(
                "quasar store: record term {} is past the ceiling",
                rec.term
            )));
        }
        if !records_fit(records) {
            return Err(BackendError::Unsupported(format!(
                "a key outside 1..={MAX_KEY_LEN} bytes"
            )));
        }
        let _cguard = self
            .commit_lock()
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        self.admit()?;
        // An entry already held is passed over below, which is right only for the same entry. The
        // caller compared them before this lock, and a log that came back from a full disk can
        // hold one more: the write the disk refused. Passing over a different entry would confirm
        // one that is not here.
        if let LogCheck::Conflict { reason, rev, .. } = self.check_log(records) {
            return Err(BackendError::Internal(format!(
                "quasar store: revision {rev} holds another entry ({reason})"
            )));
        }
        let mut expected_rev = self.current_revision.load(Ordering::Acquire);
        let mut compact_rev = self.compact_revision.load(Ordering::Acquire);
        let mut max_term = self.term.load(Ordering::Acquire);
        let mut next_last_term = self.last_entry_term.load(Ordering::Acquire);
        let mut max_compact_target = 0i64;
        let mut log_to_apply: Vec<&WalRecord> = Vec::with_capacity(records.len());

        for rec in records {
            if rec.term > max_term {
                max_term = rec.term;
            }
            match rec.rec_type {
                MSG_LOG_ENTRY => {
                    if rec.revision <= expected_rev {
                        continue;
                    }
                    if rec.revision != expected_rev + 1 {
                        return Err(BackendError::Internal(format!(
                            "quasar store: non-contiguous revision {} (expected {})",
                            rec.revision,
                            expected_rev + 1
                        )));
                    }
                    expected_rev = rec.revision;
                    next_last_term = rec.term;
                    log_to_apply.push(rec);
                }
                MSG_COMPACT => {
                    if rec.compact_revision <= compact_rev || rec.compact_revision > expected_rev {
                        continue;
                    }
                    compact_rev = rec.compact_revision;
                    max_compact_target = rec.compact_revision;
                }
                _ => {}
            }
        }

        if log_to_apply.is_empty() && max_compact_target == 0 {
            return Ok(());
        }

        // A write the disk refused may still be in the log: a reopened log can
        // read back an entry whose sync failed. The caller is told the outcome
        // is unknown, never that nothing happened.
        if !log_to_apply.is_empty() {
            self.wal
                .append_records(&log_to_apply, max_term, expected_rev, next_last_term)
                .map_err(|e| {
                    self.log_failed(&e);
                    BackendError::OutcomeUnknown(format!("quasar zapdb append: {e}"))
                })?;
        }

        let applied_entry = !log_to_apply.is_empty();
        let mut final_rev = self.current_revision.load(Ordering::Acquire);
        let mut compact_plan: Option<(i64, Vec<WalRecord>, Vec<String>)> = None;
        {
            let mut inner = self.inner.write().unwrap();
            let mut cur_rev = final_rev;
            let mut last_term = self.last_entry_term.load(Ordering::Acquire);
            let mut crev = self.compact_revision.load(Ordering::Acquire);
            self.set_term(max_term);
            for rec in &log_to_apply {
                apply_entry_into(&mut inner, &mut cur_rev, &mut last_term, rec);
            }
            if max_compact_target > crev && max_compact_target <= cur_rev {
                let (promoted_floor, removed_floor_keys) =
                    apply_compact_into(&mut inner, &mut crev, max_compact_target);
                compact_plan = Some((crev, promoted_floor, removed_floor_keys));
            }
            self.current_revision.store(cur_rev, Ordering::Release);
            self.last_entry_term.store(last_term, Ordering::Release);
            self.compact_revision.store(crev, Ordering::Release);
            let oldest = inner.tail.front().map_or(crev, |r| r.revision);
            self.serves_from.store(oldest, Ordering::Release);
            final_rev = cur_rev;
        }

        if let Some((crev, promoted_floor, removed_floor_keys)) = compact_plan {
            self.wal
                .compact_prune(crev, &promoted_floor, &removed_floor_keys)
                .map_err(|e| {
                    self.log_failed(&e);
                    BackendError::OutcomeUnknown(format!("quasar zapdb compact_prune: {e}"))
                })?;
            let min_bytes = floor_offload_min_bytes();
            if min_bytes > 0 && !promoted_floor.is_empty() {
                let mut inner = self.inner.write().unwrap();
                for rec in &promoted_floor {
                    if rec.deleted
                        || !rec
                            .value
                            .as_ref()
                            .is_some_and(|v| v.len() >= min_bytes)
                    {
                        continue;
                    }
                    if let Some(hist) = inner.keys.get_mut(&rec.key) {
                        // Only replace hist[0] when it has no successor pointing a Weak<Entry> at it.
                        if hist.len() == 1
                            && hist[0].revision == rec.revision
                            && !hist[0].value_on_disk
                        {
                            let mut off = (*hist[0]).clone();
                            off.value = None;
                            off.value_on_disk = true;
                            hist[0] = Arc::new(off);
                        }
                    }
                }
            }
            trim_allocator();
        }
        drop(_cguard);

        if applied_entry {
            let _ = self.notify_tx.send(final_rev);
        }
        Ok(())
    }

    /// Offload synchronous `zapdb_store` commit/compaction disk I/O onto
    /// Tokio's blocking thread pool so `hanzo-ha-rt` workers never stall on disk.
    pub async fn commit_records_async(
        self: &Arc<Self>,
        records: Vec<WalRecord>,
    ) -> Result<(), BackendError> {
        if records.is_empty() {
            return Ok(());
        }
        let store = Arc::clone(self);
        tokio::task::spawn_blocking(move || store.commit_records(&records))
            .await
            .map_err(|e| {
                self.broke();
                BackendError::Internal(format!("quasar commit join: {e}"))
            })?
    }

    /// Replaces the whole store with `snap`. A snapshot whose log ends before
    /// this store's (see [`position`]) is refused and leaves the store as it was
    /// (`Ok(false)`). One from a later term may end at a lower revision: it cuts
    /// back entries no majority took, which only the caller can know. The check runs under
    /// the commit lock, so a commit that lands first is never overwritten.
    pub fn install_snapshot(&self, snap: &SnapshotData) -> Result<bool, BackendError> {
        if snap.term > MAX_TERM
            || snap.last_entry_term > MAX_TERM
            || snap
                .floor_entries
                .iter()
                .chain(&snap.log_entries)
                .any(|r| r.term > MAX_TERM)
        {
            return Err(BackendError::Internal(
                "quasar store: snapshot term is past the ceiling".into(),
            ));
        }
        if !snapshot_fits(snap) {
            return Err(BackendError::Unsupported(format!(
                "a snapshot key outside 1..={MAX_KEY_LEN} bytes"
            )));
        }
        let _cguard = self
            .commit_lock()
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        self.admit()?;
        let held = position(
            self.last_entry_term.load(Ordering::Acquire),
            self.current_revision.load(Ordering::Acquire),
        );
        if position(snap.last_entry_term, snap.current_revision) < held {
            return Ok(false);
        }
        self.wal.install_snapshot(snap).map_err(|e| {
            self.log_failed(&e);
            BackendError::Internal(format!("quasar zapdb install_snapshot: {e}"))
        })?;

        let cur_rev = {
            let mut inner = self.inner.write().unwrap();
            let mut term = self.term.load(Ordering::Acquire);
            let mut crev = 0i64;
            let mut rev = 0i64;
            let mut last_term = 0u64;
            load_snapshot_into(&mut inner, &mut term, &mut crev, &mut rev, &mut last_term, snap, None, floor_offload_min_bytes());
            inner.generation = inner.generation.wrapping_add(1);
            self.set_term(term);
            self.compact_revision.store(crev, Ordering::Release);
            self.serves_from.store(crev, Ordering::Release);
            self.current_revision.store(rev, Ordering::Release);
            self.last_entry_term.store(last_term, Ordering::Release);
            rev
        };
        drop(_cguard);
        let _ = self.notify_tx.send(cur_rev);
        Ok(true)
    }

    /// Offload synchronous `zapdb_store` snapshot installation (`SyncAll`) onto
    /// Tokio's blocking thread pool.
    pub async fn install_snapshot_async(
        self: &Arc<Self>,
        snap: SnapshotData,
    ) -> Result<bool, BackendError> {
        let store = Arc::clone(self);
        tokio::task::spawn_blocking(move || store.install_snapshot(&snap))
            .await
            .map_err(|e| {
                self.broke();
                BackendError::Internal(format!("quasar install_snapshot join: {e}"))
            })?
    }

    /// True when every committed write is fsynced before it is acknowledged.
    pub fn durable(&self) -> bool {
        self.wal.sync_writes()
    }

    fn collect_snapshot_arcs(&self, inner: &StoreInner) -> (u64, i64, i64, u64, Vec<Arc<Entry>>, Vec<Arc<Entry>>) {
        let term = self.term.load(Ordering::Acquire);
        let compact_rev = self.compact_revision.load(Ordering::Acquire);
        let cur_rev = self.current_revision.load(Ordering::Acquire);
        let last_entry_term = self.last_entry_term.load(Ordering::Acquire);
        let log_start_rev = if compact_rev == 0 { 1 } else { compact_rev };
        let mut floor_arcs = Vec::new();
        if compact_rev > 0 {
            for hist in inner.keys.values() {
                for e in hist {
                    if e.revision < log_start_rev {
                        if !e.deleted {
                            floor_arcs.push(Arc::clone(e));
                        }
                    } else {
                        break;
                    }
                }
            }
        }
        let log_arcs: Vec<Arc<Entry>> = inner.log.iter().map(Arc::clone).collect();
        (term, compact_rev, cur_rev, last_entry_term, floor_arcs, log_arcs)
    }

    fn hydrate_snapshot(
        &self,
        term: u64,
        compact_rev: i64,
        cur_rev: i64,
        last_entry_term: u64,
        floor_arcs: Vec<Arc<Entry>>,
        log_arcs: Vec<Arc<Entry>>,
    ) -> SnapshotData {
        let any_offloaded = floor_arcs.iter().any(|e| e.value_on_disk)
            || log_arcs.iter().any(|e| e.value_on_disk);
        let floor_vals = if any_offloaded {
            self.wal.read_all_floor_values().unwrap_or_default()
        } else {
            std::collections::HashMap::new()
        };
        let to_rec = |e: &Arc<Entry>| {
            if e.value_on_disk {
                let value = floor_vals
                    .get(&e.key)
                    .cloned()
                    .unwrap_or_else(|| e.resolve_value(&self.wal));
                WalRecord {
                    rec_type: MSG_LOG_ENTRY,
                    term: e.term,
                    revision: e.revision,
                    create_revision: e.create_revision,
                    version: e.version,
                    lease: e.lease,
                    created: e.created,
                    deleted: e.deleted,
                    key: e.key.clone(),
                    value,
                    compact_revision: 0,
                }
            } else {
                e.to_wal_record()
            }
        };
        let floor_entries = floor_arcs
            .iter()
            .map(|e| WalRecord {
                created: !e.deleted,
                ..to_rec(e)
            })
            .collect();
        let log_entries = log_arcs.iter().map(to_rec).collect();
        SnapshotData {
            term,
            compact_revision: compact_rev,
            current_revision: cur_rev,
            last_entry_term,
            floor_entries,
            log_entries,
        }
    }

    /// Compare incoming log entries against this store's retained log.
    /// Entries past `compact_revision` cannot be compared and yield
    /// `LogCheck::CompactedPast` unless another entry actually forks.
    pub fn check_log(&self, records: &[WalRecord]) -> LogCheck {
        let inner = self.inner.read().unwrap();
        let cur_rev = self.current_revision.load(Ordering::Acquire);
        let compact_rev = self.compact_revision.load(Ordering::Acquire);
        let log_len = inner.log.len();
        let mut compacted_past = None;
        for rec in records {
            if rec.rec_type != MSG_LOG_ENTRY || rec.revision > cur_rev {
                continue;
            }
            if rec.revision <= 0 {
                return LogCheck::Conflict {
                    reason: "invalid_rev",
                    rev: rec.revision,
                    local_rev: cur_rev,
                    compact_rev,
                    log_len,
                    local_term: 0,
                    peer_term: rec.term,
                };
            }
            let idx = match log_index_after(rec.revision - 1, compact_rev) {
                Ok(i) => i,
                Err(_) if compact_rev > 0 && rec.revision < compact_rev => {
                    compacted_past = Some(compact_rev);
                    continue;
                }
                Err(_) => {
                    return LogCheck::Conflict {
                        reason: "invalid_rev",
                        rev: rec.revision,
                        local_rev: cur_rev,
                        compact_rev,
                        log_len,
                        local_term: 0,
                        peer_term: rec.term,
                    };
                }
            };
            let Some(held) = inner.log.get(idx) else {
                return LogCheck::Conflict {
                    reason: "missing_slot",
                    rev: rec.revision,
                    local_rev: cur_rev,
                    compact_rev,
                    log_len,
                    local_term: 0,
                    peer_term: rec.term,
                };
            };
            let held = held.to_wal_record_with(&self.wal);
            let reason = if held.revision != rec.revision {
                Some("revision_mismatch")
            } else if held.term != rec.term {
                Some("term_mismatch")
            } else if held.key != rec.key {
                Some("key_mismatch")
            } else if held.value != rec.value {
                Some("value_mismatch")
            } else if held.deleted != rec.deleted {
                Some("deleted_mismatch")
            } else {
                None
            };
            if let Some(reason) = reason {
                return LogCheck::Conflict {
                    reason,
                    rev: rec.revision,
                    local_rev: cur_rev,
                    compact_rev,
                    log_len,
                    local_term: held.term,
                    peer_term: rec.term,
                };
            }
        }
        match compacted_past {
            Some(compact_rev) => LogCheck::CompactedPast { compact_rev },
            None => LogCheck::Ok,
        }
    }

    /// True when an incoming log entry names a revision this store already
    /// holds but differs from the entry held there (term, key, value or
    /// deletion). A writer whose log forked from the committed one must not be
    /// acknowledged: an acknowledgement would count its entry toward a quorum
    /// although this replica kept the other. An entry that is already
    /// compacted cannot be compared and is treated as conflicting.
    pub fn conflicts_with_log(&self, records: &[WalRecord]) -> bool {
        self.check_log(records) != LogCheck::Ok
    }

    pub fn sync_payload(&self, from_rev: i64, force_snapshot: bool) -> SyncResp {
        enum Plan {
            Empty { term: u64, compact_rev: i64, cur_rev: i64 },
            Entries {
                term: u64,
                compact_rev: i64,
                cur_rev: i64,
                dropped: Vec<Arc<WalRecord>>,
                arcs: Vec<Arc<Entry>>,
            },
            Snapshot {
                term: u64,
                compact_rev: i64,
                cur_rev: i64,
                last_entry_term: u64,
                floor_arcs: Vec<Arc<Entry>>,
                log_arcs: Vec<Arc<Entry>>,
            },
        }

        let plan = {
            let inner = self.inner.read().unwrap();
            let cur_rev = self.current_revision.load(Ordering::Acquire);
            let compact_rev = self.compact_revision.load(Ordering::Acquire);
            let term = self.term.load(Ordering::Acquire);

            // Below the compaction point the tail supplies what the log
            // dropped; a member with no entry at all takes the snapshot.
            let reaches = from_rev >= compact_rev
                || from_rev > 0
                    && inner
                        .tail
                        .front()
                        .is_some_and(|r| r.revision <= from_rev + 1);

            if force_snapshot || !reaches {
                let (sterm, scompact, scur, slast, floor_arcs, log_arcs) =
                    self.collect_snapshot_arcs(&inner);
                Plan::Snapshot {
                    term: sterm,
                    compact_rev: scompact,
                    cur_rev: scur,
                    last_entry_term: slast,
                    floor_arcs,
                    log_arcs,
                }
            } else if from_rev >= cur_rev {
                Plan::Empty { term, compact_rev, cur_rev }
            } else {
                match log_index_after(from_rev.max(compact_rev - 1), compact_rev) {
                    Ok(start_idx) if start_idx <= inner.log.len() => {
                        // One piece, and never less than two entries: the
                        // first repeats the asker's last.
                        let (mut count, mut bytes) = (0usize, 0usize);
                        let mut fits = |size: usize| {
                            let fits = count < 2 || bytes + size <= SYNC_PIECE;
                            if fits {
                                count += 1;
                                bytes += size;
                            }
                            fits
                        };
                        let skip = inner.tail.partition_point(|r| r.revision <= from_rev);
                        let dropped: Vec<_> = inner
                            .tail
                            .range(skip..)
                            .take_while(|r| fits(record_bytes(r)))
                            .cloned()
                            .collect();
                        let arcs = if dropped.len() < inner.tail.len() - skip {
                            Vec::new()
                        } else {
                            inner.log[start_idx..]
                                .iter()
                                .take_while(|e| {
                                    fits(e.key.len() + e.value.as_ref().map_or(0, |v| v.len()))
                                })
                                .map(Arc::clone)
                                .collect()
                        };
                        Plan::Entries {
                            term,
                            compact_rev,
                            cur_rev,
                            dropped,
                            arcs,
                        }
                    }
                    _ => {
                        let (sterm, scompact, scur, slast, floor_arcs, log_arcs) =
                            self.collect_snapshot_arcs(&inner);
                        Plan::Snapshot {
                            term: sterm,
                            compact_rev: scompact,
                            cur_rev: scur,
                            last_entry_term: slast,
                            floor_arcs,
                            log_arcs,
                        }
                    }
                }
            }
        };

        // Release store.inner RwLock BEFORE hydrating offloaded floor values from zapdb
        // or cloning entry payloads so live writes/reads never stall behind snapshot I/O.
        match plan {
            Plan::Empty { term, compact_rev, cur_rev } => SyncResp {
                term,
                compact_revision: compact_rev,
                current_revision: cur_rev,
                is_snapshot: false,
                snapshot: None,
                entries: Vec::new(),
            },
            Plan::Entries {
                term,
                compact_rev,
                cur_rev,
                dropped,
                arcs,
            } => SyncResp {
                term,
                compact_revision: compact_rev,
                current_revision: cur_rev,
                is_snapshot: false,
                snapshot: None,
                entries: dropped
                    .iter()
                    .map(|r| (**r).clone())
                    .chain(arcs.iter().map(|e| e.to_wal_record_with(&self.wal)))
                    .collect(),
            },
            Plan::Snapshot {
                term,
                compact_rev,
                cur_rev,
                last_entry_term,
                floor_arcs,
                log_arcs,
            } => SyncResp {
                term,
                compact_revision: compact_rev,
                current_revision: cur_rev,
                is_snapshot: true,
                snapshot: Some(self.hydrate_snapshot(
                    term,
                    compact_rev,
                    cur_rev,
                    last_entry_term,
                    floor_arcs,
                    log_arcs,
                )),
                entries: Vec::new(),
            },
        }
    }

    // ── MVCC Reads ───────────────────────────────────────────────────────────

    /// Non-blocking in-memory read path for async callers (`QuasarBackend::get`).
    /// Returns `Some(Ok(kv))` immediately when no disk floor read is needed
    /// (`!entry.value_on_disk || keys_only`), avoiding `spawn_blocking` thread-pool
    /// hops and `String` key copies on the hot path; returns `Some(Err(entry))`
    /// only when disk hydration via [`Self::hydrate_entry`] is required.
    pub fn get_in_memory(
        &self,
        key: &str,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Option<Result<KeyValue, Arc<Entry>>>), BackendError> {
        let inner = self.inner.read().unwrap();
        let rev = self.current_revision.load(Ordering::Acquire);
        let compact_rev = self.compact_revision.load(Ordering::Acquire);
        if revision > 0 {
            if revision > rev {
                return Err(BackendError::FutureRev);
            }
            if revision < compact_rev {
                return Err(BackendError::Compacted { compact_rev });
            }
        }
        let Some(entry) = (if revision > 0 {
            at_revision_in(&inner, key, revision)
        } else {
            latest_in(&inner, key)
        })
        .filter(|e| !e.deleted) else {
            return Ok((rev, None));
        };
        if keys_only || !entry.value_on_disk {
            let kv = KeyValue {
                key: entry.key.clone(),
                value: if keys_only {
                    Vec::new()
                } else {
                    entry.value.clone().unwrap_or_default()
                },
                create_revision: entry.create_revision,
                mod_revision: entry.revision,
                version: entry.version,
                lease: entry.lease,
            };
            Ok((rev, Some(Ok(kv))))
        } else {
            Ok((rev, Some(Err(Arc::clone(entry)))))
        }
    }

    /// Hydrates a single offloaded floor entry from disk (intended for `spawn_blocking`).
    pub fn hydrate_entry(&self, entry: &Entry) -> KeyValue {
        entry.to_key_value_with(&self.wal, false)
    }

    pub fn get(
        &self,
        key: &str,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Option<KeyValue>), BackendError> {
        match self.get_in_memory(key, revision, keys_only)? {
            (rev, None) => Ok((rev, None)),
            (rev, Some(Ok(kv))) => Ok((rev, Some(kv))),
            (rev, Some(Err(entry))) => Ok((rev, Some(self.hydrate_entry(&entry)))),
        }
    }

    // Count and list must see the same revision and tombstones. Keep the
    // visitor cheap under the read lock and hydrate values only after release.
    fn scan_visible(
        &self,
        key: &str,
        end: &str,
        limit: i64,
        revision: i64,
        mut visit: impl FnMut(&Arc<Entry>),
    ) -> Result<(i64, i64), BackendError> {
        use std::ops::Bound;
        let inner = self.inner.read().unwrap();
        let rev = self.current_revision.load(Ordering::Acquire);
        let compact_rev = self.compact_revision.load(Ordering::Acquire);
        if revision > 0 {
            if revision > rev {
                return Err(BackendError::FutureRev);
            }
            if revision < compact_rev {
                return Err(BackendError::Compacted { compact_rev });
            }
        }

        // Exact single-key match when `key` is non-empty and `end` is empty.
        if !key.is_empty() && end.is_empty() {
            if let Some(hist) = inner.keys.get(key) {
                let e = if revision > 0 {
                    at_revision_hist(hist, revision)
                } else {
                    hist.last()
                };
                if let Some(e) = e {
                    if !e.deleted {
                        visit(e);
                        return Ok((rev, 1));
                    }
                }
            }
            return Ok((rev, 0));
        }

        // Empty range when `[key, end)` is inverted.
        if !key.is_empty() && !end.is_empty() && key >= end {
            return Ok((rev, 0));
        }

        let bounds: (Bound<&str>, Bound<&str>) = if key.is_empty() {
            (Bound::Unbounded, Bound::Unbounded)
        } else {
            (Bound::Included(key), Bound::Excluded(end))
        };

        let mut count = 0;
        for (k, hist) in inner.keys.range::<str, _>(bounds) {
            if k.is_empty() {
                continue;
            }
            let e = if revision > 0 {
                at_revision_hist(hist, revision)
            } else {
                hist.last()
            };
            if let Some(e) = e {
                if !e.deleted {
                    visit(e);
                    count += 1;
                    if limit > 0 && count >= limit {
                        break;
                    }
                }
            }
        }
        Ok((rev, count))
    }

    /// Hydrates a list of matched entries that contains at least one disk-offloaded floor value.
    pub fn hydrate_list(&self, entries: &[Arc<Entry>]) -> Vec<KeyValue> {
        let mut wanted: HashSet<&str> = HashSet::new();
        let mut first: Option<&str> = None;
        let mut last: Option<&str> = None;
        for e in entries {
            if e.value_on_disk {
                let k = e.key.as_str();
                if first.is_none() {
                    first = Some(k);
                }
                last = Some(k);
                wanted.insert(k);
            }
        }
        let mut floor_vals = if wanted.len() >= 4 {
            match (first, last) {
                (Some(s), Some(e)) => self.wal.read_floor_subset(s, e, &wanted).unwrap_or_default(),
                _ => std::collections::HashMap::new(),
            }
        } else {
            std::collections::HashMap::new()
        };

        let mut kvs = Vec::with_capacity(entries.len());
        for e in entries {
            if e.value_on_disk {
                let value = floor_vals
                    .remove(e.key.as_str())
                    .flatten()
                    .unwrap_or_else(|| e.resolve_value(&self.wal).unwrap_or_default());
                kvs.push(KeyValue {
                    key: e.key.clone(),
                    value,
                    create_revision: e.create_revision,
                    mod_revision: e.revision,
                    version: e.version,
                    lease: e.lease,
                });
            } else {
                kvs.push(KeyValue {
                    key: e.key.clone(),
                    value: e.value.clone().unwrap_or_default(),
                    create_revision: e.create_revision,
                    mod_revision: e.revision,
                    version: e.version,
                    lease: e.lease,
                });
            }
        }
        kvs
    }

    /// Non-blocking in-memory list path for async callers (`QuasarBackend::list`).
    /// Returns `Ok(kvs)` directly when `keys_only` or no matched entry is offloaded
    /// to disk; returns `Err(entries)` only when disk floor hydration is needed.
    pub fn list_in_memory(
        &self,
        key: &str,
        end: &str,
        limit: i64,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Result<Vec<KeyValue>, Vec<Arc<Entry>>>), BackendError> {
        let cap = if limit > 0 {
            (limit as usize).min(4096)
        } else {
            16
        };
        let mut entries = Vec::with_capacity(cap);
        let mut any_on_disk = false;
        let (rev, _) = self.scan_visible(key, end, limit, revision, |e| {
            if !keys_only && e.value_on_disk {
                any_on_disk = true;
            }
            entries.push(Arc::clone(e));
        })?;

        if keys_only || !any_on_disk {
            let mut kvs = Vec::with_capacity(entries.len());
            for e in &entries {
                kvs.push(KeyValue {
                    key: e.key.clone(),
                    value: if keys_only {
                        Vec::new()
                    } else {
                        e.value.clone().unwrap_or_default()
                    },
                    create_revision: e.create_revision,
                    mod_revision: e.revision,
                    version: e.version,
                    lease: e.lease,
                });
            }
            return Ok((rev, Ok(kvs)));
        }
        Ok((rev, Err(entries)))
    }

    pub fn list(
        &self,
        key: &str,
        end: &str,
        limit: i64,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Vec<KeyValue>), BackendError> {
        match self.list_in_memory(key, end, limit, revision, keys_only)? {
            (rev, Ok(kvs)) => Ok((rev, kvs)),
            (rev, Err(entries)) => Ok((rev, self.hydrate_list(&entries))),
        }
    }

    /// The keys one level below `prefix`, which ends in '/'. The first key found further down
    /// names the child it belongs to, and the walk goes on after all that is below that child:
    /// the cost is that of the children, however much each of them holds.
    pub fn children(
        &self,
        prefix: &str,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Vec<KeyValue>), BackendError> {
        let mut found = Vec::new();
        let inner = self.inner.read().unwrap();
        let rev = self.current_revision.load(Ordering::Acquire);
        let compact_rev = self.compact_revision.load(Ordering::Acquire);
        if revision > 0 {
            if revision > rev {
                return Err(BackendError::FutureRev);
            }
            if revision < compact_rev {
                return Err(BackendError::Compacted { compact_rev });
            }
        }
        let mut range = inner.keys.range::<str, _>((Bound::Excluded(prefix), Bound::Unbounded));
        while let Some((k, hist)) = range.next() {
            #[cfg(test)]
            self.steps.fetch_add(1, Ordering::Relaxed);
            let Some(rest) = k.strip_prefix(prefix) else {
                break;
            };
            match rest.find('/') {
                None => found.extend(live_at(hist, revision)),
                Some(i) => {
                    let next = below(&k[..prefix.len() + i + 1]);
                    range = inner
                        .keys
                        .range::<str, _>((Bound::Included(next.as_str()), Bound::Unbounded));
                }
            }
        }
        drop(inner);
        let kvs = found
            .iter()
            .map(|e| e.to_key_value_with(&self.wal, keys_only))
            .collect();
        Ok((rev, kvs))
    }

    pub fn count(&self, key: &str, end: &str, revision: i64) -> Result<(i64, i64), BackendError> {
        self.scan_visible(key, end, 0, revision, |_| {})
    }

    pub fn after(&self, revision: i64) -> Result<(EventBatch, i64), (EventBatch, i64, BackendError)> {
        self.after_range(revision, "", "")
    }

    pub fn after_range(
        &self,
        revision: i64,
        key: &str,
        end: &str,
    ) -> Result<(EventBatch, i64), (EventBatch, i64, BackendError)> {
        let (cur_rev, compact_rev, pairs) = {
            let inner = self.inner.read().unwrap();
            let cur_rev = self.current_revision.load(Ordering::Acquire);
            let compact_rev = self.compact_revision.load(Ordering::Acquire);
            if revision > cur_rev {
                return Ok((
                    EventBatch {
                        events: Vec::new(),
                        current_rev: cur_rev,
                    },
                    compact_rev,
                ));
            }
            if revision < compact_rev - 1 {
                return Err((
                    EventBatch {
                        events: Vec::new(),
                        current_rev: cur_rev,
                    },
                    compact_rev,
                    BackendError::Compacted { compact_rev },
                ));
            }
            let idx = match log_index_after(revision, compact_rev) {
                Ok(i) => i,
                Err(e) => {
                    return Err((
                        EventBatch {
                            events: Vec::new(),
                            current_rev: cur_rev,
                        },
                        compact_rev,
                        e,
                    ));
                }
            };
            let pairs: Vec<(Arc<Entry>, Option<Arc<Entry>>)> = inner
                .log
                .iter()
                .skip(idx)
                .filter(|e| key_in_range(&e.key, key, end))
                .map(|e| (Arc::clone(e), e.prev.as_ref().and_then(|w| w.upgrade())))
                .collect();
            if pairs.iter().any(|(e, prev)| !e.created && prev.is_none()) {
                return Err((
                    EventBatch {
                        events: Vec::new(),
                        current_rev: cur_rev,
                    },
                    compact_rev,
                    BackendError::Compacted { compact_rev },
                ));
            }
            // Advance through all scanned revisions, even for an empty match.
            let through = inner.log.get(idx..).and_then(|log| log.last());
            (through.map_or(cur_rev, |e| e.revision), compact_rev, pairs)
        };
        let mut batch = EventBatch {
            events: Vec::with_capacity(pairs.len()),
            current_rev: cur_rev,
        };
        for (e, prev) in pairs {
            batch.events.push(Event {
                create: e.created,
                delete: e.deleted,
                kv: e.to_key_value_with(&self.wal, false),
                prev_kv: prev.map(|p| p.to_key_value_with(&self.wal, false)),
            });
        }
        Ok((batch, compact_rev))
    }
}

/// What a key holds at `revision`, or now for 0 and below, unless it is deleted there.
fn live_at(hist: &[Arc<Entry>], revision: i64) -> Option<Arc<Entry>> {
    let e = if revision > 0 {
        at_revision_hist(hist, revision)
    } else {
        hist.last()
    };
    e.filter(|e| !e.deleted).cloned()
}

fn latest_in<'a>(inner: &'a StoreInner, key: &str) -> Option<&'a Arc<Entry>> {
    inner.keys.get(key).and_then(|h| h.last())
}

fn at_revision_in<'a>(inner: &'a StoreInner, key: &str, revision: i64) -> Option<&'a Arc<Entry>> {
    inner
        .keys
        .get(key)
        .and_then(|h| at_revision_hist(h, revision))
}

fn at_revision_hist(hist: &[Arc<Entry>], revision: i64) -> Option<&Arc<Entry>> {
    let idx = hist.partition_point(|e| e.revision <= revision);
    if idx == 0 {
        None
    } else {
        Some(&hist[idx - 1])
    }
}

fn log_index_after(mut rev: i64, compact_rev: i64) -> Result<usize, BackendError> {
    if compact_rev != 0 {
        rev -= compact_rev - 1;
    }
    if rev < 0 {
        return Err(BackendError::Compacted { compact_rev });
    }
    Ok(rev as usize)
}

/// The in-memory index and counters a log's contents load into.
struct Loaded {
    inner: StoreInner,
    term: u64,
    compact_rev: i64,
    cur_rev: i64,
    last_entry_term: u64,
}

#[inline]
fn trim_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        let _ = libc::malloc_trim(0);
    }
}

impl Loaded {
    fn from_owned(snap: SnapshotData, pre_offloaded: Option<&HashSet<String>>) -> Self {
        let mut inner = StoreInner {
            generation: 0,
            log: Vec::new(),
            keys: BTreeMap::new(),
            tail: VecDeque::new(),
            tail_bytes: 0,
        };
        let mut term: u64 = 0;
        let mut compact_rev: i64 = 0;
        let mut cur_rev: i64 = 0;
        let mut last_entry_term: u64 = 0;
        if snap.current_revision > 0
            || !snap.floor_entries.is_empty()
            || !snap.log_entries.is_empty()
            || snap.term > 0
        {
            load_snapshot_owned_into(
                &mut inner,
                &mut term,
                &mut compact_rev,
                &mut cur_rev,
                &mut last_entry_term,
                snap,
                pre_offloaded,
                floor_offload_min_bytes(),
            );
        }
        if term > MAX_TERM {
            term = inner
                .keys
                .values()
                .flatten()
                .map(|e| e.term)
                .filter(|t| *t <= MAX_TERM)
                .max()
                .unwrap_or(0);
        }
        Self {
            inner,
            term,
            compact_rev,
            cur_rev,
            last_entry_term,
        }
    }

    #[cfg(test)]
    fn from(snap: &SnapshotData, pre_offloaded: Option<&HashSet<String>>) -> Self {
        let mut inner = StoreInner {
            generation: 0,
            log: Vec::new(),
            keys: BTreeMap::new(),
            tail: VecDeque::new(),
            tail_bytes: 0,
        };
        let mut term: u64 = 0;
        let mut compact_rev: i64 = 0;
        let mut cur_rev: i64 = 0;
        let mut last_entry_term: u64 = 0;
        if snap.current_revision > 0
            || !snap.floor_entries.is_empty()
            || !snap.log_entries.is_empty()
            || snap.term > 0
        {
            load_snapshot_into(
                &mut inner,
                &mut term,
                &mut compact_rev,
                &mut cur_rev,
                &mut last_entry_term,
                snap,
                pre_offloaded,
                floor_offload_min_bytes(),
            );
        }
        // A term above the ceiling is not one any member held: it is not carried
        // into the store's own term.
        if term > MAX_TERM {
            term = inner
                .keys
                .values()
                .flatten()
                .map(|e| e.term)
                .filter(|t| *t <= MAX_TERM)
                .max()
                .unwrap_or(0);
        }
        Self {
            inner,
            term,
            compact_rev,
            cur_rev,
            last_entry_term,
        }
    }
}

fn load_snapshot_owned_into(
    inner: &mut StoreInner,
    term: &mut u64,
    compact_rev: &mut i64,
    cur_rev: &mut i64,
    last_entry_term: &mut u64,
    snap: SnapshotData,
    pre_offloaded: Option<&HashSet<String>>,
    offload_min_bytes: usize,
) {
    inner.keys.clear();
    inner.log.clear();
    inner.tail.clear();
    inner.tail_bytes = 0;
    if snap.term > *term {
        *term = snap.term;
    }
    *compact_rev = snap.compact_revision;
    *cur_rev = snap.current_revision;
    *last_entry_term = snap.last_entry_term;

    for rec in snap.floor_entries {
        let on_disk = match pre_offloaded {
            Some(set) => set.contains(&rec.key),
            None => {
                offload_min_bytes > 0
                    && !rec.deleted
                    && rec
                        .value
                        .as_ref()
                        .is_some_and(|v| v.len() >= offload_min_bytes)
            }
        };
        let hist = inner.keys.entry(rec.key.clone()).or_default();
        let prev = hist.last().map(Arc::downgrade);
        let e = Entry::into_record_offloaded(rec, prev, on_disk);
        hist.push(e);
    }

    inner.log.reserve(snap.log_entries.len());
    let snap_cur_rev = snap.current_revision;
    for rec in snap.log_entries {
        let hist = inner.keys.entry(rec.key.clone()).or_default();
        let prev = hist.last().map(Arc::downgrade);
        let e = Entry::into_record_offloaded(rec, prev, false);
        if e.revision == snap_cur_rev {
            *last_entry_term = e.term;
        }
        hist.push(Arc::clone(&e));
        inner.log.push(e);
    }
}

fn load_snapshot_into(
    inner: &mut StoreInner,
    term: &mut u64,
    compact_rev: &mut i64,
    cur_rev: &mut i64,
    last_entry_term: &mut u64,
    snap: &SnapshotData,
    pre_offloaded: Option<&HashSet<String>>,
    offload_min_bytes: usize,
) {
    inner.keys.clear();
    inner.log.clear();
    inner.tail.clear();
    inner.tail_bytes = 0;
    if snap.term > *term {
        *term = snap.term;
    }
    *compact_rev = snap.compact_revision;
    *cur_rev = snap.current_revision;
    *last_entry_term = snap.last_entry_term;

    for rec in &snap.floor_entries {
        let hist = inner.keys.entry(rec.key.clone()).or_default();
        let prev = hist.last().map(Arc::downgrade);
        let on_disk = match pre_offloaded {
            Some(set) => set.contains(&rec.key),
            None => {
                offload_min_bytes > 0
                    && !rec.deleted
                    && rec
                        .value
                        .as_ref()
                        .is_some_and(|v| v.len() >= offload_min_bytes)
            }
        };
        let e = Entry::from_record_offloaded(rec, prev, on_disk);
        hist.push(e);
    }

    inner.log.reserve(snap.log_entries.len());
    for rec in &snap.log_entries {
        let hist = inner.keys.entry(rec.key.clone()).or_default();
        let prev = hist.last().map(Arc::downgrade);
        let e = Entry::from_record(rec, prev);
        if e.revision == snap.current_revision {
            *last_entry_term = e.term;
        }
        hist.push(Arc::clone(&e));
        inner.log.push(e);
    }
}

fn apply_entry_into(
    inner: &mut StoreInner,
    cur_rev: &mut i64,
    last_entry_term: &mut u64,
    rec: &WalRecord,
) {
    let hist = match inner.keys.get_mut(&rec.key) {
        Some(h) => h,
        None => inner.keys.entry(rec.key.clone()).or_default(),
    };
    let prev = hist.last().map(Arc::downgrade);
    let e = Entry::from_record(rec, prev);
    *cur_rev = e.revision;
    *last_entry_term = e.term;
    hist.push(Arc::clone(&e));
    inner.log.push(e);
}

use crate::ha::state_ledger::{LEDGER_BLOCKS_PREFIX, LEDGER_PREFIX as LEDGER_IMMUTABLE_PREFIX};

fn apply_compact_into(
    inner: &mut StoreInner,
    compact_rev: &mut i64,
    revision: i64,
) -> (Vec<WalRecord>, Vec<String>) {
    let old_compact_rev = *compact_rev;
    let mut to_remove = Vec::new();
    let mut promoted_floor = Vec::new();
    let mut removed_floor_keys = Vec::new();

    for (k, hist) in inner.keys.iter_mut() {
        // Immutable Quasar HA ledger block keys (`/hanzo/ha/ledger/blocks/...`) are
        // never compacted away or deleted: preserve their full history in memory and
        // promote live blocks to the durable floor before log entries `< revision`
        // are pruned on disk.
        if k.starts_with(LEDGER_BLOCKS_PREFIX) {
            if let Some(latest_live) = hist.iter().rev().find(|e| !e.deleted) {
                if !latest_live.value_on_disk
                    && latest_live.revision < revision
                    && latest_live.revision >= old_compact_rev
                {
                    promoted_floor.push(latest_live.to_wal_record());
                }
            }
            continue;
        }
        let pp = hist.partition_point(|e| e.revision <= revision);
        let start = pp.saturating_sub(1);
        if start > 0 {
            hist.drain(0..start);
            if hist.capacity() > hist.len().max(4) * 2 {
                hist.shrink_to_fit();
            }
        }
        if !k.starts_with(LEDGER_IMMUTABLE_PREFIX)
            && (hist.is_empty()
                || (hist.len() == 1 && hist[0].deleted && hist[0].revision < revision))
        {
            to_remove.push(k.clone());
        } else if !hist.is_empty() {
            // The entry after the floor points at the floor: replacing the floor
            // would take the previous value from that entry's watchers.
            if start > 0 && hist.len() == 1 && hist[0].prev.is_some() {
                let mut first = (*hist[0]).clone();
                first.prev = None;
                first.created = !first.deleted;
                hist[0] = Arc::new(first);
            }
            let first = &hist[0];
            if first.revision < revision {
                if !first.deleted {
                    if !first.value_on_disk && (start > 0 || first.revision >= old_compact_rev) {
                        promoted_floor.push(first.to_floor_record());
                    }
                } else if !k.starts_with(LEDGER_IMMUTABLE_PREFIX) {
                    removed_floor_keys.push(k.clone());
                }
            } else if start > 0 && !k.starts_with(LEDGER_IMMUTABLE_PREFIX) {
                // Earliest surviving entry is now in `log` (>= revision); remove superseded floor entry.
                removed_floor_keys.push(k.clone());
            }
        }
    }
    for k in to_remove {
        inner.keys.remove(&k);
        removed_floor_keys.push(k);
    }

    if let Ok(idx) = log_index_after(revision, *compact_rev) {
        if idx > 1 {
            let cut = (idx - 1).min(inner.log.len());
            // Only what is kept is copied: readers wait for this lock.
            let (mut skip, mut bytes) = (cut, 0);
            for e in inner.log[..cut].iter().rev().take(TAIL_ENTRIES) {
                bytes += e.key.len() + e.value.as_ref().map_or(0, |v| v.len());
                if bytes > TAIL_BYTES {
                    break;
                }
                skip -= 1;
            }
            if skip > 0 {
                inner.tail.clear();
                inner.tail_bytes = 0;
            }
            for e in inner.log.drain(0..cut).skip(skip) {
                let rec = e.to_wal_record();
                inner.tail_bytes += record_bytes(&rec);
                inner.tail.push_back(Arc::new(rec));
                while inner.tail.len() > TAIL_ENTRIES || inner.tail_bytes > TAIL_BYTES {
                    let Some(old) = inner.tail.pop_front() else {
                        break;
                    };
                    inner.tail_bytes -= record_bytes(&old);
                }
            }
            if inner.log.capacity() > inner.log.len().max(1024) * 2 {
                inner.log.shrink_to_fit();
            }
        }
    }
    *compact_rev = revision;
    (promoted_floor, removed_floor_keys)
}

/// One client write, as the writer groups them.
#[derive(Debug, Clone)]
pub enum GroupOp {
    Create { key: String, value: Vec<u8>, lease: i64 },
    Update { key: String, value: Vec<u8>, revision: i64, lease: i64 },
    Delete { key: String, revision: i64 },
    Expire { key: String, revision: i64, generation: u64 },
}

#[derive(Debug, Clone)]
pub enum GroupOut {
    Created(i64),
    /// (revision, key as the write left it or found it, applied)
    Changed(i64, Option<KeyValue>, bool),
}

pub type GroupResult = Result<GroupOut, BackendError>;

#[cfg(test)]
mod children_tests;

#[cfg(test)]
impl MvccStore {
    /// Whatever needs the commit lock waits until the guard is dropped.
    pub(crate) fn hold_commits(&self) -> std::sync::MutexGuard<'_, ()> {
        self.commit_mu.lock().unwrap()
    }
}

#[cfg(test)]
mod group_tests {
    use super::*;

    fn rev_of(r: &GroupResult) -> i64 {
        match r {
            Ok(GroupOut::Created(r)) | Ok(GroupOut::Changed(r, _, _)) => *r,
            Err(e) => panic!("unexpected {e:?}"),
        }
    }

    /// Writes in one group see each other, and a rejected write neither
    /// consumes a revision nor takes the rest of the group down with it.
    #[test]
    fn writes_in_a_group_are_independent_and_ordered() {
        let dir = tempfile::tempdir().unwrap();
        let store = MvccStore::open(dir.path(), false).unwrap();
        let k = |s: &str| s.to_string();
        let ops = vec![
            GroupOp::Create { key: k("/a"), value: b"1".to_vec(), lease: 0 },
            GroupOp::Create { key: k("/a"), value: b"dup".to_vec(), lease: 0 },
            GroupOp::Update { key: k("/a"), value: b"2".to_vec(), revision: 1, lease: 0 },
            GroupOp::Update { key: k("/a"), value: b"stale".to_vec(), revision: 1, lease: 0 },
            GroupOp::Delete { key: k("/a"), revision: 2 },
            GroupOp::Delete { key: k("/a"), revision: 0 },
            GroupOp::Create { key: k("/a"), value: b"again".to_vec(), lease: 0 },
        ];
        let (records, prev_rev, _, results) = store.prepare_group(1, &ops);
        assert_eq!(prev_rev, 0);
        assert_eq!(results.len(), ops.len());
        assert_eq!(rev_of(&results[0]), 1);
        assert!(matches!(results[1], Err(BackendError::KeyExists)));
        assert_eq!(rev_of(&results[2]), 2);
        assert!(matches!(&results[3], Ok(GroupOut::Changed(2, Some(kv), false)) if kv.mod_revision == 2));
        assert!(matches!(&results[4], Ok(GroupOut::Changed(3, Some(_), true))));
        assert!(matches!(&results[5], Ok(GroupOut::Changed(3, None, false))));
        assert_eq!(rev_of(&results[6]), 4);
        let revs: Vec<i64> = records.iter().map(|r| r.revision).collect();
        assert_eq!(revs, vec![1, 2, 3, 4], "contiguous, no gap for rejected writes");
        assert!(records[2].deleted);
        assert_eq!(records[3].create_revision, 4, "recreated key starts a new generation");
    }
}

#[cfg(test)]
mod fault_tests {
    use super::*;
    use crate::ha::zap::MSG_LOG_ENTRY;

    fn entry(term: u64, revision: i64, key: &str, value: &str) -> WalRecord {
        WalRecord {
            rec_type: MSG_LOG_ENTRY,
            term,
            revision,
            create_revision: revision,
            version: 1,
            created: true,
            key: key.into(),
            value: Some(value.as_bytes().to_vec()),
            ..Default::default()
        }
    }

    fn open_with(n: i64) -> (tempfile::TempDir, Arc<MvccStore>) {
        let dir = tempfile::tempdir().unwrap();
        let store = MvccStore::open(dir.path(), true).unwrap();
        for i in 1..=n {
            store
                .commit_records(&[entry(1, i, &format!("/k{i}"), &format!("v{i}"))])
                .unwrap();
        }
        (dir, store)
    }

    #[test]
    fn snapshot_reusing_revisions_rebuilds_leases_and_rejects_queued_expiry() {
        let (_dir, store) = open_with(0);
        let mut old = entry(1, 1, "/same", "old");
        old.lease = 1;
        store.commit_records(&[old, entry(1, 2, "/other", "x")]).unwrap();
        let (before, _, live) = store.lease_changes(None);
        assert_eq!(live.len(), 1);
        let stale = GroupOp::Expire {
            key: "/same".into(),
            revision: 1,
            generation: before.generation,
        };
        let mut replacement = entry(2, 1, "/same", "new");
        replacement.lease = 300;
        let mut added = entry(2, 2, "/added", "new");
        added.lease = 5;
        let snapshot = SnapshotData {
            term: 2,
            compact_revision: 0,
            current_revision: 2,
            last_entry_term: 2,
            floor_entries: Vec::new(),
            log_entries: vec![replacement, added],
        };
        assert!(store.install_snapshot(&snapshot).unwrap());
        // Another commit may coalesce the replacement notification.
        store.commit_records(&[entry(2, 3, "/ordinary", "x")]).unwrap();
        let (after, reset, live) = store.lease_changes(Some(before));
        assert!(reset);
        assert_ne!(before.generation, after.generation);
        assert_eq!(live.len(), 2);
        assert!(live.iter().any(|e| e.key == "/same" && e.lease == 300));
        assert!(live.iter().any(|e| e.key == "/added" && e.lease == 5));
        let (_, reset, delta) = store.lease_changes(Some(after));
        assert!(!reset && delta.is_empty());
        let valid = GroupOp::Expire {
            key: "/added".into(),
            revision: 2,
            generation: after.generation,
        };
        let (records, _, _, results) = store.prepare_group(2, &[stale, valid]);
        assert!(matches!(results[0], Ok(GroupOut::Changed(_, _, false))));
        assert_eq!(records.len(), 1);
        assert!(records[0].deleted && records[0].key == "/added");
        store.close().unwrap();
    }

    #[test]
    fn range_watch_matches_late_filter_and_advances_over_unrelated_events() {
        let (_dir, store) = open_with(5);
        let (record, ..) = store.prepare_update(1, "/k2", b"updated".to_vec(), 2, 0);
        store.commit_records(&[record.unwrap()]).unwrap();
        let (record, ..) = store.prepare_delete(1, "/k3", 3);
        store.commit_records(&[record.unwrap()]).unwrap();
        let (all, compact) = store.after(0).unwrap();
        assert_eq!(all.current_rev, 7);
        for (key, end) in [("", ""), ("/k2", ""), ("/k1", "/k4"), ("/none", "")] {
            let (filtered, floor) = store.after_range(0, key, end).unwrap();
            let expected: Vec<_> = all.events.iter().filter(|e| e.in_range(key, end)).cloned().collect();
            assert_eq!(filtered.events, expected);
            assert_eq!(filtered.current_rev, all.current_rev);
            assert_eq!(floor, compact);
        }
        let (later, _) = store.after_range(6, "/k2", "").unwrap();
        assert!(later.events.is_empty());
        assert_eq!(later.current_rev, 7);
        store.close().unwrap();
    }

    /// "/k2" is written at 2, 6, 7 and 9, "/k3" at 8.
    fn open_with_updates() -> (tempfile::TempDir, Arc<MvccStore>) {
        let (dir, store) = open_with(5);
        let mut last = std::collections::HashMap::from([("/k2", 2), ("/k3", 3)]);
        for (key, value) in [("/k2", b"b"), ("/k2", b"c"), ("/k3", b"x"), ("/k2", b"d")] {
            let (record, ..) = store.prepare_update(1, key, value.to_vec(), last[key], 0);
            let record = record.unwrap();
            last.insert(key, record.revision);
            store.commit_records(&[record]).unwrap();
        }
        (dir, store)
    }

    #[test]
    fn an_update_keeps_its_previous_value_when_that_becomes_the_floor() {
        let (_dir, store) = open_with_updates();
        let (rec, _, _) = store.prepare_compact(1, 8).unwrap();
        store.commit_records(&[rec]).unwrap();

        let (batch, _) = store.after_range(8, "/k2", "").unwrap();
        assert_eq!(batch.events.len(), 1);
        assert_eq!(batch.events[0].kv.value, b"d");
        assert_eq!(batch.events[0].prev_kv.as_ref().expect("previous value").value, b"c");

        // The floor goes to disk and to peers as a created entry.
        let snap = store.sync_payload(0, true).snapshot.unwrap();
        assert!(snap.floor_entries.iter().all(|r| r.created));
        store.close().unwrap();
    }

    #[test]
    fn an_update_that_lost_its_previous_value_is_answered_as_compacted() {
        let (_dir, store) = open_with_updates();
        let (rec, _, _) = store.prepare_compact(1, 7).unwrap();
        store.commit_records(&[rec]).unwrap();

        // The entry at 7 is the floor: a watcher that asks for it must list again.
        assert!(matches!(
            store.after_range(6, "/k2", ""),
            Err((_, 7, BackendError::Compacted { compact_rev: 7 }))
        ));
        // Later entries, and other keys, are served.
        assert_eq!(store.after_range(7, "/k2", "").unwrap().0.events.len(), 1);
        assert_eq!(store.after_range(6, "/k3", "").unwrap().0.events.len(), 1);
        store.close().unwrap();
    }

    #[test]
    fn count_visible_keys_across_revisions_and_compaction() {
        let (_dir, store) = open_with(5);
        let (record, ..) = store.prepare_delete(1, "/k2", 2);
        store.commit_records(&[record.unwrap()]).unwrap();
        assert_eq!(store.count("", "", 0).unwrap(), (6, 4));
        assert_eq!(store.count("/k2", "", 0).unwrap(), (6, 0));
        assert_eq!(store.count("/k2", "", 2).unwrap(), (6, 1));
        assert_eq!(store.count("/k1", "/k4", 0).unwrap(), (6, 2));
        assert_eq!(store.count("/k1", "/k4", 3).unwrap(), (6, 3));
        assert!(matches!(store.count("", "", 7), Err(BackendError::FutureRev)));
        let (rec, _, _) = store.prepare_compact(1, 5).unwrap();
        store.commit_records(&[rec]).unwrap();
        assert!(matches!(
            store.count("", "", 4),
            Err(BackendError::Compacted { .. })
        ));
        assert_eq!(store.count("", "", 5).unwrap().1, 5);
        assert_eq!(store.count("", "", 0).unwrap().1, 4);
        store.close().unwrap();
    }

    fn keys(store: &MvccStore) -> Vec<(String, i64, Vec<u8>)> {
        store
            .list("", "", 0, 0, false)
            .unwrap()
            .1
            .into_iter()
            .map(|kv| (kv.key, kv.mod_revision, kv.value))
            .collect()
    }

    fn compact_at(store: &Arc<MvccStore>, revision: i64) {
        let (compaction, ..) = store.prepare_compact(1, revision).unwrap();
        store.commit_records(&[compaction]).unwrap();
    }

    #[test]
    fn entries_compaction_dropped_still_reach_a_member_until_a_restart() {
        let (dir, store) = open_with(6);
        compact_at(&store, 5);
        assert_eq!((store.serves_from(), store.compact_revision()), (1, 5));
        let sync = store.sync_payload(2, false);
        assert!(!sync.is_snapshot);
        let revisions: Vec<_> = sync.entries.iter().map(|r| r.revision).collect();
        assert_eq!((revisions, sync.compact_revision), (vec![3, 4, 5, 6], 5));
        assert_eq!(store.term_at(2), 1);
        assert!(store.sync_payload(0, false).is_snapshot);
        store.close().unwrap();
        drop(store);
        let reopened = MvccStore::open(dir.path(), true).unwrap();
        assert_eq!(reopened.serves_from(), 5);
        assert!(reopened.sync_payload(2, false).is_snapshot);
    }

    #[test]
    fn a_sync_answers_one_piece_and_never_leaves_a_gap() {
        let (_dir, store) = open_with(0);
        let half = "x".repeat(SYNC_PIECE / 2);
        for i in 1..=5 {
            store.commit_records(&[entry(1, i, "/big", &half)]).unwrap();
        }
        store.commit_records(&[entry(1, 6, "/k", "v")]).unwrap();
        let revisions = |from| -> Vec<i64> {
            let sync = store.sync_payload(from, false);
            sync.entries.iter().map(|r| r.revision).collect()
        };
        assert_eq!(revisions(1), vec![2, 3]);
        assert_eq!(revisions(3), vec![4, 5]);
        assert_eq!(revisions(4), vec![5, 6]);
        compact_at(&store, 5);
        assert_eq!(revisions(2), vec![3, 4]);
    }

    fn poison_commit_lock(store: &Arc<MvccStore>) {
        let s = Arc::clone(store);
        let _ = std::thread::spawn(move || {
            let _held = s.commit_mu.lock().unwrap();
            panic!("a panic under the commit lock");
        })
        .join();
    }

    fn enospc() -> io::Error {
        io::Error::from_raw_os_error(libc::ENOSPC)
    }

    #[test]
    fn a_key_the_log_cannot_hold_is_refused_before_the_commit_lock_is_taken() {
        let (_dir, store) = open_with(1);
        poison_commit_lock(&store);
        let long = "k".repeat(MAX_KEY_LEN + 1);
        for bad in ["", long.as_str()] {
            let r = store.commit_records(&[entry(1, 2, bad, "x")]);
            assert!(matches!(r, Err(BackendError::Unsupported(_))), "{r:?}");
            assert!(
                !store.failed(),
                "a refused key was taken for a fault of the disk"
            );
        }
        let snap = SnapshotData {
            term: 1,
            compact_revision: 0,
            current_revision: 5,
            last_entry_term: 1,
            floor_entries: vec![entry(1, 1, "", "x")],
            log_entries: Vec::new(),
        };
        assert!(matches!(
            store.install_snapshot(&snap),
            Err(BackendError::Unsupported(_))
        ));
        assert!(!store.failed());
        // A key the database holds reaches the lock, which a panic poisoned.
        assert!(store.commit_records(&[entry(1, 2, "/ok", "x")]).is_err());
        assert_eq!(store.fault(), Some(Fault::Broken));
    }

    #[test]
    fn a_panic_under_the_commit_lock_breaks_the_store_for_good() {
        let (_dir, store) = open_with(2);
        poison_commit_lock(&store);
        assert!(!store.failed(), "nothing has failed yet");
        assert!(store.commit_records(&[entry(1, 3, "/k3", "v3")]).is_err());
        assert_eq!(store.fault(), Some(Fault::Broken));
        assert!(store.close().is_err());
        // A broken store is not recovered by asking.
        store.recover().unwrap();
        assert_eq!(store.fault(), Some(Fault::Broken));
        assert!(store.commit_records(&[entry(1, 3, "/k3", "v3")]).is_err());
    }

    #[test]
    fn a_write_that_cannot_hold_its_key_is_rejected_where_it_is_prepared() {
        let (_dir, store) = open_with(0);
        let long = "k".repeat(MAX_KEY_LEN + 1);
        assert!(matches!(
            store.prepare_create(1, "", b"v".to_vec(), 0),
            Err((_, BackendError::Unsupported(_)))
        ));
        let ops = vec![
            GroupOp::Create {
                key: String::new(),
                value: b"v".to_vec(),
                lease: 0,
            },
            GroupOp::Create {
                key: long.clone(),
                value: b"v".to_vec(),
                lease: 0,
            },
            GroupOp::Create {
                key: "/ok".into(),
                value: b"v".to_vec(),
                lease: 0,
            },
        ];
        let (records, _, _, results) = store.prepare_group(1, &ops);
        assert!(matches!(results[0], Err(BackendError::Unsupported(_))));
        assert!(matches!(results[1], Err(BackendError::Unsupported(_))));
        assert!(
            matches!(results[2], Ok(GroupOut::Created(1))),
            "a refused write took the batch down"
        );
        assert_eq!(records.len(), 1);
        let batch = vec![BatchOp::Create {
            key: long,
            value: b"v".to_vec(),
            lease: 0,
        }];
        assert!(matches!(
            store.prepare_batch(1, &batch),
            Err(BackendError::Unsupported(_))
        ));
        let batch = vec![BatchOp::PutOrUpdate {
            key: String::new(),
            value: b"v".to_vec(),
            expected_rev: None,
            lease: 0,
        }];
        assert!(matches!(
            store.prepare_batch(1, &batch),
            Err(BackendError::Unsupported(_))
        ));
    }

    #[test]
    fn the_longest_key_survives_compaction() {
        let (_dir, store) = open_with(0);
        let longest = "k".repeat(MAX_KEY_LEN);
        store.commit_records(&[entry(1, 1, &longest, "a")]).unwrap();
        store.commit_records(&[entry(1, 2, "/b", "b")]).unwrap();
        store
            .commit_records(&[WalRecord {
                rec_type: MSG_COMPACT,
                term: 1,
                revision: 2,
                compact_revision: 2,
                ..Default::default()
            }])
            .unwrap();
        assert!(!store.failed());
        assert_eq!(
            store.get(&longest, 0, false).unwrap().1.unwrap().value,
            b"a"
        );
    }

    #[test]
    fn a_compaction_over_a_key_already_in_the_log_that_the_database_cannot_hold_fails_without_a_panic(
    ) {
        let dir = tempfile::tempdir().unwrap();
        let wal = ZapdbWal::open(dir.path(), true).unwrap();
        for bad in [
            entry(1, 1, "", "x"),
            entry(1, 1, &"k".repeat(MAX_KEY_LEN + 1), "x"),
        ] {
            let e = wal.compact_prune(1, &[bad.clone()], &[]).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData);
            let snap = SnapshotData {
                term: 1,
                compact_revision: 1,
                current_revision: 1,
                last_entry_term: 1,
                floor_entries: vec![bad],
                log_entries: Vec::new(),
            };
            assert_eq!(
                wal.install_snapshot(&snap).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        let e = wal.compact_prune(1, &[], &[String::new()]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_store_that_ran_out_of_room_comes_back_with_everything_it_held() {
        let (_dir, store) = open_with(3);
        let before = keys(&store);
        let (cursor, _, _) = store.lease_changes(None);
        store.log_failed(&enospc());
        assert_eq!(store.fault(), Some(Fault::Full));
        assert!(store.failed());
        store.recover().unwrap();
        assert!(!store.failed());
        let (recovered, reset, _) = store.lease_changes(Some(cursor));
        assert!(reset);
        assert_ne!(recovered.generation, cursor.generation);
        assert_eq!(
            keys(&store),
            before,
            "recovery changed what the store holds"
        );
        assert_eq!(store.current_revision(), 3);
        store.commit_records(&[entry(1, 4, "/k4", "v4")]).unwrap();
        assert_eq!(store.current_revision(), 4);
    }

    #[test]
    fn a_store_out_of_room_refuses_every_write_until_it_is_brought_back() {
        let (dir, store) = open_with(2);
        let snap = SnapshotData {
            term: 1,
            compact_revision: 0,
            current_revision: 3,
            last_entry_term: 1,
            floor_entries: Vec::new(),
            log_entries: (1..=3).map(|r| entry(1, r, &format!("/k{r}"), "v")).collect(),
        };
        store.log_failed(&enospc());
        // A new entry, one it holds already and a snapshot: none brings it back.
        assert!(store.commit_records(&[entry(1, 3, "/k3", "v3")]).is_err());
        assert!(store.commit_records(&[entry(1, 2, "/k2", "v2")]).is_err());
        assert!(store.install_snapshot(&snap).is_err());
        assert_eq!(store.fault(), Some(Fault::Full));
        assert_eq!(store.current_revision(), 2);

        store.recover().unwrap();
        store.commit_records(&[entry(1, 3, "/k3", "v3")]).unwrap();
        drop(store);
        let again = MvccStore::open(dir.path(), true).unwrap();
        assert_eq!(
            again.current_revision(),
            3,
            "the write after recovery was not durable"
        );
    }

    #[test]
    fn a_write_that_waited_while_the_disk_filled_up_is_refused() {
        let (_dir, store) = open_with(2);
        let held = store.commit_mu.lock().unwrap();
        let waiting = {
            let store = Arc::clone(&store);
            std::thread::spawn(move || store.commit_records(&[entry(1, 3, "/k3", "v3")]))
        };
        std::thread::sleep(std::time::Duration::from_millis(200));
        store.log_failed(&enospc());
        drop(held);
        assert!(waiting.join().unwrap().is_err(), "a write went on after the disk was full");
        assert_eq!(store.current_revision(), 2);
    }

    #[test]
    fn a_write_the_disk_refused_is_never_confirmed_as_another_writers() {
        let refused = || {
            let (dir, store) = open_with(2);
            // The log took entry 3, and the disk reported no room before it was confirmed.
            store
                .wal
                .append_records(&[entry(1, 3, "/k3", "first")], 1, 3, 1)
                .unwrap();
            store.log_failed(&enospc());
            assert_eq!(store.current_revision(), 2);
            (dir, store)
        };

        let (_dir, store) = refused();
        let rival = [entry(2, 3, "/k3", "second"), entry(2, 4, "/k4", "second")];
        // What a member checks before it commits finds nothing: entry 3 is not in the index yet.
        assert!(!store.conflicts_with_log(&rival));
        store.recover().unwrap();
        assert!(
            store.commit_records(&rival).is_err(),
            "an entry was confirmed that this store does not hold"
        );
        assert!(!store.conflicts_with_log(&[entry(1, 3, "/k3", "first")]));
        assert_eq!(store.current_revision(), 3, "entry 4 was put after another writer's entry 3");

        // The same entry, sent again, is confirmed.
        let (_dir, store) = refused();
        store.recover().unwrap();
        store.commit_records(&[entry(1, 3, "/k3", "first")]).unwrap();
        assert_eq!(store.current_revision(), 3);
    }

    #[test]
    fn a_store_that_stopped_itself_stays_recoverable_when_it_reports_it_again() {
        let (_dir, store) = open_with(1);
        store.log_failed(&enospc());
        // Every later write meets the stopped database.
        store.log_failed(&io::Error::other(hardstate::DbStopped));
        assert_eq!(store.fault(), Some(Fault::Full));
        // A disk error from then on is another matter.
        store.log_failed(&io::Error::from_raw_os_error(libc::EIO));
        assert_eq!(store.fault(), Some(Fault::Broken));
        store.log_failed(&enospc());
        assert_eq!(
            store.fault(),
            Some(Fault::Broken),
            "a broken store was downgraded"
        );
    }

    #[test]
    fn a_database_that_stopped_before_the_disk_said_why_is_broken() {
        let (_dir, store) = open_with(1);
        store.log_failed(&io::Error::other(hardstate::DbStopped));
        assert_eq!(store.fault(), Some(Fault::Broken));
        // Asking does not bring it back, and the room that appears later is no
        // proof the writes it stopped over were whole.
        store.recover().unwrap();
        assert_eq!(store.fault(), Some(Fault::Broken));
    }

    #[test]
    fn a_log_that_lost_an_acknowledged_entry_is_not_taken_back() {
        let (_dir, store) = open_with(3);
        // The log under the store falls behind what the store acknowledged.
        let older = SnapshotData {
            term: 1,
            compact_revision: 0,
            current_revision: 1,
            last_entry_term: 1,
            floor_entries: Vec::new(),
            log_entries: vec![entry(1, 1, "/k1", "v1")],
        };
        store.wal.install_snapshot(&older).unwrap();
        store.log_failed(&enospc());
        let e = store.recover().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert_eq!(store.fault(), Some(Fault::Broken));
        assert_eq!(
            store.current_revision(),
            3,
            "the store gave up entries it acknowledged"
        );
    }

    #[test]
    fn a_store_whose_disk_is_broken_refuses_writes_and_is_not_recovered() {
        let (_dir, store) = open_with(1);
        store.log_failed(&io::Error::from_raw_os_error(libc::EIO));
        store.recover().unwrap();
        assert_eq!(store.fault(), Some(Fault::Broken));
        assert!(store.commit_records(&[entry(1, 2, "/k2", "v2")]).is_err());
        assert_eq!(store.current_revision(), 1);
    }

    #[tokio::test]
    async fn a_panic_inside_a_commit_breaks_the_store_at_the_call_that_met_it() {
        let (_dir, store) = open_with(1);
        // The index lock is poisoned, so applying an entry the log already took
        // panics inside the commit, under the commit lock.
        let s = Arc::clone(&store);
        let _ = std::thread::spawn(move || {
            let _held = s.inner.write().unwrap();
            panic!("a panic holding the index lock");
        })
        .join();
        assert!(!store.failed(), "nothing has failed yet");
        let r = store.commit_records_async(vec![entry(1, 2, "/k2", "v2")]).await;
        assert!(r.is_err());
        assert_eq!(
            store.fault(),
            Some(Fault::Broken),
            "the member went on serving after a commit panicked"
        );
    }

    #[test]
    fn reopening_the_log_releases_it_and_loses_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let wal = ZapdbWal::open(dir.path(), true).unwrap();
        wal.append_records(&[entry(1, 1, "/a", "1"), entry(1, 2, "/b", "2")], 1, 2, 1)
            .unwrap();
        let (before, _) = wal.replay().unwrap();
        wal.reopen().unwrap();
        wal.reopen().unwrap();
        let (after, _) = wal.replay().unwrap();
        assert_eq!(after.current_revision, before.current_revision);
        assert_eq!(after.log_entries.len(), 2);
        wal.append_records(&[entry(1, 3, "/c", "3")], 1, 3, 1)
            .unwrap();
    }
}

#[cfg(test)]
mod floor_offload_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn compacted_floor_values_offload_to_disk_and_resolve_every_read_path() {
        let dir = TempDir::new().unwrap();
        let big_v1 = vec![b'A'; 4096];
        let big_v2 = vec![b'B'; 4096];
        let small_v = b"tiny".to_vec();

        {
            let store = MvccStore::open(dir.path(), false).unwrap();
            let (rec1, _, _) = store
                .prepare_create(1, "/lp0400/znodes/datastore/tables/big", big_v1.clone(), 0)
                .unwrap();
            let r1 = rec1.revision;
            store.commit_records(&[rec1]).unwrap();

            let (rec2, _, _) = store
                .prepare_create(1, "/hanzo/ha/small", small_v.clone(), 0)
                .unwrap();
            store.commit_records(&[rec2]).unwrap();

            let (rec3, _, _) = store
                .prepare_create(1, "/hanzo/ha/bump", b"x".to_vec(), 0)
                .unwrap();
            let r3 = rec3.revision;
            store.commit_records(&[rec3]).unwrap();

            let (crec, _, _) = store.prepare_compact(1, r3).unwrap();
            store.commit_records(&[crec]).unwrap();

            {
                let inner = store.inner.read().unwrap();
                let big_entry = inner
                    .keys
                    .get("/lp0400/znodes/datastore/tables/big")
                    .unwrap()
                    .last()
                    .unwrap();
                assert!(
                    big_entry.value_on_disk,
                    "4KiB compacted floor value must be offloaded to disk"
                );
                assert!(
                    big_entry.value.is_none(),
                    "offloaded floor entry must hold no RAM Vec"
                );

                let small_entry = inner.keys.get("/hanzo/ha/small").unwrap().last().unwrap();
                assert!(
                    !small_entry.value_on_disk,
                    "tiny 4-byte value should remain inline"
                );
            }

            let (_, got) = store
                .get("/lp0400/znodes/datastore/tables/big", 0, false)
                .unwrap();
            assert_eq!(got.unwrap().value, big_v1);
            let (_, listed) = store
                .list("/lp0400/znodes/", "/lp0400/znodes0", 0, 0, false)
                .unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].value, big_v1);

            let sync = store.sync_payload(0, true);
            let snap = sync.snapshot.expect("forced snapshot");
            let snap_big = snap
                .floor_entries
                .iter()
                .find(|r| r.key == "/lp0400/znodes/datastore/tables/big")
                .unwrap();
            assert_eq!(snap_big.value.as_deref(), Some(big_v1.as_slice()));

            let (upd_opt, _, _, _, ok) = store.prepare_update(
                1,
                "/lp0400/znodes/datastore/tables/big",
                big_v2.clone(),
                r1,
                0,
            );
            assert!(ok);
            let upd = upd_opt.unwrap();
            let r_upd = upd.revision;
            store.commit_records(&[upd]).unwrap();

            let (batch, _) = store.after(r_upd - 1).unwrap();
            assert_eq!(batch.events.len(), 1);
            assert_eq!(batch.events[0].kv.value, big_v2);
            assert_eq!(batch.events[0].prev_kv.as_ref().unwrap().value, big_v1);

            let (_, hist_got) = store
                .get("/lp0400/znodes/datastore/tables/big", r3, false)
                .unwrap();
            assert_eq!(hist_got.unwrap().value, big_v1);

            let (rec4, _, _) = store
                .prepare_create(1, "/hanzo/ha/bump2", b"y".to_vec(), 0)
                .unwrap();
            let r4 = rec4.revision;
            store.commit_records(&[rec4]).unwrap();
            let (crec2, _, _) = store.prepare_compact(1, r4).unwrap();
            store.commit_records(&[crec2]).unwrap();
            store.close().unwrap();
        }

        let reopened = MvccStore::open(dir.path(), false).unwrap();
        {
            let inner = reopened.inner.read().unwrap();
            let big_entry = inner
                .keys
                .get("/lp0400/znodes/datastore/tables/big")
                .unwrap()
                .last()
                .unwrap();
            assert!(
                big_entry.value_on_disk,
                "reopened floor value must be offloaded"
            );
            assert!(
                big_entry.value.is_none(),
                "reopened offloaded floor entry must not allocate Vec"
            );
        }
        let (_, got2) = reopened
            .get("/lp0400/znodes/datastore/tables/big", 0, false)
            .unwrap();
        assert_eq!(got2.unwrap().value, big_v2);
    }

    #[test]
    fn list_with_limit_reads_only_requested_offloaded_subset() {
        let dir = TempDir::new().unwrap();
        let store = MvccStore::open(dir.path(), false).unwrap();
        let mut last_rev = 0;
        for i in 0..10 {
            let k = format!("/registry/items/{i:02}");
            let v = vec![b'a' + (i as u8); 256];
            let (rec, _, _) = store.prepare_create(1, &k, v, 0).unwrap();
            last_rev = rec.revision;
            store.commit_records(&[rec]).unwrap();
        }
        let (crec, _, _) = store.prepare_compact(1, last_rev).unwrap();
        store.commit_records(&[crec]).unwrap();

        let (_, page) = store
            .list("/registry/items/", "/registry/items0", 5, 0, false)
            .unwrap();
        assert_eq!(page.len(), 5);
        for (i, kv) in page.iter().enumerate() {
            assert_eq!(kv.key, format!("/registry/items/{i:02}"));
            assert_eq!(kv.value, vec![b'a' + (i as u8); 256]);
        }
        store.close().unwrap();
    }

    #[test]
    fn check_log_distinguishes_compaction_race_from_fork() {
        let dir = TempDir::new().unwrap();
        let store = MvccStore::open(dir.path(), false).unwrap();
        let mut recs = Vec::new();
        for i in 0..4 {
            let (rec, _, _) = store
                .prepare_create(1, &format!("/k/{i}"), format!("v{i}").into_bytes(), 0)
                .unwrap();
            store.commit_records(&[rec.clone()]).unwrap();
            recs.push(rec);
        }
        let target = recs[2].revision;
        let (crec, _, _) = store.prepare_compact(1, target).unwrap();
        store.commit_records(&[crec]).unwrap();

        assert_eq!(store.check_log(&[recs[2].clone()]), LogCheck::Ok);
        assert_eq!(
            store.check_log(&[recs[0].clone()]),
            LogCheck::CompactedPast {
                compact_rev: target
            }
        );
        assert!(store.conflicts_with_log(&[recs[0].clone()]));

        let mut forked = recs[3].clone();
        forked.term = 99;
        assert!(matches!(
            store.check_log(&[recs[0].clone(), forked]),
            LogCheck::Conflict {
                reason: "term_mismatch",
                local_term: 1,
                peer_term: 99,
                ..
            }
        ));

        let mut zero_rev = recs[0].clone();
        zero_rev.revision = 0;
        assert!(matches!(
            store.check_log(&[zero_rev]),
            LogCheck::Conflict {
                reason: "invalid_rev",
                rev: 0,
                ..
            }
        ));
        store.close().unwrap();
    }

    #[test]
    fn bench_mvcc_store_hot_paths() {
        use std::time::Instant;

        fn summarize_us(samples_ns: &mut [u64]) -> (f64, f64, f64) {
            samples_ns.sort_unstable();
            let pct = |p: f64| -> f64 {
                let idx = (((samples_ns.len() as f64) * p) as usize)
                    .min(samples_ns.len().saturating_sub(1));
                samples_ns[idx] as f64 / 1000.0
            };
            (pct(0.50), pct(0.95), pct(0.99))
        }

        let dir = TempDir::new().unwrap();
        let store = MvccStore::open(dir.path(), false).unwrap();

        // 1. PUT (prepare_create + commit_records)
        let put_iters = 500usize;
        let payload = vec![0x5Au8; 256];
        let mut put_ns = Vec::with_capacity(put_iters);
        let t_put = Instant::now();
        for i in 0..put_iters {
            let k = format!("/bench/kv/key-{i:04}");
            let t0 = Instant::now();
            let (rec, _, _) = store.prepare_create(1, &k, payload.clone(), 0).unwrap();
            store.commit_records(&[rec]).unwrap();
            put_ns.push(t0.elapsed().as_nanos() as u64);
        }
        let (p50, p95, p99) = summarize_us(&mut put_ns);
        eprintln!(
            "BENCH_MVCC_PUT iters={} p50={:.1}us p95={:.1}us p99={:.1}us throughput={:.0} rps",
            put_iters,
            p50,
            p95,
            p99,
            put_iters as f64 / t_put.elapsed().as_secs_f64()
        );

        // Build multi-version history (32 versions on hot key) for revision-lookup bench
        let hot_key = "/bench/kv/key-0000";
        let mut last_rev = store.get(hot_key, 0, true).unwrap().1.unwrap().mod_revision;
        let mut hist_revs = Vec::with_capacity(32);
        for v in 0..32u8 {
            let (rec_opt, _, _, _, ok) =
                store.prepare_update(1, hot_key, vec![v; 256], last_rev, 0);
            assert!(ok);
            let rec = rec_opt.unwrap();
            last_rev = rec.revision;
            hist_revs.push(last_rev);
            store.commit_records(&[rec]).unwrap();
        }

        // 2. GET latest (5,000 ops across 500 keys)
        let keys: Vec<String> = (0..put_iters).map(|i| format!("/bench/kv/key-{i:04}")).collect();
        for k in &keys[..50] {
            let _ = store.get(k, 0, false).unwrap();
        }
        let get_iters = 5000usize;
        let mut get_ns = Vec::with_capacity(get_iters);
        let t_get = Instant::now();
        for i in 0..get_iters {
            let k = &keys[i % keys.len()];
            let t0 = Instant::now();
            let (_, kv) = store.get(k, 0, false).unwrap();
            get_ns.push(t0.elapsed().as_nanos() as u64);
            assert!(kv.is_some());
        }
        let (p50, p95, p99) = summarize_us(&mut get_ns);
        eprintln!(
            "BENCH_MVCC_GET iters={} p50={:.2}us p95={:.2}us p99={:.2}us throughput={:.0} rps",
            get_iters,
            p50,
            p95,
            p99,
            get_iters as f64 / t_get.elapsed().as_secs_f64()
        );

        // 3. GET at historical revision
        let rev_iters = 2000usize;
        let mut rev_ns = Vec::with_capacity(rev_iters);
        let t_rev = Instant::now();
        for i in 0..rev_iters {
            let r = hist_revs[i % hist_revs.len()];
            let t0 = Instant::now();
            let (_, kv) = store.get(hot_key, r, false).unwrap();
            rev_ns.push(t0.elapsed().as_nanos() as u64);
            assert!(kv.is_some());
        }
        let (p50, p95, p99) = summarize_us(&mut rev_ns);
        eprintln!(
            "BENCH_MVCC_GET_REV iters={} p50={:.2}us p95={:.2}us p99={:.2}us throughput={:.0} rps",
            rev_iters,
            p50,
            p95,
            p99,
            rev_iters as f64 / t_rev.elapsed().as_secs_f64()
        );

        // 4. RANGE / list (limit=100)
        for _ in 0..20 {
            let _ = store.list("/bench/kv/", "/bench/kv0", 100, 0, false).unwrap();
        }
        let range_iters = 1000usize;
        let mut range_ns = Vec::with_capacity(range_iters);
        let t_range = Instant::now();
        for _ in 0..range_iters {
            let t0 = Instant::now();
            let (_, kvs) = store.list("/bench/kv/", "/bench/kv0", 100, 0, false).unwrap();
            range_ns.push(t0.elapsed().as_nanos() as u64);
            assert_eq!(kvs.len(), 100);
        }
        let (p50, p95, p99) = summarize_us(&mut range_ns);
        eprintln!(
            "BENCH_MVCC_RANGE limit=100 iters={} p50={:.1}us p95={:.1}us p99={:.1}us throughput={:.0} rps",
            range_iters,
            p50,
            p95,
            p99,
            range_iters as f64 / t_range.elapsed().as_secs_f64()
        );

        // 5. COMPACT (20 rounds of 10 updates + compact to latest)
        let compact_iters = 20usize;
        let mut compact_ns = Vec::with_capacity(compact_iters);
        let t_compact = Instant::now();
        for round in 0..compact_iters {
            for j in 0..10usize {
                let k = &keys[(round * 10 + j) % keys.len()];
                let cur = store.get(k, 0, true).unwrap().1.unwrap().mod_revision;
                let (rec_opt, _, _, _, ok) =
                    store.prepare_update(1, k, vec![(round as u8).wrapping_add(j as u8); 256], cur, 0);
                assert!(ok);
                store.commit_records(&[rec_opt.unwrap()]).unwrap();
            }
            let target = store.current_revision();
            let t0 = Instant::now();
            let (crec, _, _) = store.prepare_compact(1, target).unwrap();
            store.commit_records(&[crec]).unwrap();
            compact_ns.push(t0.elapsed().as_nanos() as u64);
        }
        let (p50, p95, p99) = summarize_us(&mut compact_ns);
        eprintln!(
            "BENCH_MVCC_COMPACT keys={} iters={} p50={:.1}us p95={:.1}us p99={:.1}us throughput={:.0} rps",
            put_iters,
            compact_iters,
            p50,
            p95,
            p99,
            compact_iters as f64 / t_compact.elapsed().as_secs_f64()
        );

        store.close().unwrap();
    }
}

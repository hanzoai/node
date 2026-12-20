// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! In-memory MVCC B-tree index backed by ZAPDB v3 (`zapdb/`).
//! Semantics match `pkg/drivers/quasar/store.go` with atomic LSM compaction.

use crate::ha::backend::{key_in_range, BackendError, BatchOp, Event, EventBatch, KeyValue};
use crate::ha::hardstate::{self, MAX_TERM};
use crate::ha::zapdb_store::ZapdbWal;
use crate::ha::wal::ReplayStats;
use crate::ha::zap::{SnapshotData, SyncResp, WalRecord, MSG_COMPACT, MSG_LOG_ENTRY};
use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use tokio::sync::watch;

#[derive(Debug, Clone)]
pub struct Entry {
    pub term: u64,
    pub revision: i64,
    pub key: String,
    pub value: Option<Vec<u8>>,
    pub create_revision: i64,
    pub version: i64,
    pub lease: i64,
    pub created: bool,
    pub deleted: bool,
    pub prev: Option<Weak<Entry>>,
}

impl Entry {
    pub fn to_key_value(&self, keys_only: bool) -> KeyValue {
        KeyValue {
            key: self.key.clone(),
            value: if keys_only {
                Vec::new()
            } else {
                self.value.clone().unwrap_or_default()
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

    fn from_record(rec: &WalRecord, prev: Option<Weak<Entry>>) -> Arc<Self> {
        Arc::new(Self {
            term: rec.term,
            revision: rec.revision,
            key: rec.key.clone(),
            value: rec.value.clone(),
            create_revision: rec.create_revision,
            version: rec.version,
            lease: rec.lease,
            created: rec.created,
            deleted: rec.deleted,
            prev,
        })
    }
}

struct StoreInner {
    log: Vec<Arc<Entry>>,
    keys: BTreeMap<String, Vec<Arc<Entry>>>,
}

pub struct MvccStore {
    commit_mu: Mutex<()>,
    inner: RwLock<StoreInner>,
    current_revision: AtomicI64,
    compact_revision: AtomicI64,
    term: AtomicU64,
    last_entry_term: AtomicU64,
    closed: AtomicBool,
    /// Set when a write to the log failed; the store never clears it.
    io_failed: AtomicBool,
    wal: ZapdbWal,
    notify_tx: watch::Sender<i64>,
    pub replay_stats: ReplayStats,
}

impl MvccStore {
    pub fn open(dir: &Path, sync_writes: bool) -> io::Result<Arc<Self>> {
        let mut inner = StoreInner {
            log: Vec::new(),
            keys: BTreeMap::new(),
        };
        let mut cur_rev: i64 = 0;
        let mut compact_rev: i64 = 0;
        let mut term: u64 = 0;
        let mut last_entry_term: u64 = 0;

        let wal = ZapdbWal::open(dir, sync_writes)?;
        let (snap, replay_stats) = wal.replay()?;
        if snap.current_revision > 0 || !snap.floor_entries.is_empty() || !snap.log_entries.is_empty() || snap.term > 0 {
            load_snapshot_into(
                &mut inner,
                &mut term,
                &mut compact_rev,
                &mut cur_rev,
                &mut last_entry_term,
                &snap,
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

        let (notify_tx, _) = watch::channel(cur_rev);

        Ok(Arc::new(Self {
            commit_mu: Mutex::new(()),
            inner: RwLock::new(inner),
            current_revision: AtomicI64::new(cur_rev),
            compact_revision: AtomicI64::new(compact_rev),
            term: AtomicU64::new(term),
            last_entry_term: AtomicU64::new(last_entry_term),
            closed: AtomicBool::new(false),
            io_failed: AtomicBool::new(false),
            wal,
            notify_tx,
            replay_stats,
        }))
    }

    pub fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::SeqCst);
        let _guard = self.commit_mu.lock().unwrap();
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

    /// True once a write to the log has failed. The log may then hold less than
    /// the store has acknowledged, so the member above it stops serving.
    pub fn failed(&self) -> bool {
        self.io_failed.load(Ordering::Acquire)
    }

    pub(crate) fn log_failed(&self, e: &std::io::Error) {
        if hardstate::is_storage_fault(e) {
            self.io_failed.store(true, Ordering::Release);
        }
    }

    pub fn current_revision(&self) -> i64 {
        self.current_revision.load(Ordering::Acquire)
    }

    pub fn compact_revision(&self) -> i64 {
        self.compact_revision.load(Ordering::Acquire)
    }

    pub fn meta(&self) -> (u64, i64, u64, i64) {
        (
            self.term.load(Ordering::Acquire),
            self.current_revision.load(Ordering::Acquire),
            self.last_entry_term.load(Ordering::Acquire),
            self.compact_revision.load(Ordering::Acquire),
        )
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
                Some(latest.to_key_value(false)),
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
                Some(latest.to_key_value(false)),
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
            Some(latest.to_key_value(false)),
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
                        value: e.value.clone(),
                    })
                })
                .clone()
        };
        for op in ops {
            match op {
                GroupOp::Create { key, value, lease } => {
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
                GroupOp::Delete { key, revision } => {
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
        let _cguard = self.commit_mu.lock().unwrap();
        let mut expected_rev = self.current_revision.load(Ordering::Acquire);
        let mut compact_rev = self.compact_revision.load(Ordering::Acquire);
        let mut max_term = self.term.load(Ordering::Acquire);
        let mut next_last_term = self.last_entry_term.load(Ordering::Acquire);
        let mut max_compact_target = 0i64;
        let mut log_to_apply = Vec::with_capacity(records.len());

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
                    log_to_apply.push(rec.clone());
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

        if !log_to_apply.is_empty() {
            self.wal
                .append_records(&log_to_apply, max_term, expected_rev, next_last_term)
                .map_err(|e| {
                    self.log_failed(&e);
                    BackendError::Internal(format!("quasar zapdb append: {e}"))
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
            final_rev = cur_rev;
        }

        if let Some((crev, promoted_floor, removed_floor_keys)) = compact_plan {
            self.wal
                .compact_prune(crev, &promoted_floor, &removed_floor_keys)
                .map_err(|e| {
                    self.log_failed(&e);
                    BackendError::Internal(format!("quasar zapdb compact_prune: {e}"))
                })?;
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
            .map_err(|e| BackendError::Internal(format!("quasar commit join: {e}")))?
    }

    /// Replaces the whole store with `snap`. A snapshot below this store's own
    /// height is refused and leaves the store as it was (`Ok(false)`): installing
    /// it would erase committed entries this replica holds. The check runs under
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
        let _cguard = self.commit_mu.lock().unwrap();
        if snap.current_revision < self.current_revision.load(Ordering::Acquire) {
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
            load_snapshot_into(&mut inner, &mut term, &mut crev, &mut rev, &mut last_term, snap);
            self.set_term(term);
            self.compact_revision.store(crev, Ordering::Release);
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
            .map_err(|e| BackendError::Internal(format!("quasar install_snapshot join: {e}")))?
    }

    /// True when every committed write is fsynced before it is acknowledged.
    pub fn durable(&self) -> bool {
        self.wal.sync_writes()
    }

    fn build_snapshot_locked(&self, inner: &StoreInner) -> SnapshotData {
        let compact_rev = self.compact_revision.load(Ordering::Acquire);
        let log_start_rev = if compact_rev == 0 { 1 } else { compact_rev };
        let mut floor_entries = Vec::new();
        if compact_rev > 0 {
            for hist in inner.keys.values() {
                for e in hist {
                    if e.revision < log_start_rev {
                        if !e.deleted {
                            floor_entries.push(e.to_wal_record());
                        }
                    } else {
                        break;
                    }
                }
            }
        }
        let log_entries = inner.log.iter().map(|e| e.to_wal_record()).collect();
        SnapshotData {
            term: self.term.load(Ordering::Acquire),
            compact_revision: compact_rev,
            current_revision: self.current_revision.load(Ordering::Acquire),
            last_entry_term: self.last_entry_term.load(Ordering::Acquire),
            floor_entries,
            log_entries,
        }
    }

    /// True when an incoming log entry names a revision this store already
    /// holds but differs from the entry held there (term, key, value or
    /// deletion). A writer whose log forked from the committed one must not be
    /// acknowledged: an acknowledgement would count its entry toward a quorum
    /// although this replica kept the other. An entry that is already
    /// compacted cannot be compared and is treated as conflicting.
    pub fn conflicts_with_log(&self, records: &[WalRecord]) -> bool {
        let inner = self.inner.read().unwrap();
        let cur_rev = self.current_revision.load(Ordering::Acquire);
        let compact_rev = self.compact_revision.load(Ordering::Acquire);
        for rec in records {
            if rec.rec_type != MSG_LOG_ENTRY || rec.revision > cur_rev {
                continue;
            }
            let held = log_index_after(rec.revision - 1, compact_rev)
                .ok()
                .and_then(|i| inner.log.get(i));
            let Some(held) = held else {
                return true;
            };
            let held = held.to_wal_record();
            if held.revision != rec.revision
                || held.term != rec.term
                || held.key != rec.key
                || held.value != rec.value
                || held.deleted != rec.deleted
            {
                return true;
            }
        }
        false
    }

    pub fn sync_payload(&self, from_rev: i64, force_snapshot: bool) -> SyncResp {
        let inner = self.inner.read().unwrap();
        let cur_rev = self.current_revision.load(Ordering::Acquire);
        let compact_rev = self.compact_revision.load(Ordering::Acquire);
        let term = self.term.load(Ordering::Acquire);

        if force_snapshot || (compact_rev > 0 && from_rev < compact_rev) {
            return SyncResp {
                term,
                compact_revision: compact_rev,
                current_revision: cur_rev,
                is_snapshot: true,
                snapshot: Some(self.build_snapshot_locked(&inner)),
                entries: Vec::new(),
            };
        }

        if from_rev >= cur_rev {
            return SyncResp {
                term,
                compact_revision: compact_rev,
                current_revision: cur_rev,
                is_snapshot: false,
                snapshot: None,
                entries: Vec::new(),
            };
        }

        match log_index_after(from_rev, compact_rev) {
            Ok(start_idx) if start_idx <= inner.log.len() => {
                let entries = inner.log[start_idx..]
                    .iter()
                    .map(|e| e.to_wal_record())
                    .collect();
                SyncResp {
                    term,
                    compact_revision: compact_rev,
                    current_revision: cur_rev,
                    is_snapshot: false,
                    snapshot: None,
                    entries,
                }
            }
            _ => SyncResp {
                term,
                compact_revision: compact_rev,
                current_revision: cur_rev,
                is_snapshot: true,
                snapshot: Some(self.build_snapshot_locked(&inner)),
                entries: Vec::new(),
            },
        }
    }

    // ── MVCC Reads ───────────────────────────────────────────────────────────

    pub fn get(
        &self,
        key: &str,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Option<KeyValue>), BackendError> {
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
        let entry = if revision > 0 {
            at_revision_in(&inner, key, revision)
        } else {
            latest_in(&inner, key)
        };
        let kv = entry.filter(|e| !e.deleted).map(|e| e.to_key_value(keys_only));
        Ok((rev, kv))
    }

    pub fn list(
        &self,
        key: &str,
        end: &str,
        limit: i64,
        revision: i64,
        keys_only: bool,
    ) -> Result<(i64, Vec<KeyValue>), BackendError> {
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

        let mut kvs = Vec::new();
        let range = inner.keys.range::<str, _>((std::ops::Bound::Included(key), std::ops::Bound::Unbounded));
        for (k, hist) in range {
            if k.is_empty() {
                continue;
            }
            if !key_in_range(k, key, end) {
                break;
            }
            let e = if revision > 0 {
                at_revision_hist(hist, revision)
            } else {
                hist.last()
            };
            if let Some(e) = e {
                if !e.deleted {
                    kvs.push(e.to_key_value(keys_only));
                }
            }
            if limit > 0 && kvs.len() as i64 >= limit {
                break;
            }
        }
        Ok((rev, kvs))
    }

    pub fn count(&self, key: &str, end: &str, revision: i64) -> Result<(i64, i64), BackendError> {
        let (rev, kvs) = self.list(key, end, 0, revision, true)?;
        Ok((rev, kvs.len() as i64))
    }

    pub fn after(&self, revision: i64) -> Result<(EventBatch, i64), (EventBatch, i64, BackendError)> {
        let inner = self.inner.read().unwrap();
        let cur_rev = self.current_revision.load(Ordering::Acquire);
        let compact_rev = self.compact_revision.load(Ordering::Acquire);
        let mut batch = EventBatch {
            events: Vec::new(),
            current_rev: cur_rev,
        };
        if revision > cur_rev {
            return Ok((batch, compact_rev));
        }
        if revision < compact_rev - 1 {
            return Err((batch, compact_rev, BackendError::Compacted { compact_rev }));
        }
        let idx = match log_index_after(revision, compact_rev) {
            Ok(i) => i,
            Err(e) => return Err((batch, compact_rev, e)),
        };
        for e in inner.log.iter().skip(idx) {
            batch.events.push(Event {
                create: e.created,
                delete: e.deleted,
                kv: e.to_key_value(false),
                prev_kv: e.prev.as_ref().and_then(|w| w.upgrade()).map(|p| p.to_key_value(false)),
            });
            batch.current_rev = e.revision;
        }
        Ok((batch, compact_rev))
    }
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
    let mut res = None;
    for e in hist {
        if e.revision <= revision {
            res = Some(e);
        } else {
            break;
        }
    }
    res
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

fn load_snapshot_into(
    inner: &mut StoreInner,
    term: &mut u64,
    compact_rev: &mut i64,
    cur_rev: &mut i64,
    last_entry_term: &mut u64,
    snap: &SnapshotData,
) {
    inner.keys.clear();
    inner.log.clear();
    if snap.term > *term {
        *term = snap.term;
    }
    *compact_rev = snap.compact_revision;
    *cur_rev = snap.current_revision;
    *last_entry_term = snap.last_entry_term;

    for rec in &snap.floor_entries {
        let hist = inner.keys.entry(rec.key.clone()).or_default();
        let prev = hist.last().map(Arc::downgrade);
        let e = Entry::from_record(rec, prev);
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
    let hist = inner.keys.entry(rec.key.clone()).or_default();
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
                if latest_live.revision < revision && latest_live.revision >= old_compact_rev {
                    promoted_floor.push(latest_live.to_wal_record());
                }
            }
            continue;
        }
        let mut floor_idx: Option<usize> = None;
        for (i, e) in hist.iter().enumerate() {
            if e.revision <= revision {
                floor_idx = Some(i);
            } else {
                break;
            }
        }
        let start = floor_idx.unwrap_or(0);
        if start > 0 {
            hist.drain(0..start);
        }
        if !k.starts_with(LEDGER_IMMUTABLE_PREFIX)
            && (hist.is_empty()
                || (hist.len() == 1 && hist[0].deleted && hist[0].revision < revision))
        {
            to_remove.push(k.clone());
            removed_floor_keys.push(k.clone());
        } else if !hist.is_empty() {
            if start > 0 && hist[0].prev.is_some() {
                let mut first = (*hist[0]).clone();
                first.prev = None;
                first.created = !first.deleted;
                hist[0] = Arc::new(first);
            }
            let first = &hist[0];
            if first.revision < revision {
                if !first.deleted {
                    if start > 0 || first.revision >= old_compact_rev {
                        promoted_floor.push(first.to_wal_record());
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
    }

    if let Ok(idx) = log_index_after(revision, *compact_rev) {
        if idx > 1 {
            let cut = (idx - 1).min(inner.log.len());
            inner.log.drain(0..cut);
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
}

#[derive(Debug, Clone)]
pub enum GroupOut {
    Created(i64),
    /// (revision, key as the write left it or found it, applied)
    Changed(i64, Option<KeyValue>, bool),
}

pub type GroupResult = Result<GroupOut, BackendError>;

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

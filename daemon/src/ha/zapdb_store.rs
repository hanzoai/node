// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! ZAPDB v3 LSM-tree storage engine backing `MvccStore`.
//!
//! Replaces the flat-file `kine.zap.log` WAL with a pure-Rust LSM-tree
//! (`zapdb` (forked from Fjall 3), LZ4 compression, 128-bit XXH3 checksums) organized into
//! three keyspaces:
//! - `meta`: `"term"`, `"compact_rev"`, `"current_rev"`, `"last_entry_term"` (8-byte BE)
//! - `floor`: UTF-8 key -> encoded `WalRecord` (compacted baseline live keys)
//! - `log`: 8-byte BE `revision: i64` -> encoded `WalRecord`
//!
//! On first open against a legacy data directory containing `kine.zap.log`
//! (and no `zapdb/` directory), `ZapdbWal::open` performs an atomic one-shot
//! migration and preserves the original WAL as `kine.zap.log.pre-zapdb`.

use crate::ha::wal::{ReplayStats, WAL_FILE_NAME, WAL_TMP_FILE_NAME};
use crate::ha::zap::{
    decode_snapshot_payload, decode_wal_record, encode_wal_record, read_frame, SnapshotData,
    WalRecord, ZapFrame, MSG_COMPACT, MSG_LOG_ENTRY, MSG_SNAPSHOT,
};
use zapdb::{Database, Keyspace, KeyspaceCreateOptions, PersistMode};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::path::Path;
use std::sync::RwLock;

pub const ZAPDB_DIR_NAME: &str = "zapdb";
pub const LEGACY_FJALL_DIR_NAME: &str = "fjall";
pub const LEGACY_WAL_BACKUP_NAME: &str = "kine.zap.log.pre-zapdb";
const MIGRATING_DIR_NAME: &str = "zapdb.migrating";

const KS_META: &str = "meta";
const KS_FLOOR: &str = "floor";
const KS_LOG: &str = "log";
const KS_RAFT: &str = "raft";

const META_TERM: &[u8] = b"term";
const META_COMPACT_REV: &[u8] = b"compact_rev";
const META_CURRENT_REV: &[u8] = b"current_rev";
const META_LAST_ENTRY_TERM: &[u8] = b"last_entry_term";

const BATCH_CHUNK: usize = 8_192;

struct ZapdbInner {
    db: Database,
    meta: Keyspace,
    floor: Keyspace,
    log: Keyspace,
    raft: Keyspace,
}

/// Raft state written in the same atomic batch as the state it describes.
#[derive(Debug, Default, Clone)]
pub struct RaftWrite {
    pub puts: Vec<(Vec<u8>, Vec<u8>)>,
    pub dels: Vec<Vec<u8>>,
    /// Half-open `[lo, hi)` key ranges to remove.
    pub del_ranges: Vec<(Vec<u8>, Vec<u8>)>,
}

impl RaftWrite {
    pub fn is_empty(&self) -> bool {
        self.puts.is_empty() && self.dels.is_empty() && self.del_ranges.is_empty()
    }
}

pub struct ZapdbWal {
    inner: RwLock<Option<ZapdbInner>>,
    sync_writes: bool,
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "quasar zapdb: closed")
}

/// Stage Raft keys into a batch. A macro because the batch type is private
/// to zapdb.
macro_rules! stage_raft {
    ($ks:expr, $batch:expr, $w:expr) => {{
        let (ks, w) = (&$ks, &$w);
        let collected = (|| -> Result<Vec<Vec<u8>>, zapdb::Error> {
            let mut doomed: Vec<Vec<u8>> = Vec::new();
            for (lo, hi) in &w.del_ranges {
                for item in ks.range(lo.clone()..hi.clone()) {
                    doomed.push(item.key()?.as_ref().to_vec());
                }
            }
            Ok(doomed)
        })();
        match collected {
            Err(e) => Err::<(), zapdb::Error>(e),
            Ok(doomed) => {
                for key in &doomed {
                    $batch.remove(ks, key.as_slice());
                }
                for k in &w.dels {
                    $batch.remove(ks, k.as_slice());
                }
                for (k, v) in &w.puts {
                    $batch.insert(ks, k.as_slice(), v.as_slice());
                }
                Ok(())
            }
        }
    }};
}

fn zapdb_err(err: zapdb::Error) -> io::Error {
    match err {
        zapdb::Error::Locked => io::Error::new(io::ErrorKind::WouldBlock, "zapdb database locked"),
        zapdb::Error::Io(e) => e,
        other => io::Error::other(format!("zapdb: {other}")),
    }
}

#[inline]
fn encode_entry_bytes(rec: &WalRecord) -> Vec<u8> {
    encode_wal_record(rec).payload
}

#[inline]
fn decode_entry_bytes(bytes: &[u8]) -> io::Result<WalRecord> {
    let frame = ZapFrame {
        msg_type: MSG_LOG_ENTRY,
        flags: 0,
        req_id: 0,
        payload: bytes.to_vec(),
    };
    decode_wal_record(&frame)
}

fn read_u64_be(ks: &Keyspace, key: &[u8]) -> io::Result<Option<u64>> {
    match ks.get(key).map_err(zapdb_err)? {
        Some(v) => {
            let arr: [u8; 8] = v.as_ref().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "zapdb meta: invalid u64 length")
            })?;
            Ok(Some(u64::from_be_bytes(arr)))
        }
        None => Ok(None),
    }
}

fn read_i64_be(ks: &Keyspace, key: &[u8]) -> io::Result<Option<i64>> {
    match ks.get(key).map_err(zapdb_err)? {
        Some(v) => {
            let arr: [u8; 8] = v.as_ref().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "zapdb meta: invalid i64 length")
            })?;
            Ok(Some(i64::from_be_bytes(arr)))
        }
        None => Ok(None),
    }
}

fn open_db(path: &Path) -> io::Result<(Database, Keyspace, Keyspace, Keyspace, Keyspace)> {
    let db = Database::builder(path).open().map_err(zapdb_err)?;
    let meta = db
        .keyspace(KS_META, KeyspaceCreateOptions::default)
        .map_err(zapdb_err)?;
    let floor = db
        .keyspace(KS_FLOOR, KeyspaceCreateOptions::default)
        .map_err(zapdb_err)?;
    let log = db
        .keyspace(KS_LOG, KeyspaceCreateOptions::default)
        .map_err(zapdb_err)?;
    let raft = db
        .keyspace(KS_RAFT, KeyspaceCreateOptions::default)
        .map_err(zapdb_err)?;
    Ok((db, meta, floor, log, raft))
}

fn write_snapshot_to(
    db: &Database,
    meta: &Keyspace,
    floor: &Keyspace,
    log: &Keyspace,
    raft: &Keyspace,
    snap: &SnapshotData,
    extra: Option<&RaftWrite>,
) -> io::Result<()> {
    for chunk in snap.floor_entries.chunks(BATCH_CHUNK) {
        let mut batch = db.batch();
        for rec in chunk {
            if !rec.deleted {
                batch.insert(floor, rec.key.as_bytes(), encode_entry_bytes(rec));
            }
        }
        batch.commit().map_err(zapdb_err)?;
    }

    for chunk in snap.log_entries.chunks(BATCH_CHUNK) {
        let mut batch = db.batch();
        for rec in chunk {
            batch.insert(log, rec.revision.to_be_bytes(), encode_entry_bytes(rec));
        }
        batch.commit().map_err(zapdb_err)?;
    }

    let mut meta_batch = db.batch();
    meta_batch.insert(meta, META_TERM, snap.term.to_be_bytes());
    meta_batch.insert(meta, META_COMPACT_REV, snap.compact_revision.to_be_bytes());
    meta_batch.insert(meta, META_CURRENT_REV, snap.current_revision.to_be_bytes());
    meta_batch.insert(
        meta,
        META_LAST_ENTRY_TERM,
        snap.last_entry_term.to_be_bytes(),
    );
    if let Some(w) = extra {
        stage_raft!(raft, meta_batch, w).map_err(zapdb_err)?;
    }
    meta_batch.commit().map_err(zapdb_err)?;
    db.persist(PersistMode::SyncAll).map_err(zapdb_err)?;
    Ok(())
}

/// Read-only replay of a legacy `kine.zap.log` flat file into a compacted
/// `SnapshotData` suitable for bulk-loading into ZAPDB v3.
fn replay_legacy_wal(path: &Path) -> io::Result<(SnapshotData, ReplayStats)> {
    let file = File::open(path)?;
    let mut br = BufReader::with_capacity(256 * 1024, &file);

    let mut keys: BTreeMap<String, Vec<WalRecord>> = BTreeMap::new();
    let mut log: Vec<WalRecord> = Vec::new();
    let mut term: u64 = 0;
    let mut compact_rev: i64 = 0;
    let mut cur_rev: i64 = 0;
    let mut last_entry_term: u64 = 0;

    let mut stats = ReplayStats::default();
    let mut valid_offset: u64 = 0;

    loop {
        match read_frame(&mut br) {
            Ok(None) => break,
            Ok(Some((frame, n))) => {
                match frame.msg_type {
                    MSG_SNAPSHOT => match decode_snapshot_payload(&frame.payload) {
                        Ok(snap) => {
                            keys.clear();
                            log.clear();
                            if snap.term > term {
                                term = snap.term;
                            }
                            compact_rev = snap.compact_revision;
                            cur_rev = snap.current_revision;
                            last_entry_term = snap.last_entry_term;
                            for rec in snap.floor_entries {
                                keys.entry(rec.key.clone()).or_default().push(rec);
                            }
                            log.reserve(snap.log_entries.len());
                            for rec in snap.log_entries {
                                if rec.revision == cur_rev {
                                    last_entry_term = rec.term;
                                }
                                keys.entry(rec.key.clone()).or_default().push(rec.clone());
                                log.push(rec);
                            }
                            stats.snapshots += 1;
                        }
                        Err(err) => {
                            eprintln!(
                                "quasar zapdb migration: stopping at corrupt snapshot frame in {} at offset {}: {}",
                                path.display(),
                                valid_offset,
                                err
                            );
                            stats.truncated_tail = true;
                            break;
                        }
                    },
                    MSG_LOG_ENTRY | MSG_COMPACT => match decode_wal_record(&frame) {
                        Ok(rec) => {
                            if rec.term > term {
                                term = rec.term;
                            }
                            if rec.rec_type == MSG_LOG_ENTRY {
                                if rec.revision > cur_rev {
                                    if rec.revision != cur_rev + 1 {
                                        return Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            format!(
                                                "non-contiguous revision in legacy WAL: got {}, want {}",
                                                rec.revision,
                                                cur_rev + 1
                                            ),
                                        ));
                                    }
                                    cur_rev = rec.revision;
                                    last_entry_term = rec.term;
                                    keys.entry(rec.key.clone()).or_default().push(rec.clone());
                                    log.push(rec);
                                }
                                stats.log_entries += 1;
                            } else {
                                if rec.compact_revision > compact_rev
                                    && rec.compact_revision <= cur_rev
                                {
                                    compact_legacy_state(
                                        &mut keys,
                                        &mut log,
                                        &mut compact_rev,
                                        rec.compact_revision,
                                    );
                                }
                                stats.compacts += 1;
                            }
                        }
                        Err(err) => {
                            eprintln!(
                                "quasar zapdb migration: stopping at corrupt record frame in {} at offset {}: {}",
                                path.display(),
                                valid_offset,
                                err
                            );
                            stats.truncated_tail = true;
                            break;
                        }
                    },
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "quasar zapdb migration: unknown frame type 0x{other:02x} at offset {valid_offset}"
                            ),
                        ));
                    }
                }
                stats.frames += 1;
                valid_offset += n as u64;
            }
            Err(err) => {
                eprintln!(
                    "quasar zapdb migration: stopping at incomplete tail in {} at offset {}: {}",
                    path.display(),
                    valid_offset,
                    err
                );
                stats.truncated_tail = true;
                break;
            }
        }
    }
    stats.valid_bytes = valid_offset;

    let log_start_rev = if compact_rev == 0 { 1 } else { compact_rev };
    let mut floor_entries = Vec::new();
    if compact_rev > 0 {
        for hist in keys.values() {
            for rec in hist {
                if rec.revision < log_start_rev {
                    if !rec.deleted {
                        floor_entries.push(rec.clone());
                    }
                } else {
                    break;
                }
            }
        }
    }

    Ok((
        SnapshotData {
            term,
            compact_revision: compact_rev,
            current_revision: cur_rev,
            last_entry_term,
            floor_entries,
            log_entries: log,
        },
        stats,
    ))
}

fn compact_legacy_state(
    keys: &mut BTreeMap<String, Vec<WalRecord>>,
    log: &mut Vec<WalRecord>,
    compact_rev: &mut i64,
    revision: i64,
) {
    let mut to_remove = Vec::new();
    for (k, hist) in keys.iter_mut() {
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
        if hist.is_empty() || (hist.len() == 1 && hist[0].deleted && hist[0].revision < revision) {
            to_remove.push(k.clone());
        } else if start > 0 {
            hist[0].created = !hist[0].deleted;
        }
    }
    for k in to_remove {
        keys.remove(&k);
    }

    let mut rev = revision;
    if *compact_rev != 0 {
        rev -= *compact_rev - 1;
    }
    if rev > 1 {
        let cut = ((rev - 1) as usize).min(log.len());
        log.drain(0..cut);
    }
    *compact_rev = revision;
}

fn migrate_legacy_wal(dir: &Path, legacy_wal: &Path, zapdb_dir: &Path) -> io::Result<()> {
    let migrating_dir = dir.join(MIGRATING_DIR_NAME);
    if migrating_dir.exists() {
        fs::remove_dir_all(&migrating_dir)?;
    }

    let (snap, stats) = replay_legacy_wal(legacy_wal)?;
    {
        let (db, meta, floor, log, _raft) = open_db(&migrating_dir)?;
        write_snapshot_to(&db, &meta, &floor, &log, &_raft, &snap, None)?;
        // Drop db before atomic directory rename so lock/handles are cleanly released.
    }

    fs::rename(&migrating_dir, zapdb_dir)?;
    let backup = dir.join(LEGACY_WAL_BACKUP_NAME);
    fs::rename(legacy_wal, &backup)?;
    let _ = fs::remove_file(dir.join(WAL_TMP_FILE_NAME));
    #[cfg(unix)]
    {
        if let Ok(dir_f) = File::open(dir) {
            let _ = dir_f.sync_all();
        }
    }
    eprintln!(
        "quasar zapdb: migrated {} -> {} (rev={}, compact={}, floor={}, log={}, frames={}, truncated_tail={})",
        legacy_wal.display(),
        zapdb_dir.display(),
        snap.current_revision,
        snap.compact_revision,
        snap.floor_entries.len(),
        snap.log_entries.len(),
        stats.frames,
        stats.truncated_tail,
    );
    Ok(())
}

impl ZapdbWal {
    pub fn open(dir: &Path, sync_writes: bool) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let zapdb_dir = dir.join(ZAPDB_DIR_NAME);
        let legacy_fjall_dir = dir.join(LEGACY_FJALL_DIR_NAME);
        let legacy_wal = dir.join(WAL_FILE_NAME);

        if !zapdb_dir.exists() && legacy_fjall_dir.exists() {
            fs::rename(&legacy_fjall_dir, &zapdb_dir)?;
            eprintln!(
                "quasar zapdb: renamed legacy {} -> {} (zero-copy)",
                legacy_fjall_dir.display(),
                zapdb_dir.display(),
            );
        } else if !zapdb_dir.exists() && legacy_wal.exists() {
            migrate_legacy_wal(dir, &legacy_wal, &zapdb_dir)?;
        }

        let (db, meta, floor, log, raft) = open_db(&zapdb_dir)?;
        Ok(Self {
            inner: RwLock::new(Some(ZapdbInner {
                db,
                meta,
                floor,
                log,
                raft,
            })),
            sync_writes,
        })
    }

    pub fn replay(&self) -> io::Result<(SnapshotData, ReplayStats)> {
        let guard = self.inner.read().unwrap();
        let inner = guard
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "quasar zapdb: closed"))?;

        let term = read_u64_be(&inner.meta, META_TERM)?.unwrap_or(0);
        let compact_revision = read_i64_be(&inner.meta, META_COMPACT_REV)?.unwrap_or(0);
        let current_revision = read_i64_be(&inner.meta, META_CURRENT_REV)?.unwrap_or(0);
        let mut last_entry_term = read_u64_be(&inner.meta, META_LAST_ENTRY_TERM)?.unwrap_or(0);

        let mut floor_entries = Vec::new();
        for item in inner.floor.iter() {
            let val = item.value().map_err(zapdb_err)?;
            let rec = decode_entry_bytes(val.as_ref())?;
            floor_entries.push(rec);
        }

        let mut log_entries = Vec::new();
        for item in inner.log.iter() {
            let val = item.value().map_err(zapdb_err)?;
            let rec = decode_entry_bytes(val.as_ref())?;
            if rec.revision == current_revision {
                last_entry_term = rec.term;
            }
            log_entries.push(rec);
        }

        let disk_bytes = inner.db.disk_space().unwrap_or(0);
        let stats = ReplayStats {
            frames: floor_entries.len() + log_entries.len(),
            snapshots: 0,
            log_entries: log_entries.len(),
            compacts: 0,
            truncated_tail: false,
            valid_bytes: disk_bytes,
        };

        Ok((
            SnapshotData {
                term,
                compact_revision,
                current_revision,
                last_entry_term,
                floor_entries,
                log_entries,
            },
            stats,
        ))
    }

    pub fn append_records(
        &self,
        records: &[WalRecord],
        term: u64,
        current_rev: i64,
        last_entry_term: u64,
    ) -> io::Result<()> {
        self.append_records_with(records, term, current_rev, last_entry_term, None)
    }

    /// As `append_records`, with Raft keys committed in the same batch. The
    /// batch is atomic, so a member never holds an applied effect without the
    /// `last_applied` and session record that account for it.
    pub fn append_records_with(
        &self,
        records: &[WalRecord],
        term: u64,
        current_rev: i64,
        last_entry_term: u64,
        extra: Option<&RaftWrite>,
    ) -> io::Result<()> {
        if records.is_empty() && extra.map_or(true, RaftWrite::is_empty) {
            return Ok(());
        }
        let guard = self.inner.read().unwrap();
        let inner = guard
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "quasar zapdb: closed"))?;

        let mut batch = inner.db.batch();
        for rec in records {
            if rec.rec_type == MSG_LOG_ENTRY {
                batch.insert(
                    &inner.log,
                    rec.revision.to_be_bytes(),
                    encode_entry_bytes(rec),
                );
            }
        }
        if !records.is_empty() {
            batch.insert(&inner.meta, META_TERM, term.to_be_bytes());
            batch.insert(&inner.meta, META_CURRENT_REV, current_rev.to_be_bytes());
            batch.insert(
                &inner.meta,
                META_LAST_ENTRY_TERM,
                last_entry_term.to_be_bytes(),
            );
        }
        if let Some(w) = extra {
            stage_raft!(inner.raft, batch, w).map_err(zapdb_err)?;
        }
        batch.commit().map_err(zapdb_err)?;

        let mode = if self.sync_writes {
            PersistMode::SyncData
        } else {
            PersistMode::Buffer
        };
        inner.db.persist(mode).map_err(zapdb_err)?;
        Ok(())
    }

    /// Raft key read.
    pub fn raft_get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let guard = self.inner.read().unwrap();
        let inner = guard.as_ref().ok_or_else(closed)?;
        Ok(inner.raft.get(key).map_err(zapdb_err)?.map(|v| v.as_ref().to_vec()))
    }

    /// Raft keys in `[lo, hi)`, ascending.
    pub fn raft_scan(&self, lo: &[u8], hi: &[u8]) -> io::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let guard = self.inner.read().unwrap();
        let inner = guard.as_ref().ok_or_else(closed)?;
        let mut out = Vec::new();
        for item in inner.raft.range(lo.to_vec()..hi.to_vec()) {
            let (k, v) = item.into_inner().map_err(zapdb_err)?;
            out.push((k.as_ref().to_vec(), v.as_ref().to_vec()));
        }
        Ok(out)
    }

    /// Last raft key in `[lo, hi)`.
    pub fn raft_last(&self, lo: &[u8], hi: &[u8]) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
        let guard = self.inner.read().unwrap();
        let inner = guard.as_ref().ok_or_else(closed)?;
        match inner.raft.range(lo.to_vec()..hi.to_vec()).next_back() {
            None => Ok(None),
            Some(item) => {
                let (k, v) = item.into_inner().map_err(zapdb_err)?;
                Ok(Some((k.as_ref().to_vec(), v.as_ref().to_vec())))
            }
        }
    }

    /// Commit Raft keys and `fsync` before returning, whatever `sync_writes`
    /// says: a vote or a log entry that is not on disk must not be answered.
    pub fn raft_commit_durable(&self, w: &RaftWrite) -> io::Result<()> {
        if w.is_empty() {
            return Ok(());
        }
        let guard = self.inner.read().unwrap();
        let inner = guard.as_ref().ok_or_else(closed)?;
        let mut batch = inner.db.batch();
        stage_raft!(inner.raft, batch, w).map_err(zapdb_err)?;
        batch.commit().map_err(zapdb_err)?;
        inner.db.persist(PersistMode::SyncData).map_err(zapdb_err)?;
        Ok(())
    }

    pub fn compact_prune(
        &self,
        compact_rev: i64,
        promoted_floor: &[WalRecord],
        removed_floor_keys: &[String],
    ) -> io::Result<()> {
        self.compact_prune_with(compact_rev, promoted_floor, removed_floor_keys, None)
    }

    pub fn compact_prune_with(
        &self,
        compact_rev: i64,
        promoted_floor: &[WalRecord],
        removed_floor_keys: &[String],
        extra: Option<&RaftWrite>,
    ) -> io::Result<()> {
        let guard = self.inner.read().unwrap();
        let inner = guard
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "quasar zapdb: closed"))?;

        let mut batch = inner.db.batch();
        for rec in promoted_floor {
            if !rec.deleted {
                batch.insert(&inner.floor, rec.key.as_bytes(), encode_entry_bytes(rec));
            } else {
                batch.remove(&inner.floor, rec.key.as_bytes());
            }
        }
        for key in removed_floor_keys {
            batch.remove(&inner.floor, key.as_bytes());
        }

        let end_key = compact_rev.to_be_bytes();
        for item in inner.log.range(..end_key) {
            let key = item.key().map_err(zapdb_err)?;
            batch.remove(&inner.log, key);
        }

        batch.insert(&inner.meta, META_COMPACT_REV, compact_rev.to_be_bytes());
        if let Some(w) = extra {
            stage_raft!(inner.raft, batch, w).map_err(zapdb_err)?;
        }
        batch.commit().map_err(zapdb_err)?;

        let mode = if self.sync_writes {
            PersistMode::SyncData
        } else {
            PersistMode::Buffer
        };
        inner.db.persist(mode).map_err(zapdb_err)?;
        Ok(())
    }

    pub fn install_snapshot(&self, snap: &SnapshotData) -> io::Result<()> {
        self.install_snapshot_with(snap, None, None)
    }

    /// Replace the state with `snap`. `begin` is committed durably first and
    /// `end` lands in the final batch, so a crash in between leaves `begin`
    /// behind for the caller to find at open and treat the state as unusable.
    pub fn install_snapshot_with(
        &self,
        snap: &SnapshotData,
        begin: Option<&RaftWrite>,
        end: Option<&RaftWrite>,
    ) -> io::Result<()> {
        if let Some(b) = begin {
            self.raft_commit_durable(b)?;
        }
        let guard = self.inner.read().unwrap();
        let inner = guard.as_ref().ok_or_else(closed)?;
        inner.floor.clear().map_err(zapdb_err)?;
        inner.log.clear().map_err(zapdb_err)?;
        write_snapshot_to(&inner.db, &inner.meta, &inner.floor, &inner.log, &inner.raft, snap, end)
    }

    pub fn size(&self) -> i64 {
        let guard = self.inner.read().unwrap();
        guard
            .as_ref()
            .and_then(|inner| inner.db.disk_space().ok())
            .unwrap_or(0) as i64
    }

    pub fn close(&self) -> io::Result<()> {
        let mut guard = self.inner.write().unwrap();
        if let Some(inner) = guard.take() {
            let res = inner.db.persist(PersistMode::SyncAll).map_err(zapdb_err);
            drop(inner);
            return res;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::store::MvccStore;
    use crate::ha::wal::ZapWal;

    #[test]
    fn legacy_wal_auto_migrates_to_zapdb() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();

        // Create a legacy kine.zap.log via ZapWal with 5 entries + compact at 3.
        let (legacy, _) = ZapWal::open(dir, false, |_| Ok(())).unwrap();
        let mut recs = Vec::new();
        for rev in 1..=5i64 {
            recs.push(WalRecord {
                rec_type: MSG_LOG_ENTRY,
                term: 2,
                revision: rev,
                create_revision: rev,
                version: 1,
                lease: 0,
                created: true,
                deleted: false,
                key: format!("/registry/item/{rev}"),
                value: Some(format!("payload-{rev}").into_bytes()),
                compact_revision: 0,
            });
        }
        recs.push(WalRecord {
            rec_type: MSG_COMPACT,
            term: 2,
            revision: 5,
            compact_revision: 3,
            ..Default::default()
        });
        legacy.append(&recs).unwrap();
        legacy.close().unwrap();
        drop(legacy);

        assert!(dir.join(WAL_FILE_NAME).exists());
        assert!(!dir.join(ZAPDB_DIR_NAME).exists());

        // First open via MvccStore triggers automatic migration.
        let store = MvccStore::open(dir, false).expect("migrate legacy wal");
        assert!(dir.join(ZAPDB_DIR_NAME).exists());
        assert!(!dir.join(WAL_FILE_NAME).exists());
        assert!(dir.join(LEGACY_WAL_BACKUP_NAME).exists());
        assert_eq!(store.current_revision(), 5);
        assert_eq!(store.compact_revision(), 3);
        let (_, kv1) = store.get("/registry/item/1", 0, false).unwrap();
        assert_eq!(kv1.unwrap().value, b"payload-1");
        let (_, kv5) = store.get("/registry/item/5", 0, false).unwrap();
        assert_eq!(kv5.unwrap().value, b"payload-5");
        store.close().unwrap();
        drop(store);

        // Second open reads directly from fjall/ and matches state identically.
        let store2 = MvccStore::open(dir, false).expect("reopen zapdb");
        assert_eq!(store2.current_revision(), 5);
        assert_eq!(store2.compact_revision(), 3);
        let (_, kv1_after) = store2.get("/registry/item/1", 0, false).unwrap();
        assert_eq!(kv1_after.unwrap().value, b"payload-1");
        let (_, kv5_after) = store2.get("/registry/item/5", 0, false).unwrap();
        assert_eq!(kv5_after.unwrap().value, b"payload-5");
        store2.close().unwrap();
    }

    #[test]
    fn production_wal_to_zapdb_migration() {
        let dir = Path::new("/tmp/test-fjall-mig");
        let legacy = dir.join(WAL_FILE_NAME);
        if !legacy.exists() {
            eprintln!("skipping production_wal_to_zapdb_migration: {} not present", legacy.display());
            return;
        }
        let orig_bytes = fs::metadata(&legacy).unwrap().len();
        let (expected_snap, stats) = replay_legacy_wal(&legacy).expect("replay legacy wal");
        assert!(!stats.truncated_tail, "unexpected truncated tail in production WAL");

        let store = MvccStore::open(dir, false).expect("open & migrate production WAL");
        assert!(dir.join(ZAPDB_DIR_NAME).exists());
        assert!(dir.join(LEGACY_WAL_BACKUP_NAME).exists());
        assert!(!legacy.exists());
        assert_eq!(store.current_revision(), expected_snap.current_revision);
        assert_eq!(store.compact_revision(), expected_snap.compact_revision);
        let zapdb_bytes = store.db_size() as u64;
        store.close().unwrap();
        drop(store);

        // Reopen purely from fjall/
        let store2 = MvccStore::open(dir, false).expect("reopen migrated zapdb/");
        assert_eq!(store2.current_revision(), expected_snap.current_revision);
        assert_eq!(store2.compact_revision(), expected_snap.compact_revision);
        let zapdb_bytes_reopen = store2.db_size() as u64;
        eprintln!(
            "production WAL->ZAPDB migration OK: rev={} compact={} floor={} log={} orig_bytes={} zapdb_bytes={} reopen_bytes={}",
            store2.current_revision(),
            store2.compact_revision(),
            expected_snap.floor_entries.len(),
            expected_snap.log_entries.len(),
            orig_bytes,
            zapdb_bytes,
            zapdb_bytes_reopen,
        );
        assert!(
            zapdb_bytes_reopen < orig_bytes,
            "expected fjall ({zapdb_bytes_reopen}) < legacy WAL ({orig_bytes})"
        );
        store2.close().unwrap();
    }

    #[test]
    fn legacy_fjall_dir_auto_renames_to_zapdb() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path();
        {
            let store = MvccStore::open(dir, false).expect("open initial zapdb");
            let rec = WalRecord {
                rec_type: MSG_LOG_ENTRY,
                term: 1,
                revision: 1,
                create_revision: 1,
                version: 1,
                lease: 0,
                created: true,
                deleted: false,
                key: "/rename/test".to_string(),
                value: Some(b"preserved".to_vec()),
                compact_revision: 0,
            };
            store.commit_records(&[rec]).expect("commit_records");
            store.close().expect("close");
        }
        // Simulate pre-upgrade on-disk layout (`dir/fjall`).
        fs::rename(dir.join(ZAPDB_DIR_NAME), dir.join(LEGACY_FJALL_DIR_NAME)).expect("rename to fjall");
        assert!(dir.join(LEGACY_FJALL_DIR_NAME).exists());
        assert!(!dir.join(ZAPDB_DIR_NAME).exists());

        // Reopen must atomically rename `fjall/` -> `zapdb/` and preserve all data.
        let store2 = MvccStore::open(dir, false).expect("reopen with auto-rename");
        assert!(dir.join(ZAPDB_DIR_NAME).exists());
        assert!(!dir.join(LEGACY_FJALL_DIR_NAME).exists());
        let (_, kv) = store2.get("/rename/test", 0, false).expect("get");
        assert_eq!(kv.expect("kv").value, b"preserved");
    }
}

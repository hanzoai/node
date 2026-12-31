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

use crate::ha::hardstate::DbStopped;
use crate::ha::store::{key_fits, snapshot_fits};
use crate::ha::wal::{ReplayStats, WAL_FILE_NAME, WAL_TMP_FILE_NAME};
use crate::ha::zap::{
    decode_snapshot_payload, decode_wal_record, encode_wal_record, read_entry_payload, read_frame,
    write_entry_payload_into, BinReader, SnapshotData, WalRecord, MSG_COMPACT, MSG_LOG_ENTRY,
    MSG_SNAPSHOT,
};
use zapdb::{Database, Keyspace, KeyspaceCreateOptions, PersistMode};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::sync::RwLock;

pub const ZAPDB_DIR_NAME: &str = "zapdb";
pub const LEGACY_FJALL_DIR_NAME: &str = "fjall";
pub const LEGACY_WAL_BACKUP_NAME: &str = "kine.zap.log.pre-zapdb";
const MIGRATING_DIR_NAME: &str = "zapdb.migrating";

const KS_META: &str = "meta";
const KS_FLOOR: &str = "floor";
const KS_LOG: &str = "log";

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
}

pub(super) struct FloorSnapshot(zapdb::Iter);

impl FloorSnapshot {
    /// The MVCC tree and the disk floor use the same bytewise key order.
    /// Walk once, skipping inline values without copying them into a map.
    pub(super) fn read(&mut self, key: &str) -> io::Result<WalRecord> {
        for item in self.0.by_ref() {
            let (stored, value) = item.into_inner().map_err(zapdb_err)?;
            let bytes: &[u8] = stored.as_ref();
            match bytes.cmp(key.as_bytes()) {
                std::cmp::Ordering::Less => continue,
                std::cmp::Ordering::Greater => break,
                std::cmp::Ordering::Equal => return decode_entry_bytes(value.as_ref()),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "quasar zapdb: missing snapshot floor key",
        ))
    }
}

pub struct ZapdbWal {
    inner: RwLock<Option<ZapdbInner>>,
    zapdb_dir: PathBuf,
    sync_writes: bool,
}

fn zapdb_err(err: zapdb::Error) -> io::Error {
    match err {
        zapdb::Error::Locked => io::Error::new(io::ErrorKind::WouldBlock, "zapdb database locked"),
        zapdb::Error::Io(e) => e,
        zapdb::Error::Poisoned => io::Error::other(DbStopped),
        other => io::Error::other(format!("zapdb: {other}")),
    }
}

#[inline]
fn encode_entry_bytes(rec: &WalRecord) -> Vec<u8> {
    encode_wal_record(rec).payload
}

#[inline]
fn decode_entry_bytes(bytes: &[u8]) -> io::Result<WalRecord> {
    let mut r = BinReader::new(bytes);
    read_entry_payload(&mut r)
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

const DEFAULT_ZAPDB_CACHE_BYTES: u64 = 16 * 1024 * 1024;
const ZAPDB_WRITE_BUF_BYTES: u64 = 16 * 1024 * 1024;
const ZAPDB_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;

fn parse_zapdb_cache_bytes(primary: Option<&str>, legacy: Option<&str>) -> u64 {
    primary
        .or(legacy)
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&mb| mb >= 4)
        .map(|mb| mb.saturating_mul(1024 * 1024))
        .unwrap_or(DEFAULT_ZAPDB_CACHE_BYTES)
}

fn zapdb_cache_bytes() -> u64 {
    let primary = std::env::var("QUASAR_ZAPDB_CACHE_MB").ok();
    let legacy = std::env::var("HANZO_HA_ZAPDB_CACHE_MB").ok();
    parse_zapdb_cache_bytes(primary.as_deref(), legacy.as_deref())
}

fn parse_zapdb_pin_lookup_blocks(raw: Option<&str>) -> bool {
    raw.map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

fn zapdb_pin_lookup_blocks() -> bool {
    let raw = std::env::var("QUASAR_ZAPDB_PIN_LOOKUP_BLOCKS").ok();
    parse_zapdb_pin_lookup_blocks(raw.as_deref())
}

fn open_db(path: &Path) -> io::Result<(Database, Keyspace, Keyspace, Keyspace)> {
    let db = Database::builder(path)
        .cache_size(zapdb_cache_bytes())
        // Leave cold floor table lookup blocks unpinned by default to trim resident RssAnon;
        // opt in explicitly via `QUASAR_ZAPDB_PIN_LOOKUP_BLOCKS=1` when profiling demands it.
        .pin_lookup_blocks(zapdb_pin_lookup_blocks())
        .max_write_buffer_size(Some(ZAPDB_WRITE_BUF_BYTES))
        .max_journaling_size(ZAPDB_JOURNAL_BYTES)
        .open()
        .map_err(zapdb_err)?;
    let meta = db
        .keyspace(KS_META, KeyspaceCreateOptions::default)
        .map_err(zapdb_err)?;
    let floor = db
        .keyspace(KS_FLOOR, KeyspaceCreateOptions::default)
        .map_err(zapdb_err)?;
    let log = db
        .keyspace(KS_LOG, KeyspaceCreateOptions::default)
        .map_err(zapdb_err)?;
    Ok((db, meta, floor, log))
}

/// The floor keyspace is keyed by the entry's own key, which the database holds
/// at 1 to 65535 bytes; it refuses to build a batch with any other.
fn floor_keys_fit<'a>(mut recs: impl Iterator<Item = &'a WalRecord>) -> io::Result<()> {
    if recs.all(|r| key_fits(&r.key)) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "quasar zapdb: an entry's key is outside 1..=65535 bytes",
    ))
}

fn write_snapshot_to(
    db: &Database,
    meta: &Keyspace,
    floor: &Keyspace,
    log: &Keyspace,
    snap: &SnapshotData,
) -> io::Result<()> {
    floor_keys_fit(snap.floor_entries.iter())?;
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
    meta_batch.commit().map_err(zapdb_err)?;
    db.persist(PersistMode::SyncAll).map_err(zapdb_err)?;
    Ok(())
}

/// Replaces everything in `floor` and `log` with `snap` in one write batch. The
/// batch is journaled whole or not at all: after a crash the store holds the
/// previous contents or the snapshot, never a mix of the two. Keys the snapshot
/// does not carry are removed in the same batch; keys it does carry are
/// overwritten, so no key is both removed and written.
fn replace_snapshot_in(
    db: &Database,
    meta: &Keyspace,
    floor: &Keyspace,
    log: &Keyspace,
    snap: &SnapshotData,
) -> io::Result<()> {
    if !snapshot_fits(snap) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "quasar zapdb: invalid snapshot key or log revision",
        ));
    }
    let kept_floor: HashSet<&[u8]> = snap
        .floor_entries
        .iter()
        .filter(|rec| !rec.deleted)
        .map(|rec| rec.key.as_bytes())
        .collect();
    let kept_log: HashSet<[u8; 8]> = snap
        .log_entries
        .iter()
        .map(|rec| rec.revision.to_be_bytes())
        .collect();

    let mut batch = db.batch();
    for item in floor.iter() {
        let key = item.key().map_err(zapdb_err)?;
        let bytes: &[u8] = key.as_ref();
        if !kept_floor.contains(bytes) {
            batch.remove(floor, key);
        }
    }
    for item in log.iter() {
        let key = item.key().map_err(zapdb_err)?;
        let bytes: &[u8] = key.as_ref();
        let stale = match <[u8; 8]>::try_from(bytes) {
            Ok(rev) => !kept_log.contains(&rev),
            Err(_) => true,
        };
        if stale {
            batch.remove(log, key);
        }
    }
    for rec in snap.floor_entries.iter().filter(|rec| !rec.deleted) {
        batch.insert(floor, rec.key.as_bytes(), encode_entry_bytes(rec));
    }
    for rec in &snap.log_entries {
        batch.insert(log, rec.revision.to_be_bytes(), encode_entry_bytes(rec));
    }
    batch.insert(meta, META_TERM, snap.term.to_be_bytes());
    batch.insert(meta, META_COMPACT_REV, snap.compact_revision.to_be_bytes());
    batch.insert(meta, META_CURRENT_REV, snap.current_revision.to_be_bytes());
    batch.insert(
        meta,
        META_LAST_ENTRY_TERM,
        snap.last_entry_term.to_be_bytes(),
    );
    batch.commit().map_err(zapdb_err)?;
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
        let (db, meta, floor, log) = open_db(&migrating_dir)?;
        write_snapshot_to(&db, &meta, &floor, &log, &snap)?;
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

        let (db, meta, floor, log) = open_db(&zapdb_dir)?;
        Ok(Self {
            inner: RwLock::new(Some(ZapdbInner {
                db,
                meta,
                floor,
                log,
            })),
            zapdb_dir,
            sync_writes,
        })
    }

    /// Closes the database and opens it again from what is on disk. Used after
    /// the database stopped itself, which it does for good.
    pub fn reopen(&self) -> io::Result<()> {
        let mut guard = self.inner.write().unwrap();
        drop(guard.take());
        let (db, meta, floor, log) = open_db(&self.zapdb_dir)?;
        *guard = Some(ZapdbInner {
            db,
            meta,
            floor,
            log,
        });
        Ok(())
    }

    /// Read the durable payload value for a compacted floor key directly from `zapdb.floor`.
    pub fn read_floor_value(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        let guard = self.inner.read().unwrap();
        let inner = guard
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "quasar zapdb: closed"))?;
        match inner.floor.get(key.as_bytes()).map_err(zapdb_err)? {
            Some(raw) => {
                let rec = decode_entry_bytes(raw.as_ref())?;
                Ok(rec.value)
            }
            None => Ok(None),
        }
    }

    /// The iterator pins its ZAPDB sequence number until hydration finishes.
    pub(super) fn floor_snapshot(&self) -> io::Result<FloorSnapshot> {
        let guard = self.inner.read().unwrap();
        let inner = guard
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "quasar zapdb: closed"))?;
        Ok(FloorSnapshot(inner.floor.iter()))
    }

    /// Bounded sequential scan of `zapdb.floor` across `[start, end_inclusive]`
    /// returning only records whose keys are in `wanted`, skipping decode/alloc
    /// for all other keys and stopping as soon as all wanted keys are loaded.
    pub fn read_floor_subset(
        &self,
        start: &str,
        end_inclusive: &str,
        wanted: &HashSet<&str>,
    ) -> io::Result<std::collections::HashMap<String, Option<Vec<u8>>>> {
        use std::ops::Bound;
        if wanted.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let guard = self.inner.read().unwrap();
        let inner = guard
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "quasar zapdb: closed"))?;
        let mut out = std::collections::HashMap::with_capacity(wanted.len());
        let range = inner
            .floor
            .range::<&[u8], _>((
                Bound::Included(start.as_bytes()),
                Bound::Included(end_inclusive.as_bytes()),
            ));
        for item in range {
            let (_key, Some(val)) = item
                .into_inner_if(|k| {
                    std::str::from_utf8(k.as_ref())
                        .ok()
                        .is_some_and(|s| wanted.contains(s))
                })
                .map_err(zapdb_err)?
            else {
                continue;
            };
            let rec = decode_entry_bytes(val.as_ref())?;
            out.insert(rec.key, rec.value);
            if out.len() >= wanted.len() {
                break;
            }
        }
        Ok(out)
    }

    pub fn replay(&self) -> io::Result<(SnapshotData, ReplayStats)> {
        let (snap, stats, _) = self.replay_inner(0)?;
        Ok((snap, stats))
    }

    /// Replay for `MvccStore` startup/recovery: drops in-memory `value` payloads for
    /// non-deleted floor entries with `value.len() >= offload_min_bytes` (when > 0) so
    /// cold compacted keys (e.g. hundreds of thousands of QuasarTree znodes) do
    /// not materialize uncompressed in RAM; their keys are returned in `offloaded`.
    pub fn replay_index(
        &self,
        offload_min_bytes: usize,
    ) -> io::Result<(SnapshotData, ReplayStats, HashSet<String>)> {
        self.replay_inner(offload_min_bytes)
    }

    fn replay_inner(
        &self,
        offload_min_bytes: usize,
    ) -> io::Result<(SnapshotData, ReplayStats, HashSet<String>)> {
        let guard = self.inner.read().unwrap();
        let inner = guard
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "quasar zapdb: closed"))?;

        let term = read_u64_be(&inner.meta, META_TERM)?.unwrap_or(0);
        let compact_revision = read_i64_be(&inner.meta, META_COMPACT_REV)?.unwrap_or(0);
        let current_revision = read_i64_be(&inner.meta, META_CURRENT_REV)?.unwrap_or(0);
        if !(0..=current_revision).contains(&compact_revision) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "quasar zapdb: invalid compact or current revision",
            ));
        }
        let mut last_entry_term = read_u64_be(&inner.meta, META_LAST_ENTRY_TERM)?.unwrap_or(0);

        let mut floor_entries = Vec::new();
        let mut offloaded = HashSet::new();
        for item in inner.floor.iter() {
            let val = item.value().map_err(zapdb_err)?;
            let mut rec = decode_entry_bytes(val.as_ref())?;
            if offload_min_bytes > 0
                && !rec.deleted
                && rec
                    .value
                    .as_ref()
                    .is_some_and(|v| v.len() >= offload_min_bytes)
            {
                offloaded.insert(rec.key.clone());
                rec.value = None;
            }
            floor_entries.push(rec);
        }

        let mut log_entries = Vec::new();
        // Ignore obsolete keys below the authoritative floor. Ordered,
        // unique physical keys must name the revisions in their payloads.
        for item in inner.log.range(compact_revision.to_be_bytes()..) {
            let (key, val) = item.into_inner().map_err(zapdb_err)?;
            let rec = decode_entry_bytes(val.as_ref())?;
            let bytes: &[u8] = key.as_ref();
            if rec.revision <= 0
                || rec.revision > current_revision
                || bytes != rec.revision.to_be_bytes().as_slice()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "quasar zapdb: invalid retained log revision",
                ));
            }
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
            offloaded,
        ))
    }

    pub fn append_records<R: std::borrow::Borrow<WalRecord>>(
        &self,
        records: &[R],
        term: u64,
        current_rev: i64,
        last_entry_term: u64,
    ) -> io::Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let guard = self.inner.read().unwrap();
        let inner = guard
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "quasar zapdb: closed"))?;

        let mut batch = inner.db.batch();
        let mut scratch = Vec::with_capacity(512);
        for rec in records {
            let rec = rec.borrow();
            if rec.rec_type == MSG_LOG_ENTRY {
                scratch.clear();
                write_entry_payload_into(&mut scratch, rec);
                batch.insert(
                    &inner.log,
                    rec.revision.to_be_bytes(),
                    scratch.as_slice(),
                );
            }
        }
        batch.insert(&inner.meta, META_TERM, term.to_be_bytes());
        batch.insert(&inner.meta, META_CURRENT_REV, current_rev.to_be_bytes());
        batch.insert(
            &inner.meta,
            META_LAST_ENTRY_TERM,
            last_entry_term.to_be_bytes(),
        );
        batch.commit().map_err(zapdb_err)?;

        let mode = if self.sync_writes {
            PersistMode::SyncData
        } else {
            PersistMode::Buffer
        };
        inner.db.persist(mode).map_err(zapdb_err)?;
        Ok(())
    }

    pub fn compact_prune(
        &self,
        compact_rev: i64,
        promoted_floor: &[WalRecord],
        removed_floor_keys: &[String],
    ) -> io::Result<()> {
        let guard = self.inner.read().unwrap();
        let inner = guard
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "quasar zapdb: closed"))?;

        floor_keys_fit(promoted_floor.iter())?;
        if !removed_floor_keys.iter().all(|k| key_fits(k)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "quasar zapdb: an entry's key is outside 1..=65535 bytes",
            ));
        }
        let mut batch = inner.db.batch();
        let mut scratch = Vec::with_capacity(512);
        for rec in promoted_floor {
            if !rec.deleted {
                scratch.clear();
                write_entry_payload_into(&mut scratch, rec);
                batch.insert(&inner.floor, rec.key.as_bytes(), scratch.as_slice());
            } else {
                batch.remove(&inner.floor, rec.key.as_bytes());
            }
        }
        for key in removed_floor_keys {
            batch.remove(&inner.floor, key.as_bytes());
        }

        // The floor belongs to this database image. A snapshot can replace it
        // with an earlier one even at the same current revision. Seek actual
        // keys, never manufacture a delete per revision across a gap.
        let previous = read_i64_be(&inner.meta, META_COMPACT_REV)?.unwrap_or(0);
        if previous < 0 || compact_rev <= previous {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "quasar zapdb: compaction must advance the current floor",
            ));
        }
        for item in inner.log.range(previous.to_be_bytes()..compact_rev.to_be_bytes()) {
            let key = item.key().map_err(zapdb_err)?;
            batch.remove(&inner.log, key);
        }

        batch.insert(&inner.meta, META_COMPACT_REV, compact_rev.to_be_bytes());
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
        let guard = self.inner.read().unwrap();
        let inner = guard
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "quasar zapdb: closed"))?;
        replace_snapshot_in(&inner.db, &inner.meta, &inner.floor, &inner.log, snap)
    }

    pub fn sync_writes(&self) -> bool {
        self.sync_writes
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

    fn log_record(term: u64, revision: i64, key: &str, value: &str) -> WalRecord {
        WalRecord {
            rec_type: MSG_LOG_ENTRY,
            term,
            revision,
            create_revision: revision,
            version: 1,
            created: true,
            key: key.to_string(),
            value: Some(value.as_bytes().to_vec()),
            ..Default::default()
        }
    }

    #[test]
    fn pruning_removes_only_the_obsolete_prefix_and_replay_starts_at_the_floor() {
        let dir = tempfile::tempdir().unwrap();
        let wal = ZapdbWal::open(dir.path(), true).unwrap();
        let records = [
            log_record(1, 1, "/a", "a"),
            log_record(1, 2, "/b", "b"),
            log_record(1, 3, "/c", "c"),
        ];
        wal.append_records(&records, 1, 3, 1).unwrap();
        wal.compact_prune(2, &records[..1], &[]).unwrap();
        wal.compact_prune(3, &records[1..2], &[]).unwrap();
        assert!(wal.compact_prune(2, &[], &[]).is_err());
        {
            // Inspect the actual keyspace before applying the replay filter.
            let guard = wal.inner.read().unwrap();
            let log = &guard.as_ref().unwrap().log;
            assert_eq!(log.iter().count(), 1);
            assert!(log.get(3_i64.to_be_bytes()).unwrap().is_some());
        }
        // Even a residual physical record must not revive compacted history.
        wal.append_records(&records[..1], 1, 3, 1).unwrap();
        wal.reopen().unwrap();
        let (snap, _) = wal.replay().unwrap();
        assert_eq!(snap.floor_entries.len(), 2);
        assert_eq!(snap.log_entries.len(), 1);
        assert_eq!(snap.log_entries[0].revision, 3);
        wal.close().unwrap();
    }

    #[test]
    fn replay_refuses_bad_bounds_and_mismatched_retained_revisions() {
        let dir = tempfile::tempdir().unwrap();
        let wal = ZapdbWal::open(dir.path(), true).unwrap();
        assert_eq!(wal.replay().unwrap().0.current_revision, 0);
        let a = log_record(1, 1, "/a", "a");
        let b = log_record(1, 2, "/b", "b");
        wal.append_records(&[&a, &b], 1, 2, 1).unwrap();
        for (floor, current, first) in [
            (-1_i64, 2_i64, &a),
            (3, 2, &a),
            (0, -1, &a),
            (0, 1, &a),
            (0, 2, &b),
        ] {
            {
                let guard = wal.inner.read().unwrap();
                let inner = guard.as_ref().unwrap();
                let mut batch = inner.db.batch();
                batch.insert(&inner.meta, META_COMPACT_REV, floor.to_be_bytes());
                batch.insert(&inner.meta, META_CURRENT_REV, current.to_be_bytes());
                batch.insert(&inner.log, 1_i64.to_be_bytes(), encode_entry_bytes(first));
                batch.commit().unwrap();
            }
            assert!(matches!(wal.replay(), Err(e) if e.kind() == io::ErrorKind::InvalidData));
        }
        wal.close().unwrap();
    }

    fn copy_dir(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for item in fs::read_dir(from).unwrap() {
            let item = item.unwrap();
            let dest = to.join(item.file_name());
            if item.file_type().unwrap().is_dir() {
                copy_dir(&item.path(), &dest);
            } else {
                fs::copy(item.path(), dest).unwrap();
            }
        }
    }

    fn journal_of(dir: &Path) -> std::path::PathBuf {
        let mut journals: Vec<_> = fs::read_dir(dir.join(ZAPDB_DIR_NAME))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "jnl"))
            .collect();
        journals.sort_by_key(|p| {
            p.file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
        });
        journals.pop().expect("a journal file")
    }

    /// Replaces a store of 20 entries at term 1 with a snapshot of 30 others at
    /// term 2, and returns the directory as a crash right after the install
    /// would leave it.
    fn installed_image(image: &Path) {
        let (live, donor_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let store = MvccStore::open(live.path(), true).unwrap();
        for rev in 1..=20 {
            store
                .commit_records(&[log_record(1, rev, &format!("/old/{rev}"), "old")])
                .unwrap();
        }
        let donor = MvccStore::open(donor_dir.path(), true).unwrap();
        for rev in 1..=30 {
            donor
                .commit_records(&[log_record(2, rev, &format!("/new/{rev}"), "new")])
                .unwrap();
        }
        let snap = donor.sync_payload(0, true).unwrap().snapshot.unwrap();
        assert!(store.install_snapshot(&snap).unwrap());
        // The store is still open: the copy is what is on disk, nothing more.
        copy_dir(live.path(), image);
    }

    #[test]
    fn an_installed_snapshot_replaces_the_store_exactly() {
        let image = tempfile::tempdir().unwrap();
        installed_image(image.path());
        let store = MvccStore::open(image.path(), true).unwrap();
        assert_eq!((store.current_revision(), store.meta().0), (30, 2));
        assert!(store.get("/new/30", 0, false).unwrap().1.is_some());
        assert!(
            store.get("/old/1", 0, false).unwrap().1.is_none(),
            "a key the snapshot does not carry survived the install"
        );
    }

    #[test]
    fn a_crash_inside_a_snapshot_install_leaves_the_previous_store() {
        let image = tempfile::tempdir().unwrap();
        installed_image(image.path());
        // The crash tore the end of the last journal write. The journal is
        // pre-allocated, so the end of the write is its last non-zero byte.
        let journal = journal_of(image.path());
        let written = fs::read(&journal).unwrap();
        let end = written.iter().rposition(|b| *b != 0).expect("the install is in the journal") + 1;
        fs::OpenOptions::new()
            .write(true)
            .open(&journal)
            .unwrap()
            .set_len(end as u64 - 24)
            .unwrap();

        let store = MvccStore::open(image.path(), true).unwrap();
        assert_eq!(store.current_revision(), 20, "the install was half applied");
        assert_eq!(store.meta().0, 1);
        for rev in 1..=20 {
            let (_, kv) = store.get(&format!("/old/{rev}"), 0, false).unwrap();
            assert_eq!(kv.unwrap().value, b"old");
        }
        assert!(
            store.get("/new/1", 0, false).unwrap().1.is_none(),
            "a key of the snapshot appeared without the rest"
        );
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

    #[test]
    fn zapdb_memory_defaults_trim_cache_and_unpin_cold_lookup_blocks() {
        assert_eq!(parse_zapdb_cache_bytes(None, None), 16 * 1024 * 1024);
        assert_eq!(parse_zapdb_cache_bytes(Some("8"), None), 8 * 1024 * 1024);
        assert_eq!(parse_zapdb_cache_bytes(Some("24"), Some("64")), 24 * 1024 * 1024);
        assert_eq!(parse_zapdb_cache_bytes(None, Some("32")), 32 * 1024 * 1024);
        assert_eq!(parse_zapdb_cache_bytes(Some("2"), None), 16 * 1024 * 1024);
        assert!(!parse_zapdb_pin_lookup_blocks(None));
        assert!(!parse_zapdb_pin_lookup_blocks(Some("0")));
        assert!(parse_zapdb_pin_lookup_blocks(Some("1")));
        assert!(parse_zapdb_pin_lookup_blocks(Some("true")));
    }
}

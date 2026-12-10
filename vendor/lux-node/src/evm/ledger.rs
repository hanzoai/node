// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! The accepted chain, on disk via ZAPDB v3 (`dir/evm.zapdb`).
//!
//! Backed by three keyspaces:
//! - `blocks`: 8-byte BE virtual offset (`Span::at`) -> block payload bytes
//! - `receipts`: 8-byte BE virtual offset (`Span::at`) -> receipts payload bytes
//! - `meta`: `"blocks.loose"` -> 8-byte BE virtual offset of an open unwaited run
//!
//! On first open of a legacy directory containing flat `blocks`/`receipts` files
//! (and no `evm.zapdb`), `Ledger::open` auto-migrates all whole records into
//! `evm.zapdb` and renames the legacy files to `*.pre-zapdb`.

use std::fs::{DirBuilder, File};
use std::io::{self, BufReader, Read};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use zapdb::{Database, Keyspace, PersistMode};

use crate::storage::{zapdb_err, legacy_backup, open_db, open_keyspace};

const DB_DIR_NAME: &str = "evm.zapdb";
const KS_BLOCKS: &str = "blocks";
const KS_RECEIPTS: &str = "receipts";
const KS_META: &str = "meta";
const META_BLOCKS_LOOSE: &[u8] = b"blocks.loose";

/// Where a record is: the virtual offset of its length prefix, and its payload's size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Span {
    pub at: u64,
    pub len: u32,
}

struct ZapdbRecords {
    db: Database,
    ks: Keyspace,
    meta: Keyspace,
}

enum Backing {
    Zapdb(ZapdbRecords),
    Memory(Vec<u8>),
}

/// One record stream (`blocks` or `receipts`), or the same held in memory for a
/// chain that keeps nothing across a restart.
pub(super) struct Records {
    backing: Backing,
    /// Where the last whole record ends. The next one is written here.
    end: u64,
    /// Whether a write waits for the device before it counts.
    durable: bool,
    /// A write or sync failed; nothing more is written until reopened.
    broken: bool,
    /// Where the open run of unwaited writes begins, if any.
    loose: Option<u64>,
}

impl Records {
    fn memory() -> Self {
        Self {
            backing: Backing::Memory(Vec::new()),
            end: 0,
            durable: false,
            broken: false,
            loose: None,
        }
    }

    fn from_zapdb(db: Database, ks: Keyspace, meta: Keyspace, durable: bool, loose: Option<u64>) -> Self {
        Self {
            backing: Backing::Zapdb(ZapdbRecords { db, ks, meta }),
            end: 0,
            durable,
            broken: false,
            loose,
        }
    }

    /// Where a run of records written without waiting began, if one was open
    /// when the store was last written.
    pub fn loose(&self) -> Option<u64> {
        self.loose
    }

    /// Wait for the device to hold every record written, and end the run of
    /// unwaited ones.
    pub fn sync(&mut self) -> io::Result<()> {
        let Backing::Zapdb(fr) = &self.backing else {
            return Ok(());
        };
        if self.loose.is_none() {
            return Ok(());
        }
        if let Err(e) = fr.db.persist(PersistMode::SyncData) {
            self.broken = true;
            return Err(zapdb_err(e));
        }
        fr.meta.remove(META_BLOCKS_LOOSE).map_err(zapdb_err)?;
        if let Err(e) = fr.db.persist(PersistMode::SyncAll) {
            self.broken = true;
            return Err(zapdb_err(e));
        }
        self.loose = None;
        Ok(())
    }

    /// Read the records from the start, one at a time.
    pub fn scan(&self) -> io::Result<Scan> {
        match &self.backing {
            Backing::Zapdb(fr) => Scan::from_keyspace(&fr.ks),
            Backing::Memory(_) => Ok(Scan::empty()),
        }
    }

    /// Cut the stream at `at`, a record boundary, and write from there on.
    pub fn cut(&mut self, at: u64) -> io::Result<()> {
        match &mut self.backing {
            Backing::Zapdb(fr) => {
                let mut to_remove = Vec::new();
                for guard in fr.ks.range(at.to_be_bytes()..) {
                    let k = guard.key().map_err(zapdb_err)?;
                    to_remove.push(k);
                }
                if !to_remove.is_empty() {
                    let mut batch = fr.db.batch();
                    for k in to_remove {
                        batch.remove(&fr.ks, k);
                    }
                    batch.commit().map_err(zapdb_err)?;
                    if self.durable {
                        fr.db.persist(PersistMode::SyncData).map_err(zapdb_err)?;
                    }
                }
            }
            Backing::Memory(v) => v.truncate(at as usize),
        }
        self.end = at;
        Ok(())
    }

    /// Write one record where the last whole one ends. With `wait`, and on a
    /// durable stream, it is on the device before this returns — and so is
    /// every record before it. Without, it is part of a run [`Records::sync`]
    /// ends.
    pub fn append(&mut self, payload: &[u8], wait: bool) -> io::Result<Span> {
        if self.broken {
            return Err(io::Error::other(
                "an earlier write to this file could not be undone; it takes nothing more until it is reopened",
            ));
        }
        let len = u32::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a record over 4 GiB"))?;
        let at = self.end;
        match &mut self.backing {
            Backing::Memory(v) => {
                v.extend_from_slice(&len.to_be_bytes());
                v.extend_from_slice(payload);
            }
            Backing::Zapdb(fr) => {
                if self.durable && !wait && self.loose.is_none() {
                    fr.meta
                        .insert(META_BLOCKS_LOOSE, at.to_be_bytes())
                        .map_err(zapdb_err)?;
                    fr.db.persist(PersistMode::SyncAll).map_err(zapdb_err)?;
                    self.loose = Some(at);
                }
                if let Err(e) = fr.ks.insert(at.to_be_bytes(), payload) {
                    self.broken = true;
                    return Err(zapdb_err(e));
                }
            }
        }
        if self.durable && wait {
            self.sync_all()?;
        }
        self.end = at + 4 + u64::from(len);
        Ok(Span { at, len })
    }

    /// A waited write: this record and every one before it on the device, and
    /// any open run ended by it.
    fn sync_all(&mut self) -> io::Result<()> {
        if self.loose.is_some() {
            return self.sync();
        }
        if let Backing::Zapdb(fr) = &self.backing {
            if let Err(e) = fr.db.persist(PersistMode::SyncData) {
                self.broken = true;
                return Err(zapdb_err(e));
            }
        }
        Ok(())
    }

    /// The payload of the record at `span`.
    pub fn read(&self, span: Span) -> io::Result<Vec<u8>> {
        let from = span.at + 4;
        let to = from + u64::from(span.len);
        if to > self.end {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "past the last record"));
        }
        match &self.backing {
            Backing::Memory(v) => Ok(v[from as usize..to as usize].to_vec()),
            Backing::Zapdb(fr) => whole(&fr.ks, span),
        }
    }
}

/// A pass over a stream's records, oldest first.
pub(super) struct Scan {
    iter: Option<zapdb::Iter>,
    peeked: Option<io::Result<(Span, Vec<u8>)>>,
}

impl Scan {
    fn empty() -> Self {
        Self { iter: None, peeked: None }
    }

    fn from_keyspace(ks: &Keyspace) -> io::Result<Self> {
        let mut iter = ks.iter();
        let peeked = advance_iter(&mut iter);
        Ok(Self { iter: Some(iter), peeked })
    }

    /// The next whole record, or `None` where the whole records stop.
    pub fn next(&mut self) -> io::Result<Option<(Span, Vec<u8>)>> {
        let current = self.peeked.take();
        if let Some(iter) = self.iter.as_mut() {
            self.peeked = advance_iter(iter);
            if self.peeked.is_none() {
                self.iter = None;
            }
        }
        match current {
            Some(Ok(item)) => Ok(Some(item)),
            Some(Err(e)) => {
                self.iter = None;
                self.peeked = None;
                Err(e)
            }
            None => Ok(None),
        }
    }

    /// Whether the record just returned is the last thing in the stream.
    pub fn at_end(&self) -> bool {
        self.peeked.is_none()
    }

    /// Stop reading, so the stream can be cut and written from here.
    pub fn stop(&mut self) {
        self.iter = None;
        self.peeked = None;
    }
}

fn advance_iter(iter: &mut zapdb::Iter) -> Option<io::Result<(Span, Vec<u8>)>> {
    let guard = iter.next()?;
    match guard.into_inner() {
        Ok((k, v)) => {
            let Ok(arr) = <[u8; 8]>::try_from(k.as_ref()) else {
                return Some(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid record offset key in evm.zapdb",
                )));
            };
            let at = u64::from_be_bytes(arr);
            let payload = v.to_vec();
            let Ok(len) = u32::try_from(payload.len()) else {
                return Some(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "record payload exceeds 4 GiB",
                )));
            };
            Some(Ok((Span { at, len }, payload)))
        }
        Err(e) => Some(Err(zapdb_err(e))),
    }
}

/// The chain's two streams.
pub(super) struct Ledger {
    pub blocks: Records,
    pub receipts: Records,
}

/// Second handles on the chain's two keyspaces, for reading records without the
/// lock that guards writing them.
pub(super) struct Files {
    blocks: Keyspace,
    receipts: Keyspace,
}

impl Files {
    /// The payload of the block record at `span`.
    pub fn block(&self, span: Span) -> io::Result<Vec<u8>> {
        whole(&self.blocks, span)
    }

    /// The payload of the receipts record at `span`.
    pub fn receipts(&self, span: Span) -> io::Result<Vec<u8>> {
        whole(&self.receipts, span)
    }

    /// `len` bytes of the block record at `span`, from `skip` bytes into its
    /// payload — refused, before anything is allocated, past the record's end.
    pub fn block_part(&self, span: Span, skip: u64, len: usize) -> io::Result<Vec<u8>> {
        let end = skip.checked_add(len as u64).ok_or_else(past)?;
        if end > u64::from(span.len) {
            return Err(past());
        }
        let payload = whole(&self.blocks, span)?;
        let start = skip as usize;
        let stop = end as usize;
        if stop > payload.len() {
            return Err(past());
        }
        Ok(payload[start..stop].to_vec())
    }
}

fn past() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "past the record")
}

fn whole(ks: &Keyspace, span: Span) -> io::Result<Vec<u8>> {
    let Some(val) = ks.get(span.at.to_be_bytes()).map_err(zapdb_err)? else {
        return Err(past());
    };
    if val.len() != span.len as usize {
        return Err(past());
    }
    Ok(val.to_vec())
}

/// Parse a legacy flat record file (4-byte BE length + payload), stopping cleanly
/// at a torn tail without allocating more than the remaining bytes.
fn read_legacy_records(path: &Path) -> io::Result<Vec<(u64, Vec<u8>)>> {
    let file = File::open(path)?;
    let size = file.metadata()?.len();
    let mut reader = BufReader::new(file);
    let mut at = 0u64;
    let mut out = Vec::new();
    while at < size {
        let left = size - at;
        if left < 4 {
            break;
        }
        let mut prefix = [0u8; 4];
        reader.read_exact(&mut prefix)?;
        let len = u32::from_be_bytes(prefix);
        if left - 4 < u64::from(len) {
            break;
        }
        let mut payload = vec![0u8; len as usize];
        reader.read_exact(&mut payload)?;
        out.push((at, payload));
        at += 4 + u64::from(len);
    }
    Ok(out)
}

impl Ledger {
    /// Second handles on both keyspaces, or none for a ledger kept in memory.
    pub fn files(&self) -> io::Result<Option<Files>> {
        match (&self.blocks.backing, &self.receipts.backing) {
            (Backing::Zapdb(blocks), Backing::Zapdb(receipts)) => {
                Ok(Some(Files { blocks: blocks.ks.clone(), receipts: receipts.ks.clone() }))
            }
            _ => Ok(None),
        }
    }

    /// A ledger that keeps nothing across a restart.
    pub fn memory() -> Self {
        Self { blocks: Records::memory(), receipts: Records::memory() }
    }

    /// Open the ledger in `dir`, backed by `dir/evm.zapdb`.
    ///
    /// ZAPDB's exclusive database lock refuses a second opener with `WouldBlock`.
    /// Legacy `dir/blocks` and `dir/receipts` flat files are automatically
    /// migrated on first open and preserved as `*.pre-zapdb`.
    pub fn open(dir: &Path) -> io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let db_path = dir.join(DB_DIR_NAME);
        crate::storage::migrate_legacy_fjall(&db_path)?;
        let legacy_blocks_path = dir.join("blocks");
        let legacy_receipts_path = dir.join("receipts");
        let legacy_loose_path = dir.join("blocks.loose");

        let needs_migration = !db_path.exists()
            && (legacy_blocks_path.exists()
                || legacy_receipts_path.exists()
                || legacy_loose_path.exists());

        let legacy_data = if needs_migration {
            let loose = match std::fs::read(&legacy_loose_path) {
                Ok(b) => Some(u64::from_be_bytes(b.try_into().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{} is not an offset", legacy_loose_path.display()),
                    )
                })?)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
            let blocks = if legacy_blocks_path.exists() {
                read_legacy_records(&legacy_blocks_path)?
            } else {
                Vec::new()
            };
            let receipts = if legacy_receipts_path.exists() {
                read_legacy_records(&legacy_receipts_path)?
            } else {
                Vec::new()
            };
            Some((blocks, receipts, loose))
        } else {
            None
        };

        let db = open_db(&db_path)?;
        let blocks_ks = open_keyspace(&db, KS_BLOCKS)?;
        let receipts_ks = open_keyspace(&db, KS_RECEIPTS)?;
        let meta_ks = open_keyspace(&db, KS_META)?;

        if let Some((legacy_blocks, legacy_receipts, legacy_loose)) = legacy_data {
            let mut batch = db.batch();
            for (at, payload) in &legacy_blocks {
                batch.insert(&blocks_ks, at.to_be_bytes(), payload.as_slice());
            }
            for (at, payload) in &legacy_receipts {
                batch.insert(&receipts_ks, at.to_be_bytes(), payload.as_slice());
            }
            if let Some(off) = legacy_loose {
                batch.insert(&meta_ks, META_BLOCKS_LOOSE, off.to_be_bytes());
            }
            batch.commit().map_err(zapdb_err)?;
            db.persist(PersistMode::SyncAll).map_err(zapdb_err)?;

            if legacy_blocks_path.exists() {
                std::fs::rename(&legacy_blocks_path, legacy_backup(&legacy_blocks_path))?;
            }
            if legacy_receipts_path.exists() {
                std::fs::rename(&legacy_receipts_path, legacy_backup(&legacy_receipts_path))?;
            }
            if legacy_loose_path.exists() {
                std::fs::rename(&legacy_loose_path, legacy_backup(&legacy_loose_path))?;
            }
            let _ = File::open(dir).and_then(|f| f.sync_all());
        }

        let loose = match meta_ks.get(META_BLOCKS_LOOSE).map_err(zapdb_err)? {
            Some(b) => Some(u64::from_be_bytes(b.as_ref().try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "blocks.loose in meta is not an offset")
            })?)),
            None => None,
        };

        let blocks = Records::from_zapdb(db.clone(), blocks_ks, meta_ks.clone(), true, loose);
        let receipts = Records::from_zapdb(db, receipts_ks, meta_ks, false, None);
        Ok(Self { blocks, receipts })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn a_record_reads_back_by_its_span_and_by_a_scan() {
        let dir = crate::evm::tests_support::scratch("records");
        let mut l = Ledger::open(&dir).expect("open");
        let a = l.blocks.append(b"one", true).expect("append");
        let b = l.blocks.append(b"", true).expect("append");
        let c = l.blocks.append(b"three", true).expect("append");
        assert_eq!(l.blocks.read(a).expect("read"), b"one");
        assert_eq!(l.blocks.read(b).expect("read"), b"");
        assert_eq!(l.blocks.read(c).expect("read"), b"three");
        drop(l);

        let l = Ledger::open(&dir).expect("reopen");
        let mut s = l.blocks.scan().expect("scan");
        let mut seen = Vec::new();
        while let Some((span, payload)) = s.next().expect("read") {
            seen.push((span, payload));
        }
        assert_eq!(
            seen,
            vec![(a, b"one".to_vec()), (b, Vec::new()), (c, b"three".to_vec())],
            "the same records, at the same offsets"
        );
    }

    #[test]
    fn a_run_of_unwaited_records_is_marked_on_the_device_until_it_is_synced() {
        let dir = crate::evm::tests_support::scratch("loose");
        let mut l = Ledger::open(&dir).expect("open");
        let a = l.blocks.append(b"one", true).expect("append");
        assert_eq!(l.blocks.loose(), None, "a waited write is no run");
        let b = l.blocks.append(b"two", false).expect("append");
        let c = l.blocks.append(b"three", false).expect("append");
        let end = c.at + 4 + u64::from(c.len);
        assert_eq!(l.blocks.loose(), Some(b.at), "the run starts where its first record does");
        assert_eq!(a.at + 4 + u64::from(a.len), 7);
        assert_eq!(l.blocks.loose(), Some(7));
        drop(l);

        // A crash is a reopen that finds the mark.
        let mut l = Ledger::open(&dir).expect("reopen");
        assert_eq!(l.blocks.loose(), Some(7));
        l.blocks.sync().expect("sync");
        assert_eq!(l.blocks.loose(), None, "a sync ends the run");
        drop(l);

        // A waited write after unwaited ones puts them all on the device.
        let mut l = Ledger::open(&dir).expect("reopen");
        l.blocks.cut(end).expect("end");
        l.blocks.append(b"four", false).expect("append");
        assert_eq!(l.blocks.loose(), Some(end));
        l.blocks.append(b"five", true).expect("append");
        assert_eq!(l.blocks.loose(), None);
    }

    #[test]
    fn a_second_open_of_one_chain_is_refused() {
        let dir = crate::evm::tests_support::scratch("flock");
        let held = Ledger::open(&dir).expect("open");
        let again = Ledger::open(&dir).err().expect("a second writer is refused");
        assert_eq!(again.kind(), io::ErrorKind::WouldBlock);
        drop(held);
        Ledger::open(&dir).expect("and allowed once the first is gone");
    }

    #[test]
    fn a_torn_length_prefix_does_not_allocate_what_it_claims() {
        let dir = crate::evm::tests_support::scratch("prefix");
        let mut f = File::create(dir.join("blocks")).expect("legacy raw");
        f.write_all(&[0xff, 0xff, 0xff, 0xff, 1, 2, 3]).expect("a length promising 4 GiB");
        drop(f);
        let l = Ledger::open(&dir).expect("migrate legacy with torn prefix");
        assert!(dir.join("blocks.pre-zapdb").exists());
        let mut s = l.blocks.scan().expect("scan");
        assert_eq!(s.next().expect("read"), None, "a torn record is where the records stop");
    }
}

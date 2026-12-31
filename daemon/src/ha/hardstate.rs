// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Durable promises of one quorum member: the highest term it has joined and the
//! writer it follows in that term.
//!
//! A member acknowledges an append, a snapshot or a certified commit only after
//! its promise is on stable storage, so a restart can never forget a term it
//! already fenced. A record of the size already on disk is written over it in
//! place and synced with `fdatasync`. It changes no file metadata, so it does not
//! wait for the filesystem journal, nor for the data other programs have queued
//! behind it. A record fits in one disk sector, and a sector is written whole; if
//! a disk ever tore one, the checksum refuses it. A record of another size
//! replaces the file: write a temporary file, fsync it, rename it over
//! `quasar.state`, fsync the directory.
//!
//! Layout: `magic u32 | term u64 | voted_for_len u16 | voted_for | crc32 u32`,
//! all big endian, the checksum over everything before it.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

pub const STATE_FILE: &str = "quasar.state";
pub(crate) const TMP_FILE: &str = "quasar.state.tmp";
const MAGIC: u32 = 0x5153_5431; // "QST1"
const MAX_VOTE_LEN: usize = 255;

/// No term is ever promised, claimed or learned above this: the next-term
/// arithmetic stays far from overflow.
pub const MAX_TERM: u64 = 1 << 62;

/// The furthest a peer's term may sit above this member's own. A writer claims
/// terms one election at a time, so a distance this large is a corrupt or forged
/// frame; acting on it would carry every member's term to the ceiling.
pub const MAX_TERM_STEP: u64 = 1 << 32;

/// The highest term a peer may name to a member currently at `cur`.
pub fn reach(cur: u64) -> u64 {
    cur.saturating_add(MAX_TERM_STEP).min(MAX_TERM)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HardState {
    pub term: u64,
    pub voted_for: String,
}

fn corrupt(why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("quasar: corrupt {STATE_FILE}: {why}"),
    )
}

/// What a failed write says about the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The disk is out of room, or the log database stopped itself after a
    /// failed write. The member stands down and rejoins once the log reopens
    /// with every acknowledged entry in it and a probe write fits.
    Full,
    /// The disk refused the write for another reason. Only a restart clears it.
    Broken,
}

/// The log database refuses every write once one of its own writes has failed.
#[derive(Debug)]
pub(crate) struct DbStopped;

impl std::fmt::Display for DbStopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("quasar zapdb: stopped after a failed write")
    }
}

impl std::error::Error for DbStopped {}

/// True for the error a log database returns once one of its own writes has
/// failed. It says the database stopped, not why.
pub(crate) fn db_stopped(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<DbStopped>())
}

/// Classifies a failed write. Running short of descriptors or memory, an
/// interrupted call, a timer that ran out and a store that has been closed say
/// nothing about the disk: the write is refused and may be tried again, and the
/// member does not give up its place over them. A timeout the filesystem itself
/// reported (`ETIMEDOUT`) is a disk that does not answer, and is broken.
pub(crate) fn fault_of(e: &io::Error) -> Option<Fault> {
    if matches!(
        e.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::OutOfMemory
            | io::ErrorKind::BrokenPipe
    ) || (e.kind() == io::ErrorKind::TimedOut && e.raw_os_error().is_none())
    {
        return None;
    }
    if db_stopped(e) {
        return Some(Fault::Full);
    }
    match e.raw_os_error() {
        Some(code)
            if code == libc::EMFILE
                || code == libc::ENFILE
                || code == libc::ENOMEM
                || code == libc::EINTR
                || code == libc::EAGAIN =>
        {
            None
        }
        Some(code) if code == libc::ENOSPC || code == libc::EDQUOT => Some(Fault::Full),
        _ => Some(Fault::Broken),
    }
}

const PROBE_FILE: &str = "quasar.probe";
const PROBE_BYTES: usize = 1 << 20;

/// Succeeds only when `dir` takes a durable write of a mebibyte: the room a
/// member needs before it promises or acknowledges anything again.
pub(crate) fn room(dir: &Path) -> io::Result<()> {
    let path = dir.join(PROBE_FILE);
    let wrote = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        f.write_all(&vec![0u8; PROBE_BYTES])?;
        f.sync_all()
    })();
    let _ = fs::remove_file(&path);
    wrote
}

/// Reads `dir/quasar.state`. `None` means the file does not exist: a data
/// directory written before terms were persisted. A file that exists but does
/// not verify is an error; it is never read as an older state.
pub fn load(dir: &Path) -> io::Result<Option<HardState>> {
    let raw = match fs::read(dir.join(STATE_FILE)) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if raw.len() < 4 + 8 + 2 + 4 {
        return Err(corrupt("short"));
    }
    let (body, sum) = raw.split_at(raw.len() - 4);
    if crc32fast::hash(body) != u32::from_be_bytes(sum.try_into().unwrap()) {
        return Err(corrupt("checksum"));
    }
    if u32::from_be_bytes(body[0..4].try_into().unwrap()) != MAGIC {
        return Err(corrupt("magic"));
    }
    let term = u64::from_be_bytes(body[4..12].try_into().unwrap());
    if term > MAX_TERM {
        return Err(corrupt("term"));
    }
    let n = u16::from_be_bytes(body[12..14].try_into().unwrap()) as usize;
    if body.len() != 14 + n {
        return Err(corrupt("length"));
    }
    let voted_for = String::from_utf8(body[14..].to_vec()).map_err(|_| corrupt("vote"))?;
    Ok(Some(HardState { term, voted_for }))
}

/// Writes `dir/quasar.state` and returns only once the record is on stable storage.
pub fn save(dir: &Path, hs: &HardState) -> io::Result<()> {
    if hs.voted_for.len() > MAX_VOTE_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "quasar: voted_for too long",
        ));
    }
    let mut raw = Vec::with_capacity(20 + hs.voted_for.len());
    raw.extend_from_slice(&MAGIC.to_be_bytes());
    raw.extend_from_slice(&hs.term.to_be_bytes());
    raw.extend_from_slice(&(hs.voted_for.len() as u16).to_be_bytes());
    raw.extend_from_slice(hs.voted_for.as_bytes());
    let sum = crc32fast::hash(&raw);
    raw.extend_from_slice(&sum.to_be_bytes());

    if overwrite(&dir.join(STATE_FILE), &raw)? {
        return Ok(());
    }
    replace(dir, &raw)
}

/// Writes `raw` over the record at `path`. False, with nothing written, when
/// there is no record or it has another size.
fn overwrite(path: &Path, raw: &[u8]) -> io::Result<bool> {
    let mut f = match OpenOptions::new().write(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if f.metadata()?.len() != raw.len() as u64 {
        return Ok(false);
    }
    f.write_all(raw)?;
    f.sync_data()?;
    Ok(true)
}

/// Puts a new file holding `raw` in the place of `dir/quasar.state`.
fn replace(dir: &Path, raw: &[u8]) -> io::Result<()> {
    let tmp = dir.join(TMP_FILE);
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    f.write_all(raw)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, dir.join(STATE_FILE))?;
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_replace() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load(dir.path()).unwrap(), None);
        let a = HardState {
            term: 7,
            voted_for: "n1".into(),
        };
        save(dir.path(), &a).unwrap();
        assert_eq!(load(dir.path()).unwrap(), Some(a));
        let b = HardState {
            term: 9,
            voted_for: String::new(),
        };
        save(dir.path(), &b).unwrap();
        assert_eq!(load(dir.path()).unwrap(), Some(b));
        assert!(!dir.path().join(TMP_FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_record_of_the_same_size_keeps_its_file_and_another_size_replaces_it() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let file = || fs::metadata(dir.path().join(STATE_FILE)).unwrap().ino();
        let put = |term, voted_for: &str| {
            let hs = HardState {
                term,
                voted_for: voted_for.into(),
            };
            save(dir.path(), &hs).unwrap();
            assert_eq!(load(dir.path()).unwrap(), Some(hs));
        };
        put(7, "evo");
        // Held open, so its inode number cannot be given to another file.
        let _first = File::open(dir.path().join(STATE_FILE)).unwrap();
        let first = file();
        put(8, "dgx");
        put(u64::from(u32::MAX) + 9, "van");
        assert_eq!(file(), first, "a term made a new file");
        put(10_000_000_000, "other");
        assert_ne!(file(), first);
    }

    #[test]
    fn a_damaged_file_is_an_error_never_an_older_state() {
        let dir = tempfile::tempdir().unwrap();
        save(
            dir.path(),
            &HardState {
                term: 5,
                voted_for: "n2".into(),
            },
        )
        .unwrap();
        let path = dir.path().join(STATE_FILE);
        let mut raw = fs::read(&path).unwrap();
        raw[6] ^= 0x01;
        fs::write(&path, &raw).unwrap();
        assert_eq!(
            load(dir.path()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        fs::write(&path, b"short").unwrap();
        assert_eq!(
            load(dir.path()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn a_term_past_the_ceiling_is_a_damaged_file() {
        let dir = tempfile::tempdir().unwrap();
        save(
            dir.path(),
            &HardState {
                term: MAX_TERM + 1,
                voted_for: "n0".into(),
            },
        )
        .unwrap();
        assert_eq!(
            load(dir.path()).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        save(
            dir.path(),
            &HardState {
                term: MAX_TERM,
                voted_for: "n0".into(),
            },
        )
        .unwrap();
        assert_eq!(load(dir.path()).unwrap().unwrap().term, MAX_TERM);
    }

    #[test]
    fn an_interrupted_save_leaves_the_previous_record() {
        let dir = tempfile::tempdir().unwrap();
        let a = HardState {
            term: 3,
            voted_for: "n0".into(),
        };
        save(dir.path(), &a).unwrap();
        // A crash after the temporary file is written and before the rename.
        fs::write(dir.path().join(TMP_FILE), b"half a record").unwrap();
        assert_eq!(load(dir.path()).unwrap(), Some(a));
    }

    #[test]
    fn running_out_of_descriptors_is_not_a_storage_fault() {
        assert_eq!(fault_of(&io::Error::from_raw_os_error(libc::EMFILE)), None);
        assert_eq!(fault_of(&io::Error::from_raw_os_error(libc::ENFILE)), None);
        assert_eq!(
            fault_of(&io::Error::new(io::ErrorKind::BrokenPipe, "closed")),
            None
        );
        assert_eq!(
            fault_of(&io::Error::from_raw_os_error(libc::EIO)),
            Some(Fault::Broken)
        );
    }

    #[test]
    fn a_full_disk_and_a_stopped_database_are_recoverable_and_the_rest_are_not() {
        assert_eq!(
            fault_of(&io::Error::from_raw_os_error(libc::ENOSPC)),
            Some(Fault::Full)
        );
        assert_eq!(
            fault_of(&io::Error::from_raw_os_error(libc::EDQUOT)),
            Some(Fault::Full)
        );
        assert_eq!(fault_of(&io::Error::other(DbStopped)), Some(Fault::Full));
        assert_eq!(
            fault_of(&io::Error::other("zapdb: something else")),
            Some(Fault::Broken)
        );
        assert_eq!(
            fault_of(&io::Error::new(io::ErrorKind::InvalidData, "torn")),
            Some(Fault::Broken)
        );
    }

    #[test]
    fn a_disk_that_does_not_answer_is_broken_and_a_timer_that_ran_out_is_not_the_disk() {
        assert_eq!(
            fault_of(&io::Error::from_raw_os_error(libc::ETIMEDOUT)),
            Some(Fault::Broken)
        );
        assert_eq!(fault_of(&io::Error::new(io::ErrorKind::TimedOut, "deadline")), None);
    }

    #[test]
    fn a_probe_write_fits_a_directory_with_room_and_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        room(dir.path()).unwrap();
        assert!(!dir.path().join(PROBE_FILE).exists());
        assert!(room(&dir.path().join("missing")).is_err());
    }
}

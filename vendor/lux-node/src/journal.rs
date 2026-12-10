//! What this validator has already signed, on disk, before it signs it.
//!
//! Backed by ZAPDB v3 (`<path>.zapdb`, `votes` keyspace) with `PersistMode::SyncAll`
//! on every [`Journal::admit`] and native exclusive database locking so a second
//! opener is refused with `WouldBlock`. Automatically imports legacy flat vote
//! journals on first open and preserves them as `<path>.pre-zapdb`.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use zapdb::{Database, Keyspace, PersistMode};
use lux_consensus::finality::VOTE_MESSAGE_LEN;
use lux_consensus::vote::Slot;

use crate::storage::{zapdb_err, zapdb_sibling, legacy_backup, open_db, open_keyspace, sync_parent};

/// One entry: the exact bytes signed, and nothing else.
pub const ENTRY: usize = VOTE_MESSAGE_LEN;

const KS_VOTES: &str = "votes";

/// Why a statement was not admitted. Every variant means the caller must not
/// sign; there is no variant that means "probably fine".
#[derive(Debug)]
pub enum Refused {
    /// Not this network's signed bytes: the tag, version, role, length or
    /// accept byte disowns them.
    NotAStatement,
    /// This validator already said something else at this slot. The statement
    /// it stands by is carried, because the caller's only correct move is to
    /// re-send that one.
    Equivocation(Box<[u8]>),
    /// The record did not reach the device. Signing anyway is signing something
    /// a restart will not remember.
    NotDurable(io::Error),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::NotAStatement => f.write_str("not a canonical vote message"),
            Refused::Equivocation(_) => {
                f.write_str("a different statement is already signed at this slot")
            }
            Refused::NotDurable(e) => write!(f, "the record did not reach the device: {e}"),
        }
    }
}

impl std::error::Error for Refused {}

/// This validator's standing statements, durable.
pub struct Journal {
    db: Database,
    votes: Keyspace,
    next_seq: u64,
    said: BTreeMap<Slot, Box<[u8]>>,
    /// A failed write left the durability state uncertain, so nothing more is
    /// written to it by this process until a reopen.
    broken: bool,
}

impl Journal {
    /// Open the journal at `path`, replaying what is already there.
    ///
    /// Backed by `<path>.zapdb` (`votes` keyspace). If a legacy flat file exists
    /// at `path` and `<path>.zapdb` does not, its valid whole entries are
    /// atomically imported (dropping any torn tail and refusing conflicting
    /// statements at the same slot) and the legacy file is renamed to
    /// `<path>.pre-zapdb`.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Journal> {
        let path = path.as_ref();
        let db_path = zapdb_sibling(path);
        crate::storage::migrate_legacy_fjall(&db_path)?;

        // Parse & validate legacy flat file before creating the ZAPDB.
        let legacy_entries: Option<Vec<Box<[u8]>>> = if !db_path.exists() && path.exists() {
            let mut file = File::open(path)?;
            let mut raw = Vec::new();
            file.read_to_end(&mut raw)?;
            let whole = raw.len() - raw.len() % ENTRY;
            let mut check_said: BTreeMap<Slot, Box<[u8]>> = BTreeMap::new();
            let mut out = Vec::new();
            let (entries, _) = raw[..whole].as_chunks::<ENTRY>();
            for entry in entries {
                let slot = Slot::read(entry).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "journal holds a statement this network disowns",
                    )
                })?;
                if let Some(standing) = check_said.get(&slot) {
                    if standing.as_ref() != entry {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "journal holds two statements at one slot",
                        ));
                    }
                } else {
                    let boxed: Box<[u8]> = entry[..].into();
                    check_said.insert(slot, boxed.clone());
                    out.push(boxed);
                }
            }
            Some(out)
        } else {
            None
        };

        let db = open_db(&db_path)?;
        let votes = open_keyspace(&db, KS_VOTES)?;

        if let Some(entries) = legacy_entries {
            if !entries.is_empty() {
                let mut batch = db.batch();
                for (idx, entry) in entries.iter().enumerate() {
                    batch.insert(&votes, (idx as u64).to_be_bytes(), entry.as_ref());
                }
                batch.commit().map_err(zapdb_err)?;
                db.persist(PersistMode::SyncAll).map_err(zapdb_err)?;
            }
            std::fs::rename(path, legacy_backup(path))?;
            let _ = sync_parent(path);
        }

        let mut said: BTreeMap<Slot, Box<[u8]>> = BTreeMap::new();
        let mut next_seq: u64 = 0;
        for guard in votes.iter() {
            let (k, v) = guard.into_inner().map_err(zapdb_err)?;
            if let Ok(arr) = <[u8; 8]>::try_from(k.as_ref()) {
                let seq = u64::from_be_bytes(arr);
                next_seq = next_seq.max(seq.saturating_add(1));
            }
            let entry = v.as_ref();
            let slot = Slot::read(entry).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "journal holds a statement this network disowns",
                )
            })?;
            if let Some(standing) = said.insert(slot, entry.into()) {
                if standing.as_ref() != entry {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "journal holds two statements at one slot",
                    ));
                }
            }
        }

        Ok(Journal { db, votes, next_seq, said, broken: false })
    }

    /// Statements standing.
    pub fn len(&self) -> usize {
        self.said.len()
    }

    pub fn is_empty(&self) -> bool {
        self.said.is_empty()
    }

    /// Whether a failed write left durability uncertain: this journal writes
    /// nothing more, and only a reopen — a restart — reads it back whole.
    pub fn broken(&self) -> bool {
        self.broken
    }

    /// What this validator has said at `slot`, if anything.
    pub fn standing(&self, slot: &Slot) -> Option<&[u8]> {
        self.said.get(slot).map(|m| m.as_ref())
    }

    /// Admit a statement, or refuse it.
    ///
    /// Returns once the statement is on the device (`PersistMode::SyncAll`).
    pub fn admit(&mut self, message: &[u8]) -> Result<(), Refused> {
        let slot = Slot::read(message).map_err(|_| Refused::NotAStatement)?;
        if let Some(standing) = self.said.get(&slot) {
            return if standing.as_ref() == message {
                Ok(())
            } else {
                Err(Refused::Equivocation(standing.clone()))
            };
        }
        if self.broken {
            return Err(Refused::NotDurable(io::Error::other(
                "an earlier write could not be cut back; reopen to go on",
            )));
        }
        let seq = self.next_seq;
        if let Err(e) = self
            .votes
            .insert(seq.to_be_bytes(), message)
            .and_then(|()| self.db.persist(PersistMode::SyncAll))
        {
            self.broken = true;
            return Err(Refused::NotDurable(zapdb_err(e)));
        }
        self.next_seq = seq.saturating_add(1);
        self.said.insert(slot, message.into());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lux_consensus::finality::{canonical_vote_message, Position};

    fn statement(height: u64, block: u8) -> Vec<u8> {
        let position =
            Position { chain_id: [0xc1; 32], height, block_id: [block; 32], ..Default::default() };
        canonical_vote_message(&position, true)
    }

    #[test]
    fn a_write_that_failed_part_way_leaves_nothing_behind() {
        let dir = std::env::temp_dir().join(format!("lux-journal-undo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        let path = dir.join("votes");
        // Seed a legacy flat file with 1 complete entry + a torn partial tail.
        let mut raw = statement(1, 0xa1);
        raw.extend_from_slice(&statement(2, 0xb2)[..ENTRY / 3]);
        std::fs::write(&path, &raw).expect("legacy torn journal");

        // Open auto-migrates and drops the torn tail.
        let mut j = Journal::open(&path).expect("open");
        assert_eq!(j.len(), 1);
        assert!(legacy_backup(&path).exists());

        // The next statement lands cleanly, and a reopen reads both.
        j.admit(&statement(2, 0xc3)).expect("height 2, another block");
        drop(j);
        let j = Journal::open(&path).expect("reopen");
        assert_eq!(j.len(), 2);
        let slot = Slot::read(&statement(2, 0xc3)).expect("slot");
        assert_eq!(j.standing(&slot), Some(&statement(2, 0xc3)[..]), "no torn entry before it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_second_process_on_one_journal_is_refused() {
        let dir = std::env::temp_dir().join(format!("lux-journal-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        let path = dir.join("votes");
        let held = Journal::open(&path).expect("open");
        let err = Journal::open(&path).err().expect("a second holder is refused");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        drop(held);
        Journal::open(&path).expect("let go, it opens");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_journal_that_cannot_be_cut_back_writes_nothing_more() {
        let dir = std::env::temp_dir().join(format!("lux-journal-broken-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        let path = dir.join("votes");
        let mut j = Journal::open(&path).expect("open");
        j.admit(&statement(1, 0xa1)).expect("height 1");
        j.broken = true;
        assert!(matches!(j.admit(&statement(2, 0xb2)), Err(Refused::NotDurable(_))));
        assert_eq!(j.len(), 1);
        drop(j);
        assert_eq!(Journal::open(&path).expect("reopen").len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

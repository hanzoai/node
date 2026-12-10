// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! The heights this node accepted without a certificate, kept on disk via ZAPDB v3.
//!
//! An RLP import accepts blocks no quorum spoke about. A node holding them may
//! serve them, and may not build or sign on top of them until a peer's
//! certificate anchors the imported tip ([`crate::engine::Engine`] builds
//! nothing and signs nothing while this gate stands).

use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use zapdb::{Database, Keyspace, PersistMode};

use crate::storage::{zapdb_err, zapdb_sibling, legacy_backup, open_db, open_keyspace, sync_parent};

/// The largest legacy file this reads back. A height is at most twenty digits.
const LARGEST: u64 = 32;
const KS_GATE: &str = "gate";
const KEY_FROM: &[u8] = b"from";

struct Store {
    db: Database,
    gate: Keyspace,
}

enum Backing {
    Memory,
    Zapdb {
        db_path: PathBuf,
        store: Mutex<Option<Store>>,
    },
    #[cfg(test)]
    Failing,
}

/// Whether this node holds history no quorum certified, and from where.
pub struct Gate {
    backing: Backing,
    /// The heights held without a certificate, when there are any.
    held: Mutex<Option<(u64, u64)>>,
}

impl Gate {
    /// A gate that is not kept across a restart. For a chain that keeps
    /// nothing either.
    pub fn memory() -> Gate {
        Gate { backing: Backing::Memory, held: Mutex::new(None) }
    }

    /// The gate kept at `path`, as it was left, on a chain whose tip is `tip`.
    ///
    /// Backed by `<path>.zapdb` (`gate` keyspace, `PersistMode::SyncAll`).
    /// Automatically imports a legacy flat file at `path` on first open and
    /// preserves it as `<path>.pre-zapdb`.
    pub fn open(path: impl Into<PathBuf>, tip: u64) -> io::Result<Gate> {
        let path = path.into();
        let db_path = zapdb_sibling(&path);
        crate::storage::migrate_legacy_fjall(&db_path)?;

        // Validate and stage legacy flat file before creating the ZAPDB so
        // corrupt legacy files are refused without leaving a partial DB.
        let legacy_from = if !db_path.exists() {
            match File::open(&path) {
                Ok(f) => {
                    let mut text = String::new();
                    f.take(LARGEST).read_to_string(&mut text)?;
                    let from = height(&text).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("{} does not name a height", path.display()),
                        )
                    })?;
                    Some(from)
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            }
        } else {
            None
        };

        if !db_path.exists() && legacy_from.is_none() {
            return Ok(Gate {
                backing: Backing::Zapdb { db_path, store: Mutex::new(None) },
                held: Mutex::new(None),
            });
        }

        let db = open_db(&db_path)?;
        let gate = open_keyspace(&db, KS_GATE)?;

        if let Some(from) = legacy_from {
            gate.insert(KEY_FROM, format!("{from}\n").as_bytes()).map_err(zapdb_err)?;
            db.persist(PersistMode::SyncAll).map_err(zapdb_err)?;
            std::fs::rename(&path, legacy_backup(&path))?;
            let _ = sync_parent(&path);
        }

        let held = match gate.get(KEY_FROM).map_err(zapdb_err)? {
            Some(bytes) => {
                let text = std::str::from_utf8(bytes.as_ref()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{} does not name a height", db_path.display()),
                    )
                })?;
                let from = height(text).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{} does not name a height", db_path.display()),
                    )
                })?;
                Some((from, tip))
            }
            None => None,
        };

        Ok(Gate {
            backing: Backing::Zapdb { db_path, store: Mutex::new(Some(Store { db, gate })) },
            held: Mutex::new(held),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Option<(u64, u64)>> {
        self.held.lock().expect("the gate lock is not poisoned")
    }

    /// The heights held without a certificate, if any.
    pub fn held(&self) -> Option<(u64, u64)> {
        *self.lock()
    }

    /// Close the gate over heights `from` through `to`, or widen it to them.
    pub fn hold(&self, from: u64, to: u64) -> io::Result<()> {
        let mut held = self.lock();
        let was = *held;
        let now = match was {
            Some((f, t)) => (f.min(from), t.max(to)),
            None => (from, to),
        };
        // Closed in memory first, so a write that fails leaves this process
        // refusing too — whatever its caller then does.
        *held = Some(now);
        if was.map(|(f, _)| f) != Some(now.0) {
            match &self.backing {
                Backing::Memory => {}
                Backing::Zapdb { db_path, store } => {
                    let mut guard = store.lock().expect("gate store lock");
                    if guard.is_none() {
                        let db = open_db(db_path)?;
                        let gate = open_keyspace(&db, KS_GATE)?;
                        *guard = Some(Store { db, gate });
                    }
                    let st = guard.as_ref().unwrap();
                    st.gate
                        .insert(KEY_FROM, format!("{}\n", now.0).as_bytes())
                        .map_err(zapdb_err)?;
                    st.db.persist(PersistMode::SyncAll).map_err(zapdb_err)?;
                }
                #[cfg(test)]
                Backing::Failing => {
                    return Err(io::Error::new(io::ErrorKind::NotFound, "unwritable gate"));
                }
            }
        }
        Ok(())
    }

    /// Open the gate: a certified block now stands on the history it covered.
    pub fn lift(&self) -> io::Result<()> {
        let mut held = self.lock();
        if held.is_none() {
            return Ok(());
        }
        match &self.backing {
            Backing::Memory => {}
            Backing::Zapdb { store, .. } => {
                let guard = store.lock().expect("gate store lock");
                if let Some(st) = guard.as_ref() {
                    st.gate.remove(KEY_FROM).map_err(zapdb_err)?;
                    st.db.persist(PersistMode::SyncAll).map_err(zapdb_err)?;
                }
            }
            #[cfg(test)]
            Backing::Failing => {
                return Err(io::Error::new(io::ErrorKind::NotFound, "unwritable gate"));
            }
        }
        *held = None;
        Ok(())
    }
}

/// A height as this node writes one: decimal digits and a newline, above the
/// genesis — block zero is never imported.
fn height(text: &str) -> Option<u64> {
    let digits = text.strip_suffix('\n')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|h| *h > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("lux-gate-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    #[test]
    fn a_gate_outlives_the_process_that_closed_it() {
        let dir = scratch("outlives");
        let path = dir.join("uncertified");
        let gate = Gate::open(&path, 0).expect("open");
        assert_eq!(gate.held(), None, "absent is open");
        gate.hold(5, 5).expect("hold");
        gate.hold(5, 9).expect("widen");
        assert_eq!(gate.held(), Some((5, 9)));
        drop(gate);

        // The tip is the end of the run, whatever the store was last told.
        let again = Gate::open(&path, 12).expect("reopen");
        assert_eq!(again.held(), Some((5, 12)));
        again.lift().expect("lift");
        assert_eq!(again.held(), None);
        drop(again);
        assert_eq!(Gate::open(&path, 12).expect("reopen").held(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_legacy_flat_gate_auto_migrates_to_zapdb() {
        let dir = scratch("migrate");
        let path = dir.join("uncertified");
        std::fs::write(&path, "7\n").expect("legacy");
        let gate = Gate::open(&path, 15).expect("migrate");
        assert_eq!(gate.held(), Some((7, 15)));
        assert!(!path.exists());
        assert!(legacy_backup(&path).exists());
        assert!(zapdb_sibling(&path).exists());
        drop(gate);
        assert_eq!(Gate::open(&path, 20).expect("reopen").held(), Some((7, 20)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_gate_that_cannot_be_read_is_not_guessed_open() {
        let dir = scratch("unreadable");
        let path = dir.join("uncertified");
        for bad in ["", "\n", "5", "0\n", "+5\n", "5 9\n", "five\n", "99999999999999999999\n"] {
            std::fs::write(&path, bad).expect("write");
            assert!(Gate::open(&path, 3).is_err(), "{bad:?} was read as a gate");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_gate_that_cannot_be_written_is_still_closed_here() {
        let gate = Gate { backing: Backing::Failing, held: Mutex::new(None) };
        assert!(gate.hold(1, 1).is_err(), "the write is reported");
        assert_eq!(gate.held(), Some((1, 1)), "and this process refuses anyway");
    }
}

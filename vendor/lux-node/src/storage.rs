// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Shared Fjall v3 storage helpers for `lux-node` persistence modules.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use fjall::{Database, Keyspace, KeyspaceCreateOptions};

/// Map a Fjall error into `std::io::Error`, preserving `WouldBlock` for
/// exclusive database lock contention.
pub(crate) fn fjall_err(err: fjall::Error) -> io::Error {
    match err {
        fjall::Error::Locked => io::Error::new(
            io::ErrorKind::WouldBlock,
            "another process has this storage database open",
        ),
        fjall::Error::Io(e) => e,
        other => io::Error::other(format!("fjall: {other}")),
    }
}

/// Open (or create) a Fjall v3 database at `path`.
pub(crate) fn open_db(path: &Path) -> io::Result<Database> {
    let db = Database::builder(path).open().map_err(fjall_err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(db)
}

/// Open (or create) a named keyspace with default LZ4 compression and XXH3 checksums.
pub(crate) fn open_keyspace(db: &Database, name: &str) -> io::Result<Keyspace> {
    db.keyspace(name, KeyspaceCreateOptions::default)
        .map_err(fjall_err)
}

/// Return `<path>.fjall` as a sibling directory path.
pub(crate) fn fjall_sibling(path: &Path) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(".fjall");
    PathBuf::from(os)
}

/// Return `<path>.pre-fjall` as a legacy backup path.
pub(crate) fn legacy_backup(path: &Path) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(".pre-fjall");
    PathBuf::from(os)
}

/// Sync the parent directory of `path` so renames/creations are durable.
pub(crate) fn sync_parent(path: &Path) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(dir)?.sync_all()
}

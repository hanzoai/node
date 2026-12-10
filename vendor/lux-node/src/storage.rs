// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Shared ZAPDB v3 (Rust edition) storage helpers for `lux-node` persistence modules.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use zapdb::{Database, Keyspace, KeyspaceCreateOptions};

/// Map a ZAPDB error into `std::io::Error`, preserving `WouldBlock` for
/// exclusive database lock contention.
pub(crate) fn zapdb_err(err: zapdb::Error) -> io::Error {
    match err {
        zapdb::Error::Locked => io::Error::new(
            io::ErrorKind::WouldBlock,
            "another process has this storage database open",
        ),
        zapdb::Error::Io(e) => e,
        other => io::Error::other(format!("zapdb: {other}")),
    }
}

/// If `path` ends with `.zapdb` and does not exist, but a sibling `.fjall`
/// directory exists from a pre-rename build, atomically rename it in place.
pub(crate) fn migrate_legacy_fjall(path: &Path) -> io::Result<()> {
    if !path.exists() && path.extension().and_then(|e| e.to_str()) == Some("zapdb") {
        let legacy = path.with_extension("fjall");
        if legacy.exists() {
            std::fs::rename(&legacy, path)?;
            let _ = sync_parent(path);
        }
    }
    Ok(())
}

/// Open (or create) a ZAPDB v3 database at `path`.
pub(crate) fn open_db(path: &Path) -> io::Result<Database> {
    migrate_legacy_fjall(path)?;
    let db = Database::builder(path).open().map_err(zapdb_err)?;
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
        .map_err(zapdb_err)
}

/// Return `<path>.zapdb` as a sibling directory path.
pub(crate) fn zapdb_sibling(path: &Path) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(".zapdb");
    PathBuf::from(os)
}

/// Return `<path>.pre-zapdb` as a legacy backup path.
pub(crate) fn legacy_backup(path: &Path) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(".pre-zapdb");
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

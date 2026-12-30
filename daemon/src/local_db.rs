// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Shared helpers for lightweight local ZapDB-3 stores (`dev`, `bot`, `team`, `research`).

use std::io;
use std::path::Path;
use zapdb::{Database, Keyspace, KeyspaceCreateOptions};

const LOCAL_ZAPDB_CACHE_BYTES: u64 = 4 * 1024 * 1024;
const LOCAL_ZAPDB_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;

pub fn zapdb_io(err: zapdb::Error) -> io::Error {
    match err {
        zapdb::Error::Locked => io::Error::new(io::ErrorKind::WouldBlock, "zapdb database locked"),
        zapdb::Error::Io(e) => e,
        other => io::Error::other(format!("zapdb: {other}")),
    }
}

pub fn open_local_db(path: &Path) -> io::Result<Database> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    Database::builder(path)
        .cache_size(LOCAL_ZAPDB_CACHE_BYTES)
        .max_journaling_size(LOCAL_ZAPDB_JOURNAL_BYTES)
        .worker_threads(1)
        .open()
        .map_err(zapdb_io)
}

pub fn open_keyspace(db: &Database, name: &str) -> io::Result<Keyspace> {
    db.keyspace(name, KeyspaceCreateOptions::default)
        .map_err(zapdb_io)
}

/// Length-prefixed scope prefix `[scope_len: u16 BE][scope_bytes]`.
/// Because the scope length is fixed-width, prefixes for distinct scopes are strictly disjoint.
pub fn encode_scope_prefix(scope: &str) -> io::Result<Vec<u8>> {
    let bytes = scope.as_bytes();
    let len = u16::try_from(bytes.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "zapdb scope key exceeds 65535 bytes",
        )
    })?;
    let mut out = Vec::with_capacity(2 + bytes.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(out)
}

/// Composite key `[scope_len: u16 BE][scope_bytes][id: u64 BE]`.
/// Orders lexicographically by `id` ascending within a single `scope`.
pub fn encode_scoped_u64_key(scope: &str, id: u64) -> io::Result<Vec<u8>> {
    let mut out = encode_scope_prefix(scope)?;
    out.extend_from_slice(&id.to_be_bytes());
    Ok(out)
}

/// Extracts the trailing big-endian `u64` from a key built with [`encode_scoped_u64_key`].
pub fn decode_scoped_u64_id(scope: &str, key: &[u8]) -> Option<u64> {
    let prefix_len = 2 + scope.len();
    if key.len() != prefix_len + 8 {
        return None;
    }
    let tail: [u8; 8] = key[prefix_len..].try_into().ok()?;
    Some(u64::from_be_bytes(tail))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_u64_keys_isolate_prefixes_and_sort_numerically() {
        let p1 = encode_scope_prefix("s1").unwrap();
        let p10 = encode_scope_prefix("s10").unwrap();
        assert!(!p10.starts_with(&p1), "length prefix prevents scope collision");

        let k1 = encode_scoped_u64_key("s1", 2).unwrap();
        let k2 = encode_scoped_u64_key("s1", 10).unwrap();
        let k3 = encode_scoped_u64_key("s1", u64::MAX).unwrap();
        assert!(k1 < k2 && k2 < k3);
        assert_eq!(decode_scoped_u64_id("s1", &k1), Some(2));
        assert_eq!(decode_scoped_u64_id("s1", &k2), Some(10));
        assert_eq!(decode_scoped_u64_id("s1", &k3), Some(u64::MAX));
        assert_eq!(decode_scoped_u64_id("s10", &k1), None);
    }
}

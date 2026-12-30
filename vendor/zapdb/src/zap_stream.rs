// Copyright (c) 2024-present, Lux / Hanzo / fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

//! Canonical ZAP binary KV snapshot & replication stream wire format.
//!
//! This module implements the single, zero-dependency binary stream format shared across
//! all native ZAPDB implementations:
//!
//! - Go (`lux.network/zapdb`, `backup.go` + `pb/types_zap.go`)
//! - Rust (`lux-rs/zapdb`, this module)
//! - C++ (`lux-cpp/zapdb`, `docs/zap_stream.hpp`)
//!
//! # Wire Format
//!
//! A ZAP stream is a sequence of length-prefixed frames terminated by clean EOF:
//!
//! ```text
//! Stream := Frame*
//! Frame  := [frame_len: u64le][KVList bytes of length frame_len]
//!
//! KVList := [count: u32le]
//!           ([kv_size: u32le][KV bytes of length kv_size]) * count
//!           [alloc_ref: u64le]            // 0 on write
//!
//! KV     := [key_len: u32le][key]
//!           [val_len: u32le][val]
//!           [user_meta_len: u32le][user_meta]
//!           [version: u64le]
//!           [expires_at: u64le]
//!           [meta_len: u32le][meta]       // bit 0 = BIT_DELETE (0x01)
//!           [stream_id: u32le]
//!           [stream_done: u8]             // 0 or 1; skipped on load when non-zero
//! ```
//!
//! # Multi-Keyspace Convention
//!
//! Go `zapdb` is a flat single-namespace key-value store, whereas Rust/C++ `zapdb`
//! supports multiple named [`Keyspace`]s per [`Database`]. For full-database snapshots,
//! [`backup_database_zap`] and [`load_database_zap`] encode keys using the canonical
//! NUL-separated prefix convention:
//!
//! ```text
//! <keyspace_name_utf8>\0<raw_key_bytes>
//! ```
//!
//! Because keyspace names cannot be empty, cannot exceed 255 bytes, and cannot contain
//! NUL (`0x00`), splitting at the first `0x00` byte is unambiguous even when raw keys
//! contain arbitrary binary bytes including `0x00`.

use crate::{
    keyspace::name::is_valid_keyspace_name, Database, Keyspace, KeyspaceCreateOptions, Readable,
};
use std::{
    collections::HashMap,
    io::{self, Read, Write},
};

/// Metadata bit 0: set if the key has been deleted (tombstone).
///
/// Matches Go `zapdb.bitDelete = 1 << 0`.
pub const BIT_DELETE: u8 = 1 << 0;

/// Metadata bit 1: set if value is stored in a value log pointer (Go internal).
pub const BIT_VALUE_POINTER: u8 = 1 << 1;

/// Metadata bit 2: set if earlier MVCC versions may be discarded.
pub const BIT_DISCARD_EARLIER_VERSIONS: u8 = 1 << 2;

/// Metadata bit 3: set if the entry is a merge-operator entry.
pub const BIT_MERGE_ENTRY: u8 = 1 << 3;

/// Metadata bit 6: set if the entry belongs to an uncommitted transaction.
pub const BIT_TXN: u8 = 1 << 6;

/// Metadata bit 7: set to mark end of transaction in a value log.
pub const BIT_FIN_TXN: u8 = 1 << 7;

/// Minimum encoded byte size of a single [`ZapKv`] record (all variable fields empty).
///
/// `4 + 4 + 4 + 8 + 8 + 4 + 4 + 1 = 37` bytes.
pub const MIN_KV_ENCODED_SIZE: usize = 37;

/// Minimum encoded byte size of a [`ZapKvList`] payload (`count(4) + alloc_ref(8) = 12`).
pub const MIN_KV_LIST_ENCODED_SIZE: usize = 12;

/// Default maximum accepted frame payload size (256 MiB).
///
/// Exceeds Go's 100 MiB `flushThreshold` while preventing OOM from corrupted or
/// malicious frame length headers.
pub const DEFAULT_MAX_FRAME_SIZE: usize = 256 * 1024 * 1024;

/// Default maximum number of entries batched into a single outgoing [`ZapKvList`] frame
/// or incoming atomic [`crate::OwnedWriteBatch`].
pub const DEFAULT_BATCH_ENTRIES: usize = 1_024;

/// Default approximate byte budget per outgoing [`ZapKvList`] frame or incoming
/// atomic [`crate::OwnedWriteBatch`] (4 MiB).
pub const DEFAULT_BATCH_BYTES: usize = 4 * 1024 * 1024;

/// Separator byte used between keyspace name and raw key in multi-keyspace ZAP streams.
pub const KEYSPACE_SEPARATOR: u8 = 0x00;

/// A single key-value entry in the canonical ZAP binary stream wire format.
///
/// Byte-for-byte compatible with Go `lux.network/zapdb/pb.KV`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZapKv {
    /// Entry key bytes.
    pub key: Vec<u8>,
    /// Entry value bytes.
    pub value: Vec<u8>,
    /// Optional user metadata bytes (Go emits 1 byte).
    pub user_meta: Vec<u8>,
    /// MVCC timestamp / version (`>= 1` recommended for Go MVCC compatibility).
    pub version: u64,
    /// Optional Unix expiration timestamp in seconds (`0` = no expiration).
    pub expires_at: u64,
    /// Internal metadata bitflags (`meta[0] & BIT_DELETE != 0` marks a tombstone).
    pub meta: Vec<u8>,
    /// Logical stream identifier.
    pub stream_id: u32,
    /// Stream completion marker (`true` entries are ignored on load).
    pub stream_done: bool,
}

impl ZapKv {
    /// Creates a live [`ZapKv`] entry with canonical single-byte zero metadata
    /// matching Go `zapdb.DB.Backup`.
    #[must_use]
    pub fn new(key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>, version: u64) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
            user_meta: vec![0],
            version,
            expires_at: 0,
            meta: vec![0],
            stream_id: 0,
            stream_done: false,
        }
    }

    /// Creates a tombstone ([`BIT_DELETE`]) [`ZapKv`] entry.
    #[must_use]
    pub fn tombstone(key: impl Into<Vec<u8>>, version: u64) -> Self {
        Self {
            key: key.into(),
            value: Vec::new(),
            user_meta: vec![0],
            version,
            expires_at: 0,
            meta: vec![BIT_DELETE],
            stream_id: 0,
            stream_done: false,
        }
    }

    /// Returns `true` if the [`BIT_DELETE`] bit (`0x01`) is set in `meta[0]`.
    #[must_use]
    pub fn is_deleted(&self) -> bool {
        self.meta.first().is_some_and(|b| (b & BIT_DELETE) != 0)
    }

    /// Returns the exact encoded wire size of this entry in bytes.
    #[must_use]
    pub fn encoded_size(&self) -> usize {
        MIN_KV_ENCODED_SIZE
            + self.key.len()
            + self.value.len()
            + self.user_meta.len()
            + self.meta.len()
    }

    /// Appends the canonical little-endian binary encoding of this [`ZapKv`] to `out`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if any byte field exceeds `u32::MAX` bytes.
    pub fn encode_to(&self, out: &mut Vec<u8>) -> io::Result<()> {
        let key_len = len_to_u32(self.key.len(), "key")?;
        let val_len = len_to_u32(self.value.len(), "value")?;
        let user_meta_len = len_to_u32(self.user_meta.len(), "user_meta")?;
        let meta_len = len_to_u32(self.meta.len(), "meta")?;

        out.reserve(self.encoded_size());
        out.extend_from_slice(&key_len.to_le_bytes());
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&val_len.to_le_bytes());
        out.extend_from_slice(&self.value);
        out.extend_from_slice(&user_meta_len.to_le_bytes());
        out.extend_from_slice(&self.user_meta);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.expires_at.to_le_bytes());
        out.extend_from_slice(&meta_len.to_le_bytes());
        out.extend_from_slice(&self.meta);
        out.extend_from_slice(&self.stream_id.to_le_bytes());
        out.push(u8::from(self.stream_done));
        Ok(())
    }

    /// Encodes this [`ZapKv`] into a newly allocated byte vector.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if any byte field exceeds `u32::MAX` bytes.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.encoded_size());
        self.encode_to(&mut out)?;
        Ok(out)
    }

    /// Decodes a [`ZapKv`] from its canonical little-endian binary representation.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`] if the buffer is truncated, malformed,
    /// or contains trailing bytes.
    pub fn decode(data: &[u8]) -> io::Result<Self> {
        if data.len() < MIN_KV_ENCODED_SIZE {
            return Err(invalid_data("ZAP KV buffer shorter than minimum 37 bytes"));
        }

        let mut cursor = SliceCursor::new(data);
        let key = cursor.read_len_prefixed_bytes()?.to_vec();
        let value = cursor.read_len_prefixed_bytes()?.to_vec();
        let user_meta = cursor.read_len_prefixed_bytes()?.to_vec();
        let version = cursor.read_u64_le()?;
        let expires_at = cursor.read_u64_le()?;
        let meta = cursor.read_len_prefixed_bytes()?.to_vec();
        let stream_id = cursor.read_u32_le()?;
        let stream_done = cursor.read_u8()? != 0;

        if cursor.remaining() != 0 {
            return Err(invalid_data("trailing bytes in ZAP KV record"));
        }

        Ok(Self {
            key,
            value,
            user_meta,
            version,
            expires_at,
            meta,
            stream_id,
            stream_done,
        })
    }
}

/// A batched list of [`ZapKv`] entries matching Go `lux.network/zapdb/pb.KVList`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZapKvList {
    /// Key-value entries in this frame.
    pub kvs: Vec<ZapKv>,
    /// Internal Go allocator reference (always `0` when written by Rust/C++).
    pub alloc_ref: u64,
}

impl ZapKvList {
    /// Creates a new [`ZapKvList`] with `alloc_ref = 0`.
    #[must_use]
    pub fn new(kvs: Vec<ZapKv>) -> Self {
        Self { kvs, alloc_ref: 0 }
    }

    /// Returns the exact encoded wire size of this list in bytes (excluding the outer
    /// 8-byte frame length prefix).
    #[must_use]
    pub fn encoded_size(&self) -> usize {
        let entries_size: usize = self.kvs.iter().map(|kv| 4 + kv.encoded_size()).sum();
        MIN_KV_LIST_ENCODED_SIZE + entries_size
    }

    /// Appends the canonical little-endian binary encoding of this [`ZapKvList`] to `out`.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if entry count or any entry size exceeds `u32::MAX`.
    pub fn encode_to(&self, out: &mut Vec<u8>) -> io::Result<()> {
        let count = len_to_u32(self.kvs.len(), "kv_list.count")?;
        out.reserve(self.encoded_size());
        out.extend_from_slice(&count.to_le_bytes());

        for kv in &self.kvs {
            let kv_size = len_to_u32(kv.encoded_size(), "kv_size")?;
            out.extend_from_slice(&kv_size.to_le_bytes());
            kv.encode_to(out)?;
        }

        out.extend_from_slice(&self.alloc_ref.to_le_bytes());
        Ok(())
    }

    /// Encodes this [`ZapKvList`] into a newly allocated byte vector.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if entry count or any entry size exceeds `u32::MAX`.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.encoded_size());
        self.encode_to(&mut out)?;
        Ok(out)
    }

    /// Decodes a [`ZapKvList`] from its canonical little-endian binary representation.
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidData`] if the buffer is truncated, malformed,
    /// has an impossible entry count, or contains trailing bytes.
    pub fn decode(data: &[u8]) -> io::Result<Self> {
        if data.len() < MIN_KV_LIST_ENCODED_SIZE {
            return Err(invalid_data(
                "ZAP KVList buffer shorter than minimum 12 bytes",
            ));
        }

        let mut cursor = SliceCursor::new(data);
        let count = usize::try_from(cursor.read_u32_le()?)
            .map_err(|_| invalid_data("ZAP KVList count overflows usize"))?;

        // Guard against OOM from crafted count headers: each entry requires at least
        // 4 bytes (kv_size) + MIN_KV_ENCODED_SIZE, plus 8 trailing bytes for alloc_ref.
        let min_entry_bytes = 4 + MIN_KV_ENCODED_SIZE;
        let max_possible_entries = cursor.remaining().saturating_sub(8) / min_entry_bytes;
        if count > max_possible_entries {
            return Err(invalid_data(
                "ZAP KVList entry count exceeds remaining frame bytes",
            ));
        }

        let mut kvs = Vec::with_capacity(count);
        for _ in 0..count {
            let kv_bytes = cursor.read_len_prefixed_bytes()?;
            kvs.push(ZapKv::decode(kv_bytes)?);
        }

        let alloc_ref = cursor.read_u64_le()?;
        if cursor.remaining() != 0 {
            return Err(invalid_data("trailing bytes in ZAP KVList frame"));
        }

        Ok(Self { kvs, alloc_ref })
    }
}

/// Writes one length-prefixed [`ZapKvList`] frame (`[frame_len: u64le][KVList bytes]`)
/// to `w`, returning the total number of bytes written (including the 8-byte header).
///
/// # Errors
///
/// Returns an I/O error if encoding fails or writing to `w` fails.
pub fn write_zap_frame<W: Write>(mut w: W, list: &ZapKvList) -> crate::Result<usize> {
    let payload = list.encode()?;
    let frame_len = u64::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ZAP frame exceeds u64::MAX"))?;

    w.write_all(&frame_len.to_le_bytes())?;
    w.write_all(&payload)?;
    Ok(8 + payload.len())
}

/// Reads the next length-prefixed [`ZapKvList`] frame from `r` using
/// [`DEFAULT_MAX_FRAME_SIZE`].
///
/// Returns `Ok(None)` on clean EOF at a frame boundary.
///
/// # Errors
///
/// Returns [`io::ErrorKind::UnexpectedEof`] on a truncated frame header or payload,
/// or [`io::ErrorKind::InvalidData`] if the frame exceeds [`DEFAULT_MAX_FRAME_SIZE`]
/// or fails decoding.
pub fn read_zap_frame<R: Read>(r: R) -> crate::Result<Option<ZapKvList>> {
    read_zap_frame_with_limit(r, DEFAULT_MAX_FRAME_SIZE)
}

/// Reads the next length-prefixed [`ZapKvList`] frame from `r`, enforcing
/// `max_frame_size` bytes on the payload length.
///
/// Returns `Ok(None)` on clean EOF at a frame boundary.
///
/// # Errors
///
/// Returns [`io::ErrorKind::UnexpectedEof`] on a truncated frame header or payload,
/// or [`io::ErrorKind::InvalidData`] if the frame is smaller than
/// [`MIN_KV_LIST_ENCODED_SIZE`], exceeds `max_frame_size`, or fails decoding.
pub fn read_zap_frame_with_limit<R: Read>(
    mut r: R,
    max_frame_size: usize,
) -> crate::Result<Option<ZapKvList>> {
    let Some(header) = read_frame_header(&mut r)? else {
        return Ok(None);
    };

    let frame_len_u64 = u64::from_le_bytes(header);
    if frame_len_u64 < MIN_KV_LIST_ENCODED_SIZE as u64 {
        return Err(invalid_data("ZAP frame length smaller than minimum KVList size").into());
    }

    let frame_len = usize::try_from(frame_len_u64)
        .ok()
        .filter(|&n| n <= max_frame_size)
        .ok_or_else(|| {
            invalid_data(format!(
                "ZAP frame length {frame_len_u64} exceeds maximum allowed {max_frame_size}"
            ))
        })?;

    let mut payload = vec![0u8; frame_len];
    r.read_exact(&mut payload)?;

    let list = ZapKvList::decode(&payload)?;
    Ok(Some(list))
}

/// Streams all live key-value pairs from `ks` into `w` as batched ZAP [`ZapKvList`]
/// frames, returning the number of entries written.
///
/// Each entry is stamped with `version` (use `>= 1` when targeting Go `zapdb.DB.Load`
/// so MVCC snapshots treat the entries as committed at `version`). An empty keyspace
/// writes 0 frames and returns `Ok(0)`.
///
/// # Errors
///
/// Returns an error if scanning `ks` or writing to `w` fails.
pub fn backup_keyspace_zap<W: Write>(
    ks: &Keyspace,
    version: u64,
    mut w: W,
) -> crate::Result<u64> {
    let mut list = ZapKvList::default();
    let mut batch_bytes = 0usize;
    let mut written = 0u64;

    for guard in ks.iter() {
        let (k, v) = guard.into_inner()?;
        let kv = ZapKv::new(k.to_vec(), v.to_vec(), version);
        batch_bytes = batch_bytes.saturating_add(kv.encoded_size());
        list.kvs.push(kv);
        written += 1;

        if list.kvs.len() >= DEFAULT_BATCH_ENTRIES || batch_bytes >= DEFAULT_BATCH_BYTES {
            write_zap_frame(&mut w, &list)?;
            list.kvs.clear();
            batch_bytes = 0;
        }
    }

    if !list.kvs.is_empty() {
        write_zap_frame(&mut w, &list)?;
    }

    Ok(written)
}

/// Restores a ZAP framed [`ZapKvList`] stream from `r` into `ks` using atomic write
/// batches on `db`, returning the number of KV mutations applied.
///
/// Semantics:
/// - Entries with `stream_done == true` are skipped.
/// - Entries with `meta[0] & BIT_DELETE != 0` delete the key from `ks`.
/// - Because Go `zapdb.DB.Backup` emits multiple MVCC versions of the same key
///   consecutively in descending version order (newest first), a consecutive duplicate
///   key with a strictly lower `version` than the just-applied entry is skipped so older
///   versions never clobber newer state.
/// - Frames exceeding [`DEFAULT_MAX_FRAME_SIZE`] or truncated streams return an error.
///
/// # Errors
///
/// Returns an error if reading/decoding the stream or committing batches to `db` fails.
pub fn load_keyspace_zap<R: Read>(db: &Database, ks: &Keyspace, r: R) -> crate::Result<u64> {
    load_keyspace_zap_with_limit(db, ks, r, DEFAULT_MAX_FRAME_SIZE)
}

/// Same as [`load_keyspace_zap`], with a caller-specified maximum frame size in bytes.
///
/// # Errors
///
/// Returns an error if reading/decoding the stream or committing batches to `db` fails.
pub fn load_keyspace_zap_with_limit<R: Read>(
    db: &Database,
    ks: &Keyspace,
    mut r: R,
    max_frame_size: usize,
) -> crate::Result<u64> {
    let mut batch = db.batch();
    let mut batch_bytes = 0usize;
    let mut applied = 0u64;
    let mut last_applied: Option<(Vec<u8>, u64)> = None;

    while let Some(list) = read_zap_frame_with_limit(&mut r, max_frame_size)? {
        for kv in list.kvs {
            if kv.stream_done {
                continue;
            }

            if let Some((ref last_key, last_ver)) = last_applied {
                if *last_key == kv.key && kv.version < last_ver {
                    continue;
                }
            }

            let is_del = kv.is_deleted();
            let entry_bytes = kv.key.len().saturating_add(kv.value.len());
            let key_copy = kv.key.clone();
            let ver = kv.version;

            if is_del {
                batch.remove(ks, kv.key);
            } else {
                batch.insert(ks, kv.key, kv.value);
            }

            last_applied = Some((key_copy, ver));
            batch_bytes = batch_bytes.saturating_add(entry_bytes);
            applied += 1;

            if batch.len() >= DEFAULT_BATCH_ENTRIES || batch_bytes >= DEFAULT_BATCH_BYTES {
                batch.commit()?;
                batch = db.batch();
                batch_bytes = 0;
            }
        }
    }

    if !batch.is_empty() {
        batch.commit()?;
    }

    Ok(applied)
}

/// Encodes a `(keyspace, key)` pair using the canonical multi-keyspace ZAP wire
/// prefix convention: `<keyspace>\0<key>`.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] if `keyspace` is invalid or contains a NUL byte.
pub fn encode_namespaced_key(keyspace: &str, key: &[u8]) -> crate::Result<Vec<u8>> {
    validate_wire_keyspace_name(keyspace)?;
    let mut out = Vec::with_capacity(keyspace.len() + 1 + key.len());
    out.extend_from_slice(keyspace.as_bytes());
    out.push(KEYSPACE_SEPARATOR);
    out.extend_from_slice(key);
    Ok(out)
}

/// Decodes a namespaced key `<keyspace>\0<key>` into `(keyspace_name, raw_key)`.
///
/// Splits at the **first** `0x00` byte, so `raw_key` may contain arbitrary binary
/// bytes including embedded NULs.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidData`] if no separator byte is present, the prefix is
/// not valid UTF-8, or the keyspace name is invalid.
pub fn decode_namespaced_key(namespaced: &[u8]) -> crate::Result<(&str, &[u8])> {
    let sep = namespaced
        .iter()
        .position(|&b| b == KEYSPACE_SEPARATOR)
        .ok_or_else(|| invalid_data("namespaced ZAP key missing NUL keyspace separator"))?;

    let (ks_bytes, rest) = namespaced.split_at(sep);
    let raw_key = rest
        .get(1..)
        .ok_or_else(|| invalid_data("namespaced ZAP key missing payload after separator"))?;

    let ks_name = std::str::from_utf8(ks_bytes)
        .map_err(|_| invalid_data("namespaced ZAP keyspace prefix is not valid UTF-8"))?;

    validate_wire_keyspace_name(ks_name)?;
    Ok((ks_name, raw_key))
}

/// Streams a consistent point-in-time ZAP snapshot of **all** keyspaces in `db` to `w`,
/// encoding each entry's key as `<keyspace>\0<key>`.
///
/// Uses [`Database::snapshot`] for cross-keyspace consistency and iterates keyspaces in
/// deterministic lexicographical order.
///
/// # Errors
///
/// Returns an error if any keyspace name contains NUL, reading fails, or writing fails.
pub fn backup_database_zap<W: Write>(db: &Database, version: u64, mut w: W) -> crate::Result<u64> {
    let mut names = db.list_keyspace_names();
    names.sort();

    let snapshot = db.snapshot();
    let mut list = ZapKvList::default();
    let mut batch_bytes = 0usize;
    let mut written = 0u64;

    for name in names {
        validate_wire_keyspace_name(&name)?;
        let ks = db.keyspace(&name, KeyspaceCreateOptions::default)?;

        for guard in snapshot.iter(&ks) {
            let (k, v) = guard.into_inner()?;
            let namespaced = encode_namespaced_key(&name, &k)?;
            let kv = ZapKv::new(namespaced, v.to_vec(), version);
            batch_bytes = batch_bytes.saturating_add(kv.encoded_size());
            list.kvs.push(kv);
            written += 1;

            if list.kvs.len() >= DEFAULT_BATCH_ENTRIES || batch_bytes >= DEFAULT_BATCH_BYTES {
                write_zap_frame(&mut w, &list)?;
                list.kvs.clear();
                batch_bytes = 0;
            }
        }
    }

    if !list.kvs.is_empty() {
        write_zap_frame(&mut w, &list)?;
    }

    Ok(written)
}

/// Restores a multi-keyspace ZAP stream produced by [`backup_database_zap`] into `db`,
/// routing each `<keyspace>\0<key>` entry to its target keyspace (creating it with
/// [`KeyspaceCreateOptions::default`] if absent).
///
/// # Errors
///
/// Returns an error if the stream is malformed, any key lacks a valid `<keyspace>\0`
/// prefix, or database writes fail.
pub fn load_database_zap<R: Read>(db: &Database, r: R) -> crate::Result<u64> {
    load_database_zap_with_limit(db, r, DEFAULT_MAX_FRAME_SIZE)
}

/// Same as [`load_database_zap`], with a caller-specified maximum frame size in bytes.
///
/// # Errors
///
/// Returns an error if the stream is malformed, exceeds `max_frame_size`, contains an
/// invalid `<keyspace>\0` prefix, or database writes fail.
pub fn load_database_zap_with_limit<R: Read>(
    db: &Database,
    mut r: R,
    max_frame_size: usize,
) -> crate::Result<u64> {
    let mut handles: HashMap<String, Keyspace> = HashMap::new();
    let mut batch = db.batch();
    let mut batch_bytes = 0usize;
    let mut applied = 0u64;
    let mut last_applied: Option<(Vec<u8>, u64)> = None;

    while let Some(list) = read_zap_frame_with_limit(&mut r, max_frame_size)? {
        for kv in list.kvs {
            if kv.stream_done {
                continue;
            }

            if let Some((ref last_key, last_ver)) = last_applied {
                if *last_key == kv.key && kv.version < last_ver {
                    continue;
                }
            }

            let is_del = kv.is_deleted();
            let entry_bytes = kv.key.len().saturating_add(kv.value.len());
            let ver = kv.version;

            let (ks_name, raw_key_slice) = decode_namespaced_key(&kv.key)?;
            let raw_key = raw_key_slice.to_vec();

            let ks = if let Some(existing) = handles.get(ks_name) {
                existing.clone()
            } else {
                let opened = db.keyspace(ks_name, KeyspaceCreateOptions::default)?;
                handles.insert(ks_name.to_owned(), opened.clone());
                opened
            };

            if is_del {
                batch.remove(&ks, raw_key);
            } else {
                batch.insert(&ks, raw_key, kv.value);
            }

            last_applied = Some((kv.key, ver));
            batch_bytes = batch_bytes.saturating_add(entry_bytes);
            applied += 1;

            if batch.len() >= DEFAULT_BATCH_ENTRIES || batch_bytes >= DEFAULT_BATCH_BYTES {
                batch.commit()?;
                batch = db.batch();
                batch_bytes = 0;
            }
        }
    }

    if !batch.is_empty() {
        batch.commit()?;
    }

    Ok(applied)
}

impl Keyspace {
    /// Streams all live entries in this keyspace in canonical ZAP binary stream format.
    ///
    /// Convenience wrapper around [`backup_keyspace_zap`].
    ///
    /// # Errors
    ///
    /// Returns an error if scanning this keyspace or writing to `w` fails.
    pub fn backup_zap<W: Write>(&self, version: u64, w: W) -> crate::Result<u64> {
        backup_keyspace_zap(self, version, w)
    }
}

impl Database {
    /// Restores a single-keyspace ZAP binary stream into `ks`.
    ///
    /// Convenience wrapper around [`load_keyspace_zap`].
    ///
    /// # Errors
    ///
    /// Returns an error if reading/decoding the stream or committing batches fails.
    pub fn load_keyspace_zap<R: Read>(&self, ks: &Keyspace, r: R) -> crate::Result<u64> {
        load_keyspace_zap(self, ks, r)
    }

    /// Streams a consistent multi-keyspace ZAP snapshot of the entire database
    /// using the `<keyspace>\0<key>` prefix convention.
    ///
    /// Convenience wrapper around [`backup_database_zap`].
    ///
    /// # Errors
    ///
    /// Returns an error if scanning or writing fails.
    pub fn backup_zap<W: Write>(&self, version: u64, w: W) -> crate::Result<u64> {
        backup_database_zap(self, version, w)
    }

    /// Restores a multi-keyspace ZAP snapshot produced by [`Database::backup_zap`].
    ///
    /// Convenience wrapper around [`load_database_zap`].
    ///
    /// # Errors
    ///
    /// Returns an error if reading/decoding the stream or committing batches fails.
    pub fn load_zap<R: Read>(&self, r: R) -> crate::Result<u64> {
        load_database_zap(self, r)
    }
}

fn validate_wire_keyspace_name(name: &str) -> crate::Result<()> {
    if !is_valid_keyspace_name(name) || name.as_bytes().contains(&KEYSPACE_SEPARATOR) {
        return Err(invalid_data(format!("invalid ZAP wire keyspace name: {name:?}")).into());
    }
    Ok(())
}

fn len_to_u32(len: usize, field: &'static str) -> io::Result<u32> {
    u32::try_from(len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("ZAP field {field} length {len} exceeds u32::MAX"),
        )
    })
}

fn invalid_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn read_frame_header<R: Read>(r: &mut R) -> io::Result<Option<[u8; 8]>> {
    let mut header = [0u8; 8];
    let mut filled = 0usize;

    while filled < header.len() {
        let Some(dst) = header.get_mut(filled..) else {
            break;
        };
        match r.read(dst) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated ZAP frame length header",
                ));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }

    Ok(Some(header))
}

struct SliceCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_bytes(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| invalid_data("ZAP buffer offset overflow"))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| invalid_data("truncated ZAP binary payload"))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> io::Result<u8> {
        let bytes = self.read_bytes(1)?;
        bytes
            .first()
            .copied()
            .ok_or_else(|| invalid_data("truncated ZAP u8"))
    }

    fn read_u32_le(&mut self) -> io::Result<u32> {
        let bytes = self.read_bytes(4)?;
        let arr: [u8; 4] = bytes
            .try_into()
            .map_err(|_| invalid_data("truncated ZAP u32"))?;
        Ok(u32::from_le_bytes(arr))
    }

    fn read_u64_le(&mut self) -> io::Result<u64> {
        let bytes = self.read_bytes(8)?;
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| invalid_data("truncated ZAP u64"))?;
        Ok(u64::from_le_bytes(arr))
    }

    fn read_len_prefixed_bytes(&mut self) -> io::Result<&'a [u8]> {
        let len = usize::try_from(self.read_u32_le()?)
            .map_err(|_| invalid_data("ZAP length prefix overflows usize"))?;
        self.read_bytes(len)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Exact 425-byte stream emitted by Go `lux.network/zapdb` `DB.Backup(w, 0)` on:
    /// - Txn 1:
    ///   - `"alpha"` => `"hello-world"`
    ///   - `"empty-val"` => `""`
    ///   - `[0x00, 0x01, 0xff, 0xfe]` => `[0xde, 0xad, 0xbe, 0xef, 0x00]`
    ///   - `"utf8-🔑"` => `"value-🚀-日本語"`
    ///   - `"multi-ver"` => `"v1-old"`
    ///   - `"deleted-key"` => `"to-be-deleted"`
    /// - Txn 2:
    ///   - `"multi-ver"` => `"v2-new"` (emitted before v1-old in descending MVCC order)
    ///   - Delete `"deleted-key"` (`meta = [0x01] = BIT_DELETE`)
    const GO_GOLDEN_BACKUP_HEX: &str = concat!(
        "a1010000000000000700000030000000040000000001fffe05000000deadbeef",
        "0001000000000100000000000000000000000000000001000000000100000000",
        "3700000005000000616c7068610b00000068656c6c6f2d776f726c6401000000",
        "000100000000000000000000000000000001000000000200000000320000000b",
        "00000064656c657465642d6b6579000000000100000000020000000000000000",
        "00000000000000010000000102000000003000000009000000656d7074792d76",
        "616c000000000100000000010000000000000000000000000000000100000000",
        "020000000036000000090000006d756c74692d7665720600000076322d6e6577",
        "0100000000020000000000000000000000000000000100000000020000000036",
        "000000090000006d756c74692d7665720600000076312d6f6c64010000000001",
        "0000000000000000000000000000000100000000020000000044000000090000",
        "00757466382df09f94911400000076616c75652df09f9a802de697a5e69cace8",
        "aa9e010000000001000000000000000000000000000000010000000002000000",
        "000000000000000000",
    );

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        let bytes = hex.as_bytes();
        let mut out = Vec::with_capacity(hex.len() / 2);
        let (chunks, remainder) = bytes.as_chunks::<2>();
        assert_eq!(remainder.len(), 0);
        for chunk in chunks {
            let s = std::str::from_utf8(chunk).unwrap();
            out.push(u8::from_str_radix(s, 16).unwrap());
        }
        out
    }

    #[test]
    fn kv_and_kvlist_wire_layout_exact() {
        let empty = ZapKv::default();
        let encoded_empty = empty.encode().unwrap();
        assert_eq!(encoded_empty.len(), MIN_KV_ENCODED_SIZE);
        assert_eq!(ZapKv::decode(&encoded_empty).unwrap(), empty);

        let kv = ZapKv {
            key: b"test-key".to_vec(),
            value: b"test-value".to_vec(),
            user_meta: vec![0x01],
            version: 12_345,
            expires_at: 67_890,
            meta: vec![0x02],
            stream_id: 42,
            stream_done: true,
        };
        let kv_bytes = kv.encode().unwrap();
        assert_eq!(kv_bytes.len(), kv.encoded_size());
        assert_eq!(ZapKv::decode(&kv_bytes).unwrap(), kv);

        let list = ZapKvList {
            kvs: vec![kv, ZapKv::tombstone(b"gone", 99)],
            alloc_ref: 0,
        };
        let list_bytes = list.encode().unwrap();
        assert_eq!(list_bytes.len(), list.encoded_size());
        assert_eq!(ZapKvList::decode(&list_bytes).unwrap(), list);

        let mut framed = Vec::new();
        let written = write_zap_frame(&mut framed, &list).unwrap();
        assert_eq!(written, 8 + list_bytes.len());
        assert_eq!(
            u64::from_le_bytes(framed[0..8].try_into().unwrap()),
            list_bytes.len() as u64
        );

        let mut cursor = Cursor::new(&framed);
        let decoded = read_zap_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, list);
        assert!(read_zap_frame(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn go_golden_vector_decodes_and_loads_with_exact_parity() {
        let golden = decode_hex(GO_GOLDEN_BACKUP_HEX);
        assert_eq!(golden.len(), 425);

        // Verify frame-level decode and byte-for-byte re-encoding match Go output identically.
        let mut cur = Cursor::new(&golden);
        let list = read_zap_frame(&mut cur).unwrap().unwrap();
        assert!(read_zap_frame(&mut cur).unwrap().is_none());
        assert_eq!(list.kvs.len(), 7);
        assert_eq!(list.alloc_ref, 0);

        let mut reencoded = Vec::new();
        write_zap_frame(&mut reencoded, &list).unwrap();
        assert_eq!(reencoded, golden);

        // Load into Rust zapdb keyspace; pre-populate "deleted-key" to prove BIT_DELETE removes it.
        let dir = tempfile::tempdir().unwrap();
        let db = Database::builder(dir.path()).open().unwrap();
        let ks = db
            .keyspace("default", KeyspaceCreateOptions::default)
            .unwrap();
        ks.insert("deleted-key", "stale-preexisting-value").unwrap();

        let applied = load_keyspace_zap(&db, &ks, Cursor::new(&golden)).unwrap();
        // 7 raw records minus 1 superseded older MVCC version ("multi-ver" v1) = 6 applied ops.
        assert_eq!(applied, 6);

        assert_eq!(ks.get("alpha").unwrap().as_deref(), Some(b"hello-world".as_slice()));
        assert_eq!(ks.get("empty-val").unwrap().as_deref(), Some(b"".as_slice()));
        assert_eq!(
            ks.get([0x00, 0x01, 0xff, 0xfe]).unwrap().as_deref(),
            Some([0xde, 0xad, 0xbe, 0xef, 0x00].as_slice())
        );
        assert_eq!(
            ks.get("utf8-🔑").unwrap().as_deref(),
            Some("value-🚀-日本語".as_bytes())
        );
        assert_eq!(ks.get("multi-ver").unwrap().as_deref(), Some(b"v2-new".as_slice()));
        assert!(ks.get("deleted-key").unwrap().is_none());
        assert_eq!(ks.len().unwrap(), 5);
    }

    #[test]
    fn keyspace_backup_load_roundtrip_multi_frame_and_special_records() {
        let src_dir = tempfile::tempdir().unwrap();
        let src_db = Database::builder(src_dir.path()).open().unwrap();
        let src_ks = src_db
            .keyspace("items", KeyspaceCreateOptions::default)
            .unwrap();

        // Empty keyspace produces 0 bytes and restores cleanly.
        let mut empty_stream = Vec::new();
        assert_eq!(backup_keyspace_zap(&src_ks, 1, &mut empty_stream).unwrap(), 0);
        assert_eq!(empty_stream.len(), 0);

        // Populate > DEFAULT_BATCH_ENTRIES to exercise multi-frame streaming.
        let total = 1_500usize;
        {
            let mut batch = src_db.batch();
            for i in 0..total {
                let k = format!("key-{i:06}");
                let v = if i % 10 == 0 {
                    Vec::new()
                } else {
                    format!("val-{i:06}-🦀").into_bytes()
                };
                batch.insert(&src_ks, k, v);
            }
            batch.commit().unwrap();
        }

        let mut stream = Vec::new();
        let backed_up = src_ks.backup_zap(7, &mut stream).unwrap();
        assert_eq!(backed_up, total as u64);

        // Append a synthetic frame with a stream_done marker and a tombstone for key-000005.
        let extra = ZapKvList::new(vec![
            ZapKv {
                key: b"ignored-done".to_vec(),
                value: b"nope".to_vec(),
                version: 8,
                stream_done: true,
                ..ZapKv::default()
            },
            ZapKv::tombstone(b"key-000005", 8),
        ]);
        write_zap_frame(&mut stream, &extra).unwrap();

        // Restore into a fresh database.
        let dst_dir = tempfile::tempdir().unwrap();
        let dst_db = Database::builder(dst_dir.path()).open().unwrap();
        let dst_ks = dst_db
            .keyspace("items", KeyspaceCreateOptions::default)
            .unwrap();

        let applied = dst_db
            .load_keyspace_zap(&dst_ks, Cursor::new(&stream))
            .unwrap();
        assert_eq!(applied, (total + 1) as u64);
        assert_eq!(dst_ks.len().unwrap(), total - 1);
        assert!(dst_ks.get("ignored-done").unwrap().is_none());
        assert!(dst_ks.get("key-000005").unwrap().is_none());
        assert_eq!(dst_ks.get("key-000000").unwrap().as_deref(), Some(b"".as_slice()));
        assert_eq!(
            dst_ks.get("key-001499").unwrap().as_deref(),
            Some("val-001499-🦀".as_bytes())
        );
    }

    #[test]
    fn rejects_truncated_oversized_and_malformed_frames() {
        // 1. Truncated 8-byte header (3 bytes)
        let err = read_zap_frame(Cursor::new(&[1u8, 2, 3])).unwrap_err();
        assert!(matches!(err, crate::Error::Io(ref e) if e.kind() == io::ErrorKind::UnexpectedEof));

        // 2. Truncated payload
        let mut trunc = Vec::new();
        trunc.extend_from_slice(&64u64.to_le_bytes());
        trunc.extend_from_slice(&[0u8; 16]);
        let err = read_zap_frame(Cursor::new(&trunc)).unwrap_err();
        assert!(matches!(err, crate::Error::Io(ref e) if e.kind() == io::ErrorKind::UnexpectedEof));

        // 3. Oversized frame rejected before allocation
        let oversized = u64::MAX.to_le_bytes();
        let err = read_zap_frame_with_limit(Cursor::new(&oversized), 1024).unwrap_err();
        assert!(matches!(err, crate::Error::Io(ref e) if e.kind() == io::ErrorKind::InvalidData));

        let too_big = 2048u64.to_le_bytes();
        let err = read_zap_frame_with_limit(Cursor::new(&too_big), 1024).unwrap_err();
        assert!(matches!(err, crate::Error::Io(ref e) if e.kind() == io::ErrorKind::InvalidData));

        // 4. Frame length below minimum KVList size (12)
        let too_small = 8u64.to_le_bytes();
        let err = read_zap_frame(Cursor::new(&too_small)).unwrap_err();
        assert!(matches!(err, crate::Error::Io(ref e) if e.kind() == io::ErrorKind::InvalidData));

        // 5. Crafted huge entry count in 12-byte KVList fails safely without OOM
        let mut bad_count = Vec::new();
        bad_count.extend_from_slice(&u32::MAX.to_le_bytes());
        bad_count.extend_from_slice(&0u64.to_le_bytes());
        assert!(ZapKvList::decode(&bad_count).is_err());

        // 6. Trailing bytes in KV or KVList rejected
        let mut trailing_kv = ZapKv::default().encode().unwrap();
        trailing_kv.push(0x99);
        assert!(ZapKv::decode(&trailing_kv).is_err());

        let mut trailing_list = ZapKvList::default().encode().unwrap();
        trailing_list.push(0x99);
        assert!(ZapKvList::decode(&trailing_list).is_err());
    }

    #[test]
    fn multi_keyspace_database_backup_and_load_roundtrip() {
        let src_dir = tempfile::tempdir().unwrap();
        let src_db = Database::builder(src_dir.path()).open().unwrap();
        let src_accounts = src_db
            .keyspace("accounts", KeyspaceCreateOptions::default)
            .unwrap();
        let src_blocks = src_db
            .keyspace("blocks", KeyspaceCreateOptions::default)
            .unwrap();

        src_accounts.insert("alice", "100").unwrap();
        src_accounts
            .insert([0x00, 0x42, 0x00], [0xff, 0x00, 0xaa])
            .unwrap();
        src_blocks.insert("height/1", "genesis").unwrap();
        src_blocks.insert("empty", "").unwrap();

        let mut stream = Vec::new();
        let written = src_db.backup_zap(1, &mut stream).unwrap();
        assert_eq!(written, 4);

        let dst_dir = tempfile::tempdir().unwrap();
        let dst_db = Database::builder(dst_dir.path()).open().unwrap();
        let loaded = dst_db.load_zap(Cursor::new(&stream)).unwrap();
        assert_eq!(loaded, 4);

        let dst_accounts = dst_db
            .keyspace("accounts", KeyspaceCreateOptions::default)
            .unwrap();
        let dst_blocks = dst_db
            .keyspace("blocks", KeyspaceCreateOptions::default)
            .unwrap();
        assert_eq!(
            dst_accounts.get("alice").unwrap().as_deref(),
            Some(b"100".as_slice())
        );
        assert_eq!(
            dst_accounts.get([0x00, 0x42, 0x00]).unwrap().as_deref(),
            Some([0xff, 0x00, 0xaa].as_slice())
        );
        assert_eq!(
            dst_blocks.get("height/1").unwrap().as_deref(),
            Some(b"genesis".as_slice())
        );
        assert_eq!(
            dst_blocks.get("empty").unwrap().as_deref(),
            Some(b"".as_slice())
        );

        // Invalid namespaced keys are rejected cleanly.
        assert!(decode_namespaced_key(b"no-separator").is_err());
        assert!(decode_namespaced_key(b"\0empty-ks").is_err());
        assert!(encode_namespaced_key("bad\0name", b"k").is_err());
        assert!(encode_namespaced_key("", b"k").is_err());
    }
}

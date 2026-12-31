// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::{
    entry_size, read_entry_payload, write_entry_payload, BinReader, BinWriter, SnapshotData, SyncResp,
};
use std::io;

fn snapshot_size(snap: &SnapshotData) -> usize {
    // Four 64-bit fields and two record counts precede the entries.
    40 + snap.floor_entries.iter().chain(&snap.log_entries).map(entry_size).sum::<usize>()
}

pub fn encode_snapshot_payload(snap: &SnapshotData) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(snapshot_size(snap));
    write_snapshot(&mut w, snap);
    w.buf
}

fn write_snapshot(w: &mut BinWriter, snap: &SnapshotData) {
    w.u64(snap.term);
    w.i64(snap.compact_revision);
    w.i64(snap.current_revision);
    w.u64(snap.last_entry_term);
    w.u32(snap.floor_entries.len() as u32);
    for rec in &snap.floor_entries {
        write_entry_payload(w, rec);
    }
    w.u32(snap.log_entries.len() as u32);
    for rec in &snap.log_entries {
        write_entry_payload(w, rec);
    }
}

pub fn decode_snapshot_payload(payload: &[u8]) -> io::Result<SnapshotData> {
    let mut r = BinReader::new(payload);
    let term = r.u64()?;
    let compact_revision = r.i64()?;
    let current_revision = r.i64()?;
    let last_entry_term = r.u64()?;
    let floor_count = r.u32()? as usize;
    let mut floor_entries = Vec::with_capacity(floor_count.min(1 << 20));
    for _ in 0..floor_count {
        floor_entries.push(read_entry_payload(&mut r)?);
    }
    let log_count = r.u32()? as usize;
    let mut log_entries = Vec::with_capacity(log_count.min(1 << 20));
    for _ in 0..log_count {
        log_entries.push(read_entry_payload(&mut r)?);
    }
    Ok(SnapshotData {
        term,
        compact_revision,
        current_revision,
        last_entry_term,
        floor_entries,
        log_entries,
    })
}

pub fn encode_sync_resp(resp: &SyncResp) -> Vec<u8> {
    let snapshot = resp.snapshot.as_ref().filter(|_| resp.is_snapshot);
    let size = match snapshot {
        Some(snap) => snapshot_size(snap),
        None => resp.entries.iter().map(entry_size).sum(),
    };
    // Three 64-bit fields, a tag, then a byte length or record count.
    let mut w = BinWriter::with_capacity(29 + size);
    w.u64(resp.term);
    w.i64(resp.compact_revision);
    w.i64(resp.current_revision);
    w.bool(snapshot.is_some());
    if let Some(snap) = snapshot {
        w.u32(size as u32);
        write_snapshot(&mut w, snap);
    } else {
        w.u32(resp.entries.len() as u32);
        for rec in &resp.entries {
            write_entry_payload(&mut w, rec);
        }
    }
    w.buf
}

pub fn decode_sync_resp(b: &[u8]) -> io::Result<SyncResp> {
    let mut r = BinReader::new(b);
    let term = r.u64()?;
    let compact_revision = r.i64()?;
    let current_revision = r.i64()?;
    let is_snapshot = r.bool()?;
    if is_snapshot {
        let snap = decode_snapshot_payload(r.opt_slice()?.ok_or_else(BinReader::short)?)?;
        return Ok(SyncResp {
            term,
            compact_revision,
            current_revision,
            is_snapshot: true,
            snapshot: Some(snap),
            entries: Vec::new(),
        });
    }
    let cnt = r.u32()? as usize;
    let mut entries = Vec::with_capacity(cnt.min(1 << 20));
    for _ in 0..cnt {
        entries.push(read_entry_payload(&mut r)?);
    }
    Ok(SyncResp {
        term,
        compact_revision,
        current_revision,
        is_snapshot: false,
        snapshot: None,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::zap::{WalRecord, MSG_LOG_ENTRY};

    #[test]
    fn sync_preserves_the_snapshot_and_delta_layouts() {
        let record = WalRecord {
            rec_type: MSG_LOG_ENTRY,
            key: "/lease".into(),
            value: Some(vec![0xa5; 131_073]),
            revision: 17,
            term: 5,
            ..Default::default()
        };
        let floor = WalRecord { value: None, revision: 16, ..record.clone() };
        let snapshot = SnapshotData {
            term: 5,
            compact_revision: 16,
            current_revision: 17,
            last_entry_term: 5,
            floor_entries: vec![floor],
            log_entries: vec![record.clone()],
        };
        for full in [false, true] {
            let reply = SyncResp {
                term: 6,
                compact_revision: 16,
                current_revision: 17,
                is_snapshot: full,
                snapshot: full.then_some(snapshot.clone()),
                entries: if full { vec![] } else { vec![record.clone()] },
            };
            let mut expected = BinWriter::with_capacity(32);
            expected.u64(6);
            expected.i64(16);
            expected.i64(17);
            expected.bool(full);
            if full {
                let bytes = encode_snapshot_payload(&snapshot);
                assert_eq!(bytes.len(), snapshot_size(&snapshot));
                expected.opt_bytes(Some(&bytes));
            } else {
                expected.u32(1);
                write_entry_payload(&mut expected, &record);
            }
            let bytes = encode_sync_resp(&reply);
            assert_eq!(bytes, expected.buf);
            let got = decode_sync_resp(&bytes).unwrap();
            assert_eq!(got.term, 6);
            assert_eq!(got.entries, reply.entries);
            if full {
                let snap = got.snapshot.unwrap();
                assert_eq!(snap.floor_entries, snapshot.floor_entries);
                assert_eq!(snap.log_entries, snapshot.log_entries);
            } else {
                assert!(got.snapshot.is_none());
            }
            assert!(decode_sync_resp(&bytes[..bytes.len() - 1]).is_err());
        }
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Durable append-only ZAP1 binary framed WAL (`kine.zap.log`).
//! Byte-for-byte compatible with `pkg/drivers/quasar/wal.go`.

use crate::ha::zap::{
    decode_snapshot_payload, decode_wal_record, encode_frame_into, encode_snapshot_payload,
    encode_wal_record, read_frame, write_frame, SnapshotData, WalRecord, ZapFrame, MSG_COMPACT,
    MSG_LOG_ENTRY, MSG_SNAPSHOT,
};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Mutex;

pub const WAL_FILE_NAME: &str = "kine.zap.log";
pub const WAL_TMP_FILE_NAME: &str = "kine.zap.log.tmp";

pub struct ZapWal {
    dir: PathBuf,
    path: PathBuf,
    file: Mutex<Option<(File, Vec<u8>)>>,
    sync_writes: bool,
    size: AtomicI64,
}

pub enum WalEvent {
    Snapshot(SnapshotData),
    Record(WalRecord),
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ReplayStats {
    pub frames: usize,
    pub snapshots: usize,
    pub log_entries: usize,
    pub compacts: usize,
    pub truncated_tail: bool,
    pub valid_bytes: u64,
}

impl ZapWal {
    pub fn open<F>(
        dir: &Path,
        sync_writes: bool,
        mut on_event: F,
    ) -> io::Result<(Self, ReplayStats)>
    where
        F: FnMut(WalEvent) -> io::Result<()>,
    {
        fs::create_dir_all(dir)?;
        let _ = fs::remove_file(dir.join(WAL_TMP_FILE_NAME));

        let path = dir.join(WAL_FILE_NAME);
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;

        let mut stats = ReplayStats::default();
        let mut valid_offset: u64 = 0;

        {
            let mut br = BufReader::with_capacity(256 * 1024, &file);
            loop {
                match read_frame(&mut br) {
                    Ok(None) => break,
                    Ok(Some((frame, n))) => {
                        match frame.msg_type {
                            MSG_SNAPSHOT => match decode_snapshot_payload(&frame.payload) {
                                Ok(snap) => {
                                    on_event(WalEvent::Snapshot(snap))?;
                                    stats.snapshots += 1;
                                }
                                Err(err) => {
                                    eprintln!(
                                        "quasar wal: truncating corrupt snapshot frame in {} at offset {}: {}",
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
                                    let is_compact = rec.rec_type == MSG_COMPACT;
                                    on_event(WalEvent::Record(rec))?;
                                    if is_compact {
                                        stats.compacts += 1;
                                    } else {
                                        stats.log_entries += 1;
                                    }
                                }
                                Err(err) => {
                                    eprintln!(
                                        "quasar wal: truncating corrupt record frame in {} at offset {}: {}",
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
                                        "quasar wal: unknown frame type 0x{other:02x} at offset {valid_offset}"
                                    ),
                                ));
                            }
                        }
                        stats.frames += 1;
                        valid_offset += n as u64;
                    }
                    Err(err) => {
                        eprintln!(
                            "quasar wal: truncating corrupt/incomplete tail in {} at offset {}: {}",
                            path.display(),
                            valid_offset,
                            err
                        );
                        stats.truncated_tail = true;
                        break;
                    }
                }
            }
        }

        if stats.truncated_tail {
            file.set_len(valid_offset)?;
            if sync_writes {
                let _ = file.sync_data();
            }
        }
        file.seek(SeekFrom::Start(valid_offset))?;
        stats.valid_bytes = valid_offset;

        Ok((
            Self {
                dir: dir.to_path_buf(),
                path,
                file: Mutex::new(Some((file, Vec::with_capacity(8 * 1024)))),
                sync_writes,
                size: AtomicI64::new(valid_offset as i64),
            },
            stats,
        ))
    }

    pub fn append(&self, records: &[WalRecord]) -> io::Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let mut guard = self.file.lock().unwrap();
        let (file, scratch) = guard
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "quasar wal: closed"))?;

        scratch.clear();
        for rec in records {
            let frame = encode_wal_record(rec);
            encode_frame_into(&frame, scratch)?;
        }
        let total = scratch.len() as i64;
        file.write_all(scratch)?;
        if scratch.capacity() > 64 * 1024 {
            scratch.clear();
            scratch.shrink_to(16 * 1024);
        }
        if self.sync_writes {
            file.sync_data()?;
        }
        self.size.fetch_add(total, Ordering::Relaxed);
        Ok(())
    }

    pub fn stage_snapshot_tmp(&self, snap: &SnapshotData) -> io::Result<(File, PathBuf, i64)> {
        let tmp_path = self.dir.join(WAL_TMP_FILE_NAME);
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut tmp_file = opts.open(&tmp_path)?;
        let frame = ZapFrame {
            msg_type: MSG_SNAPSHOT,
            flags: 0,
            req_id: 0,
            payload: encode_snapshot_payload(snap),
        };
        let n = write_frame(&mut tmp_file, &frame)?;
        if self.sync_writes {
            tmp_file.sync_data()?;
        }
        Ok((tmp_file, tmp_path, n as i64))
    }

    pub fn commit_staged_snapshot(
        &self,
        mut tmp_file: File,
        tmp_path: PathBuf,
        base_bytes: i64,
        tail: &[WalRecord],
    ) -> io::Result<i64> {
        let mut guard = self.file.lock().unwrap();
        if guard.is_none() {
            drop(tmp_file);
            let _ = fs::remove_file(&tmp_path);
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "quasar wal: closed"));
        }

        let mut total_bytes = base_bytes;
        if !tail.is_empty() {
            let mut batch_buf = Vec::with_capacity(tail.len() * 128);
            for rec in tail {
                let frame = encode_wal_record(rec);
                if let Err(e) = encode_frame_into(&frame, &mut batch_buf) {
                    drop(tmp_file);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e);
                }
            }
            if let Err(e) = tmp_file.write_all(&batch_buf) {
                drop(tmp_file);
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
            total_bytes += batch_buf.len() as i64;
        }
        if !tail.is_empty() && self.sync_writes {
            if let Err(e) = tmp_file.sync_data() {
                drop(tmp_file);
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
        }
        drop(tmp_file);

        // Close old file before atomic rename.
        *guard = None;
        fs::rename(&tmp_path, &self.path)?;
        if self.sync_writes {
            if let Ok(dir_f) = File::open(&self.dir) {
                let _ = dir_f.sync_all();
            }
        }

        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut new_file = opts.open(&self.path)?;
        new_file.seek(SeekFrom::Start(total_bytes as u64))?;
        *guard = Some((new_file, Vec::with_capacity(8 * 1024)));
        self.size.store(total_bytes, Ordering::Relaxed);
        Ok(total_bytes)
    }

    pub fn rewrite_snapshot(&self, snap: &SnapshotData) -> io::Result<()> {
        let (tmp_file, tmp_path, base_bytes) = self.stage_snapshot_tmp(snap)?;
        self.commit_staged_snapshot(tmp_file, tmp_path, base_bytes, &[])?;
        Ok(())
    }

    pub fn size(&self) -> i64 {
        self.size.load(Ordering::Relaxed)
    }

    pub fn close(&self) -> io::Result<()> {
        let mut guard = self.file.lock().unwrap();
        if let Some((f, _)) = guard.take() {
            if self.sync_writes {
                let _ = f.sync_data();
            }
            drop(f);
        }
        Ok(())
    }
}

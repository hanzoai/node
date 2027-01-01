// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The durable fenced epoch: one small file, replaced atomically and fsynced.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FenceRecord {
    pub epoch: u64,
    #[serde(default)]
    pub holder: String,
    /// Set when a newer writer superseded this node's primary engine: the
    /// engine's timeline then (`u64::MAX` when none was known). The engine counts as
    /// re-seeded only once it is a standby on a later timeline restored from a base
    /// backup or pg_rewind taken after the fence; a promote clears the mark.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reseed_above: Option<u64>,
    /// Unix timestamp (seconds) when `reseed_above` was first recorded for this fence;
    /// used to verify `pg_rewind` `START TIME` on the restored volume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fenced_at_unix: Option<u64>,
}

/// Until when the engine may write, kept beside the fence so that a hook which
/// restarts inside its lease finds it. It outlives the process and not the boot.
#[derive(Debug, Serialize, Deserialize)]
struct LeaseRecord {
    epoch: u64,
    boot: String,
    /// Time since boot, which no change of the wall clock moves.
    until_uptime_ms: u64,
}

fn boot_id() -> Option<String> {
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(id.trim().to_string()).filter(|id| !id.is_empty())
}

fn uptime_ms() -> Option<u64> {
    let up = fs::read_to_string("/proc/uptime").ok()?;
    let secs = up.split_whitespace().next()?.parse().ok()?;
    let up = Duration::try_from_secs_f64(secs).ok()?;
    u64::try_from(up.as_millis()).ok()
}

#[derive(Debug, Clone)]
pub struct Fence {
    path: PathBuf,
}

impl Fence {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Fence { path: path.into() }
    }

    /// A missing file is epoch 0. A file that exists but does not parse is an
    /// error: an unreadable fence must not read as "no fence".
    pub fn read(&self) -> io::Result<FenceRecord> {
        match fs::read(&self.path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(FenceRecord::default()),
            Err(e) => Err(e),
        }
    }

    /// Persist `rec` if it does not lower the epoch. The epoch never decreases.
    pub fn persist(&self, rec: FenceRecord) -> io::Result<()> {
        let cur = self.read()?;
        if rec.epoch < cur.epoch {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "epoch below fenced epoch"));
        }
        if rec == cur {
            return Ok(());
        }
        let tmp = self.path.with_extension("tmp");
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(&serde_json::to_vec(&rec).map_err(io::Error::other)?)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &self.path)?;
        if let Some(dir) = self.path.parent() {
            fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    }

    /// Records that the holder of `epoch` may write for `left` more. A record
    /// that cannot be written is removed: the next start then fences.
    pub fn lease(&self, epoch: u64, left: Duration) {
        let write = || -> Option<()> {
            let left = u64::try_from(left.as_millis()).ok()?;
            let rec = LeaseRecord {
                epoch,
                boot: boot_id()?,
                until_uptime_ms: uptime_ms()?.checked_add(left)?,
            };
            let tmp = self.path.with_extension("lease.tmp");
            fs::write(&tmp, serde_json::to_vec(&rec).ok()?).ok()?;
            fs::rename(&tmp, self.path.with_extension("lease")).ok()
        };
        if write().is_none() {
            self.release();
        }
    }

    /// Forgets the lease: the engine is fenced, or is about to be.
    pub fn release(&self) {
        let _ = fs::remove_file(self.path.with_extension("lease"));
    }

    /// What is left of the lease on `epoch` recorded in this boot, if any.
    pub fn leased(&self, epoch: u64) -> Option<Duration> {
        let raw = fs::read(self.path.with_extension("lease")).ok()?;
        let rec: LeaseRecord = serde_json::from_slice(&raw).ok()?;
        if rec.epoch != epoch || rec.boot != boot_id()? {
            return None;
        }
        let left = rec.until_uptime_ms.checked_sub(uptime_ms()?)?;
        (left > 0).then(|| Duration::from_millis(left))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_is_zero_and_epoch_never_decreases() {
        let d = tempfile::tempdir().unwrap();
        let f = Fence::new(d.path().join("fence"));
        assert_eq!(f.read().unwrap().epoch, 0);
        f.persist(FenceRecord { epoch: 5, holder: "a".into(), reseed_above: None, fenced_at_unix: None }).unwrap();
        assert!(f.persist(FenceRecord { epoch: 4, holder: "b".into(), reseed_above: None, fenced_at_unix: None }).is_err());
        assert_eq!(f.read().unwrap(), FenceRecord { epoch: 5, holder: "a".into(), reseed_above: None, fenced_at_unix: None });
        f.persist(FenceRecord { epoch: 6, holder: "b".into(), reseed_above: Some(1), fenced_at_unix: Some(1_700_000_000) }).unwrap();
        let again = Fence::new(d.path().join("fence")).read().unwrap();
        assert_eq!((again.epoch, again.reseed_above, again.fenced_at_unix), (6, Some(1), Some(1_700_000_000)));
    }

    #[test]
    fn a_record_without_a_mark_reads_as_unmarked() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("fence");
        std::fs::write(&p, br#"{"epoch":3,"holder":"a"}"#).unwrap();
        let rec = Fence::new(&p).read().unwrap();
        assert_eq!((rec.reseed_above, rec.fenced_at_unix), (None, None));
        std::fs::write(&p, br#"{"epoch":6,"holder":"evo","reseed_above":6}"#).unwrap();
        let legacy = Fence::new(p).read().unwrap();
        assert_eq!((legacy.reseed_above, legacy.fenced_at_unix), (Some(6), None));
    }

    #[test]
    fn corrupt_file_is_an_error_not_epoch_zero() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("fence");
        std::fs::write(&p, b"{not json").unwrap();
        assert!(Fence::new(p).read().is_err());
    }
}

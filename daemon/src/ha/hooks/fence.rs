// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The durable fenced epoch: one small file, replaced atomically and fsynced.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FenceRecord {
    pub epoch: u64,
    #[serde(default)]
    pub holder: String,
    /// Set when a newer writer superseded this node's primary engine: the
    /// engine's timeline then (`u64::MAX` when none was known). The engine counts as
    /// re-seeded only once it is a standby on a later timeline restored from a base
    /// backup taken on one; a promote clears the mark.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reseed_above: Option<u64>,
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_is_zero_and_epoch_never_decreases() {
        let d = tempfile::tempdir().unwrap();
        let f = Fence::new(d.path().join("fence"));
        assert_eq!(f.read().unwrap().epoch, 0);
        f.persist(FenceRecord { epoch: 5, holder: "a".into(), reseed_above: None }).unwrap();
        assert!(f.persist(FenceRecord { epoch: 4, holder: "b".into(), reseed_above: None }).is_err());
        assert_eq!(f.read().unwrap(), FenceRecord { epoch: 5, holder: "a".into(), reseed_above: None });
        f.persist(FenceRecord { epoch: 6, holder: "b".into(), reseed_above: Some(1) }).unwrap();
        let again = Fence::new(d.path().join("fence")).read().unwrap();
        assert_eq!((again.epoch, again.reseed_above), (6, Some(1)));
    }

    #[test]
    fn a_record_without_a_mark_reads_as_unmarked() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("fence");
        std::fs::write(&p, br#"{"epoch":3,"holder":"a"}"#).unwrap();
        assert_eq!(Fence::new(p).read().unwrap().reseed_above, None);
    }

    #[test]
    fn corrupt_file_is_an_error_not_epoch_zero() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("fence");
        std::fs::write(&p, b"{not json").unwrap();
        assert!(Fence::new(p).read().is_err());
    }
}

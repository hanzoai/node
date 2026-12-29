// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The data disk: one file the guest sees as `/dev/vdb`, holding `/var/lib/hanzo/k3s`.

use crate::proc;
use crate::storage_admission::{self, StorageMetrics, StoragePolicy};
use std::io;
use std::path::Path;

/// Makes the disk at `path` if there is none, and says whether it did. A disk that exists is
/// never touched: its contents are the node's.
///
/// A new disk is allocated, not sparse, so that a full host disk is refused here and never
/// becomes a write error inside a database. `space` is the host filesystem that will hold it; the
/// host's rule (it stays under 95% full, with the protected floor) decides whether it may.
/// The file appears at `path` whole or not at all.
pub fn ensure(path: &Path, bytes: u64, mke2fs: &Path, space: &StorageMetrics) -> io::Result<bool> {
    match std::fs::metadata(path) {
        Ok(m) if m.is_file() => return Ok(false),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} is not a file", path.display()),
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    admit(space, bytes)?;
    let mut partial = path.as_os_str().to_owned();
    partial.push(".partial");
    let partial = std::path::PathBuf::from(partial);
    let made = allocate(&partial, bytes)
        .and_then(|()| format(&partial, mke2fs))
        .and_then(|()| {
            std::fs::rename(&partial, path)?;
            if let Some(dir) = path.parent() {
                std::fs::File::open(dir)?.sync_all()?;
            }
            Ok(())
        });
    if made.is_err() {
        let _ = std::fs::remove_file(&partial);
    }
    made.map(|()| true)
}

/// The storage admission rule for `bytes` more on `space`: only its room counts here. The
/// pressure and temperature that defer a heavy write do not apply to an allocation.
fn admit(space: &StorageMetrics, bytes: u64) -> io::Result<()> {
    let metrics = StorageMetrics {
        io_psi: None,
        nvme_max_temp_c: None,
        ..space.clone()
    };
    let policy = StoragePolicy {
        require_psi_telemetry: false,
        ..StoragePolicy::from_env()
    };
    storage_admission::evaluate_admission_with_hysteresis(
        &metrics,
        &[],
        &policy,
        "hanzo-node-disk",
        bytes,
        0,
        0,
    )
    .0
    .map_err(|e| io::Error::new(io::ErrorKind::StorageFull, e))
}

#[cfg(target_os = "linux")]
fn allocate(path: &Path, bytes: u64) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let len = libc::off_t::try_from(bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the disk is larger than a file can be",
        )
    })?;
    // posix_fallocate returns the error number; it does not set errno.
    let rc = loop {
        let rc = unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, len) };
        if rc != libc::EINTR {
            break rc;
        }
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    file.sync_all()
}

#[cfg(not(target_os = "linux"))]
fn allocate(_: &Path, _: u64) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the node VM runs on Linux",
    ))
}

/// An ext4 filesystem with no reserved blocks, labelled for the guest. Discard stays off: it
/// would give the allocated blocks back.
fn format(path: &Path, mke2fs: &Path) -> io::Result<()> {
    let out = proc::bg_std_cmd(mke2fs)
        .args([
            "-q",
            "-t",
            "ext4",
            "-F",
            "-m",
            "0",
            "-L",
            "hanzo-node",
            "-E",
            "nodiscard",
        ])
        .arg(path)
        .output()?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    Err(io::Error::other(format!(
        "mke2fs: {}",
        err.lines().next().unwrap_or("failed")
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    const MIB: u64 = 1 << 20;

    fn mke2fs() -> std::path::PathBuf {
        super::super::run::system_bin("mke2fs").expect("mke2fs is installed")
    }

    fn room(total_gib: u64, free_gib: u64) -> StorageMetrics {
        let gib = 1u64 << 30;
        StorageMetrics {
            mount_path: "/".into(),
            device_id: 1,
            total_bytes: total_gib * gib,
            available_bytes: free_gib * gib,
            used_pct: 100.0 - free_gib as f64 * 100.0 / total_gib as f64,
            free_pct: free_gib as f64 * 100.0 / total_gib as f64,
            io_psi: None,
            nvme_max_temp_c: None,
        }
    }

    #[test]
    fn a_new_disk_is_allocated_formatted_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("node-data.ext4");
        assert!(ensure(&disk, 64 * MIB, &mke2fs(), &room(1000, 900)).unwrap());
        let m = std::fs::metadata(&disk).unwrap();
        assert_eq!(m.len(), 64 * MIB);
        assert_eq!(m.mode() & 0o777, 0o600);
        // Allocated, not sparse: the blocks are the host's now, whatever the guest writes.
        assert!(
            m.blocks() * 512 >= 64 * MIB,
            "{} bytes allocated of {}",
            m.blocks() * 512,
            64 * MIB
        );
        // ext4, labelled: the magic and the label sit in the superblock, 1024 bytes in.
        let head = std::fs::read(&disk).map(|b| b[..2048].to_vec()).unwrap();
        assert_eq!(&head[1024 + 56..1024 + 58], &[0x53, 0xef]);
        assert_eq!(&head[1024 + 120..1024 + 130], b"hanzo-node");
        assert!(!dir.path().join("node-data.ext4.partial").exists());
    }

    #[test]
    fn a_disk_that_exists_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("node-data.ext4");
        std::fs::write(&disk, b"the node's own bytes").unwrap();
        let before = std::fs::read(&disk).unwrap();
        // It is not made again, not formatted, not checked for room, whatever the host looks like.
        let absent = dir.path().join("absent-mke2fs");
        assert!(!ensure(&disk, 64 * MIB, &absent, &room(1000, 1)).unwrap());
        assert!(!ensure(&disk, 64 * MIB, &absent, &room(1000, 900)).unwrap());
        assert_eq!(std::fs::read(&disk).unwrap(), before);
        assert_eq!(
            ensure(dir.path(), 64 * MIB, &absent, &room(1000, 900))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn a_host_that_would_be_too_full_makes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("node-data.ext4");
        let gib = 1u64 << 30;
        // 100 GiB of 1000 free: 600 more leaves nothing, and the host's 95% rule says no.
        let absent = dir.path().join("absent-mke2fs");
        let e = ensure(&disk, 600 * gib, &absent, &room(1000, 100)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::StorageFull);
        assert!(e.to_string().contains("ERR_STORAGE_CAPACITY_DENIED"), "{e}");
        // Room for the disk and the protected floor: allowed by the rule (nothing is allocated here
        // because the file would be 600 GiB; the rule is what is asked).
        assert!(admit(&room(1000, 900), 600 * gib).is_ok());
        // Under 5% free afterwards is refused even with the floor met.
        assert!(admit(&room(4000, 300), 120 * gib).is_err());
        assert!(admit(&room(4000, 300), 20 * gib).is_ok());
        assert!(!disk.exists() && !dir.path().join("node-data.ext4.partial").exists());
    }

    #[test]
    fn a_failed_format_leaves_no_disk() {
        let dir = tempfile::tempdir().unwrap();
        let disk = dir.path().join("node-data.ext4");
        let e = ensure(&disk, 64 * MIB, Path::new("/bin/false"), &room(1000, 900)).unwrap_err();
        assert!(e.to_string().contains("mke2fs"), "{e}");
        assert!(!disk.exists());
        assert!(!dir.path().join("node-data.ext4.partial").exists());
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Linux admission rehearsal. There is deliberately no launch function here.
//! The trust root is / in the deployment contract and a private tree in tests.

use super::{Owner, LOCK, PIN};
use crate::system_vm::SystemVmConfig;
use sha2::{Digest, Sha256};
use std::fs::{File, Metadata};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

#[derive(Debug, PartialEq, Eq)]
enum Denied {
    Continuity,
    Identity,
    Profile,
    File,
    Pin,
    Busy,
    Daemon,
    Units,
}
type Check<T> = Result<T, Denied>;

fn require(condition: bool, denial: Denied) -> Check<()> {
    if condition {
        Ok(())
    } else {
        Err(denial)
    }
}

struct Site<'a> {
    root: &'a File,
    admin: u32,
    uid: u32,
    home: &'a Path,
    ledger: &'a Path,
    cfg: &'a SystemVmConfig,
    // Independently verified release digests are inputs, never self-selected from a VM.
    vm_sha256: [u8; 32],
    daemon_sha256: [[u8; 32]; 2],
}

fn meta(file: &File) -> Check<Metadata> {
    file.metadata().map_err(|_| Denied::File)
}

// Walk from a trusted directory handle, refusing symlinked components. The service
// may own its private disk, but only the provisioning authority may own the pin.
fn existing(root: &File, path: &Path, admin: u32, owner: u32, mode: u32) -> Check<File> {
    use std::ffi::CString;
    use std::os::{fd::FromRawFd, unix::ffi::OsStrExt};
    let mut parts = path.components().peekable();
    require(parts.next() == Some(Component::RootDir), Denied::File)?;
    let mut dir = root.try_clone().map_err(|_| Denied::File)?;
    while let Some(Component::Normal(part)) = parts.next() {
        let leaf = parts.peek().is_none();
        let component = CString::new(part.as_bytes()).map_err(|_| Denied::File)?;
        let flags = libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if leaf {
                libc::O_RDONLY
            } else {
                libc::O_PATH | libc::O_DIRECTORY
            };
        // SAFETY: component is a live NUL-terminated name and no create flag is set.
        let fd = unsafe { libc::openat(dir.as_raw_fd(), component.as_ptr(), flags) };
        require(fd >= 0, Denied::File)?;
        // SAFETY: openat returned a freshly owned descriptor.
        dir = unsafe { File::from_raw_fd(fd) };
        let m = meta(&dir)?;
        if leaf {
            require(
                m.is_file() && m.uid() == owner && m.nlink() == 1 && m.mode() & 0o7777 == mode,
                Denied::File,
            )?;
            return Ok(dir);
        }
        require(
            (m.uid() == admin || m.uid() == owner) && m.mode() & 0o022 == 0,
            Denied::File,
        )?;
    }
    Err(Denied::File)
}

fn exclusive(file: &File) -> Check<()> {
    // SAFETY: kernel only borrows the file descriptor. Closing the file drops its lock.
    require(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        Denied::Busy,
    )
}

// Linux flock is independent of POSIX record locks. Use the former for
// exclusion and the latter to prove the holding process to the second role.
fn record(file: &File, publish: bool) -> Check<i32> {
    // SAFETY: flock is an integer-only C structure. A zero length covers the whole file.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = if publish {
        libc::F_RDLCK
    } else {
        libc::F_WRLCK
    } as _;
    lock.l_whence = libc::SEEK_SET as _;
    let cmd = if publish {
        libc::F_SETLK
    } else {
        libc::F_GETLK
    };
    // SAFETY: lock is writable and lives for the entire syscall.
    require(
        unsafe { libc::fcntl(file.as_raw_fd(), cmd, &mut lock) } == 0,
        Denied::Daemon,
    )?;
    require(
        lock.l_type as i32 == libc::F_RDLCK && lock.l_start == 0 && lock.l_len == 0,
        Denied::Daemon,
    )?;
    Ok(lock.l_pid)
}

struct Pinned {
    pin: File,
    disk: File,
}

impl Site<'_> {
    fn disk(&self) -> Check<File> {
        let cfg = self.cfg;
        require(
            self.uid != 0
                && self.uid == unsafe { libc::geteuid() }
                && self.uid == unsafe { libc::getuid() },
            Denied::Identity,
        )?;
        require(
            cfg.validate().is_ok()
                && self.vm_sha256 != [0; 32]
                && !self.daemon_sha256.contains(&[0; 32])
                && !cfg.name.is_empty()
                && cfg.name.len() <= 48
                && cfg.name.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                })
                && cfg.tap.is_some()
                // The pinned existing-only VMM rejects secondary disks.
                // Never omit them silently to make an incompatible site fit.
                && cfg.disks.is_empty()
                && cfg.expose_host.is_empty()
                && cfg.boot_cmd.as_ref().is_some_and(|v| !v.trim().is_empty())
                && self.home.is_absolute()
                && self.ledger.is_absolute()
                && [&cfg.kernel, &cfg.initrd, &cfg.rootfs]
                    .into_iter()
                    .all(|p| {
                        p.as_ref()
                            .is_some_and(|p| p.is_absolute() && p.to_str().is_some())
                    }),
            Denied::Profile,
        )?;
        let file = existing(
            self.root,
            &self.home.join("disks").join(format!("{}.ext4", cfg.name)),
            self.admin,
            self.uid,
            0o600,
        )?;
        let size = meta(&file)?.len();
        require(
            size > 0 && cfg.disk_size_mb.and_then(|n| n.checked_mul(1 << 20)) == Some(size),
            Denied::Profile,
        )?;
        Ok(file)
    }

    fn existing_args(&self, m: &Metadata) -> Check<Vec<String>> {
        require(m.dev() > 0 && m.ino() > 0, Denied::Identity)?;
        let mut args = self.cfg.build_args();
        args.insert(
            0,
            format!("--require-existing-persist={}:{}", m.dev(), m.ino()),
        );
        Ok(args)
    }

    fn expected(&self, disk: &File) -> Check<String> {
        let m = meta(disk)?;
        // Bind the actual daemon argv renderer and the non-argv fields, not a
        // second parser or a VM command reconstructed from shell text.
        let bytes = serde_json::to_vec(&(
            "hanzo-system-vm-owner-v2",
            self.uid,
            self.home,
            self.ledger,
            self.vm_sha256,
            self.daemon_sha256,
            self.existing_args(&m)?,
            &self.cfg.boot_cmd,
            self.cfg.headroom_mb,
            self.cfg.ready_timeout,
            self.cfg.shutdown_grace,
            m.dev(),
            m.ino(),
            m.len(),
        ))
        .map_err(|_| Denied::Profile)?;
        Ok(format!("{}\n", hex::encode(Sha256::digest(bytes))))
    }

    fn pinned(&self) -> Check<Pinned> {
        use std::os::unix::fs::FileExt;
        let disk = self.disk()?;
        let pin = existing(self.root, Path::new(PIN), self.admin, self.admin, 0o444)?;
        let mut bytes = [0; 65];
        require(meta(&pin)?.len() == bytes.len() as u64, Denied::Pin)?;
        pin.read_exact_at(&mut bytes, 0).map_err(|_| Denied::Pin)?;
        require(bytes == self.expected(&disk)?.as_bytes(), Denied::Pin)?;
        Ok(Pinned { pin, disk })
    }

    fn publish(&self, owner: Owner) -> Check<Pinned> {
        require(owner == Owner::External, Denied::Daemon)?;
        let profile = self.pinned()?;
        exclusive(&profile.pin)?;
        record(&profile.pin, true)?;
        Ok(profile)
    }
}

// Evidence from a future trusted local manager adapter. Only permanent masks
// qualify: stopped or absent units could still autostart during admission.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Daemon {
    pid: i32,
    uid: u32,
    invocation: [u8; 16],
    sha256: [u8; 32],
}

trait Manager {
    // A successful reply must identify the running system hanzo.service.
    fn running(&self) -> Check<Daemon>;
    fn masked_inactive_dead(&self, user: bool, unit: &str) -> Check<bool>;
}

struct Admission {
    observed: Option<continuity::Observation>,
    lock: File,
    profile: Pinned,
    daemon: Daemon,
}

fn same(a: &File, b: &File) -> Check<()> {
    let (a, b) = (meta(a)?, meta(b)?);
    require((a.dev(), a.ino()) == (b.dev(), b.ino()), Denied::Identity)
}

impl Site<'_> {
    fn lock(&self) -> Check<File> {
        let f = existing(self.root, Path::new(LOCK), self.admin, self.admin, 0o444)?;
        require(meta(&f)?.len() == 0, Denied::File)?;
        Ok(f)
    }

    fn admit(&self, manager: &impl Manager) -> Check<Admission> {
        let lock = self.lock()?;
        exclusive(&lock)?;
        let gate = Admission {
            observed: None,
            lock,
            profile: self.pinned()?,
            daemon: manager.running()?,
        };
        gate.recheck(self, manager)?;
        Ok(gate)
    }
}

impl Admission {
    // Establish the baseline under the original observer, while both the
    // manager and the lock holder still attest to that invocation.
    fn baseline(
        &mut self,
        site: &Site<'_>,
        manager: &impl Manager,
        first: continuity::Observation,
        second: continuity::Observation,
    ) -> Check<()> {
        self.recheck(site, manager)?;
        require(
            self.observed.is_none()
                && [first, second].iter().all(|obs| {
                    obs.observer == self.daemon.pid
                        && obs.observer_invocation == self.daemon.invocation
                })
                && second.follows(first),
            Denied::Continuity,
        )?;
        self.observed = Some(second);
        Ok(())
    }

    // A daemon-only roll never releases the supervisor lock or repins
    // disks. A failed renewal leaves the original, stale admission intact.
    fn rebind(
        &mut self,
        site: &Site<'_>,
        manager: &impl Manager,
        next: continuity::Observation,
    ) -> Check<()> {
        let replacement = manager.running()?;
        require(
            replacement.pid != self.daemon.pid && replacement.invocation != self.daemon.invocation,
            Denied::Daemon,
        )?;
        self.verify(site, manager, replacement)?;
        require(
            next.observer == replacement.pid
                && next.observer_invocation == replacement.invocation
                && self.observed.is_some_and(|old| next.follows(old)),
            Denied::Continuity,
        )?;
        self.observed = Some(next);
        self.daemon = replacement;
        Ok(())
    }

    fn recheck(&self, site: &Site<'_>, manager: &impl Manager) -> Check<()> {
        self.verify(site, manager, self.daemon)
    }

    fn verify(&self, site: &Site<'_>, manager: &impl Manager, daemon: Daemon) -> Check<()> {
        require(
            daemon.uid == site.uid
                && site.daemon_sha256.contains(&daemon.sha256)
                && daemon.invocation != [0; 16]
                && daemon.pid > 1
                && record(&self.profile.pin, false)? == daemon.pid,
            Denied::Daemon,
        )?;
        for user in [false, true] {
            for name in [
                "hanzo-node.service",
                "hanzo-vm-k3s.service",
                "k3s.service",
                "k3s-agent.service",
            ] {
                require(manager.masked_inactive_dead(user, name)?, Denied::Units)?;
            }
        }
        require(
            manager.masked_inactive_dead(true, "hanzo.service")?,
            Denied::Units,
        )?;
        let fresh = site.pinned()?;
        same(&fresh.disk, &self.profile.disk)?;
        same(&fresh.pin, &self.profile.pin)?;
        same(&site.lock()?, &self.lock)?;
        require(
            manager.running()? == daemon && record(&self.profile.pin, false)? == daemon.pid,
            Denied::Daemon,
        )
    }
}

mod continuity;
mod tests;

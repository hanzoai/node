// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A process that runs on when hanzod does not, and the next hanzod takes back.
//!
//! It is started with [`super::detached_tokio_cmd`], so it has no parent-death signal, and it
//! writes to a file ([`private`], read back with [`Tail`]), since a pipe breaks with hanzod.
//! hanzod writes down its [`Name`]. A process is the named one only if boot, pid and start time
//! all match, so a pid that has been used again is never taken, and never signalled.

use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::process::Child;

/// This boot of the machine. Empty where a process's start time already tells boots apart.
fn boot() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|id| id.trim().to_string())
        .unwrap_or_default()
}

/// What tells one process from every other this machine has run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Name {
    boot: String,
    pub pid: u32,
    start: u64,
}

impl Name {
    /// The process, if it still runs.
    pub fn held(&self) -> Option<Held> {
        let held = Held {
            pid: self.pid,
            start: Some(self.start),
            child: None,
            grace: Duration::ZERO,
            left: self.boot != boot(),
            over: Arc::default(),
        };
        if !held.left && held.same() {
            return Some(held);
        }
        held.leave();
        None
    }

    /// Writes the name at `path`, whole or not at all.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        save(path, self)
    }

    pub fn read(path: &Path) -> Option<Self> {
        serde_json::from_slice(&std::fs::read(path).ok()?).ok()
    }
}

/// Writes `record` at `path`, for its owner alone, whole or not at all.
pub fn save(path: &Path, record: &impl Serialize) -> io::Result<()> {
    use std::io::Write;
    let next = path.with_extension("tmp");
    let bytes = serde_json::to_vec(record).map_err(io::Error::other)?;
    private(&next)?.write_all(&bytes)?;
    std::fs::rename(next, path)
}

/// Makes `path` anew to append to, for its owner alone. What holds the old file keeps it.
pub fn private(path: &Path) -> io::Result<std::fs::File> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let _ = std::fs::remove_file(path);
    let mut open = std::fs::OpenOptions::new();
    open.append(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    open.open(path)
}

/// A process this hanzod started, or one an earlier hanzod did. Dropped without
/// [`Held::leave`], it is stopped with its process group.
pub struct Held {
    pid: u32,
    start: Option<u64>,
    child: Option<Child>,
    grace: Duration,
    left: bool,
    /// Set once it is known to have ended.
    over: Arc<AtomicBool>,
}

impl From<Child> for Held {
    fn from(child: Child) -> Self {
        let pid = child.id().unwrap_or(0);
        Held {
            pid,
            start: super::process_start(pid),
            child: Some(child),
            grace: Duration::ZERO,
            left: false,
            over: Arc::default(),
        }
    }
}

impl Held {
    /// Gives it `grace` to end by itself when this is dropped.
    pub fn gently(mut self, grace: Duration) -> Self {
        self.grace = grace;
        self
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// `None` where a process's start time cannot be read: it cannot be known again.
    pub fn name(&self) -> Option<Name> {
        Some(Name {
            boot: boot(),
            pid: self.pid,
            start: self.start?,
        })
    }

    fn same(&self) -> bool {
        super::process_alive(self.pid) && super::process_start(self.pid) == self.start
    }

    /// Reads as true once it is known to have ended.
    pub fn over(&self) -> Arc<AtomicBool> {
        self.over.clone()
    }

    /// `None` while it runs, else its exit code. One that is not our child has no code to read.
    pub fn exited(&mut self) -> Option<Option<i32>> {
        let code = match self.child.as_mut().map(Child::try_wait) {
            Some(Ok(None)) => None,
            Some(Ok(Some(status))) => Some(status.code()),
            Some(Err(_)) => Some(None),
            None => (!self.same()).then_some(None),
        };
        self.over.fetch_or(code.is_some(), Ordering::AcqRel);
        code
    }

    /// Asks it and its process group to end, kills them after `grace`, and reaps our own.
    pub async fn end(mut self, grace: Duration) {
        self.left = true;
        match self.child.as_mut() {
            Some(child) => super::terminate(child, grace).await,
            None if self.same() => super::end_group(self.pid, grace).await,
            None => {}
        }
        self.over.store(true, Ordering::Release);
    }

    /// Lets it run on without us.
    pub fn leave(mut self) {
        self.left = true;
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.left {
            return;
        }
        // Reaped or gone, its pid may be someone else's.
        if self.exited().is_none() {
            if self.grace.is_zero() {
                super::kill_group(self.pid);
            } else {
                let below = super::collect_descendant_pids(self.pid);
                super::spawn_process_group_teardown(self.pid, below, self.grace);
            }
        }
        self.over.store(true, Ordering::Release);
    }
}

/// What a held process has written, read as it grows.
pub struct Tail {
    file: tokio::fs::File,
    at: u64,
}

/// A file is emptied once this much of it has been read. A line written in that instant is lost.
const FULL: u64 = 64 << 20;

impl Tail {
    /// Reads `path` from its last `back` bytes, or from its start.
    pub async fn open(path: &Path, back: Option<u64>) -> io::Result<Self> {
        let mut file = tokio::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .await?;
        let from = match back {
            Some(back) => file.metadata().await?.len().saturating_sub(back),
            None => 0,
        };
        let at = file.seek(io::SeekFrom::Start(from)).await?;
        Ok(Self { file, at })
    }

    /// Appends to `into` what was written since the last read.
    pub async fn more(&mut self, into: &mut Vec<u8>) -> io::Result<()> {
        self.at += self.file.read_to_end(into).await? as u64;
        if self.at > FULL {
            self.file.set_len(0).await?;
            self.at = self.file.seek(io::SeekFrom::Start(0)).await?;
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn sleeper() -> Held {
        let mut cmd = crate::proc::detached_tokio_cmd("sleep");
        cmd.arg("60").spawn().unwrap().into()
    }

    async fn ends(pid: u32) -> bool {
        crate::proc::until(Duration::from_secs(5), || async move {
            !crate::proc::process_alive(pid)
        })
        .await
    }

    #[tokio::test]
    async fn one_that_was_left_is_found_by_its_name_and_can_be_ended() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.json");
        let held = sleeper();
        let pid = held.pid();
        held.name().unwrap().save(&path).unwrap();
        held.leave();

        let mut again = Name::read(&path).unwrap().held().expect("it still runs");
        assert_eq!(again.pid(), pid);
        assert_eq!(again.exited(), None);
        again.end(Duration::from_secs(2)).await;
        assert!(ends(pid).await);
        assert!(Name::read(&path).unwrap().held().is_none());
    }

    #[tokio::test]
    async fn another_process_under_its_pid_is_not_it() {
        let held = sleeper();
        let name = held.name().unwrap();
        for other in [
            Name {
                start: name.start + 1,
                ..name.clone()
            },
            Name {
                boot: "another".into(),
                ..name.clone()
            },
        ] {
            assert!(other.held().is_none());
        }
        assert!(
            crate::proc::process_alive(name.pid),
            "a stranger was stopped"
        );
    }

    #[tokio::test]
    async fn dropped_it_is_stopped() {
        let pid = sleeper().pid();
        assert!(ends(pid).await);
        let pid = sleeper().gently(Duration::from_secs(1)).pid();
        assert!(ends(pid).await);
    }

    #[tokio::test]
    async fn what_it_writes_is_read_as_it_grows() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        let mut file = private(&path).unwrap();
        file.write_all(b"one ").unwrap();
        let mut tail = Tail::open(&path, None).await.unwrap();
        let mut got = Vec::new();
        tail.more(&mut got).await.unwrap();
        file.write_all(b"two").unwrap();
        tail.more(&mut got).await.unwrap();
        assert_eq!(got, b"one two");
        let mut last = Vec::new();
        Tail::open(&path, Some(3))
            .await
            .unwrap()
            .more(&mut last)
            .await
            .unwrap();
        assert_eq!(last, b"two");
    }
}

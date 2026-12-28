// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A resident model kept out by another program's large model is brought back when that
//! program lets go: its lease leaves the admission file, or it exits still holding it.
//! Both are events, so nothing is asked on a timer.

use super::Engine;
use crate::memory_admission::unmanaged_large_model_leases_at;
use notify::{RecursiveMode, Watcher};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::sync::mpsc;

/// A descriptor that reads as ready once `pid` has exited.
#[cfg(target_os = "linux")]
fn exit_of(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open takes a pid and flags and returns a new descriptor.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor is new and nobody else's.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

/// A descriptor that reads as ready once `pid` has exited.
#[cfg(target_os = "macos")]
fn exit_of(pid: u32) -> io::Result<OwnedFd> {
    use std::os::fd::AsRawFd;
    // SAFETY: kqueue returns a new descriptor.
    let fd = unsafe { libc::kqueue() };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptor is new and nobody else's.
    let queue = unsafe { OwnedFd::from_raw_fd(fd) };
    let change = libc::kevent {
        ident: pid as libc::uintptr_t,
        filter: libc::EVFILT_PROC,
        flags: libc::EV_ADD | libc::EV_ONESHOT,
        fflags: libc::NOTE_EXIT,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    // SAFETY: one change is read and no events are written.
    let rc = unsafe {
        libc::kevent(
            queue.as_raw_fd(),
            &change,
            1,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(queue)
}

/// Sends `pid` once it has exited.
fn watch_exit(pid: u32, to: mpsc::UnboundedSender<Option<u32>>) -> tokio::task::JoinHandle<()> {
    let fd = exit_of(pid).and_then(|fd| AsyncFd::with_interest(fd, Interest::READABLE));
    tokio::spawn(async move {
        match fd {
            Ok(fd) => drop(fd.readable().await),
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
            // Unwatchable: only the admission file will tell.
            Err(_) => return,
        }
        let _ = to.send(Some(pid));
    })
}

impl Engine {
    /// Runs a supervisor pass, without its backoff, each time another holder of a large
    /// model in `ledger` lets go.
    pub(super) async fn watch_holders(self: Arc<Self>, ledger: PathBuf) -> io::Result<()> {
        let (to, mut events) = mpsc::unbounded_channel::<Option<u32>>();
        let name = ledger.file_name().map(std::ffi::OsStr::to_owned);
        let folder = ledger
            .parent()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        std::fs::create_dir_all(folder)?;
        let changed = to.clone();
        let mut watcher =
            notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
                // The file is replaced by rename; reading it must not count.
                let written = event.is_ok_and(|e| {
                    !e.kind.is_access()
                        && e.paths.iter().any(|p| p.file_name() == name.as_deref())
                });
                if written {
                    let _ = changed.send(None);
                }
            })
            .map_err(io::Error::other)?;
        watcher
            .watch(folder, RecursiveMode::NonRecursive)
            .map_err(io::Error::other)?;

        let mut held = BTreeMap::<u32, tokio::task::JoinHandle<()>>::new();
        let mut exited = BTreeSet::<u32>::new();
        loop {
            let listed: BTreeSet<u32> = {
                // No start of our own is under way while this is read.
                let _lease = self.lease("holders", "hanzod").await;
                unmanaged_large_model_leases_at(&ledger, self.child_pid())?
                    .iter()
                    .map(|l| l.pid)
                    .filter(|&pid| crate::proc::process_alive(pid))
                    .collect()
            };
            exited.retain(|pid| listed.contains(pid));
            let now: BTreeSet<u32> = listed.difference(&exited).copied().collect();
            let released = held.keys().any(|pid| !now.contains(pid));
            held.retain(|pid, task| {
                let keep = now.contains(pid);
                if !keep {
                    task.abort();
                }
                keep
            });
            for &pid in &now {
                held.entry(pid)
                    .or_insert_with(|| watch_exit(pid, to.clone()));
            }
            if released {
                self.recovery.lock().unwrap().at_once();
                self.supervise().await;
            }
            let Some(mut event) = events.recv().await else {
                return Ok(());
            };
            loop {
                if let Some(pid) = event.filter(|pid| held.contains_key(pid)) {
                    exited.insert(pid);
                }
                match events.try_recv() {
                    Ok(next) => event = next,
                    Err(_) => break,
                }
            }
        }
    }
}

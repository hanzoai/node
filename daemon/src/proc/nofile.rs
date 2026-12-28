// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The open-file limit. The daemon raises its own at start, since its listeners and mesh
//! peers can fill a default of 256 (launchd), and gives every command it spawns the limit it
//! was started with: a `select` caller breaks above 1024.

use std::io;
use std::sync::OnceLock;

/// The most the daemon asks for.
const CEILING: libc::rlim_t = 65_536;

/// The soft limit the daemon was started with, set once it has raised its own.
static STARTED_WITH: OnceLock<libc::rlim_t> = OnceLock::new();

/// The soft limit to move to, or `None` when there is nothing to gain.
fn target(
    soft: libc::rlim_t,
    hard: libc::rlim_t,
    per_process: libc::rlim_t,
) -> Option<libc::rlim_t> {
    let target = CEILING.min(hard).min(per_process);
    (target > soft).then_some(target)
}

/// What the kernel allows one process, where that is apart from the hard limit: macOS
/// refuses a soft limit above it, however high the hard limit reads.
#[cfg(target_os = "macos")]
fn per_process() -> libc::rlim_t {
    let mut value: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&value);
    // SAFETY: the buffer is `size` bytes.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&mut value as *mut libc::c_int).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    match libc::rlim_t::try_from(value) {
        Ok(value) if rc == 0 && value > 0 => value,
        // macOS's `OPEN_MAX`, the floor it always accepts.
        _ => 10_240,
    }
}

#[cfg(not(target_os = "macos"))]
fn per_process() -> libc::rlim_t {
    CEILING
}

fn limits() -> io::Result<libc::rlimit> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid `rlimit`.
    match unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } {
        0 => Ok(limit),
        _ => Err(io::Error::last_os_error()),
    }
}

fn set_soft(soft: libc::rlim_t) -> io::Result<()> {
    let mut limit = limits()?;
    limit.rlim_cur = soft;
    // SAFETY: `limit` is a valid `rlimit`.
    match unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Raises this process's soft limit. Call before any listener or peer is opened. A failure
/// is logged and the daemon goes on with what it has.
pub fn raise_open_files() {
    let raised = limits().and_then(|limit| {
        let Some(to) = target(limit.rlim_cur, limit.rlim_max, per_process()) else {
            return Ok(None);
        };
        set_soft(to).map(|()| Some((limit.rlim_cur, to)))
    });
    match raised {
        Ok(Some((from, to))) => {
            let _ = STARTED_WITH.set(from);
            eprintln!("hanzod: open-file limit raised from {from} to {to}");
        }
        Ok(None) => {}
        Err(e) => eprintln!("hanzod: cannot raise the open-file limit: {e}"),
    }
}

/// In a child between fork and exec, puts back the limit the daemon was started with.
/// Only async-signal-safe calls.
pub(super) fn restore_in_child() {
    if let Some(&soft) = STARTED_WITH.get() {
        let _ = set_soft(soft);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_raised_without_room_above_the_soft_limit() {
        assert_eq!(target(256, libc::RLIM_INFINITY, 122_880), Some(CEILING));
        assert_eq!(target(256, libc::RLIM_INFINITY, 10_240), Some(10_240));
        assert_eq!(target(1024, 4096, CEILING), Some(4096));
        assert_eq!(target(1024, 1024, CEILING), None);
        assert_eq!(target(2048, 1024, CEILING), None);
        assert_eq!(target(100_000, libc::RLIM_INFINITY, CEILING), None);
    }

    /// Runs in a process of its own, started by the test below: a limit is per process.
    #[test]
    fn helper_raises_and_spawns() {
        if std::env::var_os("HANZO_NOFILE_HELPER").is_none() {
            return;
        }
        set_soft(100).unwrap();
        raise_open_files();
        let own = limits().unwrap();
        let child = crate::proc::bg_std_cmd("sh")
            .args(["-c", "ulimit -Sn"])
            .output()
            .unwrap();
        println!(
            "own={} want={} child={}",
            own.rlim_cur,
            CEILING.min(own.rlim_max).min(per_process()),
            String::from_utf8_lossy(&child.stdout).trim()
        );
    }

    #[test]
    fn the_daemon_raises_its_limit_and_a_command_keeps_the_old_one() {
        let (_, name) = concat!(module_path!(), "::helper_raises_and_spawns")
            .split_once("::")
            .unwrap();
        let out = crate::proc::bg_std_cmd(std::env::current_exe().unwrap())
            .args([name, "--exact", "--nocapture"])
            .env("HANZO_NOFILE_HELPER", "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let line = &text[text.find("own=").expect("the helper ran")..];
        let mut values = line
            .split_whitespace()
            .take(3)
            .map(|pair| pair.split_once('=').unwrap().1);
        let (own, want, child) = (values.next(), values.next(), values.next());
        assert_eq!(own, want, "{text}");
        assert_eq!(child, Some("100"), "{text}");
    }
}

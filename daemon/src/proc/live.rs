// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Whether a process still runs. A zombie has exited and holds no memory, GPU or open file;
//! `kill(2)` still finds it until its parent waits, which a container's PID 1 may never do.

use std::io;

/// `true` when `kill(2)` finds `target` (a pid, or a negated group id), zombies included.
fn found(target: libc::pid_t) -> bool {
    // SAFETY: signal 0 delivers nothing.
    let rc = unsafe { libc::kill(target, 0) };
    rc == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// What the system says of one process.
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
struct Stat {
    exited: bool,
    group: libc::pid_t,
    /// When it started: ticks since boot on Linux, microseconds since 1970 on macOS.
    start: Option<u64>,
}

/// `None` when there is no such process; a process that cannot be read counts as running.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn stat(pid: libc::pid_t) -> Option<Stat> {
    match std::fs::read(format!("/proc/{pid}/stat")) {
        Ok(line) => parse(&String::from_utf8_lossy(&line)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => None,
        Err(_) => Some(Stat {
            exited: false,
            group: 0,
            start: None,
        }),
    }
}

/// `pid (comm) state ppid pgrp ...`, where `comm` may hold spaces and parentheses. A main
/// thread that exited before its others reads `Z` too, so the thread count decides.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse(line: &str) -> Option<Stat> {
    let fields: Vec<&str> = line[line.rfind(')')? + 1..].split_whitespace().collect();
    let threads: u32 = fields.get(17)?.parse().ok()?;
    Some(Stat {
        exited: matches!(*fields.first()?, "Z" | "X" | "x") && threads <= 1,
        group: fields.get(2)?.parse().ok()?,
        start: fields.get(19).and_then(|f| f.parse().ok()),
    })
}

#[cfg(target_os = "macos")]
fn stat(pid: libc::pid_t) -> Option<Stat> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: the buffer is `size` bytes of a plain C struct.
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    // A zombie, like a pid nobody has, is ESRCH here.
    if n != size && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        return None;
    }
    // SAFETY: zeroed above, and every bit pattern is a valid `proc_bsdinfo`.
    let info = unsafe { info.assume_init() };
    Some(Stat {
        exited: n == size && info.pbi_status == libc::SZOMB,
        group: info.pbi_pgid as libc::pid_t,
        start: (n == size).then_some(info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec),
    })
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn stat(_: libc::pid_t) -> Option<Stat> {
    Some(Stat {
        exited: false,
        group: 0,
        start: None,
    })
}

/// The processes of group `pgid`, zombies included.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn members(pgid: libc::pid_t) -> Vec<Stat> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| stat(e.file_name().to_str()?.parse().ok()?))
        .filter(|s| s.group == pgid)
        .collect()
}

#[cfg(target_os = "macos")]
fn members(pgid: libc::pid_t) -> Vec<Stat> {
    let mut pids = [0 as libc::pid_t; 4096];
    // SAFETY: the buffer's size in bytes is what is passed.
    let n = unsafe {
        libc::proc_listpgrppids(
            pgid,
            pids.as_mut_ptr().cast(),
            std::mem::size_of_val(&pids) as libc::c_int,
        )
    };
    pids.iter()
        .take(usize::try_from(n).unwrap_or(0))
        .map(|&pid| {
            stat(pid).unwrap_or(Stat {
                exited: true,
                group: pgid,
                start: None,
            })
        })
        .collect()
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn members(_: libc::pid_t) -> Vec<Stat> {
    Vec::new()
}

/// Whether process `pid` still runs.
pub fn process_alive(pid: u32) -> bool {
    let pid = pid as libc::pid_t;
    pid > 0 && found(pid) && stat(pid).is_some_and(|s| !s.exited)
}

/// When `pid` started. With the pid it names one process of this boot.
pub fn process_start(pid: u32) -> Option<u64> {
    stat(pid as libc::pid_t)?.start
}

/// Whether any process of group `pgid` still runs.
pub fn process_group_alive(pgid: u32) -> bool {
    let group = pgid as libc::pid_t;
    if group <= 0 || !found(-group) {
        return false;
    }
    // While the leader runs, one look answers; only a group without it is searched.
    if stat(group).is_some_and(|s| !s.exited && s.group == group) {
        return true;
    }
    let members = members(group);
    if members.is_empty() {
        // Nothing to judge by (hidden, or gone since): ask again.
        return found(-group);
    }
    members.iter().any(|s| !s.exited)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stat_line_is_read_from_after_the_name() {
        let line = |name: &str, state: &str, threads: u32| {
            let rest = "0 ".repeat(14);
            parse(&format!("7 ({name}) {state} 1 42 {rest}{threads} 0 0")).unwrap()
        };
        for name in ["sh", "a b", "x) R 9 9 (y", ")))"] {
            let zombie = line(name, "Z", 1);
            assert!(zombie.exited && zombie.group == 42, "{name}");
            assert!(!line(name, "S", 1).exited, "{name}");
        }
        assert!(line("x", "X", 1).exited);
        // The main thread is gone; the others still hold the memory.
        assert!(!line("x", "Z", 3).exited);
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The processes a run starts: tearing its group down when it is dropped, and telling
//! whether any of them may still be running afterwards.
//!
//! A run's command is looked for three ways: its process group; a pipe it inherits, which
//! stays open while any descendant holds it, one in a session of its own included; and, where
//! `/proc` shows environments, a mark in its environment, for one that closed the pipe.
//! A descendant that both closes every descriptor and clears its environment is not seen.
//!
//! Windows kills only the direct child and can look for nothing, so a run cut short there
//! is taken to be still running for as long as this process lives. A job object would end
//! the tree; it is not written because this tree is not compiled for Windows.

#[cfg(unix)]
use super::{any_target_alive, process_group_alive, signal_group_and_descendants};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::process::Command;

/// The environment variable that marks a run's processes.
const MARK: &str = "HANZO_RUN";
/// How long a process just killed may take to be gone before it counts as left.
const SETTLE: Duration = Duration::from_secs(2);

#[derive(Default)]
struct State {
    mark: Mutex<String>,
    teardowns: Mutex<Vec<JoinHandle<()>>>,
    groups: Mutex<Vec<u32>>,
    #[cfg(unix)]
    pipes: Mutex<Vec<std::fs::File>>,
    /// A run was cut short where its processes cannot be ended or seen.
    blind: AtomicBool,
}

/// What one run started. Everything spawned inside [`RunProcesses::scope`] through
/// [`RunProcesses::adopt`] is followed.
#[derive(Clone, Default)]
pub struct RunProcesses(Arc<State>);

tokio::task_local! {
    static RUN: RunProcesses;
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl RunProcesses {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        Self(Arc::new(State {
            mark: Mutex::new(format!("{}-{}-{n}", std::process::id(), now.as_nanos())),
            ..State::default()
        }))
    }

    pub fn scope<F: Future>(&self, run: F) -> impl Future<Output = F::Output> {
        RUN.scope(self.clone(), run)
    }

    /// Marks a command about to be spawned as the current run's. Drop the command once
    /// the run is over: it holds this process's end of the pipe.
    pub fn adopt(cmd: &mut Command) {
        let _ = RUN.try_with(|run| {
            cmd.env(MARK, lock(&run.0.mark).as_str());
            #[cfg(unix)]
            if let Err(e) = run.tether(cmd) {
                eprintln!("hanzod: cannot follow a job's processes by pipe: {e}");
            }
        });
    }

    /// The process groups this run's commands were spawned as.
    pub fn groups(&self) -> Vec<u32> {
        lock(&self.0.groups).clone()
    }

    /// The process group a command of the current run was spawned as.
    pub fn spawned(pid: Option<u32>) {
        let _ = RUN.try_with(|run| lock(&run.0.groups).extend(pid));
    }

    /// What marks the current run's processes.
    pub fn mark() -> Option<String> {
        RUN.try_with(|run| lock(&run.0.mark).clone()).ok()
    }

    /// The current run is one an earlier hanzod started, as group `pid` and under `mark`.
    pub fn follow(mark: Option<String>, pid: u32) {
        let _ = RUN.try_with(|run| {
            if let Some(mark) = mark {
                *lock(&run.0.mark) = mark;
            }
            lock(&run.0.groups).push(pid);
        });
    }

    /// Records, on a system that cannot end a process tree, that a run was cut short.
    pub fn cut_short() {
        if !cfg!(unix) {
            let _ = RUN.try_with(|run| run.0.blind.store(true, Ordering::Relaxed));
        }
    }

    #[cfg(unix)]
    fn tether(&self, cmd: &mut Command) -> std::io::Result<()> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let (reader, writer) = pipe()?;
        // Numbered clear of what a script redirects by hand.
        // SAFETY: a plain fcntl on a descriptor this function owns.
        let writer = unsafe {
            let fd = libc::fcntl(writer.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 100);
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        // SAFETY: fcntl is async-signal-safe; `writer` lives as long as the command.
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(writer.as_raw_fd(), libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        lock(&self.0.pipes).push(reader);
        Ok(())
    }

    /// Why the run may still have a process, if it may.
    pub fn left(&self) -> Option<String> {
        if self.0.blind.load(Ordering::Relaxed) {
            return Some("its processes cannot be ended or seen on this system".into());
        }
        #[cfg(unix)]
        {
            if lock(&self.0.groups).iter().any(|&g| process_group_alive(g)) {
                return Some("its process group is still alive".into());
            }
            let held = lock(&self.0.pipes).iter_mut().any(|pipe| {
                use std::io::Read;
                let mut buf = [0u8; 64];
                loop {
                    match pipe.read(&mut buf) {
                        Ok(0) => return false,
                        Ok(_) => {}
                        Err(e) => return e.kind() == std::io::ErrorKind::WouldBlock,
                    }
                }
            });
            if held {
                return Some("a process it started is still running".into());
            }
        }
        marked(&lock(&self.0.mark)).map(|pid| format!("process {pid} it started is still running"))
    }

    /// Waits for every teardown started so far, then says what is left of the run.
    pub async fn settle(&self) -> Option<String> {
        let started = std::mem::take(&mut *lock(&self.0.teardowns));
        if !started.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                for teardown in started {
                    let _ = teardown.join();
                }
            })
            .await;
        }
        let deadline = tokio::time::Instant::now() + SETTLE;
        // Backed off: a look can read the environment of every process on the host.
        let mut pause = Duration::from_millis(25);
        loop {
            let left = self.left();
            if left.is_none() || tokio::time::Instant::now() >= deadline {
                return left;
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 2).min(Duration::from_millis(500));
        }
    }
}

/// A pipe neither end of which a command spawned meanwhile can carry off: its reader does
/// not block. A writer that reached an unrelated, long-lived process would read as a job
/// still running for as long as that process lived.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn pipe() -> std::io::Result<(std::fs::File, std::fs::File)> {
    use std::os::fd::{AsRawFd, OwnedFd};
    let (reader, writer) = std::io::pipe()?;
    // SAFETY: a plain fcntl on a descriptor this function owns.
    if unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((OwnedFd::from(reader).into(), OwnedFd::from(writer).into()))
}

/// macOS has no `pipe2`: `pipe` marks its ends close-on-exec a call later, and a spawn on
/// another thread in between keeps them. `open` marks at once, so this is a FIFO, unlinked
/// as soon as both ends are open.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn pipe() -> std::io::Result<(std::fs::File, std::fs::File)> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "hanzod-run-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let name = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `name` is a C string.
    if unsafe { libc::mkfifo(name.as_ptr(), 0o600) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // The reader first: it opens without a writer only when it does not block.
    let ends = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&path)
        .and_then(|reader| Ok((reader, std::fs::File::options().write(true).open(&path)?)));
    let _ = std::fs::remove_file(&path);
    ends
}

/// A process carrying `mark` in its environment, where `/proc` shows environments.
fn marked(mark: &str) -> Option<u32> {
    let wanted = format!("{MARK}={mark}");
    std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .find(|pid| {
            std::fs::read(format!("/proc/{pid}/environ"))
                .is_ok_and(|env| env.split(|&b| b == 0).any(|v| v == wanted.as_bytes()))
        })
}

/// On Linux, walks `/proc` to collect every descendant PID of `root_pid` (breadth-first)
/// so grandchildren that created their own process group/session (e.g. `hanzo-gate` ->
/// `hanzo-engine`) are also terminated alongside `-pgid`.
#[cfg(target_os = "linux")]
pub fn collect_descendant_pids(root_pid: u32) -> Vec<u32> {
    use std::collections::{HashMap, VecDeque};
    let mut children_of: HashMap<u32, Vec<u32>> = HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(rparen) = stat.rfind(')') else {
            continue;
        };
        // Field 4 of /proc/<pid>/stat is PPID (index 1 after ') <state> ').
        if let Some(ppid) = stat
            .get(rparen + 2..)
            .and_then(|rest| rest.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u32>().ok())
        {
            children_of.entry(ppid).or_default().push(pid);
        }
    }
    let mut out = Vec::new();
    let mut q = VecDeque::new();
    q.push_back(root_pid);
    while let Some(cur) = q.pop_front() {
        if let Some(kids) = children_of.get(&cur) {
            for &kid in kids {
                if kid != root_pid && !out.contains(&kid) {
                    out.push(kid);
                    q.push_back(kid);
                }
            }
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
pub fn collect_descendant_pids(_root_pid: u32) -> Vec<u32> {
    Vec::new()
}

/// Drop-safe background process-group teardown (`SIGTERM` -> grace -> `SIGKILL` to `-pgid`
/// and captured descendants) for cancelled/dropped tasks.
pub fn spawn_process_group_teardown(pgid: u32, extra_pids: Vec<u32>, grace: Duration) {
    #[cfg(unix)]
    {
        signal_group_and_descendants(pgid, &extra_pids, libc::SIGTERM);
        let teardown = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + grace;
            while any_target_alive(pgid, &extra_pids) && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            if any_target_alive(pgid, &extra_pids) {
                signal_group_and_descendants(pgid, &extra_pids, libc::SIGKILL);
                let gone = std::time::Instant::now() + Duration::from_millis(500);
                while any_target_alive(pgid, &extra_pids) && std::time::Instant::now() < gone {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        });
        let _ = RUN.try_with(|run| lock(&run.0.teardowns).push(teardown));
    }
    #[cfg(not(unix))]
    let _ = (pgid, extra_pids, grace);
    RunProcesses::cut_short();
}

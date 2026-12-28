// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Teardown of the process group of a run that was dropped before it finished.

#[cfg(unix)]
use super::{any_target_alive, signal_group_and_descendants};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// The teardowns started by runs that were dropped inside [`Teardowns::scope`], so whoever
/// dropped them can wait for the processes to be gone before releasing what they held.
#[derive(Clone, Default)]
pub struct Teardowns(Arc<Mutex<Vec<JoinHandle<()>>>>);

tokio::task_local! {
    static TEARDOWNS: Teardowns;
}

impl Teardowns {
    pub fn scope<F: Future>(&self, run: F) -> impl Future<Output = F::Output> {
        TEARDOWNS.scope(self.clone(), run)
    }

    /// Returns when every teardown started so far has finished.
    pub async fn wait(&self) {
        let started = std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()));
        let _ = tokio::task::spawn_blocking(move || {
            for teardown in started {
                let _ = teardown.join();
            }
        })
        .await;
    }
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
        let _ =
            TEARDOWNS.try_with(|t| t.0.lock().unwrap_or_else(|e| e.into_inner()).push(teardown));
    }
    #[cfg(not(unix))]
    let _ = (pgid, extra_pids, grace);
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A queue job's command outlives hanzod ([`crate::proc::held`]). It writes its output, and then
//! its exit code, into a directory of its own, so the hanzod that started it, or the next one,
//! reads both from there. The directory goes with the run, whatever its end.

use super::policy::MAX_CAPTURE_BYTES;
use super::runner::{LiveOutput, LIVE};
use super::types::now_secs;
use crate::proc::held::{private, save};
use crate::proc::{self, Held, Name, RunProcesses, Tail};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::process::Command;

/// How often a command is looked at and its output read.
const LOOK: Duration = Duration::from_millis(100);
/// What a command told to stop has to write a checkpoint.
const GRACE: Duration = Duration::from_secs(5);

/// Runs the command that follows its first argument, then writes the exit code there, whole or
/// not at all.
const WRAP: &str = r#""$@"; code=$?; echo $code > "$0.new" && mv "$0.new" "$0"; exit $code"#;

#[derive(Serialize, Deserialize)]
struct Begun {
    name: Name,
    /// Seconds since 1970.
    since: u64,
    /// What marks its processes.
    mark: Option<String>,
}

/// The runs whose commands outlive hanzod, each in a directory of its own under `root`.
pub(super) struct Keeps {
    root: PathBuf,
    /// hanzod is going, and what runs is for the next one.
    leaving: Arc<AtomicBool>,
    open: Mutex<HashSet<String>>,
}

impl Keeps {
    pub(super) fn new(root: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            root,
            leaving: Arc::default(),
            open: Mutex::default(),
        })
    }

    pub(super) fn leave(&self) {
        self.leaving.store(true, Ordering::Release);
    }

    pub(super) fn leaving(&self) -> bool {
        self.leaving.load(Ordering::Acquire)
    }

    fn open(&self) -> MutexGuard<'_, HashSet<String>> {
        self.open.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The place of run `id`, unless somebody here has it.
    pub(super) fn take(self: &Arc<Self>, id: &str) -> Option<Keep> {
        self.open().insert(id.to_string()).then(|| Keep {
            dir: self.root.join(id),
            id: id.to_string(),
            keeps: Arc::clone(self),
            kept: false,
        })
    }

    /// Every run that has a directory.
    pub(super) fn ids(&self) -> Vec<String> {
        std::fs::read_dir(&self.root)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect()
    }
}

/// Where one run's command lives on. Dropped, the command is stopped and its directory
/// removed, unless hanzod is leaving.
pub(super) struct Keep {
    dir: PathBuf,
    id: String,
    keeps: Arc<Keeps>,
    /// Nothing in it ends with this.
    kept: bool,
}

impl Keep {
    /// When the command was started, in seconds since 1970.
    pub(super) fn since(&self) -> Option<u64> {
        begun(&self.dir).map(|b| b.since)
    }

    /// Whether the command still runs, or ended and left its exit code. One that a reboot
    /// or a kill ended did neither.
    pub(super) fn whole(&self) -> bool {
        begun(&self.dir).is_some_and(|b| {
            let held = b.name.held().map(Held::leave).is_some();
            held || self.code().is_some()
        })
    }

    /// Gives the place back as it is.
    pub(super) fn close(mut self) {
        self.kept = true;
    }

    fn code(&self) -> Option<i32> {
        std::fs::read_to_string(self.dir.join("code"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// The command that runs `program` in here; its arguments are yet to be added.
    pub(super) fn command(&self, program: impl AsRef<OsStr>) -> Command {
        let mut cmd = proc::detached_tokio_cmd("sh");
        cmd.args(["-c", WRAP])
            .arg(self.dir.join("code"))
            .arg(program);
        cmd
    }

    fn start(&self, mut cmd: Command) -> io::Result<Held> {
        let _ = std::fs::remove_dir_all(&self.dir);
        let out = private(&self.dir.join("out"))?;
        let err = private(&self.dir.join("err"))?;
        let child = cmd.stdin(Stdio::null()).stdout(out).stderr(err).spawn()?;
        let held = Held::from(child).gently(GRACE);
        if let Some(name) = held.name() {
            let begun = Begun {
                name,
                since: now_secs(),
                mark: RunProcesses::mark(),
            };
            save(&self.dir.join("begun.json"), &begun)?;
        }
        Ok(held)
    }

    /// Runs `cmd` to its end, or, with none, the command an earlier hanzod started here. Answers
    /// its exit code, stdout and stderr. A command cancelled or out of time is stopped with
    /// everything it started.
    pub(super) async fn run(
        &self,
        cmd: Option<Command>,
        max_secs: u64,
    ) -> Result<(i32, Vec<u8>, Vec<u8>), String> {
        let (held, since) = match cmd {
            Some(cmd) => {
                let held = self.start(cmd).map_err(|e| format!("spawn failed: {e}"))?;
                RunProcesses::spawned(Some(held.pid()));
                (Some(held), now_secs())
            }
            None => {
                let begun = begun(&self.dir).ok_or("the command was never started")?;
                RunProcesses::follow(begun.mark, begun.name.pid);
                (begun.name.held().map(|h| h.gently(GRACE)), begun.since)
            }
        };
        let over = held.as_ref().map(Held::over);
        let over = over.unwrap_or_else(|| Arc::new(AtomicBool::new(true)));
        let mut stay = Stay {
            held,
            keeps: &self.keeps,
        };
        let live = LIVE.try_with(Clone::clone).unwrap_or_default();
        let read = |name: &str, stream| {
            let path = self.dir.join(name);
            tokio::spawn(collect(path, over.clone(), live.clone(), stream))
        };
        let (out, err) = (read("out", 0), read("err", 1));

        let mut code = None;
        while let Some(running) = stay.held.as_mut() {
            if let Some(ended) = running.exited() {
                code = ended;
                break;
            }
            if now_secs().saturating_sub(since) >= max_secs {
                if let Some(late) = stay.held.take() {
                    late.end(proc::PGID_TERM_GRACE).await;
                }
                return Err(format!(
                    "budget exceeded: execution timed out after {max_secs}s (HIP-1403 §2.2)"
                ));
            }
            tokio::time::sleep(LOOK).await;
        }
        // The command is over; what it left in the background goes too.
        #[cfg(unix)]
        if let Some(group) = stay.held.as_ref().map(Held::pid) {
            if proc::process_group_alive(group) {
                proc::end_group(group, Duration::from_millis(500)).await;
            }
        }
        let code = self.code().or(code);
        if code.is_none() && self.keeps.leaving() {
            // It was killed along with hanzod: that is no result of its own to report.
            std::future::pending::<()>().await;
        }
        let (out, err) = (out.await.unwrap_or_default(), err.await.unwrap_or_default());
        Ok((code.unwrap_or(1), out, err))
    }
}

impl Drop for Keep {
    fn drop(&mut self) {
        if !self.kept && !self.keeps.leaving() {
            // One nobody followed to its end is stopped here.
            let left = begun(&self.dir).and_then(|b| b.name.held());
            drop(left.map(|held| held.gently(GRACE)));
            let _ = std::fs::remove_dir_all(&self.dir);
        }
        self.keeps.open().remove(&self.id);
    }
}

/// The running command, stopped when its run is cancelled and left when hanzod is leaving.
struct Stay<'a> {
    held: Option<Held>,
    keeps: &'a Keeps,
}

impl Drop for Stay<'_> {
    fn drop(&mut self) {
        if self.keeps.leaving() {
            if let Some(held) = self.held.take() {
                held.leave();
            }
        }
    }
}

fn begun(dir: &Path) -> Option<Begun> {
    serde_json::from_slice(&std::fs::read(dir.join("begun.json")).ok()?).ok()
}

/// The last `MAX_CAPTURE_BYTES` of a file the command writes, copied into `live` as it grows.
async fn collect(path: PathBuf, over: Arc<AtomicBool>, live: LiveOutput, stream: usize) -> Vec<u8> {
    let Ok(mut file) = Tail::open(&path, None).await else {
        return Vec::new();
    };
    let mut kept = Vec::new();
    loop {
        // Asked before the read, so what was written last is read too.
        let ended = over.load(Ordering::Acquire);
        let had = kept.len();
        if file.more(&mut kept).await.is_err() {
            break;
        }
        live.push(stream, &kept[had..]);
        if ended {
            break;
        }
        if kept.len() > 2 * MAX_CAPTURE_BYTES {
            kept.drain(..kept.len() - MAX_CAPTURE_BYTES);
        }
        tokio::time::sleep(LOOK).await;
    }
    kept.drain(..kept.len().saturating_sub(MAX_CAPTURE_BYTES));
    kept
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn sh(keep: &Keep, script: &str) -> Option<Command> {
        let mut cmd = keep.command("sh");
        cmd.args(["-c", script]);
        Some(cmd)
    }

    /// Starts `script` as run `a`, then goes as hanzod does, once it has begun. Its pid.
    async fn left(root: &Path, script: &str) -> u32 {
        let keeps = Keeps::new(root.into());
        let keep = keeps.take("a").unwrap();
        tokio::select! {
            out = keep.run(sh(&keep, script), 60) => panic!("it ended first: {out:?}"),
            _ = async {
                while keep.since().is_none() {
                    tokio::time::sleep(LOOK).await;
                }
                keeps.leave();
            } => {}
        }
        begun(&root.join("a")).unwrap().name.pid
    }

    /// The same run in the next hanzod.
    fn next(root: &Path) -> Keep {
        Keeps::new(root.into()).take("a").unwrap()
    }

    async fn gone(pid: u32) -> bool {
        proc::until(Duration::from_secs(10), || async move {
            !proc::process_alive(pid)
        })
        .await
    }

    #[tokio::test]
    async fn a_command_is_read_to_its_end_and_its_directory_goes() {
        let dir = tempfile::tempdir().unwrap();
        let keep = next(dir.path());
        let done = keep
            .run(sh(&keep, "echo out; echo err >&2; exit 3"), 60)
            .await;
        assert_eq!(done, Ok((3, b"out\n".to_vec(), b"err\n".to_vec())));
        assert!(keep.keeps.take("a").is_none(), "one run, two followers");
        let keeps = keep.keeps.clone();
        drop(keep);
        assert!(!dir.path().join("a").exists());
        assert!(keeps.take("a").is_some());
    }

    #[tokio::test]
    async fn the_next_hanzod_gets_the_output_and_the_code() {
        let dir = tempfile::tempdir().unwrap();
        let go = dir.path().join("go");
        let script = format!(
            "echo a; while [ ! -e '{}' ]; do sleep 0.05; done; echo b; exit 4",
            go.display()
        );
        let pid = left(dir.path(), &script).await;
        assert!(proc::process_alive(pid), "leaving stopped the command");

        let keep = next(dir.path());
        assert!(keep.whole());
        std::fs::write(&go, b"").unwrap();
        assert_eq!(
            keep.run(None, 60).await,
            Ok((4, b"a\nb\n".to_vec(), Vec::new()))
        );
    }

    #[tokio::test]
    async fn one_that_ended_while_no_hanzod_ran_still_has_its_code() {
        let dir = tempfile::tempdir().unwrap();
        left(dir.path(), "sleep 0.5; echo done; exit 5").await;
        let code = dir.path().join("a/code");
        let written = || std::future::ready(code.exists());
        assert!(proc::until(Duration::from_secs(5), written).await);

        let keep = next(dir.path());
        assert!(keep.whole());
        assert_eq!(
            keep.run(None, 60).await,
            Ok((5, b"done\n".to_vec(), Vec::new()))
        );
    }

    #[tokio::test]
    async fn one_that_was_killed_meanwhile_is_not_whole() {
        let dir = tempfile::tempdir().unwrap();
        let pid = left(dir.path(), "sleep 60").await;
        proc::kill_group(pid);
        assert!(gone(pid).await);
        assert!(!next(dir.path()).whole());
    }

    #[tokio::test]
    async fn one_late_cancelled_or_not_followed_is_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let late = left(dir.path(), "sleep 60").await;
        let keep = next(dir.path());
        assert!(keep.run(None, 0).await.unwrap_err().contains("timed out"));
        assert!(gone(late).await);

        let run = keep.run(sh(&keep, "sleep 60"), 60);
        assert!(tokio::time::timeout(Duration::from_millis(500), run)
            .await
            .is_err());
        assert!(gone(begun(&keep.dir).unwrap().name.pid).await);
        drop(keep);

        let stray = left(dir.path(), "sleep 60").await;
        drop(next(dir.path()));
        assert!(gone(stray).await);
        assert!(!dir.path().join("a").exists());
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The engine outlives hanzod. It dies with nothing of hanzod's: it has no parent-death signal,
//! it writes to a file and not to a pipe, and its unit kills only hanzod (`KillMode=process`).
//! hanzod writes down which process it started, and the next hanzod takes that process back:
//! the same binary, the same model, the same requests under way on the engine's own port.
//!
//! A process is the recorded one only if boot, pid and start time all match, so a pid that has
//! been used again is never taken, and never signalled.

use super::*;
use serde::{Deserialize, Serialize};
use std::io::Write as _;
use tokio::io::AsyncSeekExt;
use tokio::process::Child;

/// How long a recorded engine has to answer before it is stopped and started again.
const ANSWER: Duration = Duration::from_secs(30);
/// How often what the engine wrote is read.
const READ: Duration = Duration::from_millis(250);
/// The engine's file is emptied once this much of it has been read.
const LOG_MAX: u64 = 64 << 20;
/// How much of an engine's earlier output a new hanzod shows.
const LOG_TAIL: u64 = 64 << 10;

/// This boot of the machine. Empty where a process's start time already tells boots apart.
fn boot() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|id| id.trim().to_string())
        .unwrap_or_default()
}

/// Whether `pid` still runs and is the process that started at `start`.
fn same(pid: u32, start: Option<u64>) -> bool {
    proc::process_alive(pid) && proc::process_start(pid) == start
}

/// The managed engine's process: one this hanzod started, or one an earlier hanzod did.
/// Dropped without [`Held::leave`], it is killed.
pub(super) struct Held {
    pid: u32,
    start: Option<u64>,
    child: Option<Child>,
    left: bool,
    /// Set once it is known to have ended.
    over: Arc<AtomicBool>,
}

impl From<Child> for Held {
    fn from(child: Child) -> Self {
        let pid = child.id().unwrap_or(0);
        Held {
            pid,
            start: proc::process_start(pid),
            child: Some(child),
            left: false,
            over: Arc::default(),
        }
    }
}

impl Held {
    pub(super) fn pid(&self) -> u32 {
        self.pid
    }

    fn same(&self) -> bool {
        same(self.pid, self.start)
    }

    /// Reads as true once it is known to have ended.
    pub(super) fn over(&self) -> Arc<AtomicBool> {
        self.over.clone()
    }

    /// `None` while it runs, else its exit code. One that is not our child has no code to read.
    pub(super) fn exited(&mut self) -> Option<Option<i32>> {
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
    pub(super) async fn end(mut self, grace: Duration) {
        self.left = true;
        match self.child.as_mut() {
            Some(child) => proc::terminate(child, grace).await,
            None if self.same() => proc::end_group(self.pid, grace).await,
            None => {}
        }
        self.over.store(true, Ordering::Release);
    }

    /// Lets it run on without us.
    fn leave(mut self) {
        self.left = true;
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.left {
            return;
        }
        match self.child.as_mut() {
            Some(child) => {
                let _ = child.start_kill();
            }
            None if self.same() => proc::kill_group(self.pid),
            None => {}
        }
        self.over.store(true, Ordering::Release);
    }
}

/// `<data>/engine/resident.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Resident {
    boot: String,
    pid: u32,
    start: u64,
    port: u16,
    model: String,
    llm: bool,
    /// What the engine was asked for, to be asked for again on a reload.
    hint: Option<String>,
    /// False until it first served.
    ready: bool,
}

impl Resident {
    fn path() -> PathBuf {
        paths::data().join("engine").join("resident.json")
    }

    /// Of the engine just started, or `None` where a process's start time cannot be read: such
    /// an engine cannot be known again, and ends with hanzod.
    pub(super) fn of(
        held: &Held,
        port: u16,
        spec: &ModelLaunchSpec,
        hint: Option<&str>,
    ) -> Option<Self> {
        Some(Resident {
            boot: boot(),
            pid: held.pid,
            start: held.start?,
            port,
            model: spec.id().to_string(),
            llm: spec.is_llm(),
            hint: hint.map(str::to_owned),
            ready: false,
        })
    }

    pub(super) fn save(&self) -> io::Result<()> {
        let path = Self::path();
        let next = path.with_extension("tmp");
        private(&next)?.write_all(&serde_json::to_vec(self).map_err(io::Error::other)?)?;
        std::fs::rename(next, path)
    }

    pub(super) fn serving(mut self) -> io::Result<()> {
        self.ready = true;
        self.save()
    }

    fn read() -> Option<Self> {
        serde_json::from_slice(&std::fs::read(Self::path()).ok()?).ok()
    }

    pub(super) fn forget() {
        let _ = std::fs::remove_file(Self::path());
    }

    /// The process this names, if it still runs.
    fn held(&self) -> Option<Held> {
        (self.boot == boot() && same(self.pid, Some(self.start))).then(|| Held {
            pid: self.pid,
            start: Some(self.start),
            child: None,
            left: false,
            over: Arc::default(),
        })
    }
}

/// Makes `path` anew, readable by its owner alone. What still holds the old file keeps it.
fn private(path: &Path) -> io::Result<std::fs::File> {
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

/// Where the engine on `port` writes.
fn log_path(port: u16) -> PathBuf {
    paths::data()
        .join("engine")
        .join(format!("engine-{port}.log"))
}

/// The two ends a new engine writes to, one file. It appends, so the file can be emptied under it.
pub(super) fn output(port: u16) -> io::Result<(Stdio, Stdio)> {
    let file = private(&log_path(port))?;
    Ok((file.try_clone()?.into(), file.into()))
}

/// Copies what the engine on `port` writes into `logs` until it is `over`. Answers why it says
/// it ended: its refusal for want of memory, else the last error it wrote.
pub(super) async fn follow(
    over: Arc<AtomicBool>,
    port: u16,
    tail: bool,
    logs: Arc<LogBuffer>,
) -> Option<String> {
    let mut file = tokio::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(log_path(port))
        .await
        .ok()?;
    let mut at = 0;
    if tail {
        let len = file.metadata().await.ok()?.len();
        at = file
            .seek(io::SeekFrom::Start(len.saturating_sub(LOG_TAIL)))
            .await
            .ok()?;
    }
    let (mut refusal, mut error) = (None, None);
    let mut rest = Vec::new();
    loop {
        // Asked before the read, so what it wrote last is read too.
        let ended = over.load(Ordering::Acquire);
        at += file.read_to_end(&mut rest).await.ok()? as u64;
        let whole = if ended {
            rest.len()
        } else {
            rest.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1)
        };
        for line in String::from_utf8_lossy(&rest.drain(..whole).collect::<Vec<_>>()).lines() {
            if let Some(denied) = line.find(crate::memory_admission::DENIED) {
                refusal = Some(line[denied..].to_string());
            } else if !line.trim().is_empty()
                && (line.contains("rror") || !error.as_deref().is_some_and(is_error))
            {
                error = Some(line.trim().to_string());
            }
            logs.push("ENGINE", line);
        }
        if ended {
            return refusal.or(error);
        }
        if at > LOG_MAX {
            file.set_len(0).await.ok()?;
            at = file.seek(io::SeekFrom::Start(0)).await.ok()?;
        }
        tokio::time::sleep(READ).await;
    }
}

impl Engine {
    /// Takes the engine an earlier hanzod left running, before anything can start another.
    pub(super) fn claim(&self) -> Option<Resident> {
        let found = Resident::read()?;
        let Some(held) = found.held() else {
            Resident::forget();
            return None;
        };
        *self.child.try_lock().ok()? = Some(held);
        *self.child_pid.lock().unwrap() = Some(found.pid);
        Some(found)
    }

    /// Serves again from the engine that was claimed. One that never came up, or does not
    /// answer, is stopped, and the supervisor starts it as it would any other.
    pub(super) async fn reattach(&self, found: Resident) {
        let epoch = self.epoch.load(Ordering::Acquire);
        let _lease = self.lease("reattach", "hanzod").await;
        let deadline = Instant::now() + ANSWER;
        let mut models = None;
        while found.ready && models.is_none() && Instant::now() < deadline {
            {
                let mut child = self.child.lock().await;
                let Some(held) = child.as_mut() else { break };
                if held.pid() != found.pid {
                    // Whoever held the lease first replaced it.
                    return;
                }
                if held.exited().is_some() {
                    break;
                }
            }
            if self.epoch.load(Ordering::Acquire) != epoch {
                break;
            }
            models = probe_generation_ready(found.port, found.llm, false).await;
            if models.is_none() {
                tokio::time::sleep(READ).await;
            }
        }
        let over = self.child.lock().await.as_ref().map(Held::over);
        let (Some(models), Some(over)) = (models, over) else {
            self.logs.push(
                "WARN",
                format!(
                    "hanzo-engine (pid {}) was left running and does not serve; stopping it",
                    found.pid
                ),
            );
            self.unload_locked(false).await;
            return;
        };
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        *self.launch_hint.lock().unwrap() = found.hint;
        *self.active_model.lock().unwrap() = Some(found.model.clone());
        *self.served_models.lock().unwrap() = models;
        *self.engine_started.lock().unwrap() = Some(Instant::now());
        self.touch();
        *self.port.lock().unwrap() = Some(found.port);
        *self.ran.lock().unwrap() = Some(Ran {
            plan: self.plan(),
            bin: None,
            spec: None,
        });
        if let Err(why) = self.read_identity(found.port).await {
            self.logs.push(
                "WARN",
                format!(
                    "hanzo-engine identity not read at reattach: {}",
                    why.reason()
                ),
            );
        }
        self.recovery.lock().unwrap().ready(Instant::now());
        tokio::spawn(follow(over, found.port, true, self.logs.clone()));
        self.logs.push(
            "INFO",
            format!(
                "took back hanzo-engine (pid {}) on port {} serving `{}` (generation={generation})",
                found.pid, found.port, found.model
            ),
        );
    }

    /// hanzod is going and will be back: the serving engine runs on. Any other is stopped.
    pub async fn leave(&self) {
        // Nothing starts another in its place on the way out.
        self.maintenance_paused.store(true, Ordering::Release);
        self.epoch.fetch_add(1, Ordering::AcqRel);
        let _lease = self.lease("leave", "hanzod").await;
        let mut child = self.child.lock().await;
        let serves = self.port().is_some()
            && Resident::read()
                .is_some_and(|r| r.ready && child.as_ref().is_some_and(|h| h.pid() == r.pid));
        if serves {
            if let Some(held) = child.take() {
                held.leave();
            }
            return;
        }
        drop(child);
        self.unload_locked(false).await;
    }
}

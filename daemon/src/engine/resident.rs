// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The engine outlives hanzod ([`crate::proc::held`]). hanzod writes down which one it started,
//! and the next hanzod takes it back: the same binary, the same model, the same requests under
//! way on the engine's own port.

use super::*;
use proc::held;
use proc::{Held, Name, Tail};
use serde::{Deserialize, Serialize};

/// How long a recorded engine has to answer before it is stopped and started again.
const ANSWER: Duration = Duration::from_secs(30);
/// How often what the engine wrote is read.
const READ: Duration = Duration::from_millis(250);
/// How much of an engine's earlier output a new hanzod shows.
const LOG_TAIL: u64 = 64 << 10;

/// `<data>/engine/resident.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Resident {
    #[serde(flatten)]
    name: Name,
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
            name: held.name()?,
            port,
            model: spec.id().to_string(),
            llm: spec.is_llm(),
            hint: hint.map(str::to_owned),
            ready: false,
        })
    }

    pub(super) fn save(&self) -> io::Result<()> {
        held::save(&Self::path(), self)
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
}

/// Where the engine on `port` writes.
fn log_path(port: u16) -> PathBuf {
    paths::data()
        .join("engine")
        .join(format!("engine-{port}.log"))
}

/// The two ends a new engine writes to, one file. It appends, so the file can be emptied under it.
pub(super) fn output(port: u16) -> io::Result<(Stdio, Stdio)> {
    let file = held::private(&log_path(port))?;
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
    let mut file = Tail::open(&log_path(port), tail.then_some(LOG_TAIL))
        .await
        .ok()?;
    let (mut refusal, mut error) = (None, None);
    let mut rest = Vec::new();
    loop {
        // Asked before the read, so what it wrote last is read too.
        let ended = over.load(Ordering::Acquire);
        file.more(&mut rest).await.ok()?;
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
        tokio::time::sleep(READ).await;
    }
}

impl Engine {
    /// Takes the engine an earlier hanzod left running, before anything can start another.
    pub(super) fn claim(&self) -> Option<Resident> {
        let found = Resident::read()?;
        let Some(held) = found.name.held() else {
            Resident::forget();
            return None;
        };
        *self.child.try_lock().ok()? = Some(held);
        *self.child_pid.lock().unwrap() = Some(found.name.pid);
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
                if held.pid() != found.name.pid {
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
                    found.name.pid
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
                found.name.pid, found.port, found.model
            ),
        );
    }

    /// hanzod is going and will be back: the serving engine runs on. Any other is stopped.
    pub async fn leave(&self) {
        // Nothing starts another in its place on the way out.
        self.maintenance_paused.store(true, Ordering::Release);
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.managed_pool.leave().await;
        let _lease = self.lease("leave", "hanzod").await;
        let mut child = self.child.lock().await;
        let serves = self.port().is_some()
            && Resident::read()
                .is_some_and(|r| r.ready && child.as_ref().is_some_and(|h| h.pid() == r.name.pid));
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

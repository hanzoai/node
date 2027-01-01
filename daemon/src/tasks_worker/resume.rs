// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A job whose command runs on when hanzod goes stays this worker's. What its claim was is
//! written down while it runs, and the next hanzod keeps the lease, holds what the job held
//! and follows the command to its end.

use super::claim::{attempt, is_command, Admitted};
use super::delivery::ClaimedActivity;
use super::lease::Lease;
use super::meter::Meter;
use super::{now_secs, TasksWorker};
use crate::memory_admission::adopt_job_at;
use crate::proc::held::save;
use crate::research::Research;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// What it takes to go on with a job.
#[derive(Serialize, Deserialize)]
struct Record {
    act: ClaimedActivity,
    namespace: String,
    target_gpu_index: Option<usize>,
    is_queue_job: bool,
    by_owner: bool,
    by_org_member: bool,
    by_grant: bool,
    /// When its slice is over, in seconds since 1970.
    ends: Option<u64>,
    /// The bytes it reserved.
    reserved: Option<usize>,
    /// It asks the served model.
    shared: bool,
    /// It holds the GPU slot, or a CPU one.
    gpu: bool,
    /// It holds the GPU alone, and the lock file that says so.
    writer: bool,
    locked: bool,
}

/// The record of a running job, gone with the job unless hanzod is leaving.
pub(super) struct Claim {
    path: PathBuf,
    research: Arc<Research>,
}

impl Claim {
    /// The control plane has the job's result.
    pub(super) fn done(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if !self.research.leaving() {
            self.done();
        }
    }
}

impl TasksWorker {
    fn claims(&self) -> PathBuf {
        self.research.dir().join("claims")
    }

    /// hanzod is going, and another follows: the commands of its jobs run on.
    pub fn leave(&self) {
        self.research.leave();
    }

    /// Writes down the claim of a job that can be gone on with.
    pub(super) fn note(&self, job: &Admitted) -> Option<Claim> {
        if !cfg!(unix) || !is_command(&job.act.r#type.name) {
            return None;
        }
        let id = attempt::receipt_id(&job.wf_id, &job.run_id, job.act.attempt);
        let mut act = job.act.clone();
        act.fencing_token = job.keeper.lease().fencing_token();
        if act.job_id.is_empty() {
            act.job_id = job.job_id.clone();
        }
        let record = Record {
            act,
            namespace: job.namespace.clone(),
            target_gpu_index: job.target_gpu_index,
            is_queue_job: job.is_queue_job,
            by_owner: job.by_owner,
            by_org_member: job.by_org_member,
            by_grant: job.by_grant,
            ends: job.slice_limit.map(|left| now_secs() + left.as_secs()),
            reserved: job.reservation.as_ref().map(|r| r.asked()),
            shared: job._shared_reader.is_some(),
            gpu: super::authz::needs_gpu(&job.act.input),
            writer: job._exclusive_writer.is_some(),
            locked: job._gpu_lock.is_some(),
        };
        let path = self.claims().join(format!("{id}.json"));
        if let Err(e) = save(&path, &record) {
            eprintln!("hanzod tasks_worker: {id} will not outlive a restart: {e}");
        }
        Some(Claim {
            path,
            research: Arc::clone(&self.research),
        })
    }

    /// Goes on with the jobs an earlier hanzod left running, and stops what it left that is no
    /// job any more. Answers false when that has to wait for a credential.
    pub(super) async fn resume(self: &Arc<Self>) -> bool {
        let found: Vec<_> = std::fs::read_dir(self.claims())
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        let mut token = None;
        if !found.is_empty() {
            token = self.active_token();
            if token.is_none() {
                return false;
            }
        }
        let mut jobs = Vec::new();
        let mut followed = HashSet::new();
        for path in found {
            let record = std::fs::read(&path)
                .ok()
                .and_then(|raw| serde_json::from_slice::<Record>(&raw).ok());
            let id = record.as_ref().map(|r| {
                let run = &r.act.execution;
                attempt::receipt_id(&run.workflow_id, &run.run_id, r.act.attempt)
            });
            match (record, id) {
                (Some(record), Some(id)) if self.research.resumable(&id) => {
                    followed.insert(id);
                    jobs.push(record);
                }
                (_, id) => {
                    // Its lease runs out, and the queue offers the job again.
                    if let Some(id) = id {
                        self.research.abandon(&id);
                    }
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        self.research.abandon_others(&followed);
        for record in jobs {
            let job = self
                .take_back(record, token.as_deref().unwrap_or_default())
                .await;
            eprintln!(
                "hanzod tasks_worker: going on with {}/{}",
                job.wf_id, job.run_id
            );
            self.run_apart(job);
        }
        true
    }

    /// The job as it was admitted. What it held is taken again without asking whether there is
    /// room: the command has it already.
    async fn take_back(self: &Arc<Self>, record: Record, token: &str) -> Admitted {
        let cfg = self.cfg.lock().unwrap().clone();
        let wf_id = record.act.execution.workflow_id.clone();
        let run_id = record.act.execution.run_id.clone();
        let job_id = if !record.act.job_id.is_empty() {
            record.act.job_id.clone()
        } else {
            wf_id.clone()
        };
        let meter = Meter::new();
        let keeper = self.keep_lease(
            meter.clone(),
            Lease::resumed(&record.act),
            token,
            &cfg,
            &job_id,
        );
        let writer = if record.writer {
            self.gpu_lease.acquire_exclusive(Duration::ZERO).await.ok()
        } else {
            None
        };
        let reader = record
            .shared
            .then(|| self.gpu_lease.try_acquire_shared(&self.engine).ok())
            .flatten();
        let slot = (!record.shared)
            .then(|| self.slots.take(record.gpu))
            .flatten();
        let lock = self
            .hold_gpu_lock_for_index(record.locked, record.target_gpu_index)
            .ok()
            .flatten();
        let reservation = record.reserved.and_then(|bytes| {
            adopt_job_at(self.ledger_path.clone(), &wf_id, std::process::id(), None, bytes)
                .map_err(|e| eprintln!("hanzod tasks_worker: {wf_id} holds no memory lease: {e}"))
                .ok()
        });
        if let Some(reservation) = &reservation {
            meter.holds(reservation.lease());
        }
        Admitted {
            act: record.act,
            job_id,
            keeper,
            meter,
            namespace: record.namespace,
            target_gpu_index: record.target_gpu_index,
            cfg,
            token: token.to_string(),
            wf_id,
            run_id,
            is_queue_job: record.is_queue_job,
            by_owner: record.by_owner,
            by_org_member: record.by_org_member,
            by_grant: record.by_grant,
            slice_limit: record
                .ends
                .map(|at| Duration::from_secs(at.saturating_sub(now_secs()))),
            shared_engine_url: reader.as_ref().map(|r| r.engine_url()),
            _gpu_lock: lock,
            reservation,
            _shared_reader: reader,
            _exclusive_writer: writer,
            _slot: slot,
        }
    }
}

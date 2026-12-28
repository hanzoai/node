// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What a running job writes and takes, read when its lease is beaten: the beat and the
//! completion report it, and the job's memory lease is kept to what it has yet to take.

use crate::memory_admission::{tree_usage, JobLease, Usage};
use crate::proc::RunProcesses;
use crate::research::LiveOutput;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

#[derive(Default)]
struct State {
    lease: OnceLock<JobLease>,
    usage: Mutex<Usage>,
}

#[derive(Clone)]
pub(super) struct Meter {
    pub(super) live: LiveOutput,
    pub(super) processes: RunProcesses,
    state: Arc<State>,
}

impl Meter {
    pub(super) fn new() -> Self {
        Self {
            live: LiveOutput::default(),
            processes: RunProcesses::new(),
            state: Arc::default(),
        }
    }

    /// The memory reservation made for the job.
    pub(super) fn holds(&self, lease: JobLease) {
        let _ = self.state.lease.set(lease);
    }

    fn usage(&self) -> MutexGuard<'_, Usage> {
        self.state.usage.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Looks at the job's processes and settles its lease by what they take.
    pub(super) fn sample(&self) {
        self.record(tree_usage(&self.processes.groups()));
    }

    pub(super) fn record(&self, now: Usage) {
        let usage = {
            let mut usage = self.usage();
            usage.used = now.used;
            usage.peak = usage.peak.max(now.peak);
            *usage
        };
        if let Some(lease) = self.state.lease.get() {
            if let Err(e) = lease.account(usage) {
                eprintln!("hanzod tasks_worker: memory lease not updated: {e}");
            }
        }
    }

    /// `memory_used_gb` and `memory_peak_gb` into `report`, once the job has been seen.
    pub(super) fn report(&self, report: &mut Value) {
        let usage = *self.usage();
        if usage.peak == 0 {
            return;
        }
        let gb = |bytes: usize| (bytes as f64 / f64::from(1u32 << 30) * 100.0).round() / 100.0;
        report["memory_used_gb"] = json!(gb(usage.used));
        report["memory_peak_gb"] = json!(gb(usage.peak));
    }
}

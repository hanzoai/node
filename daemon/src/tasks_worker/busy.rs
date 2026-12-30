// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Whether this host is busy, which decides if a worker claims and what it reports.

use super::*;

// A complete snapshot bounds every device, including a pinned subprocess's GPU.
// A truncated command response must not turn a missing device into zero load.
fn cuda_load(readings: &str, expected: Option<usize>) -> Option<f64> {
    if expected.is_some_and(|n| n != readings.lines().count()) {
        return None;
    }
    gpu_load(readings)
}

impl TasksWorker {
    async fn sample_gpu_util(&self, enabled: bool) -> Option<f64> {
        if !enabled {
            return None;
        }
        if let Some((at, cached)) = *self.gpu_util_cache.lock().unwrap() {
            if at.elapsed() < Duration::from_secs(2) {
                return cached;
            }
        }
        self.read_gpu_util(None).await
    }

    /// A lease decision needs a new observation, even when another probe is
    /// in flight. Only ordinary telemetry may reuse a previous sample.
    pub(super) async fn probe_gpu_util(&self) -> Option<f64> {
        if self.hw.gpus.is_empty() || self.gpu_withheld() {
            return None;
        }
        self.read_gpu_util(Some(self.hw.gpus.len())).await
    }

    async fn read_gpu_util(&self, expected: Option<usize>) -> Option<f64> {
        let has_cuda = self.hw.backends.iter().any(|b| b == "CUDA");
        let has_rocm = self.hw.backends.iter().any(|b| b == "ROCM");
        let has_metal = cfg!(target_os = "macos") && self.hw.backends.iter().any(|b| b == "METAL");
        if !has_cuda && !has_rocm && !has_metal {
            return None;
        }
        let parsed = if has_cuda {
            match crate::proc::run_nvidia_smi_async(
                &[
                    "--query-gpu=utilization.gpu",
                    "--format=csv,noheader,nounits",
                ],
                Duration::from_secs(2),
            )
            .await
            {
                crate::proc::NvidiaSmiOutcome::Output(o) if o.status.success() => {
                    cuda_load(&String::from_utf8_lossy(&o.stdout), expected)
                }
                // A skipped or timed-out probe has no new measurement. Only
                // sample_gpu_util can reuse telemetry within its two-second window.
                crate::proc::NvidiaSmiOutcome::Skipped => return None,
                _ => None,
            }
        } else if has_rocm {
            hardware::read_rocm_gpu_busy_pct(expected)
        } else {
            let out = tokio::time::timeout(
                Duration::from_secs(2),
                crate::proc::bg_tokio_cmd("/usr/sbin/ioreg")
                    .args(["-r", "-c", "IOAccelerator", "-d", "1", "-l", "-w", "0"])
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .ok()
            .and_then(Result::ok)?;
            if !out.status.success() {
                return None;
            }
            // The Metal inventory exposes one integrated Apple GPU. IORegistry
            // supplies aggregate occupancy, not an addressable per-index list.
            if expected.is_some_and(|count| count != 1) {
                return None;
            }
            hardware::metal_busy_pct(&String::from_utf8_lossy(&out.stdout))
        };
        // A refused admission must not replace a recent busy observation with
        // a cached unknown for ordinary callers, or refresh its timestamp.
        if expected.is_none() || parsed.is_some() {
            *self.gpu_util_cache.lock().unwrap() = Some((Instant::now(), parsed));
        }
        parsed
    }

    pub async fn busy_status(&self) -> (Option<String>, Option<f64>) {
        self.busy_status_inner(true, None, true).await
    }

    pub async fn busy_status_for(&self, gpu: bool) -> (Option<String>, Option<f64>) {
        self.busy_status_inner(gpu, None, false).await
    }

    pub async fn busy_status_for_gpu(
        &self,
        gpu: bool,
        gpu_index: Option<usize>,
    ) -> (Option<String>, Option<f64>) {
        self.busy_status_inner(gpu, gpu_index, false).await
    }

    pub(super) async fn telemetry_busy_status(
        &self,
    ) -> (Option<String>, bool, Option<String>, Option<f64>) {
        let cfg = self.cfg.lock().unwrap().clone();
        let watch_gpu = !self.gpu_withheld();
        let claim_busy = self.busy_status_inner(true, None, true).await;
        let util = match claim_busy.1 {
            Some(u) => Some(u),
            None => self.sample_gpu_util(cfg.probe_gpu_util && watch_gpu).await,
        };
        let gpu_busy_reason = claim_busy
            .0
            .clone()
            .or_else(|| self.detect_local_gpu_activity(watch_gpu, &cfg, util));
        let gpu_busy = gpu_busy_reason.is_some();
        (claim_busy.0, gpu_busy, gpu_busy_reason, util)
    }

    fn detect_local_gpu_activity(
        &self,
        watch_gpu: bool,
        cfg: &WorkerConfig,
        util: Option<f64>,
    ) -> Option<String> {
        if self.dev.active_sessions_count() > 0 {
            return Some("active_dev_session".into());
        }
        if self.research.active_runs() > 0 {
            return Some("active_research_run".into());
        }
        if self.slots.gpu_running() > 0 {
            return Some("active_gpu_slot".into());
        }
        if watch_gpu && self.gpu_lock_held_for_host_poll() {
            return Some("local_gpu_lock_held".into());
        }
        let util_threshold = cfg.max_gpu_util_pct.min(15.0);
        if let Some(u) = util {
            if u >= util_threshold {
                return Some("gpu_utilization_high".into());
            }
        }
        None
    }

    async fn busy_status_inner(
        &self,
        gpu: bool,
        gpu_index: Option<usize>,
        host_poll: bool,
    ) -> (Option<String>, Option<f64>) {
        let cfg = self.cfg.lock().unwrap().clone();
        if let Some(forced) = cfg
            .force_busy_reason
            .clone()
            .filter(|s| !s.trim().is_empty())
        {
            return (Some(forced), None);
        }
        let cap = self.effective();
        if cap.cpus == 0 || (cap.memory_bytes == 0 && self.hw.memory_bytes > 0) {
            return (Some("capacity: no cpus or memory scheduled".into()), None);
        }
        let watch_gpu = gpu && !self.gpu_withheld();
        if let Err(reason) = (self.storage)("tasks_worker_claim", 0) {
            return (Some(format!("storage_admission: {reason}")), None);
        }
        if cfg.min_free_memory_gb > 0 || cfg.min_free_disk_gb.is_some() {
            if let Err(why) =
                crate::admit::check_at(&self.ledger_path, 0, 0, floors(&cfg), false)
            {
                return (Some(format!("headroom: {why}")), None);
            }
        }
        if !cfg.when_idle_only {
            let util = self.sample_gpu_util(cfg.probe_gpu_util && watch_gpu).await;
            return (None, util);
        }
        if self.dev.active_sessions_count() > 0 {
            return (Some("active_dev_session".into()), None);
        }
        if self.research.active_runs() > self.own_research.load(Ordering::SeqCst) {
            return (Some("active_research_run".into()), None);
        }
        if watch_gpu {
            let locked = if host_poll {
                self.gpu_lock_held_for_host_poll()
            } else {
                self.gpu_lock_held_externally_for(gpu_index)
            };
            if locked {
                return (Some("local_gpu_lock_held".into()), None);
            }
        }
        let util = self.sample_gpu_util(cfg.probe_gpu_util && watch_gpu).await;
        if let Some(u) = util {
            if u > cfg.max_gpu_util_pct {
                return (Some("gpu_utilization_high".into()), Some(u));
            }
        }
        (None, util)
    }
}

#[test]
fn admission_needs_a_reading_for_every_gpu() {
    assert_eq!(cuda_load("0\n", Some(2)), None);
    assert_eq!(cuda_load("0\nN/A\n", Some(2)), None);
    assert_eq!(cuda_load("0\n7\n", Some(2)), Some(7.));
    assert_eq!(cuda_load("0\n7\n", Some(1)), None);
    assert_eq!(cuda_load("0\n", None), Some(0.));
}

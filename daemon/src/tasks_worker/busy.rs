// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Whether this host is busy, which decides if a worker claims and what it reports.

use super::*;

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
        self.probe_gpu_util().await
    }

    pub(super) async fn probe_gpu_util(&self) -> Option<f64> {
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
                    gpu_load(&String::from_utf8_lossy(&o.stdout))
                }
                crate::proc::NvidiaSmiOutcome::Skipped => {
                    return self
                        .gpu_util_cache
                        .lock()
                        .unwrap()
                        .and_then(|(_, cached)| cached);
                }
                _ => None,
            }
        } else if has_rocm {
            hardware::read_rocm_gpu_busy_pct()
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
            hardware::metal_busy_pct(&String::from_utf8_lossy(&out.stdout))
        };
        *self.gpu_util_cache.lock().unwrap() = Some((Instant::now(), parsed));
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
            let reclaimable = self.idle_resident_reclaimable_bytes();
            if let Err(why) =
                crate::admit::check_at(&self.ledger_path, 0, 0, floors(&cfg), false, reclaimable)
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

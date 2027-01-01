// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Activity claim, admission (reader-writer GPU lease, unified-memory headroom,
//! idle resident-engine unload/reload), deferral, and execution dispatch for `TasksWorker`.

use super::authz::FOREIGN_RETRY_SECS;
#[cfg(test)]
pub(super) use super::authz::{
    chosen_workspace, evaluate_trusted_grants, foreign_refusal, foreign_refusal_with_role,
    gpu_visibility_env, job_sandbox, needs_gpu, org_admin_submitted, org_member_submitted,
    owner_submitted, queue_matches_pattern, resolve_target_gpu_index, GrantDecision,
};
#[cfg(not(test))]
use super::authz::{
    evaluate_trusted_grants, foreign_refusal_with_role, needs_gpu, org_admin_submitted,
    org_member_submitted, owner_submitted, resolve_target_gpu_index, GrantDecision,
};
#[cfg(not(test))]
use super::delivery::safe_id;
#[cfg(test)]
pub(super) use super::delivery::{capacity_mismatch, renew_body, safe_id};
use super::delivery::{
    claim_next_gpu_run, validate_transport_endpoint, ClaimOutcome, ClaimedActivity,
};
use super::gpu_lease::{
    self, ExclusiveWriterGuard, GpuJobMode, SharedReaderGuard,
};
use super::{
    is_device_id, GpuLock, TasksWorker, WorkerConfig, CLAIM_LEASE_SECS, JOBS_NS,
};
#[path = "attempt.rs"]
pub(super) mod attempt;
use super::lease::{Keeper, Lease};
use super::meter::Meter;
#[path = "slices.rs"]
mod slices;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::OwnedSemaphorePermit;


const PERMANENT_FORBIDDEN: u32 = u32::MAX;

/// Bounded exponential backoff for transient non-permanent HTTP 403 queue responses:
/// 30s -> 60s -> 120s -> 240s -> 300s cap (never a 1-hour blackout after a rollout blip).
pub(super) fn transient_forbidden_cooldown(count: u32) -> Duration {
    if count < 2 {
        return Duration::ZERO;
    }
    let shift = (count - 2).min(4);
    Duration::from_secs((30u64 << shift).min(300))
}

/// Activity types that run a command of the job's own.
pub(super) fn is_command(act_type: &str) -> bool {
    matches!(
        act_type,
        "hanzod.run" | "research.bench" | "research.tick" | "fn.run"
    )
}

/// A claimed job and every resource it holds while running: its slot, GPU reader/writer
/// lease, GPU lock, and ledger memory reservation.
pub(super) struct Admitted {
    pub(super) act: ClaimedActivity,
    pub(super) job_id: String,
    /// Keeps the lease, from the claim on.
    pub(super) keeper: Keeper,
    /// What the running job writes and takes, read at each beat.
    pub(super) meter: Meter,
    pub(super) namespace: String,
    pub(super) target_gpu_index: Option<usize>,
    pub(super) cfg: WorkerConfig,
    pub(super) token: String,
    pub(super) wf_id: String,
    pub(super) run_id: String,
    pub(super) is_queue_job: bool,
    pub(super) by_owner: bool,
    pub(super) by_org_member: bool,
    pub(super) by_grant: bool,
    pub(super) slice_limit: Option<Duration>,
    pub(super) shared_engine_url: Option<String>,
    pub(super) _gpu_lock: Option<GpuLock>,
    pub(super) reservation: Option<crate::memory_admission::JobReservation>,
    pub(super) _shared_reader: Option<SharedReaderGuard>,
    pub(super) _exclusive_writer: Option<ExclusiveWriterGuard>,
    pub(super) _slot: Option<OwnedSemaphorePermit>,
}

impl TasksWorker {
    fn credential_for_lease(&self, claimed: &str) -> Option<String> {
        crate::me::lease_token(claimed, super::now_secs() as i64, || self.active_token())
    }

    pub(super) async fn lease_credential(self: &Arc<Self>, claimed: &str) -> Option<String> {
        let worker = Arc::clone(self);
        let original = claimed.to_owned();
        tokio::task::spawn_blocking(move || worker.credential_for_lease(&original))
            .await
            .ok()
            .flatten()
    }

    pub(super) async fn refresh_lease_credential(
        self: &Arc<Self>,
        claimed: &str,
    ) -> Option<String> {
        let worker = Arc::clone(self);
        let original = claimed.to_owned();
        tokio::task::spawn_blocking(move || {
            let now = super::now_secs() as i64;
            let next = worker.refresh_active_token()?;
            if crate::me::expiry(&next).is_none_or(|exp| exp <= now + 30) {
                return None;
            }
            (crate::me::lease_binding(&original) == crate::me::lease_binding(&next)).then_some(next)
        })
        .await
        .ok()
        .flatten()
    }

    pub async fn poll_and_dispatch(
        self: &Arc<Self>,
        token: &str,
        long_poll_wait_secs: u64,
    ) -> Result<bool, String> {
        let Some(job) = self.claim_and_admit(token, long_poll_wait_secs).await? else {
            return Ok(false);
        };
        self.run_apart(job);
        Ok(true)
    }

    /// Runs a job on a task of its own.
    pub(super) fn run_apart(self: &Arc<Self>, job: Admitted) {
        let me = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(e) = me.run_admitted(job).await {
                eprintln!("hanzod tasks_worker: job did not finish cleanly: {e}");
            }
            me.idle_notify.notify_one();
        });
    }

    #[cfg(test)]
    pub async fn poll_and_execute_once(
        self: &Arc<Self>,
        token: &str,
        long_poll_wait_secs: u64,
    ) -> Result<bool, String> {
        match self.claim_and_admit(token, long_poll_wait_secs).await? {
            Some(job) => self.run_admitted(job).await,
            None => Ok(false),
        }
    }

    async fn claim_and_admit(
        self: &Arc<Self>,
        token: &str,
        long_poll_wait_secs: u64,
    ) -> Result<Option<Admitted>, String> {
        self.metrics.polls.fetch_add(1, Ordering::Relaxed);
        self.state.lock().unwrap().idle_queue = None;
        let cfg = self.cfg.lock().unwrap().clone();
        if !cfg.enabled || (!self.slots.any_free() && !self.gpu_lease.can_admit_shared()) {
            return Ok(None);
        }
        if let Err(err) = validate_transport_endpoint(&cfg.cloud_api, cfg.zap_pq_configured()) {
            self.state.lock().unwrap().last_error = Some(err.clone());
            return Err(err);
        }

        let (busy_reason, gpu_util) = self.busy_status().await;
        {
            let mut st = self.state.lock().unwrap();
            st.busy = busy_reason.is_some();
            st.busy_reason = busy_reason.clone();
            st.gpu_util_pct = gpu_util;
        }
        if busy_reason.is_some() && self.busy_status_for(false).await.0.is_some() {
            self.metrics.busy_skips.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }

        let linked = (self.device)();
        let Some(device_id) = linked.as_deref() else {
            return Ok(None);
        };
        if !is_device_id(device_id) {
            crate::proc::rate_limited_eprintln(
                "tasks_worker.claim.linked_id",
                "hanzod tasks_worker: claiming nothing: this host is linked under an id that is no registry device id",
            );
            return Ok(None);
        }
        let device_id = device_id.to_string();
        let worker_id = cfg.worker_id.clone();
        let mut claimed: Option<(ClaimedActivity, Lease)> = None;
        let gpu_queue = format!("gpu:{device_id}");
        let mut idle_queue = None;
        let mut attempted_polls = 0usize;
        let mut forbidden_count = 0usize;
        let mut last_forbidden: Option<String> = None;

        let ns = JOBS_NS;
        let allowed_queues = self.claim_queues_for(Some(&device_id));
        let targeted_only = cfg.queue_only || cfg.targeted_only;
        let mut targets: Vec<String> = vec![device_id.clone()];
        if !targeted_only {
            targets.push("shared".to_string());
        }
        let _ = long_poll_wait_secs;

        for target in &targets {
            let fkey = format!("{ns}/{target}");
            {
                let fq = self.forbidden_queues.lock().unwrap();
                if let Some(&(count, since)) = fq.get(&fkey) {
                    if count == PERMANENT_FORBIDDEN
                        || (count >= 2 && since.elapsed() < transient_forbidden_cooldown(count))
                    {
                        continue;
                    }
                }
            }
            let api = cfg.cloud_api.clone();
            let tok = token.to_string();
            let gpu_target = target.clone();
            let dev_id = device_id.clone();
            let wid = worker_id.clone();
            let queue_only = cfg.queue_only;
            let queues_for_call = allowed_queues.clone();
            let sent = (tokio::time::Instant::now(), SystemTime::now());
            let got = tokio::task::spawn_blocking(move || {
                claim_next_gpu_run(
                    &api,
                    &tok,
                    &gpu_target,
                    &dev_id,
                    &wid,
                    CLAIM_LEASE_SECS,
                    queue_only,
                    &queues_for_call,
                )
            })
            .await
            .map_err(|e| e.to_string())??;
            match got {
                ClaimOutcome::Claimed(act) => {
                    self.forbidden_queues.lock().unwrap().remove(&fkey);
                    let lease = Lease::claimed(&act, sent);
                    claimed = Some((act, lease));
                    break;
                }
                ClaimOutcome::Empty => {
                    attempted_polls += 1;
                    self.forbidden_queues.lock().unwrap().remove(&fkey);
                    if target == &device_id {
                        idle_queue = Some((gpu_queue.clone(), std::time::Instant::now()));
                    }
                }
                ClaimOutcome::Missing => continue,
                ClaimOutcome::Forbidden(detail) => {
                    attempted_polls += 1;
                    forbidden_count += 1;
                    let lower = detail.to_ascii_lowercase();
                    let permanent = lower.contains("not a queue name")
                        || lower.contains("by its device id");
                    let prev = {
                        let mut fq = self.forbidden_queues.lock().unwrap();
                        let entry = fq.entry(fkey).or_insert((0, std::time::Instant::now()));
                        let prev = entry.0;
                        entry.0 = if permanent {
                            PERMANENT_FORBIDDEN
                        } else {
                            entry.0.saturating_add(1).min(PERMANENT_FORBIDDEN - 1)
                        };
                        entry.1 = std::time::Instant::now();
                        prev
                    };
                    if prev == 0 {
                        if permanent {
                            eprintln!(
                                "hanzod tasks_worker: permanently suppressing forbidden GPU target {target}: {detail}"
                            );
                        } else {
                            eprintln!(
                                "hanzod tasks_worker: skipping forbidden GPU target {target}: {detail}"
                            );
                        }
                    }
                    last_forbidden = Some(detail);
                }
            }
        }

        let Some((mut act, lease)) = claimed else {
            let mut state = self.state.lock().unwrap();
            if attempted_polls > 0 && forbidden_count == attempted_polls {
                state.last_error = last_forbidden;
            } else if idle_queue.is_some() {
                state.last_error = None;
            }
            state.idle_queue = idle_queue;
            return Ok(None);
        };
        let is_queue_job = cfg.queue_only || act.task_queue.starts_with("queue:");
        if is_queue_job {
            let class = act
                .task_queue
                .rsplit_once('.')
                .map(|(_, c)| c)
                .unwrap_or("p4");
            let class = if matches!(class, "p1" | "p2" | "p3" | "p4") {
                class
            } else {
                "p4"
            };
            if let Some(o) = act.input.as_object_mut() {
                o.insert("class".into(), json!(class));
            }
        }
        self.metrics.jobs_claimed.fetch_add(1, Ordering::Relaxed);
        let wf_id = act.execution.workflow_id.clone();
        let run_id = act.execution.run_id.clone();
        let job_id = if !act.job_id.is_empty() {
            act.job_id.clone()
        } else {
            wf_id.clone()
        };
        if !safe_id(&wf_id) || !safe_id(&run_id) || !safe_id(&job_id) {
            return Ok(None);
        }
        // Beats from here, so a slow admission cannot lose a job before it starts. Every
        // return below drops the keeper, which ends it.
        let meter = Meter::new();
        let keeper = self.keep_lease(meter.clone(), lease, token, &cfg, &job_id);

        let eval = act.r#type.name == super::eval::TYPE;
        let gpu = needs_gpu(&act.input);
        let subprocess_gpu = gpu && is_command(&act.r#type.name);
        let reserved = is_queue_job || eval || act.input.get("placement_device").is_some();

        let target_gpu_index = if gpu {
            match resolve_target_gpu_index(
                &act.task_queue,
                &act.input,
                linked.as_deref(),
                self.hw.gpus.len(),
            ) {
                Ok(idx) => idx,
                Err(reason) => {
                    self.release_or_let_expire(
                        &cfg.cloud_api,
                        token,
                        &cfg.worker_id,
                        &job_id,
                        keeper.lease().fencing_token(),
                        &act.lease_token,
                        reason,
                        30,
                    )
                    .await;
                    return Ok(None);
                }
            }
        } else {
            None
        };
        // On multi-GPU hosts, jobs pinned to a non-resident GPU index (1..N-1) are isolated
        // by per-GPU `gpu-<idx>.lock` + `CUDA_VISIBLE_DEVICES` and do not serialize against
        // GPU 0's resident-engine reader-writer lease.
        let uses_resident_gpu =
            self.hw.gpus.len() <= 1 || target_gpu_index.map_or(true, |idx| idx == 0);
        let resident_subprocess_gpu = subprocess_gpu && uses_resident_gpu;
        // Memory is checked and reserved for every queued job and every GPU command.
        let sized = reserved || resident_subprocess_gpu;

        // Classify GPU job: shared reader against the already-loaded resident model vs
        // exclusive writer.
        let gpu_mode = if resident_subprocess_gpu {
            let need_id = act.input.get("checkpoint_sha256").is_some()
                || act
                    .input
                    .pointer("/required_identity/base_model_sha256")
                    .is_some();
            let id = if need_id && self.engine.port().is_some() {
                self.live_identity().await
            } else {
                None
            };
            gpu_lease::classify_gpu_job(&act.input, &self.engine, id.as_ref())
        } else {
            GpuJobMode::Exclusive
        };
        let shared_reader = matches!(gpu_mode, GpuJobMode::SharedReader { .. });
        if let GpuJobMode::Defer(reason) = gpu_mode {
            self.release_or_let_expire(
                &cfg.cloud_api,
                token,
                &cfg.worker_id,
                &job_id,
                keeper.lease().fencing_token(),
                &act.lease_token,
                reason,
                15,
            )
            .await;
            return Ok(None);
        }

        if let Some((reason, delay)) =
            self.post_claim_mismatch(&act.input, sized, shared_reader)
        {
            self.release_or_let_expire(
                &cfg.cloud_api,
                token,
                &cfg.worker_id,
                &job_id,
                keeper.lease().fencing_token(),
                &act.lease_token,
                &reason,
                delay,
            )
            .await;
            return Ok(None);
        }

        let owner = (self.owner)();
        let worker_org = cfg
            .worker_org
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| (self.org)())
            .or_else(|| crate::me::token_org(token));
        let is_fleet_worker = owner.is_none()
            && (crate::me::is_fleet_application_jwt(token) || cfg.worker_org.is_some());
        let sender_is_org_admin = act.sender_is_org_admin();
        let now = super::now_secs();
        let by_owner = owner_submitted(act.sender(), owner.as_deref(), &cfg.trusted_submitters);
        let by_org_member = !by_owner
            && (org_member_submitted(
                act.sender(),
                act.sender_org(),
                worker_org.as_deref(),
                cfg.accept_org_members,
            ) || org_admin_submitted(
                act.sender(),
                act.sender_org(),
                sender_is_org_admin,
                worker_org.as_deref(),
                is_fleet_worker,
            ));
        let by_grant = !by_owner
            && evaluate_trusted_grants(
                act.sender(),
                &act.task_queue,
                &act.r#type.name,
                &cfg.trusted_grants,
                now,
            ) == GrantDecision::Authorized;
        let refusal = foreign_refusal_with_role(
            &act.r#type.name,
            &act.task_queue,
            &act.input,
            is_queue_job,
            act.sender(),
            act.sender_org(),
            sender_is_org_admin,
            owner.as_deref(),
            worker_org.as_deref(),
            is_fleet_worker,
            &cfg.trusted_submitters,
            &cfg.trusted_grants,
            cfg.accept_org_members,
            cfg.accept_others,
            now,
        )
        .or_else(|| {
            if act.r#type.name == super::eval::TYPE {
                super::eval::refusal(&act.task_queue, (self.device)().as_deref())
            } else {
                None
            }
        });
        if let Some(reason) = refusal {
            self.release_or_let_expire(
                &cfg.cloud_api,
                token,
                &cfg.worker_id,
                &job_id,
                keeper.lease().fencing_token(),
                &act.lease_token,
                reason,
                FOREIGN_RETRY_SECS,
            )
            .await;
            return Ok(None);
        }

        let placed = act.input.get("placement_device").is_some();
        if placed
            && ((self.device)().as_deref() != act.input["placement_device"].as_str()
                || act.task_queue
                    != format!(
                        "gpu:{}",
                        act.input["placement_device"].as_str().unwrap_or_default()
                    ))
        {
            self.release_or_let_expire(
                &cfg.cloud_api,
                token,
                &cfg.worker_id,
                &job_id,
                keeper.lease().fencing_token(),
                &act.lease_token,
                "device_mismatch",
                30,
            )
            .await;
            return Ok(None);
        }
        if let Some(reason) = self.placement_mismatch(&act.input).await {
            self.release_or_let_expire(
                &cfg.cloud_api,
                token,
                &cfg.worker_id,
                &job_id,
                keeper.lease().fencing_token(),
                &act.lease_token,
                reason,
                30,
            )
            .await;
            return Ok(None);
        }

        let roster = std::env::var_os("HANZO_RESEARCH_P4_ROSTER").filter(|_| {
            is_queue_job && act.task_queue.ends_with(".p4") && act.r#type.name == "hanzod.run"
        });
        let allow_busy = !eval
            && !placed
            && roster.is_none()
            && act
                .input
                .get("allow_when_busy")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        if !allow_busy {
            // Shared readers targeting the resident model tolerate GPU utilization from
            // fellow shared readers while still honoring non-GPU host gates.
            let check_gpu = gpu && !(shared_reader && self.gpu_lease.active_readers() > 0);
            if let (Some(reason), _) = self.busy_status_for_gpu(check_gpu, target_gpu_index).await {
                self.release_or_let_expire(
                    &cfg.cloud_api,
                    token,
                    &cfg.worker_id,
                    &job_id,
                    keeper.lease().fencing_token(),
                    &act.lease_token,
                    &reason,
                    10,
                )
                .await;
                return Ok(None);
            }
        }

        // Shared-ledger check: if an unmanaged peer large model (>= 8 GiB weights) is
        // already active, defer exclusive GPU jobs cleanly instead of failing with
        // ERR_UNIFIED_MEMORY_ADMISSION_DENIED (max_concurrent_large_models=1).
        let need_gb = act
            .input
            .get("memory_gb")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if resident_subprocess_gpu && !shared_reader {
            if let Some(reason) = gpu_lease::unmanaged_large_model_conflict(
                &self.ledger_path,
                self.engine.child_pid(),
                need_gb,
            ) {
                self.release_or_let_expire(
                    &cfg.cloud_api,
                    token,
                    &cfg.worker_id,
                    &job_id,
                    keeper.lease().fencing_token(),
                    &act.lease_token,
                    reason,
                    30,
                )
                .await;
                return Ok(None);
            }
        }

        // Acquire either a shared reader slot (up to `max_shared_readers_per_model`) or
        // an exclusive GPU writer lock + semaphore slot + gpu.lock.
        let mut shared_reader_guard = None;
        let mut shared_engine_url = None;
        let mut exclusive_writer_guard = None;
        let mut slot = None;
        let mut gpu_lock = None;

        if shared_reader {
            match self.gpu_lease.try_acquire_shared(&self.engine) {
                Ok(guard) => {
                    shared_engine_url = Some(guard.engine_url());
                    shared_reader_guard = Some(guard);
                }
                Err(reason) => {
                    self.release_or_let_expire(
                        &cfg.cloud_api,
                        token,
                        &cfg.worker_id,
                        &job_id,
                        keeper.lease().fencing_token(),
                        &act.lease_token,
                        reason,
                        10,
                    )
                    .await;
                    return Ok(None);
                }
            }
        } else {
            if resident_subprocess_gpu {
                match self
                    .gpu_lease
                    .acquire_exclusive(self.reader_drain_timeout)
                    .await
                {
                    Ok(w) => exclusive_writer_guard = Some(w),
                    Err(reason) => {
                        self.release_or_let_expire(
                            &cfg.cloud_api,
                            token,
                            &cfg.worker_id,
                            &job_id,
                            keeper.lease().fencing_token(),
                            &act.lease_token,
                            reason,
                            10,
                        )
                        .await;
                        return Ok(None);
                    }
                }
            }
            let Some(taken_slot) = self.slots.take(gpu) else {
                self.release_or_let_expire(
                    &cfg.cloud_api,
                    token,
                    &cfg.worker_id,
                    &job_id,
                    keeper.lease().fencing_token(),
                    &act.lease_token,
                    if gpu {
                        "gpu_lease_held"
                    } else {
                        "cpu_slots_full"
                    },
                    10,
                )
                .await;
                return Ok(None);
            };
            slot = Some(taken_slot);

            let require_gpu_lock =
                gpu && (reserved || (self.hw.gpus.len() > 1 && target_gpu_index.is_some()));
            let Ok(lock) = self.hold_gpu_lock_for_index(require_gpu_lock, target_gpu_index) else {
                self.release_or_let_expire(
                    &cfg.cloud_api,
                    token,
                    &cfg.worker_id,
                    &job_id,
                    keeper.lease().fencing_token(),
                    &act.lease_token,
                    "local_gpu_lock_held",
                    10,
                )
                .await;
                return Ok(None);
            };
            gpu_lock = lock;
        }

        // Reserve declared memory in the shared ledger (skipped for shared readers so
        // resident weights are never double-charged across concurrent readers).
        let reservation = if sized && !shared_reader {
            let p1 = act.input.get("class").and_then(Value::as_str) == Some("p1");
            let keep = cfg.min_free_memory_gb + if p1 { 0 } else { cfg.p1_reserve_gb };
            match crate::memory_admission::reserve_job_at(
                self.ledger_path.clone(),
                &wf_id,
                (need_gb as usize).saturating_mul(1 << 30),
                (keep as usize).saturating_mul(1 << 30),
                crate::capacity::memory_ceiling(),
            ) {
                Ok(r) => Some(r),
                Err(e) => {
                    self.release_or_let_expire(
                        &cfg.cloud_api,
                        token,
                        &cfg.worker_id,
                        &job_id,
                        keeper.lease().fencing_token(),
                        &act.lease_token,
                        &format!("memory_admission:{e}"),
                        30,
                    )
                    .await;
                    return Ok(None);
                }
            }
        } else {
            None
        };

        if let Some(reservation) = &reservation {
            meter.holds(reservation.lease());
        }

        let mut slice_limit = None;
        if let Some(roster) = roster {
            let idle = cfg.probe_gpu_util
                && self
                    .probe_gpu_util()
                    .await
                    .is_some_and(|pct| (0.0..=5.0).contains(&pct));
            let decision = if !cfg.when_idle_only
                || !idle
                || self.gpu_withheld()
                || cfg.min_free_memory_gb == 0
                || cfg.p1_reserve_gb == 0
                || !act.input["memory_gb"].as_u64().is_some_and(|n| n > 0)
            {
                Err(("research_capacity", 60))
            } else {
                slices::admit(&act.input, roster.to_str().unwrap_or(""))
            };
            match decision {
                Ok(seconds) => slice_limit = Some(Duration::from_secs(seconds)),
                Err((why, delay)) => {
                    drop(reservation);
                    drop(gpu_lock);
                    self.release_or_let_expire(
                        &cfg.cloud_api,
                        token,
                        &cfg.worker_id,
                        &job_id,
                        keeper.lease().fencing_token(),
                        &act.lease_token,
                        why,
                        delay,
                    )
                    .await;
                    return Ok(None);
                }
            }
        }
        Ok(Some(Admitted {
            act,
            job_id,
            keeper,
            meter,
            namespace: ns.to_string(),
            target_gpu_index,
            cfg,
            token: token.to_string(),
            wf_id,
            run_id,
            is_queue_job,
            by_owner,
            by_org_member,
            by_grant,
            slice_limit,
            shared_engine_url,
            _gpu_lock: gpu_lock,
            reservation,
            _shared_reader: shared_reader_guard,
            _exclusive_writer: exclusive_writer_guard,
            _slot: slot,
        }))
    }
}

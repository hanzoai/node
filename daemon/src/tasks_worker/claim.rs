// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Activity claim, admission (reader-writer GPU lease, unified-memory headroom,
//! idle resident-engine unload/reload), deferral, and execution dispatch for `TasksWorker`.

use super::authz::FOREIGN_RETRY_SECS;
#[cfg(test)]
pub(super) use super::authz::{
    chosen_workspace, evaluate_trusted_grants, foreign_refusal, gpu_visibility_env, job_sandbox,
    needs_gpu, org_member_submitted, owner_submitted, queue_matches_pattern,
    resolve_target_gpu_index, GrantDecision,
};
#[cfg(not(test))]
use super::authz::{
    evaluate_trusted_grants, foreign_refusal, needs_gpu, org_member_submitted, owner_submitted,
    resolve_target_gpu_index, GrantDecision,
};
#[cfg(test)]
pub(super) use super::delivery::{capacity_mismatch, heartbeat_body, safe_id};
#[cfg(not(test))]
use super::delivery::{capacity_mismatch, heartbeat_body, safe_id};
use super::delivery::{
    claim_one, http_json_post, post_terminal_with_retry, terminal_report,
    validate_transport_endpoint, ClaimOutcome, ClaimedActivity, TERMINAL_DELIVERY_ATTEMPTS,
    TERMINAL_DELIVERY_BASE_BACKOFF,
};
use super::gpu_lease::{
    self, ExclusiveWriterGuard, GpuJobMode, SharedReaderGuard, SuspendedEngineGuard,
};
use super::{
    is_device_id, GpuLock, TasksWorker, WorkerConfig, CLAIM_LEASE_SECS, ENGINE_API, JOBS_NS,
    JOB_HEARTBEAT_SECS, LEGACY_JOBS_NS,
};
#[path = "attempt.rs"]
pub(super) mod attempt;
#[path = "slices.rs"]
mod slices;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, OwnedSemaphorePermit};

const ENGINE_SUSPEND_DRAIN: Duration = Duration::from_secs(5);

/// Activity types that run external subprocesses and may unload an idle resident engine.
fn is_subprocess_gpu_activity(act_type: &str) -> bool {
    matches!(
        act_type,
        "hanzod.run" | "research.bench" | "research.tick" | "fn.run"
    )
}

/// A claimed job and every resource it holds while running: its slot, GPU reader/writer
/// lease, suspended resident-engine handle, GPU lock, and ledger memory reservation.
struct Admitted {
    act: ClaimedActivity,
    namespace: String,
    target_gpu_index: Option<usize>,
    cfg: WorkerConfig,
    token: String,
    wf_id: String,
    run_id: String,
    is_queue_job: bool,
    by_owner: bool,
    by_org_member: bool,
    by_grant: bool,
    slice_limit: Option<Duration>,
    shared_engine_url: Option<String>,
    _gpu_lock: Option<GpuLock>,
    reservation: Option<crate::memory_admission::JobReservation>,
    _shared_reader: Option<SharedReaderGuard>,
    _exclusive_writer: Option<ExclusiveWriterGuard>,
    suspended_engine: Option<SuspendedEngineGuard>,
    _slot: Option<OwnedSemaphorePermit>,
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

    pub(super) async fn refresh_lease_credential(self: &Arc<Self>, claimed: &str) -> Option<String> {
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
        let me = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(e) = me.run_admitted(job).await {
                eprintln!("hanzod tasks_worker: job did not finish cleanly: {e}");
            }
            me.idle_notify.notify_one();
        });
        Ok(true)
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

        self.bridge_running_schedule_workflows(token).await;

        let linked = (self.device)();
        if linked.as_deref().is_some_and(|id| !is_device_id(id)) {
            crate::proc::rate_limited_eprintln(
                "tasks_worker.claim.linked_id",
                "hanzod tasks_worker: claiming nothing: this host is linked under an id that is no registry device id",
            );
            return Ok(None);
        }
        let namespaces: &[&str] = if cfg.compat_legacy_gpu_jobs {
            &[JOBS_NS, LEGACY_JOBS_NS]
        } else {
            &[JOBS_NS]
        };
        let claimant = linked.clone().unwrap_or_else(|| cfg.worker_id.clone());
        let can = self.ability(&cfg);
        let mut claimed: Option<(String, ClaimedActivity)> = None;
        let gpu_queue = format!("gpu:{claimant}");
        let mut idle_queue = None;
        let mut attempted_polls = 0usize;
        let mut forbidden_count = 0usize;
        let mut last_forbidden: Option<String> = None;

        const FORBIDDEN_COOLDOWN: Duration = Duration::from_secs(3600);
        const PERMANENT_FORBIDDEN: u32 = u32::MAX;
        'poll_namespaces: for &ns in namespaces {
            let queues = self.claim_queues_for_namespace(linked.as_deref(), ns);
            for (idx, q) in queues.iter().enumerate() {
                let fkey = format!("{ns}/{q}");
                {
                    let fq = self.forbidden_queues.lock().unwrap();
                    if let Some(&(count, since)) = fq.get(&fkey) {
                        if count == PERMANENT_FORBIDDEN
                            || (count >= 2 && since.elapsed() < FORBIDDEN_COOLDOWN)
                        {
                            continue;
                        }
                    }
                }
                let wait = if ns == JOBS_NS && idx + 1 == queues.len() {
                    long_poll_wait_secs
                } else {
                    0
                };
                let api = cfg.cloud_api.clone();
                let tok = token.to_string();
                let wid = claimant.clone();
                let ns_name = ns.to_string();
                let q_name = q.clone();
                let can = can.clone();
                let got = tokio::task::spawn_blocking(move || {
                    claim_one(
                        &api,
                        &tok,
                        &ns_name,
                        &q_name,
                        &wid,
                        CLAIM_LEASE_SECS,
                        wait,
                        &can,
                    )
                })
                .await
                .map_err(|e| e.to_string())??;
                match got {
                    ClaimOutcome::Claimed(act) => {
                        self.forbidden_queues.lock().unwrap().remove(&fkey);
                        claimed = Some((ns.to_string(), act));
                        break 'poll_namespaces;
                    }
                    ClaimOutcome::Empty => {
                        attempted_polls += 1;
                        self.forbidden_queues.lock().unwrap().remove(&fkey);
                        if ns == JOBS_NS && q == &gpu_queue {
                            idle_queue = Some((q.clone(), std::time::Instant::now()));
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
                                    "hanzod tasks_worker: permanently suppressing forbidden queue {q} in namespace {ns}: {detail}"
                                );
                            } else {
                                eprintln!(
                                    "hanzod tasks_worker: skipping forbidden queue {q} in namespace {ns}: {detail}"
                                );
                            }
                        }
                        last_forbidden = Some(detail);
                    }
                }
            }
        }

        let Some((namespace, mut act)) = claimed else {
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
        if !safe_id(&wf_id) || !safe_id(&run_id) {
            return Ok(None);
        }

        let eval = act.r#type.name == super::eval::TYPE;
        let gpu = needs_gpu(&act.input);
        let subprocess_gpu = gpu && is_subprocess_gpu_activity(&act.r#type.name);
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
                        &namespace,
                        token,
                        &cfg.worker_id,
                        &wf_id,
                        &run_id,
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

        // Classify GPU job: shared reader against the already-loaded resident model vs
        // exclusive writer (which may unload an idle resident engine).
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
                &namespace,
                token,
                &cfg.worker_id,
                &wf_id,
                &run_id,
                &act.lease_token,
                reason,
                15,
            )
            .await;
            return Ok(None);
        }

        let reclaimable_for_check = if resident_subprocess_gpu && !shared_reader {
            self.idle_resident_reclaimable_bytes()
        } else {
            0
        };
        if let Some((reason, delay)) =
            self.post_claim_mismatch(&act.input, reserved, reclaimable_for_check, shared_reader)
        {
            self.release_or_let_expire(
                &cfg.cloud_api,
                &namespace,
                token,
                &cfg.worker_id,
                &wf_id,
                &run_id,
                &act.lease_token,
                &reason,
                delay,
            )
            .await;
            return Ok(None);
        }

        let owner = (self.owner)();
        let worker_org = (self.org)();
        let now = super::now_secs();
        let by_owner = owner_submitted(act.sender(), owner.as_deref(), &cfg.trusted_submitters);
        let by_org_member = !by_owner
            && org_member_submitted(
                act.sender(),
                act.sender_org(),
                worker_org.as_deref(),
                cfg.accept_org_members,
            );
        let by_grant = !by_owner
            && evaluate_trusted_grants(
                act.sender(),
                &act.task_queue,
                &act.r#type.name,
                &cfg.trusted_grants,
                now,
            ) == GrantDecision::Authorized;
        let refusal = foreign_refusal(
            &act.r#type.name,
            &act.task_queue,
            &act.input,
            is_queue_job,
            act.sender(),
            act.sender_org(),
            owner.as_deref(),
            worker_org.as_deref(),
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
                &namespace,
                token,
                &cfg.worker_id,
                &wf_id,
                &run_id,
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
                &namespace,
                token,
                &cfg.worker_id,
                &wf_id,
                &run_id,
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
                &namespace,
                token,
                &cfg.worker_id,
                &wf_id,
                &run_id,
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
                    &namespace,
                    token,
                    &cfg.worker_id,
                    &wf_id,
                    &run_id,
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
                    &namespace,
                    token,
                    &cfg.worker_id,
                    &wf_id,
                    &run_id,
                    &act.lease_token,
                    reason,
                    30,
                )
                .await;
                return Ok(None);
            }
        }

        // Acquire either a shared reader slot (up to `max_shared_readers_per_model`) or
        // an exclusive GPU writer lock + semaphore slot + gpu.lock + idle-engine suspension.
        let mut shared_reader_guard = None;
        let mut shared_engine_url = None;
        let mut exclusive_writer_guard = None;
        let mut suspended_engine = None;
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
                        &namespace,
                        token,
                        &cfg.worker_id,
                        &wf_id,
                        &run_id,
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
                            &namespace,
                            token,
                            &cfg.worker_id,
                            &wf_id,
                            &run_id,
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
                    &namespace,
                    token,
                    &cfg.worker_id,
                    &wf_id,
                    &run_id,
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
                    &namespace,
                    token,
                    &cfg.worker_id,
                    &wf_id,
                    &run_id,
                    &act.lease_token,
                    "local_gpu_lock_held",
                    10,
                )
                .await;
                return Ok(None);
            };
            gpu_lock = lock;

            if resident_subprocess_gpu {
                let p1 = act.input.get("class").and_then(Value::as_str) == Some("p1");
                let keep_gb = cfg.min_free_memory_gb + if p1 { 0 } else { cfg.p1_reserve_gb };
                let exclusive_requested = act
                    .input
                    .get("exclusive_gpu")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let (need_unload, _) = gpu_lease::resident_unload_plan(
                    &self.ledger_path,
                    &self.engine,
                    exclusive_requested,
                    need_gb,
                    keep_gb,
                );
                if need_unload {
                    match self
                        .engine
                        .suspend_if_idle(&wf_id, ENGINE_SUSPEND_DRAIN)
                        .await
                    {
                        Ok(Some(tok)) => {
                            suspended_engine =
                                Some(SuspendedEngineGuard::new(Arc::clone(&self.engine), tok));
                        }
                        Ok(None) => {}
                        Err(_) => {
                            self.release_or_let_expire(
                                &cfg.cloud_api,
                                &namespace,
                                token,
                                &cfg.worker_id,
                                &wf_id,
                                &run_id,
                                &act.lease_token,
                                "resident_engine_busy",
                                15,
                            )
                            .await;
                            return Ok(None);
                        }
                    }
                }
            }
        }

        // Reserve declared memory in the shared ledger (skipped for shared readers so
        // resident weights are never double-charged across concurrent readers).
        let reservation = if reserved && !shared_reader {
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
                    if let Some(s) = suspended_engine.take() {
                        let _ = s.restore().await;
                    }
                    self.release_or_let_expire(
                        &cfg.cloud_api,
                        &namespace,
                        token,
                        &cfg.worker_id,
                        &wf_id,
                        &run_id,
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
                    if let Some(s) = suspended_engine.take() {
                        let _ = s.restore().await;
                    }
                    drop(gpu_lock);
                    self.release_or_let_expire(
                        &cfg.cloud_api,
                        &namespace,
                        token,
                        &cfg.worker_id,
                        &wf_id,
                        &run_id,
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
            namespace,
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
            suspended_engine,
            _slot: slot,
        }))
    }

    async fn run_admitted(self: &Arc<Self>, mut job: Admitted) -> Result<bool, String> {
        let token = job.token.clone();
        let hb_stop = Arc::new(AtomicBool::new(false));
        let canceled = Arc::new(Notify::new());
        let paused = Arc::new(Notify::new());
        let hb_handle = {
            let canceled = Arc::clone(&canceled);
            let paused = Arc::clone(&paused);
            let me = Arc::clone(self);
            let stop = Arc::clone(&hb_stop);
            let tok = token.clone();
            let api = job.cfg.cloud_api.clone();
            let ns = job.namespace.clone();
            let wid = job.cfg.worker_id.clone();
            let wf = job.wf_id.clone();
            let run = job.run_id.clone();
            let lease = job.act.lease_token.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(JOB_HEARTBEAT_SECS));
                tick.tick().await;
                while !stop.load(Ordering::Relaxed) {
                    tick.tick().await;
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let Some(current) = me.lease_credential(&tok).await else {
                        canceled.notify_one();
                        break;
                    };
                    let mut active_cred = current;
                    let mut beat = {
                        let api_c = api.clone();
                        let ns_c = ns.clone();
                        let auth = format!("Bearer {active_cred}");
                        let wid_c = wid.clone();
                        let wf_c = wf.clone();
                        let run_c = run.clone();
                        let lease_c = lease.clone();
                        tokio::task::spawn_blocking(move || {
                            http_json_post(
                                &api_c,
                                &auth,
                                &format!(
                                    "{ENGINE_API}/namespaces/{ns_c}/activities/{wf_c}/{run_c}/heartbeat"
                                ),
                                &heartbeat_body(&wid_c, &lease_c),
                            )
                        })
                        .await
                    };
                    if let Ok(Err(e)) = &beat {
                        if crate::me::is_http_401(e) {
                            if let Some(fresh) = me.refresh_lease_credential(&tok).await {
                                if fresh != active_cred {
                                    active_cred = fresh;
                                    let api_c = api.clone();
                                    let ns_c = ns.clone();
                                    let auth = format!("Bearer {active_cred}");
                                    let wid_c = wid.clone();
                                    let wf_c = wf.clone();
                                    let run_c = run.clone();
                                    let lease_c = lease.clone();
                                    beat = tokio::task::spawn_blocking(move || {
                                        http_json_post(
                                            &api_c,
                                            &auth,
                                            &format!(
                                                "{ENGINE_API}/namespaces/{ns_c}/activities/{wf_c}/{run_c}/heartbeat"
                                            ),
                                            &heartbeat_body(&wid_c, &lease_c),
                                        )
                                    })
                                    .await;
                                }
                            }
                        }
                    }
                    if let Ok(Err(e)) = &beat {
                        if e.contains("activity conflict: paused") || e.contains("activity paused")
                        {
                            paused.notify_one();
                        } else if e.contains("activity terminal") {
                            canceled.notify_one();
                        }
                    }
                    let _ = me.heartbeat_only(&active_cred).await;
                }
            })
        };

        let mut paused_by_operator = false;
        let outcome = tokio::select! {
            r = self.execute_claimed(
                &job.act.r#type.name,
                &job.wf_id,
                &job.run_id,
                job.act.attempt.max(1),
                &job.act.input,
                &job.cfg,
                &token,
                job.is_queue_job,
                job.by_owner,
                job.by_org_member,
                job.by_grant,
                job.target_gpu_index,
                job.shared_engine_url.as_deref(),
            ) => r,
            _ = paused.notified() => {
                paused_by_operator = true;
                Err("paused".to_string())
            }
            _ = canceled.notified() => Err("canceled".to_string()),
            _ = tokio::time::sleep(job.slice_limit.unwrap_or_default()), if job.slice_limit.is_some() => {
                Err("research window ended".to_string())
            }
        };
        hb_stop.store(true, Ordering::Relaxed);
        hb_handle.abort();

        // Release the job's memory reservation BEFORE reloading the suspended resident
        // engine so memory_admission sees the freed RAM immediately, while keeping the
        // exclusive writer lock + gpu.lock held until restoration completes.
        drop(job.reservation.take());
        if let Some(suspended) = job.suspended_engine.take() {
            if let Err(e) = suspended.restore().await {
                eprintln!("hanzod tasks_worker: failed to restore resident engine: {e}");
            }
        }

        if paused_by_operator {
            return Ok(true);
        }

        let bridge_id = |k: &str| {
            job.act
                .input
                .get(k)
                .and_then(Value::as_str)
                .filter(|v| !job.is_queue_job && safe_id(v))
                .map(str::to_owned)
        };
        let bridge_wf = bridge_id("_bridge_wf_id");
        let bridge_run = bridge_id("_bridge_run_id");

        let api = job.cfg.cloud_api.clone();
        let wid = job.cfg.worker_id.clone();
        let mut lease = match self.lease_credential(&token).await {
            Some(cred) => cred,
            None => self
                .refresh_lease_credential(&token)
                .await
                .ok_or_else(|| "no matching worker credential for result delivery".to_string())?,
        };
        let mut auth = format!("Bearer {lease}");
        let (path, payload, bridge_reason, succeeded) = terminal_report(
            &job.namespace,
            &job.wf_id,
            &job.run_id,
            &wid,
            &job.act.lease_token,
            outcome,
        );
        let mut delivered = {
            let api_d = api.clone();
            let auth_d = auth.clone();
            let path_d = path.clone();
            let payload_d = payload.clone();
            tokio::task::spawn_blocking(move || {
                post_terminal_with_retry(
                    &api_d,
                    &auth_d,
                    &path_d,
                    &payload_d,
                    TERMINAL_DELIVERY_ATTEMPTS,
                    TERMINAL_DELIVERY_BASE_BACKOFF,
                )
            })
            .await
            .map_err(|e| format!("terminal delivery task failed: {e}"))?
        };
        if let Err(ref e) = delivered {
            if crate::me::is_http_401(e) {
                if let Some(fresh) = self.refresh_lease_credential(&token).await {
                    if fresh != lease {
                        lease = fresh;
                        auth = format!("Bearer {lease}");
                        let api_d = api.clone();
                        let auth_d = auth.clone();
                        let path_d = path.clone();
                        let payload_d = payload.clone();
                        delivered = tokio::task::spawn_blocking(move || {
                            post_terminal_with_retry(
                                &api_d,
                                &auth_d,
                                &path_d,
                                &payload_d,
                                TERMINAL_DELIVERY_ATTEMPTS,
                                TERMINAL_DELIVERY_BASE_BACKOFF,
                            )
                        })
                        .await
                        .map_err(|e| format!("terminal delivery task failed: {e}"))?;
                    }
                }
            }
        }
        let api_term = api.clone();
        let auth_term = auth.clone();
        if let Err(e) = delivered {
            eprintln!(
                "hanzod tasks_worker: terminal result delivery failed (leaving lease recoverable): {e}"
            );
            return Err(e);
        }
        if succeeded {
            self.metrics.jobs_completed.fetch_add(1, Ordering::Relaxed);
        } else {
            self.metrics.jobs_failed.fetch_add(1, Ordering::Relaxed);
        }
        if let (Some(bwf), Some(brun)) = (bridge_wf, bridge_run) {
            let term_path = format!(
                "{ENGINE_API}/namespaces/{}/workflows/{bwf}/terminate?runId={brun}",
                job.namespace
            );
            let term_body = json!({ "reason": bridge_reason, "identity": wid });
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(e) = post_terminal_with_retry(
                    &api_term,
                    &auth_term,
                    &term_path,
                    &term_body,
                    TERMINAL_DELIVERY_ATTEMPTS,
                    TERMINAL_DELIVERY_BASE_BACKOFF,
                ) {
                    eprintln!(
                        "hanzod tasks_worker: failed to terminate bridged workflow {bwf}/{brun}: {e}"
                    );
                }
            })
            .await;
        }
        Ok(true)
    }
}

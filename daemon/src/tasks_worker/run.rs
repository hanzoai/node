// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Execution lifecycle, lease heartbeating (timed in `lease.rs`), and terminal result delivery for an
//! admitted `TasksWorker` job.

use super::claim::Admitted;
use super::delivery::{
    heartbeat_body, http_json_post, post_terminal_with_retry, safe_id, terminal_report,
    TERMINAL_DELIVERY_ATTEMPTS, TERMINAL_DELIVERY_BASE_BACKOFF,
};
use super::lease::{self, Beat, Keeper, Lease, Stop};
use super::meter::Meter;
use super::{TasksWorker, WorkerConfig, ENGINE_API};
use crate::research::LIVE;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

/// How often a job's leftover processes are looked for again.
const HELD_CHECK: Duration = Duration::from_secs(5);

impl TasksWorker {
    /// Starts keeping the lease of a job just claimed. `job` is its path under
    /// `namespaces/`.
    pub(super) fn keep_lease(
        self: &Arc<Self>,
        meter: Meter,
        lease: Lease,
        claimed: &str,
        cfg: &WorkerConfig,
        job: &str,
        lease_token: &str,
    ) -> Keeper {
        let me = Arc::clone(self);
        let claimed = claimed.to_owned();
        let api = cfg.cloud_api.clone();
        let path = format!("{ENGINE_API}/namespaces/{job}/heartbeat");
        let wid = cfg.worker_id.clone();
        let lease_token = lease_token.to_owned();
        Keeper::start(lease, move || {
            let (me, claimed, api, path) =
                (Arc::clone(&me), claimed.clone(), api.clone(), path.clone());
            let (meter, wid, lease_token) = (meter.clone(), wid.clone(), lease_token.clone());
            async move {
                let body = tokio::task::spawn_blocking(move || {
                    meter.sample();
                    let mut body = heartbeat_body(&wid, &lease_token, &meter.live.tail());
                    meter.report(&mut body["details"]);
                    body
                })
                .await;
                match body {
                    Ok(body) => me.heartbeat_job(claimed, api, path, body).await,
                    Err(e) => Beat::Failed(format!("heartbeat task failed: {e}")),
                }
            }
        })
    }

    pub(super) async fn run_admitted(self: &Arc<Self>, mut job: Admitted) -> Result<bool, String> {
        let token = job.token.clone();
        let mut keeper = job.keeper;
        let lease = keeper.lease().clone();

        // `processes` follows what the run starts, so nothing the job held is released
        // while any of it may still be running.
        let meter = job.meter.clone();
        let processes = meter.processes.clone();
        let mut stop = None;
        let run = if keeper.has_stopped() {
            stop = Some(keeper.stopped().await);
            Err(String::new())
        } else if lease.expired() {
            stop = Some(Stop::Lost(lease.lost("it ran out before the job started")));
            Err(String::new())
        } else {
            tokio::select! {
                biased;
                ended = keeper.stopped() => {
                    stop = Some(ended);
                    Err(String::new())
                }
                r = processes.scope(LIVE.scope(meter.live.clone(), self.execute_claimed(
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
                ))) => r,
                _ = tokio::time::sleep(job.slice_limit.unwrap_or_default()), if job.slice_limit.is_some() => {
                    Err("research window ended".to_string())
                }
            }
        };
        // A run that ended as the lease did has not succeeded.
        if stop.is_none() && lease.expired() {
            stop = Some(Stop::Lost(lease.lost("no heartbeat was accepted in time")));
        }

        let left = processes.settle().await;
        if let Some(why) = &left {
            eprintln!(
                "hanzod tasks_worker: {}/{}: {why}; keeping its memory reservation and GPU lease",
                job.wf_id, job.run_id
            );
            let held = (
                job.reservation.take(),
                job.suspended_engine.take(),
                job._gpu_lock.take(),
                job._exclusive_writer.take(),
                job._shared_reader.take(),
                job._slot.take(),
            );
            let processes = processes.clone();
            tokio::spawn(async move {
                while processes.left().is_some() {
                    tokio::time::sleep(HELD_CHECK).await;
                }
                let (reservation, suspended, _lock, _writer, _reader, _slot) = held;
                drop(reservation);
                if let Some(suspended) = suspended {
                    if let Err(e) = suspended.restore().await {
                        eprintln!("hanzod tasks_worker: failed to restore resident engine: {e}");
                    }
                }
            });
        }

        // Release the job's memory reservation BEFORE reloading the suspended resident
        // engine so memory_admission sees the freed RAM immediately, while keeping the
        // exclusive writer lock + gpu.lock held until restoration completes.
        drop(job.reservation.take());
        if let Some(suspended) = job.suspended_engine.take() {
            if let Err(e) = suspended.restore().await {
                eprintln!("hanzod tasks_worker: failed to restore resident engine: {e}");
            }
        }

        // Decided last, so the lease is kept while the engine is restored: a stop that
        // arrived meanwhile, or a lease that ran out, still denies the run its result.
        if stop.is_none() {
            if keeper.has_stopped() {
                stop = Some(keeper.stopped().await);
            } else if lease.expired() {
                stop = Some(Stop::Lost(lease.lost("no heartbeat was accepted in time")));
            }
        }
        drop(keeper);
        let lost = matches!(stop, Some(Stop::Lost(_)));
        if let Some(Stop::Lost(cause)) = &stop {
            eprintln!("hanzod tasks_worker: {}/{}: {cause}", job.wf_id, job.run_id);
        }
        let paused_by_operator = stop == Some(Stop::Paused);
        // Processes left behind are a failure too, unless the job already has a worse one.
        let run = left.map_or(run, Err);
        let mut outcome = lease::verdict(stop.as_ref(), run);
        if let Ok(result @ Value::Object(_)) = &mut outcome {
            meter.report(result);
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
            if lost {
                // Expected: the job is no longer this worker's to report on.
                eprintln!("hanzod tasks_worker: the lost job's failure report was not taken: {e}");
                self.metrics.jobs_failed.fetch_add(1, Ordering::Relaxed);
                return Ok(true);
            }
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
    /// One heartbeat on a claimed job, with a fresh credential once on a 401.
    async fn heartbeat_job(
        self: Arc<Self>,
        claimed: String,
        api: String,
        path: String,
        body: Value,
    ) -> Beat {
        let Some(mut credential) = self.lease_credential(&claimed).await else {
            return Beat::Terminal;
        };
        let post = |credential: &str| {
            let (api, path, body) = (api.clone(), path.clone(), body.clone());
            let auth = format!("Bearer {credential}");
            tokio::task::spawn_blocking(move || http_json_post(&api, &auth, &path, &body))
        };
        let mut answer = post(&credential).await;
        if matches!(&answer, Ok(Err(e)) if crate::me::is_http_401(e)) {
            if let Some(fresh) = self.refresh_lease_credential(&claimed).await {
                if fresh != credential {
                    credential = fresh;
                    answer = post(&credential).await;
                }
            }
        }
        // The machine's presence, apart from the lease, which must not wait on it.
        tokio::spawn(async move {
            let _ = self.heartbeat_only(&credential).await;
        });
        match answer {
            Ok(answer) => lease::judge(answer),
            Err(e) => Beat::Failed(format!("heartbeat task failed: {e}")),
        }
    }
}

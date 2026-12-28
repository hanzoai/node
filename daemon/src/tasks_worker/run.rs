// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Execution lifecycle, lease heartbeating, and terminal result delivery for an
//! admitted `TasksWorker` job.

use super::claim::Admitted;
use super::delivery::{
    heartbeat_body, http_json_post, post_terminal_with_retry, safe_id, terminal_report,
    TERMINAL_DELIVERY_ATTEMPTS, TERMINAL_DELIVERY_BASE_BACKOFF,
};
use super::{TasksWorker, ENGINE_API, JOB_HEARTBEAT_SECS};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

impl TasksWorker {
    pub(super) async fn run_admitted(self: &Arc<Self>, mut job: Admitted) -> Result<bool, String> {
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

        // A job's input never supplies a machine binding. Acknowledgement
        // exists only while executing under this Cloud-issued claim.
        let observation = job.act.vouched.as_ref().and_then(|v| {
            if v.task_claim.is_empty()
                || job.act.lease_token.is_empty()
                || job.act.sender().is_none()
                || job.act.sender_org().is_none()
            {
                return None;
            }
            let id = (self.device)()?;
            if !super::is_device_id(&id) {
                return None;
            }
            crate::machine::task_claims::enter(
                job.cfg.queue_only,
                &job.cfg.cloud_api,
                &id,
                &v.task_claim,
            )
        });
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
        drop(observation);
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

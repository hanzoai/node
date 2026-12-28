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
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

// Each job renews its own lease. Fleet telemetry has its own worker-wide
// clock and must never delay a claim or multiply with the number of jobs.
fn renewal_clock(period: Duration) -> tokio::time::Interval {
    let mut clock = tokio::time::interval(period);
    // The first tick is immediate. Admission may already have spent part
    // of this lease. Never replay a burst after an overloaded interval.
    clock.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    clock
}

fn retry_after(failures: u32, period: Duration, error: Option<&str>) -> Duration {
    // Never accelerate a rate-limited or denied request. For transport
    // timeouts, two 12s attempts can leave only 6s in a 45s lease.
    if error.is_some_and(|e| e.starts_with("HTTP 4") && !e.starts_with("HTTP 408 ")) {
        return period;
    }
    Duration::from_secs(1 << failures.min(4)).min(period)
}

// A rejected lease is different from a missed response. A gateway error
// alone cannot establish that another worker took over.
fn lease_revoked(error: &str) -> bool {
    if error.starts_with("HTTP 409 ") {
        error.contains("activity conflict: paused")
            || error.contains("activity paused")
            || error.contains("activity terminal")
            || error.contains("activity conflict: stale lease")
            || error.contains("no worker holds that job")
    } else {
        error.starts_with("HTTP 403 ")
            && (error.contains("that job is held by another worker")
                || error.contains("a report on a job carries the lease it was taken under"))
    }
}

impl TasksWorker {
    pub(super) async fn run_admitted(self: &Arc<Self>, mut job: Admitted) -> Result<bool, String> {
        let token = job.token.clone();
        // A dropped JoinSet cancels renewal on every return and on unwind.
        let mut renewal = JoinSet::new();
        {
            let me = Arc::clone(self);
            let tok = token.clone();
            let api = job.cfg.cloud_api.clone();
            let ns = job.namespace.clone();
            let wid = job.cfg.worker_id.clone();
            let wf = job.wf_id.clone();
            let run = job.run_id.clone();
            let lease = job.act.lease_token.clone();
            renewal.spawn(async move {
                let period = Duration::from_secs(JOB_HEARTBEAT_SECS);
                let mut clock = renewal_clock(period);
                let mut failures = 0u32;
                loop {
                    clock.tick().await;
                    let Some(current) = me.lease_credential(&tok).await else {
                        return Err("no matching worker credential for lease renewal");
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
                    let error = match beat {
                        Ok(Ok(_)) => {
                            failures = 0;
                            continue;
                        }
                        Ok(Err(e)) if lease_revoked(&e) => return Ok(()),
                        Ok(Err(e)) => Some(e),
                        Err(_) => None,
                    };
                    if failures == 0 {
                        crate::proc::rate_limited_eprintln(
                            "tasks_worker.renew",
                            "hanzod tasks_worker: job renewal unconfirmed, retrying",
                        );
                    }
                    clock.reset_after(retry_after(failures, period, error.as_deref()));
                    failures = failures.saturating_add(1);
                }
            });
        }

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
        let mut stopped = None;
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
            reason = renewal.join_next() => {
                stopped = reason;
                Err("lease renewal stopped".to_string())
            }
            _ = tokio::time::sleep(job.slice_limit.unwrap_or_default()), if job.slice_limit.is_some() => {
                Err("research window ended".to_string())
            }
        };
        drop(observation);
        // Signed execution ends here. Keep the lease during engine
        // restoration and the fenced terminal acknowledgement.

        // Release the job's memory reservation BEFORE reloading the suspended resident
        // engine so memory_admission sees the freed RAM immediately, while keeping the
        // exclusive writer lock + gpu.lock held until restoration completes.
        drop(job.reservation.take());
        if let Some(suspended) = job.suspended_engine.take() {
            if let Err(e) = suspended.restore().await {
                eprintln!("hanzod tasks_worker: failed to restore resident engine: {e}");
            }
        }

        if let Some(stop) = stopped.or_else(|| renewal.try_join_next()) {
            // Never report a result against a paused, closed or lost lease.
            return match stop {
                Ok(Ok(())) => Ok(true),
                Ok(Err(reason)) => Err(reason.to_owned()),
                Err(_) => Err("job renewal task failed".to_owned()),
            };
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
        drop(renewal);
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

#[cfg(test)]
mod renewal_tests {
    use super::*;

    #[tokio::test]
    async fn first_renewal_does_not_wait_for_a_period() {
        let mut clock = renewal_clock(Duration::from_secs(15));
        assert_eq!(
            clock.missed_tick_behavior(),
            tokio::time::MissedTickBehavior::Delay
        );
        tokio::time::timeout(Duration::from_secs(1), clock.tick())
            .await
            .expect("first tick must be immediate after admission");
    }

    #[test]
    fn retry_is_bounded_by_normal_cadence() {
        let period = Duration::from_secs(15);
        let delays = [0, 1, 2, 3, 4, u32::MAX].map(|n| retry_after(n, period, None).as_secs());
        assert_eq!(delays, [1, 2, 4, 8, 15, 15]);
        assert!(period.as_secs() + 2 * 12 + delays[0] + delays[1] < 45);
    }

    #[test]
    fn denial_does_not_accelerate_traffic() {
        let period = Duration::from_secs(15);
        for denied in [
            "HTTP 429 on /heartbeat",
            "HTTP 403 on /heartbeat",
            "HTTP 401 on /heartbeat",
        ] {
            assert_eq!(retry_after(0, period, Some(denied)), period);
        }
        for transient in [
            "HTTP 408 on /heartbeat",
            "HTTP 503 on /heartbeat",
            "timeout",
        ] {
            assert!(retry_after(0, period, Some(transient)) < period);
        }
    }

    #[test]
    fn cloud_fence_is_distinct_from_a_network_failure() {
        for error in [
            "HTTP 409 on /heartbeat: activity conflict: stale lease: lease expired",
            "HTTP 409 on /heartbeat: no worker holds that job",
            "HTTP 409 on /heartbeat: activity conflict: paused",
            "HTTP 409 on /heartbeat: activity terminal: status=COMPLETED",
            "HTTP 403 on /heartbeat: that job is held by another worker",
            "HTTP 403 on /heartbeat: a report on a job carries the lease it was taken under",
        ] {
            assert!(lease_revoked(error));
        }
        for error in [
            "HTTP 503 on /heartbeat: activity terminal",
            "HTTP 429 on /heartbeat: slow down",
            "HTTP 401 on /heartbeat: unauthorized",
            "HTTP 409 on /heartbeat: concurrent request",
            "transport timeout",
        ] {
            assert!(!lease_revoked(error));
        }
    }
}

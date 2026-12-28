// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Fleet registration, heartbeat, and schedule-workflow bridging for `TasksWorker`.

use super::delivery::http_json_post;
use super::{rfc3339_now, TasksWorker, ENGINE_API, FLEET_NS, JOBS_NS, LEGACY_JOBS_NS};
use crate::machine::task_claims;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

struct HeartbeatTelemetry {
    queue_only: bool,
    gpus_count: usize,
    ts: String,
    is_busy: bool,
    busy_reason: Option<String>,
    gpu_busy: bool,
    gpu_busy_reason: Option<String>,
    active_dev: usize,
    active_res: usize,
    gpu_util: Option<f64>,
    placement: Value,
    research: Option<(String, bool)>,
}

fn build_fleet_heartbeat_body(t: &HeartbeatTelemetry) -> Value {
    let mut body = json!({
        "details": {
            "task_claim_mode": task_claims::mode(t.queue_only),
            "gpus": t.gpus_count,
            "ts": t.ts,
            "busy": t.is_busy,
            "busy_reason": t.busy_reason,
            "busyReason": t.busy_reason,
            "gpu_busy": t.gpu_busy,
            "gpuBusy": t.gpu_busy,
            "gpu_busy_reason": t.gpu_busy_reason,
            "gpuBusyReason": t.gpu_busy_reason,
            "active_dev_sessions": t.active_dev,
            "activeDevSessions": t.active_dev,
            "active_research_runs": t.active_res,
            "activeResearchRuns": t.active_res,
            "gpu_util": t.gpu_util,
            "gpuUtil": t.gpu_util,
            "placement": t.placement,
        }
    });
    if let Some((digest, ready)) = &t.research {
        body["details"]["research_device_sha256"] = json!(digest);
        body["details"]["research_bench_idle"] = json!(ready);
    }
    body
}

impl TasksWorker {
    pub async fn register_and_heartbeat(self: &Arc<Self>, token: &str) -> Result<(), String> {
        let cfg = self.cfg.lock().unwrap().clone();
        let (busy_reason, gpu_busy, gpu_busy_reason, gpu_util) = self.telemetry_busy_status().await;
        let is_busy = busy_reason.is_some();
        {
            let mut st = self.state.lock().unwrap();
            st.idle_queue = None;
            st.busy = is_busy;
            st.busy_reason = busy_reason.clone();
            st.gpu_busy = gpu_busy;
            st.gpu_busy_reason = gpu_busy_reason.clone();
            st.gpu_util_pct = gpu_util;
        }

        let reg = self.registration_payload(&cfg.worker_id);
        let active_dev = self.dev.active_sessions_count();
        let active_res = self.research.active_runs();
        let placement = self.placement(&cfg).await;
        let gpus_count = self.effective().gpus;
        let api = cfg.cloud_api.clone();
        let wid = cfg.worker_id.clone();
        let tok = token.to_string();

        let research = self.bench_presence(is_busy || gpu_busy, gpu_util);
        let res = tokio::task::spawn_blocking(move || -> Result<String, String> {
            let auth = format!("Bearer {tok}");
            for ns in [FLEET_NS, JOBS_NS] {
                let _ = crate::zap_client::shared_http_agent()
                    .post(&format!("{api}{ENGINE_API}/namespaces"))
                    .timeout(Duration::from_secs(8))
                    .set("Authorization", &auth)
                    .set("Content-Type", "application/json")
                    .send_string(&json!({ "namespaceInfo": { "name": ns } }).to_string());
            }

            let start_body = json!({
                "activityId": wid,
                "runId": wid,
                "activityType": { "name": "fleet.worker" },
                "taskQueue": FLEET_NS,
                "heartbeatTimeout": "120s",
                "input": reg,
            });
            http_json_post(
                &api,
                &auth,
                &format!("{ENGINE_API}/namespaces/{FLEET_NS}/activities"),
                &start_body,
            )?;

            let ts = rfc3339_now();
            let hb_body = build_fleet_heartbeat_body(&HeartbeatTelemetry {
                queue_only: cfg.queue_only,
                gpus_count,
                ts: ts.clone(),
                is_busy,
                busy_reason,
                gpu_busy,
                gpu_busy_reason,
                active_dev,
                active_res,
                gpu_util,
                placement,
                research,
            });
            http_json_post(
                &api,
                &auth,
                &format!("{ENGINE_API}/namespaces/{FLEET_NS}/activities/{wid}/{wid}/heartbeat"),
                &hb_body,
            )?;
            Ok(ts)
        })
        .await
        .map_err(|e| e.to_string())?;

        match res {
            Ok(ts) => {
                self.metrics.heartbeats.fetch_add(1, Ordering::Relaxed);
                let mut st = self.state.lock().unwrap();
                st.linked = true;
                st.last_heartbeat = Some(ts);
                st.last_error = None;
                Ok(())
            }
            Err(e) => {
                self.state.lock().unwrap().last_error = Some(e.clone());
                Err(e)
            }
        }
    }

    pub async fn heartbeat_only(self: &Arc<Self>, token: &str) -> Result<(), String> {
        let cfg = self.cfg.lock().unwrap().clone();
        let (busy_reason, gpu_busy, gpu_busy_reason, gpu_util) = self.telemetry_busy_status().await;
        let is_busy = busy_reason.is_some();
        {
            let mut st = self.state.lock().unwrap();
            st.busy = is_busy;
            st.busy_reason = busy_reason.clone();
            st.gpu_busy = gpu_busy;
            st.gpu_busy_reason = gpu_busy_reason.clone();
            st.gpu_util_pct = gpu_util;
        }
        let api = cfg.cloud_api.clone();
        let wid = cfg.worker_id.clone();
        let tok = token.to_string();
        let placement = self.placement(&cfg).await;
        let gpus_count = self.effective().gpus;
        let active_dev = self.dev.active_sessions_count();
        let active_res = self.research.active_runs();

        let research = self.bench_presence(is_busy || gpu_busy, gpu_util);
        let res = tokio::task::spawn_blocking(move || -> Result<String, String> {
            let ts = rfc3339_now();
            let hb_body = build_fleet_heartbeat_body(&HeartbeatTelemetry {
                queue_only: cfg.queue_only,
                gpus_count,
                ts: ts.clone(),
                is_busy,
                busy_reason,
                gpu_busy,
                gpu_busy_reason,
                active_dev,
                active_res,
                gpu_util,
                placement,
                research,
            });
            http_json_post(
                &api,
                &format!("Bearer {tok}"),
                &format!("{ENGINE_API}/namespaces/{FLEET_NS}/activities/{wid}/{wid}/heartbeat"),
                &hb_body,
            )?;
            Ok(ts)
        })
        .await
        .map_err(|e| e.to_string())?;

        match res {
            Ok(ts) => {
                // Keep Cloud's binary ZAP wake hub synced with live idle status
                // over the shared multiplexed ZapClient (zero extra connection).
                let shared = self.shared_zap.lock().unwrap().clone();
                if let Some(zap_client) = shared {
                    if zap_client.is_connected() {
                        let ready_body =
                            crate::zap_ws::encode_wf_ready_bin(&self.claim_queues(), !is_busy);
                        let _ = zap_client
                            .call_ack(
                                crate::zap_ws::METHOD_WF_READY,
                                &ready_body,
                                Duration::from_secs(5),
                            )
                            .await;
                    }
                }
                self.metrics.heartbeats.fetch_add(1, Ordering::Relaxed);
                let mut st = self.state.lock().unwrap();
                st.linked = true;
                st.last_heartbeat = Some(ts);
                Ok(())
            }
            Err(e) => {
                let fresh = if crate::me::is_http_401(&e) {
                    self.refresh_active_token()
                        .or_else(|| self.active_token())
                        .unwrap_or_else(|| token.to_string())
                } else {
                    self.active_token().unwrap_or_else(|| token.to_string())
                };
                self.register_and_heartbeat(&fresh).await.or(Err(e))
            }
        }
    }

    /// Pre-v1.54 schedule workflow bridge: converts `RUNNING` schedule workflows in
    /// `gpu` (and legacy `gpu-jobs` while `compat_legacy_gpu_jobs` is active) into
    /// idempotent pull-claimed standalone activities and closes the parent workflow
    /// once the activity finishes. Zero-op on v1.54+ `ActivityType` schedules.
    pub(super) async fn bridge_running_schedule_workflows(&self, token: &str) {
        let cfg = self.cfg.lock().unwrap().clone();
        let linked = (self.device)();
        let namespaces: Vec<(&'static str, Vec<String>)> = if cfg.compat_legacy_gpu_jobs {
            vec![
                (
                    JOBS_NS,
                    self.claim_queues_for_namespace(linked.as_deref(), JOBS_NS),
                ),
                (
                    LEGACY_JOBS_NS,
                    self.claim_queues_for_namespace(linked.as_deref(), LEGACY_JOBS_NS),
                ),
            ]
        } else {
            vec![(
                JOBS_NS,
                self.claim_queues_for_namespace(linked.as_deref(), JOBS_NS),
            )]
        };
        let api = cfg.cloud_api.clone();
        let tok = token.to_string();

        let _ = tokio::task::spawn_blocking(move || {
            let auth = format!("Bearer {tok}");
            for (ns, queues) in namespaces {
                let list_url = format!(
                    "{api}{ENGINE_API}/namespaces/{ns}/workflows?query=ExecutionStatus%3D%27Running%27"
                );
                let Ok(resp) = crate::zap_client::shared_http_agent()
                    .get(&list_url)
                    .timeout(Duration::from_secs(8))
                    .set("Authorization", &auth)
                    .call()
                else {
                    continue;
                };
                let Ok(body) = serde_json::from_reader::<_, Value>(resp.into_reader()) else {
                    continue;
                };
                let Some(execs) = body.get("executions").and_then(Value::as_array) else {
                    continue;
                };
                for wf in execs {
                    let tq = wf.get("taskQueue").and_then(Value::as_str).unwrap_or("");
                    if !queues.iter().any(|q| q == tq) {
                        continue;
                    }
                    let wf_type = wf
                        .get("type")
                        .and_then(|t| t.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let mapped_act = match wf_type {
                        "research.bench" | "research.tick" | "hanzod.run" | "gen.run"
                        | "coding.run" | "bot.run" | "team.task" | "fn.run" => wf_type,
                        "ResearchCampaignTickWorkflow" => "research.tick",
                        "FleetDispatchWorkflow" => "hanzod.run",
                        _ => continue,
                    };
                    let wf_id = wf
                        .get("execution")
                        .and_then(|e| e.get("workflowId"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let run_id = wf
                        .get("execution")
                        .and_then(|e| e.get("runId"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if wf_id.is_empty() || run_id.is_empty() {
                        continue;
                    }
                    let hist_url = format!(
                        "{api}{ENGINE_API}/namespaces/{ns}/workflows/{wf_id}/history?runId={run_id}&pageSize=5"
                    );
                    let mut wf_input = wf.get("input").cloned().unwrap_or_else(|| json!({}));
                    if let Ok(hresp) = crate::zap_client::shared_http_agent()
                        .get(&hist_url)
                        .timeout(Duration::from_secs(6))
                        .set("Authorization", &auth)
                        .call()
                    {
                        if let Ok(hval) = serde_json::from_reader::<_, Value>(hresp.into_reader()) {
                            if let Some(ev0) = hval
                                .get("events")
                                .and_then(Value::as_array)
                                .and_then(|a| a.first())
                            {
                                if let Some(inp) =
                                    ev0.get("attributes").and_then(|at| at.get("input"))
                                {
                                    if !inp.is_null() {
                                        wf_input = inp.clone();
                                    }
                                }
                            }
                        }
                    }
                    if !wf_input.is_object() {
                        wf_input = json!({ "payload": wf_input });
                    }
                    wf_input["_bridge_wf_id"] = json!(wf_id);
                    wf_input["_bridge_run_id"] = json!(run_id);

                    let act_body = json!({
                        "activityId": wf_id,
                        "activityType": { "name": mapped_act },
                        "taskQueue": tq,
                        "heartbeatTimeout": "180s",
                        "input": wf_input,
                        "requestId": run_id,
                    });
                    let _ = http_json_post(
                        &api,
                        &auth,
                        &format!("{ENGINE_API}/namespaces/{ns}/activities"),
                        &act_body,
                    );
                }
            }
        })
        .await;
    }
}

#[cfg(test)]
mod telemetry_tests {
    use super::*;

    #[test]
    fn fleet_idle_measurement_preserves_an_explicit_zero_and_false() {
        let digest = "a1".repeat(32);
        for ready in [false, true] {
            let body = build_fleet_heartbeat_body(&HeartbeatTelemetry {
                queue_only: false,
                gpus_count: 1,
                ts: rfc3339_now(),
                is_busy: false,
                busy_reason: None,
                gpu_busy: false,
                gpu_busy_reason: None,
                active_dev: 0,
                active_res: 0,
                gpu_util: Some(0.0),
                placement: Value::Null,
                research: Some((digest.clone(), ready)),
            });
            let details = &body["details"];
            assert_eq!(details["research_device_sha256"], digest);
            assert_eq!(details["research_bench_idle"], ready);
            assert_eq!(details["gpu_util"].as_f64(), Some(0.0));
            assert_eq!(details["gpu_busy"], false);
            assert!(details.get("device_id").is_none());
        }
    }

    #[test]
    fn fleet_mode_preserves_gpu_telemetry_without_acknowledging_a_job() {
        for (queue_only, mode) in [(false, "embedded"), (true, "unsupported_queue_only")] {
            let body = build_fleet_heartbeat_body(&HeartbeatTelemetry {
                queue_only,
                gpus_count: 1,
                ts: "2026-12-27T00:00:00Z".into(),
                is_busy: false,
                busy_reason: None,
                gpu_busy: true,
                gpu_busy_reason: Some("active_gpu_slot".into()),
                active_dev: 0,
                active_res: 1,
                gpu_util: Some(81.5),
                placement: Value::Null,
                research: None,
            });
            let details = &body["details"];
            assert_eq!(details["task_claim_mode"], mode);
            assert_eq!(details["busy"], false);
            assert_eq!(details["gpu_busy"], true);
            assert_eq!(details["gpu_util"], 81.5);
            assert_eq!(details["gpu_busy_reason"], "active_gpu_slot");
            assert_eq!(details["active_research_runs"], 1);
            for (a, b) in [
                ("gpu_busy", "gpuBusy"),
                ("gpu_util", "gpuUtil"),
                ("gpu_busy_reason", "gpuBusyReason"),
                ("active_research_runs", "activeResearchRuns"),
            ] {
                assert_eq!(details[a], details[b]);
            }
            assert!(details.get("task_claims").is_none());
            assert!(details.get("research_device_sha256").is_none());
            assert!(details.get("research_bench_idle").is_none());
        }
    }
}

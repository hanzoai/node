// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Fleet registration, heartbeat, and schedule-workflow bridging for `TasksWorker`.

use super::delivery::http_json_post;
use super::{rfc3339_now, TasksWorker, WorkerConfig, ENGINE_API, FLEET_NS, JOBS_NS};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

// Only the managed engine's loaded entries can report model presence.
// Never send paths, credentials or the disk catalog as residency evidence.
fn residency(loaded: &[Value], observed_at: &str) -> (Vec<Value>, Value) {
    let mut entries = Vec::new();
    let mut models = Vec::new();
    for m in loaded {
        let Some(id) = m.get("id").and_then(Value::as_str) else {
            continue;
        };
        if id.len() > 128
            || id == "default"
            || id.contains("..")
            || id.contains(":/")
            || id.matches('/').count() > 1
            || !id.split('/').all(|part| {
                part.as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-:@+".contains(&b))
            })
            || models.contains(&id)
        {
            continue;
        }
        // Project the same IDs onto registration and the periodic report.
        // Never forward unrecognized engine fields or filesystem names.
        let mut entry = json!({"id": id});
        if let Some(bytes) = m.get("bytes").and_then(Value::as_u64) {
            entry["bytes"] = json!(bytes);
        }
        if let Some(accepts) = m.get("accepts").and_then(Value::as_array) {
            let modalities: Vec<_> = accepts
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| matches!(*s, "text" | "image" | "audio" | "video"))
                .take(4)
                .collect();
            if !modalities.is_empty() {
                entry["accepts"] = json!(modalities);
            }
        }
        entries.push(entry);
        models.push(id);
        if models.len() == 64 {
            break;
        }
    }
    // A missing/failed engine read and an empty response are indistinguishable.
    let report = if models.is_empty() {
        Value::Null
    } else {
        json!({ "models": models, "observed_at": observed_at })
    };
    (entries, report)
}

struct HeartbeatTelemetry {
    residency: Value,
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
    memory_free: Option<usize>,
}

fn build_fleet_heartbeat_body(t: &HeartbeatTelemetry) -> Value {
    json!({
        "details": {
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
            "residency": t.residency,
            "memoryFree": t.memory_free,
        }
    })
}

impl TasksWorker {
    // A swap or in-place edit can invalidate a model between the engine
    // inventory read and the placement identity check. Wait for a fresh beat.
    async fn observations(&self, cfg: &WorkerConfig) -> (Vec<Value>, Value, Value) {
        let start = self.engine.observation_version();
        let observed_at = rfc3339_now();
        let loaded = self.engine.loaded().await;
        let placement = self.placement(cfg).await;
        if self.engine.observation_version() != start {
            return (Vec::new(), Value::Null, Value::Null);
        }
        let (entries, report) = residency(&loaded, &observed_at);
        (entries, report, placement)
    }

    /// Bytes a job could be admitted with now: what the machine has available,
    /// less what is already reserved.
    pub(super) fn memory_free(&self) -> Option<usize> {
        crate::memory_admission::measured_available_at(&self.ledger_path).ok()
    }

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

        let (loaded, residency, placement) = self.observations(&cfg).await;
        let reg = self.registration_payload(&cfg.worker_id, &loaded);
        let active_dev = self.dev.active_sessions_count();
        let active_res = self.research.active_runs();
        let memory_free = self.memory_free();
        let gpus_count = self.effective().gpus;
        let api = cfg.cloud_api.clone();
        let wid = cfg.worker_id.clone();
        let tok = token.to_string();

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
                residency,
                memory_free,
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
                drop(st);
                self.spawn_scientist_telemetry(token.to_string());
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
        let (_, residency, placement) = self.observations(&cfg).await;
        let memory_free = self.memory_free();
        let gpus_count = self.effective().gpus;
        let active_dev = self.dev.active_sessions_count();
        let active_res = self.research.active_runs();

        let res = tokio::task::spawn_blocking(move || -> Result<String, String> {
            let ts = rfc3339_now();
            let hb_body = build_fleet_heartbeat_body(&HeartbeatTelemetry {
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
                residency,
                memory_free,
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
                drop(st);
                self.spawn_scientist_telemetry(token.to_string());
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
    /// `gpu` into idempotent pull-claimed standalone activities and closes the parent
    /// workflow once the activity finishes. Zero-op on v1.54+ `ActivityType` schedules.
    pub(super) async fn bridge_running_schedule_workflows(&self, token: &str) {
        let cfg = self.cfg.lock().unwrap().clone();
        let linked = (self.device)();
        let ns = JOBS_NS;
        let queues = self.claim_queues_for(linked.as_deref());
        let api = cfg.cloud_api.clone();
        let tok = token.to_string();

        let _ = tokio::task::spawn_blocking(move || {
            let auth = format!("Bearer {tok}");
            let list_url = format!(
                "{api}{ENGINE_API}/namespaces/{ns}/workflows?query=ExecutionStatus%3D%27Running%27"
            );
            let Ok(resp) = crate::zap_client::shared_http_agent()
                .get(&list_url)
                .timeout(Duration::from_secs(8))
                .set("Authorization", &auth)
                .call()
            else {
                return;
            };
            let Ok(body) = serde_json::from_reader::<_, Value>(resp.into_reader()) else {
                return;
            };
            let Some(execs) = body.get("executions").and_then(Value::as_array) else {
                return;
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
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn residency_only_reports_distinct_model_labels_from_loaded_entries() {
        let observed = "2026-12-01T12:00:00Z";
        let loaded = [
            json!({"id": "zenlm/zen7", "bytes": 1048576, "path": "/private/weights", "accepts": ["text", "/private/weights"]}),
            json!({"id": "zenlm/zen7"}),
            json!({"id": "zen8-beta"}),
            json!({"id": "default"}),
            json!({"id": "/private/weights"}),
            json!({"id": "corp/internal/path"}),
            json!({"id": "https://private"}),
            json!({"id": "bad\ntext"}),
            json!({"path": "local"}),
            json!({"id": "team/"}),
            json!({"id": "team/.config"}),
        ];
        let (entries, report) = residency(&loaded, observed);
        assert_eq!(
            entries,
            vec![
                json!({"id": "zenlm/zen7", "bytes": 1048576, "accepts": ["text"]}),
                json!({"id": "zen8-beta"}),
            ]
        );
        assert_eq!(
            report,
            json!({"models": ["zenlm/zen7", "zen8-beta"], "observed_at": observed})
        );
        assert!(residency(&[], observed).1.is_null());
        assert!(residency(&loaded[3..], observed).1.is_null());
    }

    #[test]
    fn the_heartbeat_reports_free_memory() {
        let body = build_fleet_heartbeat_body(&HeartbeatTelemetry {
            gpus_count: 1,
            ts: String::new(),
            is_busy: false,
            busy_reason: None,
            gpu_busy: false,
            gpu_busy_reason: None,
            active_dev: 0,
            active_res: 0,
            gpu_util: None,
            placement: Value::Null,
            residency: Value::Null,
            memory_free: Some(7 << 30),
        });
        assert_eq!(body["details"]["memoryFree"], 7u64 << 30);
        assert!(body["details"]["residency"].is_null());
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Activity execution dispatch (`hanzod.run`, `research.*`, `eval.run`, `gen.run`,
//! `bot.run`, `team.task`) for `TasksWorker`.

use super::authz::{chosen_workspace, gpu_visibility_env, job_sandbox, needs_gpu};
use super::claim::attempt;
use super::delivery::{capacity_mismatch, http_json_post};
use super::{Own, TasksWorker, WorkerConfig, ENGINE_API};
use crate::dev_native::{CreateSessionReq, RunTurnReq};
use crate::research::{ArtifactDigest, Checkout, ExecuteResearchReq, Gpu};
use base64::Engine as _;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

impl TasksWorker {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_claimed(
        self: &Arc<Self>,
        act_type: &str,
        wf_id: &str,
        execution_id: &str,
        attempt: u32,
        input: &Value,
        cfg: &WorkerConfig,
        token: &str,
        is_queue_job: bool,
        by_owner: bool,
        by_org_member: bool,
        by_grant: bool,
        target_gpu_index: Option<usize>,
        shared_engine_url: Option<&str>,
        reservation: Option<&crate::memory_admission::JobReservation>,
    ) -> Result<Value, String> {
        if is_queue_job {
            if !matches!(act_type, "hanzod.run" | "echo") {
                return Err(format!(
                    "InvalidConfig: queue workers run hanzod.run only, not {act_type}"
                ));
            }
            if act_type == "hanzod.run" && input.get("memory_gb").and_then(Value::as_u64).is_none()
            {
                return Err("InvalidConfig: memory_gb (whole GiB) is required".to_string());
            }
        }
        match act_type {
            "echo" => Ok(json!({ "echo": input, "worker": cfg.worker_id })),
            "gen.run" | "coding.run" => {
                let prompt = input
                    .get("prompt")
                    .or_else(|| input.get("task"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_default();
                if prompt.trim().is_empty() {
                    return Err("InvalidConfig: prompt or task required".to_string());
                }
                let workspace = chosen_workspace(input, by_owner);
                let model = input
                    .get("model")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let sid = match input.get("session_id").and_then(Value::as_str) {
                    Some(existing) if !existing.trim().is_empty() => existing.to_string(),
                    _ => {
                        let created = self
                            .dev
                            .native
                            .create_session(
                                "tasks-worker",
                                CreateSessionReq {
                                    label: Some(format!("gen:{wf_id}")),
                                    workspace,
                                    model: model.clone(),
                                    prelude: input
                                        .get("instructions")
                                        .and_then(Value::as_str)
                                        .map(str::to_owned),
                                },
                            )
                            .map_err(|e| e.to_string())?;
                        created.id
                    }
                };
                let turn = self
                    .dev
                    .native
                    .run_turn(
                        "tasks-worker",
                        &sid,
                        RunTurnReq {
                            prompt,
                            model,
                            effort: input
                                .get("effort")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            backend: input
                                .get("tool")
                                .or_else(|| input.get("backend"))
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            ..Default::default()
                        },
                        Some(token.to_string()),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(json!(turn))
            }
            "bot.run" => {
                self.bot
                    .execute_bot_job("tasks-worker", input, Some(token.to_string()))
                    .await
            }
            "team.task" => {
                self.team
                    .execute_team_task("tasks-worker", input, &self.bot, Some(token.to_string()))
                    .await
            }
            "research.bench" | "research.tick" | "hanzod.run" | "fn.run" => {
                let command = input
                    .get("command")
                    .or_else(|| input.get("script"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        if act_type == "research.tick" {
                            let camp = input.get("campaign").and_then(Value::as_str).unwrap_or("");
                            if camp.is_empty() {
                                "hanzo-research tick".to_string()
                            } else {
                                format!("hanzo-research tick {camp}")
                            }
                        } else {
                            String::new()
                        }
                    });
                if command.trim().is_empty() {
                    return Err("InvalidConfig: command or script required".to_string());
                }
                let host_authorized = by_owner || by_org_member || by_grant;
                let owner_host = !is_queue_job && cfg.owner_runs && host_authorized;
                let command = if is_queue_job && act_type == "hanzod.run" {
                    let dir = crate::paths::data().join("checkpoints").join(wf_id);
                    format!(
                        "export JOB_ID='{wf_id}' JOB_ATTEMPT={attempt} CHECKPOINT_DIR='{d}'; mkdir -p \"$CHECKPOINT_DIR\"; {command}",
                        d = dir.display()
                    )
                } else {
                    command
                };
                let benchmark = input
                    .get("benchmark")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(act_type)
                    .to_string();
                let artifact_paths = input
                    .get("artifact_paths")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let candidate_id = input
                    .get("candidate_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let hypothesis_id = input
                    .get("hypothesis_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let study_id = input
                    .get("study_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let mut env = gpu_visibility_env(&self.hw, target_gpu_index);
                if let Some(url) = shared_engine_url {
                    env.push(("HANZO_ENGINE_URL".to_string(), url.to_string()));
                }
                let named = |key: &str| {
                    input
                        .get(key)
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                };
                let checkout = match (named("repo"), named("ref")) {
                    (None, None) => None,
                    (Some(repo), Some(commit)) => Some(Checkout::new(repo, commit, token)?),
                    _ => return Err("InvalidConfig: repo and ref go together".to_string()),
                };
                // The engine knows its parent's lease by this name and by hanzod's pid on it.
                if let Some(res) = reservation {
                    env.push((
                        crate::memory_admission::ADMISSION_LEASE_ID_ENV.to_string(),
                        res.model_id().to_string(),
                    ));
                }
                let req = ExecuteResearchReq {
                    id: Some(attempt::receipt_id(wf_id, execution_id, attempt)),
                    hypothesis_id,
                    candidate_id,
                    study_id,
                    benchmark,
                    split: input
                        .get("split")
                        .and_then(Value::as_str)
                        .unwrap_or("test")
                        .to_string(),
                    system: input
                        .get("system")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && s.len() <= 128)
                        .unwrap_or(&cfg.worker_id)
                        .to_string(),
                    // A checkout starts from nothing, in the job's own workspace.
                    workspace: chosen_workspace(input, by_owner)
                        .filter(|_| !is_queue_job && checkout.is_none()),
                    command,
                    artifact_paths,
                    max_compute_seconds: input.get("max_compute_seconds").and_then(Value::as_u64),
                    questions: input.get("questions").and_then(Value::as_i64),
                    sandbox: job_sandbox(input, is_queue_job, host_authorized, owner_host),
                    owner_host,
                    env,
                    // A job that computes on the GPU was admitted alone on it. One that shares
                    // the loaded model asks hanzod's engine.
                    gpu: if shared_engine_url.is_none() && needs_gpu(input) {
                        Gpu::Alone
                    } else {
                        Gpu::None
                    },
                    checkout,
                    lasting: true,
                };
                let _own = Own::hold(&self.own_research);
                let mut run = self
                    .research
                    .execute("tasks-worker", req)
                    .await
                    .map_err(|e| e.to_string())?;
                let blobs = std::mem::take(&mut run.blobs);
                let unsent = self.upload(&cfg.cloud_api, token, &run.id, blobs).await;
                if run.status == "complete" {
                    let mut result = json!(run);
                    if !unsent.is_empty() {
                        result["upload_errors"] = json!(unsent);
                    }
                    Ok(result)
                } else {
                    let cause = run
                        .error
                        .unwrap_or_else(|| format!("command exited with {:?}", run.exit_code));
                    // A failure is reported as one line of text, so the exit code, what
                    // was not uploaded and the end of the output go in it.
                    let mut said = format!("{} (attempt {attempt}): {cause}", run.id);
                    if let Some(code) = run.exit_code {
                        said.push_str(&format!("\nexit_code={code}"));
                    }
                    for why in unsent {
                        said.push_str(&format!("\nupload failed: {why}"));
                    }
                    if !run.output_tail.is_empty() {
                        said.push('\n');
                        said.push_str(&run.output_tail);
                    }
                    Err(said)
                }
            }
            super::eval::TYPE => {
                let live = super::eval::Live::new(
                    Arc::clone(self),
                    cfg.cloud_api.clone(),
                    token.to_owned(),
                );
                super::eval::run(&live, input, super::eval::ITEM_TIMEOUT).await
            }
            other => Err(format!("UnsupportedActivity: {other}")),
        }
    }

    /// Files each artifact's bytes under its hash, and says which did not go.
    pub(super) async fn upload(
        &self,
        api: &str,
        claimed: &str,
        run_id: &str,
        blobs: Vec<(ArtifactDigest, Vec<u8>)>,
    ) -> Vec<String> {
        // A long job outlives the token it was claimed with.
        let token = self.active_token().unwrap_or_else(|| claimed.to_string());
        let (api, auth) = (api.to_string(), format!("Bearer {token}"));
        let run_id = run_id.to_string();
        let count = blobs.len();
        tokio::task::spawn_blocking(move || {
            blobs
                .into_iter()
                .filter_map(|(art, bytes)| {
                    let body = json!({
                        "kind": art.kind,
                        "artifact_id": art.path,
                        "run_id": run_id,
                        "sha256": art.sha256,
                        "content": base64::engine::general_purpose::STANDARD.encode(bytes),
                    });
                    http_json_post(&api, &auth, "/v1/research/artifacts", &body)
                        .err()
                        .map(|e| {
                            let why: String = e.chars().take(200).collect();
                            format!("{}: {why}", art.path)
                        })
                })
                .collect()
        })
        .await
        .unwrap_or_else(|e| vec![format!("{count} artifacts: {e}")])
    }

    pub(super) fn post_claim_mismatch(
        &self,
        input: &Value,
        is_queue_job: bool,
        shared_reader: bool,
    ) -> Option<(String, u64)> {
        let Some(obj) = input.as_object() else {
            return None;
        };
        let physical = self.physical();
        if let Some(m) = capacity_mismatch(obj, physical, crate::capacity::effective(physical)) {
            return Some(m);
        }
        if let Some(req_backend) = obj.get("required_backend").and_then(Value::as_str) {
            let b = req_backend.trim().to_ascii_uppercase();
            if !b.is_empty() && !self.hw.backends.iter().any(|have| have == &b) {
                return Some((format!("backend_mismatch:{b}"), 5));
            }
        }
        if is_queue_job {
            let cfg = self.cfg.lock().unwrap().clone();
            let need_gb = if shared_reader {
                0
            } else {
                obj.get("memory_gb").and_then(Value::as_u64).unwrap_or(0)
            };
            if let Some(cap) = cfg.max_job_memory_gb.filter(|c| need_gb > *c) {
                return Some((format!("job_exceeds_device_cap:{need_gb}GB>{cap}GB"), 30));
            }
            let disk_gb = obj.get("disk_gb").and_then(Value::as_u64).unwrap_or(0);
            if let Err(why) = crate::admit::check_at(
                &self.ledger_path,
                need_gb,
                disk_gb,
                super::floors(&cfg),
                obj.get("class").and_then(Value::as_str) == Some("p1"),
            ) {
                return Some((format!("headroom:{why}"), 30));
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn release_or_let_expire(
        &self,
        api: &str,
        namespace: &str,
        token: &str,
        worker_id: &str,
        wf_id: &str,
        run_id: &str,
        lease_token: &str,
        reason: &str,
        delay_secs: u64,
    ) {
        self.metrics.deferred_busy.fetch_add(1, Ordering::Relaxed);
        let api = api.to_string();
        let ns = namespace.to_string();
        let auth = format!("Bearer {token}");
        let wid = worker_id.to_string();
        let wf = wf_id.to_string();
        let run = run_id.to_string();
        let why = reason.to_string();
        let lease = lease_token.to_string();
        let _ = tokio::task::spawn_blocking(move || {
            let url = format!("{api}{ENGINE_API}/namespaces/{ns}/activities/{wf}/{run}/release");
            let body = json!({
                "reason": why,
                "identity": wid,
                "leaseToken": lease,
                "delaySeconds": delay_secs,
            });
            let _ = crate::zap_client::shared_http_agent()
                .post(&url)
                .timeout(Duration::from_secs(6))
                .set("Authorization", &auth)
                .set("Content-Type", "application/json")
                .send_string(&body.to_string());
        })
        .await;
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Activity execution dispatch (`hanzod.run`, `research.*`, `eval.run`, `gen.run`,
//! `bot.run`, `team.task`) for `TasksWorker`.

use super::authz::{chosen_workspace, gpu_visibility_env, job_sandbox};
use super::claim::attempt;
use super::delivery::capacity_mismatch;
use super::{Own, TasksWorker, WorkerConfig, ENGINE_API};
use crate::dev_native::{CreateSessionReq, RunTurnReq};
use crate::research::ExecuteResearchReq;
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
                let req_backend = input
                    .get("required_backend")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let mem_gb = input
                    .get("memory_gb")
                    .or_else(|| input.get("min_memory_gb"))
                    .and_then(Value::as_f64);
                let mut compute_hint =
                    crate::compute_meter::default_hint_for_host(&self.hw, req_backend, mem_gb);
                compute_hint.job_id = wf_id.to_string();
                compute_hint.worker_id = cfg.worker_id.clone();
                compute_hint.device_id = (self.device)().unwrap_or_default();
                compute_hint.benchmark = benchmark.clone();
                compute_hint.source = "cluster_job".to_string();
                compute_hint.owner = if by_owner { "owner" } else { "org" }.to_string();
                if let Some(cpus) = input.get("cpus").and_then(Value::as_f64) {
                    if cpus > 0.0 {
                        compute_hint.declared_cpus = cpus;
                    }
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
                    workspace: chosen_workspace(input, by_owner).filter(|_| !is_queue_job),
                    command,
                    artifact_paths,
                    max_compute_seconds: input.get("max_compute_seconds").and_then(Value::as_u64),
                    questions: input.get("questions").and_then(Value::as_i64),
                    sandbox: job_sandbox(input, is_queue_job, host_authorized, owner_host),
                    owner_host,
                    env,
                    compute_hint: Some(compute_hint),
                };
                let _own = Own::hold(&self.own_research);
                let run = self
                    .research
                    .execute("tasks-worker", req)
                    .await
                    .map_err(|e| e.to_string())?;
                if run.status == "complete" {
                    Ok(json!(run))
                } else {
                    let cause = run
                        .error
                        .unwrap_or_else(|| format!("command exited with {:?}", run.exit_code));
                    Err(format!("{} (attempt {attempt}): {cause}", run.id))
                }
            }
            super::eval::TYPE => {
                let t0 = std::time::Instant::now();
                let live = super::eval::Live::new(
                    Arc::clone(self),
                    cfg.cloud_api.clone(),
                    token.to_owned(),
                );
                let mut res = super::eval::run(&live, input, super::eval::ITEM_TIMEOUT).await?;
                let wall_ms = (t0.elapsed().as_millis() as u64).max(1);
                let mut prompt_toks = 0u64;
                let mut comp_toks = 0u64;
                if let Some(samples) = res.get("samples").and_then(Value::as_array) {
                    for s in samples {
                        prompt_toks += s.pointer("/usage/prompt_tokens").and_then(Value::as_u64).unwrap_or(0);
                        comp_toks += s.pointer("/usage/completion_tokens").and_then(Value::as_u64).unwrap_or(0);
                    }
                }
                let is_engine = input.pointer("/route/engine").is_some();
                let backend = if is_engine { None } else { Some("CPU") };
                let mut hint = crate::compute_meter::default_hint_for_host(&self.hw, backend, None);
                hint.job_id = wf_id.to_string();
                hint.worker_id = cfg.worker_id.clone();
                hint.device_id = (self.device)().unwrap_or_default();
                hint.benchmark = input.get("eval").and_then(Value::as_str).unwrap_or("eval.run").to_string();
                hint.source = "eval_job".to_string();
                hint.status = "complete".to_string();
                hint.prompt_tokens = prompt_toks;
                hint.completion_tokens = comp_toks;
                if wall_ms > 0 && comp_toks > 0 {
                    hint.effective_tok_s = (comp_toks as f64) / ((wall_ms as f64) / 1000.0);
                }
                let sampled = crate::compute_meter::SampledResources {
                    wall_ms,
                    cpu_user_ms: wall_ms,
                    cpu_sys_ms: 0,
                    peak_ram_bytes: 0,
                    disk_read_bytes: 0,
                    disk_write_bytes: 0,
                };
                let cost = crate::compute_meter::price_compute(
                    &self.hw,
                    &hint,
                    &sampled,
                    &crate::hip0310_economics::MarketRateSchedule::default(),
                );
                let _ = self.research.compute_store().record(&cost);
                self.research.ledger.record_with(
                    "tasks-worker",
                    "eval.compute",
                    &hint.job_id,
                    json!({
                        "wall_ms": wall_ms,
                        "prompt_tokens": prompt_toks,
                        "completion_tokens": comp_toks,
                        "gpu_vram_gb_hours": cost.gpu_vram_gb_hours,
                        "estimated_kwh": cost.estimated_kwh,
                        "total_cost_usd": cost.total_cost_usd,
                    }),
                );
                if let Some(obj) = res.as_object_mut() {
                    obj.insert("compute_cost".into(), json!(cost));
                }
                Ok(res)
            }
            other => Err(format!("UnsupportedActivity: {other}")),
        }
    }

    pub(super) fn post_claim_mismatch(
        &self,
        input: &Value,
        is_queue_job: bool,
        reclaimable_bytes: u64,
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
                reclaimable_bytes,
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

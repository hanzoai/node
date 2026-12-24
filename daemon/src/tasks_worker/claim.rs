// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Fleet heartbeat, activity claim, busy deferral, and execution dispatch for `TasksWorker`.

use super::{
    gpu_backend, is_device_id, parse_gpu_id, parse_rfc3339_utc_secs, rfc3339_now, GpuLock,
    HardwareInventory, Own, TasksWorker, TrustedGrant, WorkerConfig, CLAIM_LEASE_SECS, ENGINE_API,
    FLEET_NS, JOBS_NS, JOB_HEARTBEAT_SECS, LEGACY_JOBS_NS,
};
use crate::capacity::Capacity;
use crate::dev_native::{CreateSessionReq, RunTurnReq};
use crate::research::ExecuteResearchReq;
#[path = "attempt.rs"]
mod attempt;
#[path = "slices.rs"]
mod slices;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, OwnedSemaphorePermit};

/// Explicit CPU jobs may require isolation. The research runtime will refuse
/// these jobs if the VM is unavailable. Never fall through to host execution.
/// GPU queues retain operator-controlled host admission and workspace paths.
fn execution_sandbox(input: &Value, queued: bool) -> Option<String> {
    let requested = input.get("sandbox").and_then(Value::as_str);
    if !queued {
        return requested.map(str::to_owned);
    }
    if input.get("gpu_count").and_then(Value::as_u64) == Some(0)
        && requested == Some("hanzo-vm")
    {
        return Some("hanzo-vm".into());
    }
    Some("workspace".into())
}

/// How long a job this machine will not run stays out of its reach, so another
/// machine's claim finds it.
const FOREIGN_RETRY_SECS: u64 = 30;

/// The commands this machine can run for someone other than its owner: they go through
/// the research runtime, which keeps a job named `hanzo-vm` inside the VM or refuses it.
/// Every other type runs on the host (a coding turn's exec tool, a bot's or a team's
/// tools) or runs nothing and needs no isolation (`echo`).
const COMMANDS: [&str; 4] = ["hanzod.run", "research.bench", "research.tick", "fn.run"];

/// The lanes every machine of an owner serves: `queue:any.p1..p4`, `gpu:any`,
/// `gpu`, and legacy `gpu-jobs` (each with optional `.high` / `.low`).
fn is_shared_lane(queue: &str) -> bool {
    queue == "gpu"
        || queue.starts_with("gpu.")
        || queue == "gpu:any"
        || queue.starts_with("gpu:any.")
        || queue == "gpu-jobs"
        || queue.starts_with("gpu-jobs.")
        || queue.starts_with("queue:any.")
}

/// Resolves an optional targeted GPU index (`0..gpu_count`) from a claimed
/// activity's `taskQueue` (`gpu:<device_id>-gpu<index>[.high|.low]` or
/// `queue:<device_id>-gpu<index>.p1..p4`) or its input (`gpu_id` / `gpu_index`).
///
/// Returns `Err("device_mismatch")` if a `gpu_id` names another device, or
/// `Err("gpu_index_out_of_range")` if the requested index does not exist on
/// this host.
pub(super) fn resolve_target_gpu_index(
    task_queue: &str,
    input: &Value,
    device_id: Option<&str>,
    gpu_count: usize,
) -> Result<Option<usize>, &'static str> {
    fn strip_tier(q: &str) -> &str {
        for suffix in [".high", ".low", ".p1", ".p2", ".p3", ".p4"] {
            if let Some(base) = q.strip_suffix(suffix) {
                return base;
            }
        }
        q
    }

    let base = strip_tier(task_queue.trim());
    if let Some(target) = base
        .strip_prefix("gpu:")
        .or_else(|| base.strip_prefix("queue:"))
    {
        if let Some((dev, idx)) = parse_gpu_id(target) {
            if device_id.is_some_and(|d| d != dev) {
                return Err("device_mismatch");
            }
            if idx >= gpu_count {
                return Err("gpu_index_out_of_range");
            }
            return Ok(Some(idx));
        }
    }

    if let Some(gid) = input.get("gpu_id").and_then(Value::as_str).map(str::trim) {
        if let Some((dev, idx)) = parse_gpu_id(gid) {
            if device_id.is_some_and(|d| d != dev) {
                return Err("device_mismatch");
            }
            if idx >= gpu_count {
                return Err("gpu_index_out_of_range");
            }
            return Ok(Some(idx));
        }
    }

    if let Some(idx) = input.get("gpu_index").and_then(Value::as_u64) {
        let idx = idx as usize;
        if idx >= gpu_count {
            return Err("gpu_index_out_of_range");
        }
        return Ok(Some(idx));
    }

    Ok(None)
}

/// Environment variables that pin a subprocess to a single GPU index on a
/// multi-GPU host (`CUDA_VISIBLE_DEVICES` / `ROCR_VISIBLE_DEVICES`). Returns
/// empty on single-GPU hosts or when no specific GPU index is targeted.
pub(super) fn gpu_visibility_env(
    hw: &HardwareInventory,
    gpu_index: Option<usize>,
) -> Vec<(String, String)> {
    if hw.gpus.len() <= 1 {
        return Vec::new();
    }
    let Some(idx) = gpu_index else {
        return Vec::new();
    };
    let idx_str = idx.to_string();
    let mut env = Vec::new();
    match hw.gpus.get(idx).map(|g| gpu_backend(g, &hw.backends)) {
        Some("CUDA") => env.push(("CUDA_VISIBLE_DEVICES".to_string(), idx_str)),
        Some("ROCM") => env.push(("ROCR_VISIBLE_DEVICES".to_string(), idx_str)),
        _ => {
            if hw.backends.iter().any(|b| b == "CUDA" || b == "NVFP4") {
                env.push(("CUDA_VISIBLE_DEVICES".to_string(), idx_str.clone()));
            }
            if hw.backends.iter().any(|b| b == "ROCM") {
                env.push(("ROCR_VISIBLE_DEVICES".to_string(), idx_str));
            }
        }
    }
    env
}

/// Matches a claimed `task_queue` against a scoped grant queue pattern.
/// Supports exact match (e.g. `"gpu:dev_<id>"`) or suffix wildcard with a non-empty prefix
/// (e.g. `"queue:dev_<id>.*"`). A wildcard never reaches a shared lane (`gpu*` is not
/// `gpu-jobs`): a grant on one names it exactly. Empty patterns, bare `"*"`, or empty
/// queue names fail closed.
pub(super) fn queue_matches_pattern(pattern: &str, queue: &str) -> bool {
    let pat = pattern.trim();
    let q = queue.trim();
    if pat.is_empty() || q.is_empty() {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        !prefix.is_empty() && q.starts_with(prefix) && q.len() > prefix.len() && !is_shared_lane(q)
    } else {
        pat == q
    }
}

/// Whether `grant` permits `act_type`. When `grant.act_types` is empty, defaults strictly
/// to safe compute `COMMANDS` (`hanzod.run`, `research.bench`, `research.tick`, `fn.run`),
/// never `gen.run`, `coding.run`, `bot.run`, or `team.task` unless explicitly listed.
pub(super) fn grant_allows_act_type(grant: &TrustedGrant, act_type: &str) -> bool {
    let has_explicit = grant.act_types.iter().any(|t| !t.trim().is_empty());
    if !has_explicit {
        COMMANDS.contains(&act_type)
    } else {
        grant.act_types.iter().any(|t| t.trim() == act_type)
    }
}

/// Whether `grant` is expired at `now_secs`. If `expires_at` is set and `now_secs >= expires_at`
/// (or if `expires_at` cannot be parsed as RFC3339 — fail-closed), returns `true`.
pub(super) fn grant_is_expired(grant: &TrustedGrant, now_secs: u64) -> bool {
    match grant
        .expires_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => false,
        Some(raw) => match parse_rfc3339_utc_secs(raw) {
            Some(exp) => now_secs >= exp,
            None => true,
        },
    }
}

/// Result of evaluating scoped `trusted_grants` for a cloud-vouched sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum GrantDecision {
    NoMatch,
    Authorized,
    Revoked,
    Expired,
    ScopeMismatch,
}

/// Evaluates `trusted_grants` for `(sender, task_queue, act_type, now_secs)`.
/// Unvouched/empty senders never match any grant (`NoMatch`).
pub(super) fn evaluate_trusted_grants(
    sender: Option<&str>,
    task_queue: &str,
    act_type: &str,
    trusted_grants: &[TrustedGrant],
    now_secs: u64,
) -> GrantDecision {
    let Some(sender) = sender.map(str::trim).filter(|s| !s.is_empty()) else {
        return GrantDecision::NoMatch;
    };
    let mut matched_any = false;
    let mut saw_active = false;
    let mut saw_revoked = false;
    for grant in trusted_grants {
        let gsub = grant.sub.trim();
        if gsub.is_empty() || gsub != sender {
            continue;
        }
        matched_any = true;
        if grant.revoked {
            saw_revoked = true;
            continue;
        }
        if grant_is_expired(grant, now_secs) {
            continue;
        }
        saw_active = true;
        let queue_ok = !grant.queues.is_empty()
            && grant
                .queues
                .iter()
                .any(|pat| queue_matches_pattern(pat, task_queue));
        if queue_ok && grant_allows_act_type(grant, act_type) {
            return GrantDecision::Authorized;
        }
    }
    if !matched_any {
        GrantDecision::NoMatch
    } else if saw_active {
        GrantDecision::ScopeMismatch
    } else if saw_revoked {
        GrantDecision::Revoked
    } else {
        GrantDecision::Expired
    }
}

/// Why a claimed job is not this machine to run, or None when it is. `sender` and
/// `sender_org` are what cloud cryptographically vouches for on the claim (`vouched.submitter`
/// and `vouched.org`, never read from job input); no voucher means nobody. A job is
/// authorized when its sender is:
/// - the person the machine is signed in as (`owner`) or an exact entry in `trusted_submitters`,
/// - matched by an active, unexpired, in-scope `TrustedGrant` in `trusted_grants` (explicit
///   revoked/expired/out-of-scope grants remain enforced), OR
/// - a cloud-vouched member of the same org as this machine (`org_member_submitted`) when
///   `accept_org_members` is enabled.
/// Anyone else's runs here only when the owner opted in (`accept_others`), and then
/// only a command that runs in the VM with no host exec: another person's job never
/// reaches the host. `echo` runs nothing and is anyone's.
#[allow(clippy::too_many_arguments)]
pub(super) fn foreign_refusal(
    act_type: &str,
    task_queue: &str,
    input: &Value,
    queued: bool,
    sender: Option<&str>,
    sender_org: Option<&str>,
    owner: Option<&str>,
    worker_org: Option<&str>,
    trusted_submitters: &[String],
    trusted_grants: &[TrustedGrant],
    accept_org_members: bool,
    accept_others: bool,
    now_secs: u64,
) -> Option<&'static str> {
    if act_type == "echo" || owner_submitted(sender, owner, trusted_submitters) {
        return None;
    }
    match evaluate_trusted_grants(sender, task_queue, act_type, trusted_grants, now_secs) {
        GrantDecision::Authorized => return None,
        GrantDecision::Revoked => return Some("grant_revoked"),
        GrantDecision::Expired => return Some("grant_expired"),
        GrantDecision::ScopeMismatch => return Some("grant_scope_mismatch"),
        GrantDecision::NoMatch => {}
    }
    if org_member_submitted(sender, sender_org, worker_org, accept_org_members) {
        return None;
    }
    if !accept_others {
        return Some("submitter_not_owner");
    }
    let sandboxed = job_sandbox(input, queued, false, false).as_deref() == Some("hanzo-vm");
    if COMMANDS.contains(&act_type) && sandboxed {
        None
    } else {
        Some("foreign_job_needs_vm")
    }
}

/// The folder a coding turn or a research run works in: the one the job names when
/// the machine's owner sent it, and none otherwise. Whoever else sent it does not
/// pick where on this machine it runs.
pub(super) fn chosen_workspace(input: &Value, by_owner: bool) -> Option<String> {
    if !by_owner {
        return None;
    }
    input
        .get("workspace")
        .or_else(|| input.get("dir"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// The sandbox a job runs in. A queue job's is the operator's, except that an
/// explicit CPU VM request is kept (see `execution_sandbox`). Off a queue it is the
/// owner's own choice for the owner's own job, and the VM for anyone else's: what
/// another person writes in `sandbox` never moves their command onto the host.
pub(super) fn job_sandbox(
    input: &Value,
    queued: bool,
    by_owner: bool,
    owner_host: bool,
) -> Option<String> {
    if owner_host && input.get("sandbox").and_then(Value::as_str) != Some("hanzo-vm") {
        return Some("workspace".to_string());
    }
    if !queued && !by_owner {
        return Some("hanzo-vm".to_string());
    }
    execution_sandbox(input, queued)
}

#[cfg(test)]
#[test]
fn cpu_queue_preserves_required_vm_isolation() {
    let cpu = json!({"gpu_count": 0, "sandbox": "hanzo-vm"});
    assert_eq!(execution_sandbox(&cpu, true).as_deref(), Some("hanzo-vm"));
    assert_eq!(execution_sandbox(&cpu, false).as_deref(), Some("hanzo-vm"));
    assert_eq!(execution_sandbox(&json!({}), false), None);
    for input in [
        json!({"gpu_count": 0, "sandbox": "workspace"}),
        json!({"gpu_count": 1}),
        json!({}),
    ] {
        assert_eq!(execution_sandbox(&input, true).as_deref(), Some("workspace"));
    }
}

#[derive(Debug, Deserialize)]
struct ClaimedActivity {
    execution: ExecutionRef,
    r#type: TypeRef,
    #[serde(default)]
    input: Value,
    #[serde(rename = "taskQueue", default)]
    task_queue: String,
    #[serde(default)]
    attempt: u32,
    /// The lease this claim holds; every report on the job carries it back.
    #[serde(rename = "leaseToken", default)]
    lease_token: String,
    /// Set by cloud's gate on the claim, never by a client: who sent the job.
    #[serde(default)]
    vouched: Option<Vouched>,
}

#[derive(Debug, Deserialize)]
struct Vouched {
    #[serde(default)]
    submitter: String,
    #[serde(default)]
    org: String,
}

impl ClaimedActivity {
    /// Who cloud vouches sent the job. The job's own `_submitter` is not read: it is in
    /// the input, which the sender wrote.
    fn sender(&self) -> Option<&str> {
        self.vouched.as_ref().map(|v| v.submitter.trim()).filter(|s| !s.is_empty())
    }

    /// Which org cloud vouches the job belongs to (validated via HMAC `_stamp` on the
    /// org shard). Never read from job input.
    fn sender_org(&self) -> Option<&str> {
        self.vouched.as_ref().map(|v| v.org.trim()).filter(|s| !s.is_empty())
    }
}

/// A claimed job and what it holds while it runs: its slot, the GPU lock, its
/// memory in the shared ledger. All three go back when it is dropped.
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
    _gpu_lock: Option<GpuLock>,
    _reservation: Option<crate::memory_admission::JobReservation>,
    _slot: OwnedSemaphorePermit,
}

#[derive(Debug, Deserialize)]
struct ExecutionRef {
    #[serde(rename = "workflowId")]
    workflow_id: String,
    #[serde(rename = "runId")]
    run_id: String,
}

#[derive(Debug, Deserialize)]
struct TypeRef {
    name: String,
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

    pub async fn register_and_heartbeat(self: &Arc<Self>, token: &str) -> Result<(), String> {
        let cfg = self.cfg.lock().unwrap().clone();
        let (busy_reason, gpu_util) = self.busy_status().await;
        let is_busy = busy_reason.is_some();
        {
            let mut st = self.state.lock().unwrap();
            st.idle_queue = None;
            st.busy = is_busy;
            st.busy_reason = busy_reason.clone();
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

        let res = tokio::task::spawn_blocking(move || -> Result<String, String> {
            let auth = format!("Bearer {tok}");
            for ns in [FLEET_NS, JOBS_NS] {
                let _ = ureq::post(&format!("{api}{ENGINE_API}/namespaces"))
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
            let hb_body = json!({
                "details": {
                    "gpus": gpus_count,
                    "ts": ts,
                    "busy": is_busy,
                    "busy_reason": busy_reason,
                    "active_dev_sessions": active_dev,
                    "active_research_runs": active_res,
                    "gpu_util": gpu_util,
                    "placement": placement,
                }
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
        let (busy_reason, gpu_util) = self.busy_status().await;
        let is_busy = busy_reason.is_some();
        {
            let mut st = self.state.lock().unwrap();
            st.busy = is_busy;
            st.busy_reason = busy_reason.clone();
            st.gpu_util_pct = gpu_util;
        }
        let api = cfg.cloud_api.clone();
        let wid = cfg.worker_id.clone();
        let tok = token.to_string();
        let placement = self.placement(&cfg).await;
        let gpus_count = self.effective().gpus;
        let active_dev = self.dev.active_sessions_count();
        let active_res = self.research.active_runs();

        let res = tokio::task::spawn_blocking(move || -> Result<String, String> {
            let ts = rfc3339_now();
            let hb_body = json!({
                "details": {
                    "gpus": gpus_count,
                    "ts": ts,
                    "busy": is_busy,
                    "busy_reason": busy_reason,
                    "active_dev_sessions": active_dev,
                    "active_research_runs": active_res,
                    "gpu_util": gpu_util,
                    "placement": placement,
                }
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
                self.metrics.heartbeats.fetch_add(1, Ordering::Relaxed);
                let mut st = self.state.lock().unwrap();
                st.linked = true;
                st.last_heartbeat = Some(ts);
                Ok(())
            }
            Err(e) => {
                let fresh = self.active_token().unwrap_or_else(|| token.to_string());
                self.register_and_heartbeat(&fresh).await.or(Err(e))
            }
        }
    }

    /// Pre-v1.54 schedule workflow bridge: converts `RUNNING` schedule workflows in
    /// `gpu` (and legacy `gpu-jobs` while `compat_legacy_gpu_jobs` is active) into
    /// idempotent pull-claimed standalone activities and closes the parent workflow
    /// once the activity finishes. Zero-op on v1.54+ `ActivityType` schedules.
    async fn bridge_running_schedule_workflows(&self, token: &str) {
        let cfg = self.cfg.lock().unwrap().clone();
        let linked = (self.device)();
        let namespaces: Vec<(&'static str, Vec<String>)> = if cfg.compat_legacy_gpu_jobs {
            vec![
                (JOBS_NS, self.claim_queues_for_namespace(linked.as_deref(), JOBS_NS)),
                (
                    LEGACY_JOBS_NS,
                    self.claim_queues_for_namespace(linked.as_deref(), LEGACY_JOBS_NS),
                ),
            ]
        } else {
            vec![(JOBS_NS, self.claim_queues_for_namespace(linked.as_deref(), JOBS_NS))]
        };
        let api = cfg.cloud_api.clone();
        let tok = token.to_string();

        let _ = tokio::task::spawn_blocking(move || {
            let auth = format!("Bearer {tok}");
            for (ns, queues) in namespaces {
                let list_url = format!(
                    "{api}{ENGINE_API}/namespaces/{ns}/workflows?query=ExecutionStatus%3D%27Running%27"
                );
                let Ok(resp) = ureq::get(&list_url)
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
                    if let Ok(hresp) = ureq::get(&hist_url)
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
                                if let Some(inp) = ev0.get("attributes").and_then(|at| at.get("input"))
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

    fn post_claim_mismatch(&self, input: &Value, is_queue_job: bool) -> Option<(String, u64)> {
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
        // Declared footprints are enforced for every `queue:*` job (both queue-only
        // workers and unified embedded hanzod workers).
        if is_queue_job {
            let cfg = self.cfg.lock().unwrap().clone();
            let need_gb = obj.get("memory_gb").and_then(Value::as_u64).unwrap_or(0);
            if let Some(cap) = cfg.max_job_memory_gb.filter(|c| need_gb > *c) {
                return Some((format!("job_exceeds_device_cap:{need_gb}GB>{cap}GB"), 30));
            }
            let disk_gb = obj.get("disk_gb").and_then(Value::as_u64).unwrap_or(0);
            if let Err(why) = crate::admit::check(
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
    async fn release_or_let_expire(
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
            let url =
                format!("{api}{ENGINE_API}/namespaces/{ns}/activities/{wf}/{run}/release");
            let body = json!({
                "reason": why,
                "identity": wid,
                "leaseToken": lease,
                "delaySeconds": delay_secs,
            });
            let _ = ureq::post(&url)
                .timeout(Duration::from_secs(6))
                .set("Authorization", &auth)
                .set("Content-Type", "application/json")
                .send_string(&body.to_string());
        })
        .await;
    }

    /// Claims one job and starts it on its own task, so the next claim does not
    /// wait for it: skips claiming when busy or when every slot is taken,
    /// otherwise draws from this machine's `queue:<device id>`, `gpu:<device id>`,
    /// `hanzod:<device id>`, the shared lanes, and `gpu-jobs`. True when a job
    /// started. When it ends it gives its slot back and wakes the loop to claim
    /// into it.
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

    /// [`poll_and_dispatch`] that waits for the job to finish.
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

    /// One claim pass. A job comes back holding everything it needs to run (its
    /// slot, the GPU lock, its memory) or has been released unfailed.
    async fn claim_and_admit(
        self: &Arc<Self>,
        token: &str,
        long_poll_wait_secs: u64,
    ) -> Result<Option<Admitted>, String> {
        self.metrics.polls.fetch_add(1, Ordering::Relaxed);
        self.state.lock().unwrap().idle_queue = None;
        let cfg = self.cfg.lock().unwrap().clone();
        if !cfg.enabled || !self.slots.any_free() {
            return Ok(None);
        }

        let (busy_reason, gpu_util) = self.busy_status().await;
        {
            let mut st = self.state.lock().unwrap();
            st.busy = busy_reason.is_some();
            st.busy_reason = busy_reason.clone();
            st.gpu_util_pct = gpu_util;
        }
        // A busy GPU alone does not stop the claim: a CPU-only job can still run,
        // and a GPU job is released below by the same gate it would have met here.
        if busy_reason.is_some() && self.busy_status_for(false).await.0.is_some() {
            self.metrics.busy_skips.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        }

        self.bridge_running_schedule_workflows(token).await;

        // A machine claims under the id the registry issued it, which cloud's
        // reservation gate holds it by on the shared lane. Until it is linked it has
        // only its name; once linked it never claims under its name, so a linked host
        // whose id is no device id claims nothing.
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
        let mut claimed: Option<(String, ClaimedActivity)> = None;
        let gpu_queue = format!("gpu:{claimant}");
        let mut idle_queue = None;
        let mut attempted_polls = 0usize;
        let mut forbidden_count = 0usize;
        let mut last_forbidden: Option<String> = None;

        const FORBIDDEN_COOLDOWN: Duration = Duration::from_secs(300);
        'poll_namespaces: for &ns in namespaces {
            let queues = self.claim_queues_for_namespace(linked.as_deref(), ns);
            for (idx, q) in queues.iter().enumerate() {
                let fkey = format!("{ns}/{q}");
                {
                    let mut fq = self.forbidden_queues.lock().unwrap();
                    if let Some(&(count, since)) = fq.get(&fkey) {
                        if count >= 2 {
                            if since.elapsed() < FORBIDDEN_COOLDOWN {
                                continue;
                            }
                            fq.remove(&fkey);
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
                let got = tokio::task::spawn_blocking(move || {
                    claim_one(&api, &tok, &ns_name, &q_name, &wid, CLAIM_LEASE_SECS, wait)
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
                        let count = {
                            let mut fq = self.forbidden_queues.lock().unwrap();
                            let entry = fq.entry(fkey).or_insert((0, std::time::Instant::now()));
                            entry.0 = entry.0.saturating_add(1);
                            entry.1 = std::time::Instant::now();
                            entry.0
                        };
                        if count == 1 {
                            eprintln!(
                                "hanzod tasks_worker: skipping forbidden queue {q} in namespace {ns}: {detail}"
                            );
                        } else if count == 2 {
                            eprintln!(
                                "hanzod tasks_worker: backing off forbidden queue {q} in namespace {ns} for 5m: {detail}"
                            );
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
            // The class is the queue the job was claimed from, not a field the
            // submitter can set: `queue:<id>.p2` is P2.
            let class = act.task_queue.rsplit_once('.').map(|(_, c)| c).unwrap_or("p4");
            let class = if matches!(class, "p1" | "p2" | "p3" | "p4") { class } else { "p4" };
            if let Some(o) = act.input.as_object_mut() {
                o.insert("class".into(), json!(class));
            }
        }
        self.metrics.jobs_claimed.fetch_add(1, Ordering::Relaxed);
        let wf_id = act.execution.workflow_id.clone();
        let run_id = act.execution.run_id.clone();
        // These ids are spliced into token-carrying URLs below. A submitter picks
        // the activity id, so anything but a plain identifier is left to expire.
        if !safe_id(&wf_id) || !safe_id(&run_id) {
            return Ok(None);
        }

        let eval = act.r#type.name == super::eval::TYPE;
        let reserved = is_queue_job || eval || act.input.get("placement_device").is_some();
        if let Some((reason, delay)) = self.post_claim_mismatch(&act.input, reserved) {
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

        let gpu = needs_gpu(&act.input);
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

        // A job this machine's owner (or an explicitly configured trusted submitter,
        // scoped active grant, or cloud-vouched member of the same org when
        // `accept_org_members` is on) did not send is not the owner's to have run
        // here unless the owner said so: another machine takes it.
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
        // Eval also needs a current, device-bound lane. Neither the job type
        // nor a device name grants permission to run on this host.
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
        if placed && ((self.device)().as_deref() != act.input["placement_device"].as_str()
            || act.task_queue != format!("gpu:{}", act.input["placement_device"].as_str().unwrap_or_default()))
        {
            self.release_or_let_expire(
                &cfg.cloud_api, &namespace, token, &cfg.worker_id, &wf_id, &run_id, &act.lease_token,
                "device_mismatch", 30,
            ).await;
            return Ok(None);
        }
        if let Some(reason) = self.placement_mismatch(&act.input).await {
            self.release_or_let_expire(
                &cfg.cloud_api, &namespace, token, &cfg.worker_id, &wf_id, &run_id, &act.lease_token,
                reason, 30,
            ).await;
            return Ok(None);
        }

        // Never trust a scheduled research job to override the host idle gate.
        let roster = std::env::var_os("HANZO_RESEARCH_P4_ROSTER").filter(|_| {
            is_queue_job && act.task_queue.ends_with(".p4") && act.r#type.name == "hanzod.run"
        });
        let allow_busy = !eval && !placed && roster.is_none() && act
            .input
            .get("allow_when_busy")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !allow_busy {
            if let (Some(reason), _) = self.busy_status_for_gpu(gpu, target_gpu_index).await {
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

        // The job's slot: a CPU job takes one of the CPU slots, a GPU job takes a
        // GPU slot (1 on single-GPU hosts, N on multi-GPU hosts).
        let Some(slot) = self.slots.take(gpu) else {
            self.release_or_let_expire(
                &cfg.cloud_api,
                &namespace,
                token,
                &cfg.worker_id,
                &wf_id,
                &run_id,
                &act.lease_token,
                if gpu { "gpu_lease_held" } else { "cpu_slots_full" },
                10,
            )
            .await;
            return Ok(None);
        };

        // Held until the job ends, so a GPU job owns its GPU for its whole run.
        // Multi-GPU hosts always hold the per-GPU lock (`gpu-<index>.lock`) when
        // targeting a specific GPU index so concurrent jobs on distinct GPUs stay
        // isolated while competing jobs for the same GPU wait cleanly.
        let require_gpu_lock =
            gpu && (reserved || (self.hw.gpus.len() > 1 && target_gpu_index.is_some()));
        let Ok(_gpu_lock) = self.hold_gpu_lock_for_index(require_gpu_lock, target_gpu_index) else {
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

        // Reserve the declared memory in the shared ledger for the whole run, so an
        // engine start or another worker sees it and cannot be admitted into it.
        let _reservation = if reserved {
            let need = act.input.get("memory_gb").and_then(Value::as_u64).unwrap_or(0);
            let p1 = act.input.get("class").and_then(Value::as_str) == Some("p1");
            let keep = cfg.min_free_memory_gb + if p1 { 0 } else { cfg.p1_reserve_gb };
            match crate::memory_admission::reserve_job(
                &wf_id,
                (need as usize).saturating_mul(1 << 30),
                (keep as usize).saturating_mul(1 << 30),
            ) {
                Ok(r) => Some(r),
                Err(e) => {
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
            let idle = cfg.probe_gpu_util && self.probe_gpu_util().await
                .is_some_and(|pct| (0.0..=5.0).contains(&pct));
            let decision = if !cfg.when_idle_only || !idle || self.gpu_withheld()
                || cfg.min_free_memory_gb == 0 || cfg.p1_reserve_gb == 0
                || !act.input["memory_gb"].as_u64().is_some_and(|n| n > 0)
            {
                Err(("research_capacity", 60))
            } else {
                slices::admit(&act.input, roster.to_str().unwrap_or(""))
            };
            match decision {
                Ok(seconds) => slice_limit = Some(Duration::from_secs(seconds)),
                Err((why, delay)) => {
                    drop(_reservation);
                    drop(_gpu_lock);
                    self.release_or_let_expire(&cfg.cloud_api, &namespace, token, &cfg.worker_id, &wf_id, &run_id, &act.lease_token, why, delay).await;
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
            _gpu_lock,
            _reservation,
            _slot: slot,
        }))
    }

    /// Runs an admitted job to the end and delivers its result. Its slot, GPU
    /// lock and memory are held until this returns.
    async fn run_admitted(self: &Arc<Self>, job: Admitted) -> Result<bool, String> {
        let Admitted {
            act,
            namespace,
            target_gpu_index,
            cfg,
            token,
            wf_id,
            run_id,
            is_queue_job,
            by_owner,
            by_org_member,
            by_grant,
            slice_limit,
            ..
        } = &job;
        let token = token.as_str();
        let (is_queue_job, by_owner, by_org_member, by_grant, slice_limit, target_gpu_index) = (
            *is_queue_job,
            *by_owner,
            *by_org_member,
            *by_grant,
            *slice_limit,
            *target_gpu_index,
        );
        let hb_stop = Arc::new(AtomicBool::new(false));
        let canceled = Arc::new(Notify::new());
        let paused = Arc::new(Notify::new());
        let hb_handle = {
            let canceled = Arc::clone(&canceled);
            let paused = Arc::clone(&paused);
            let me = Arc::clone(self);
            let stop = Arc::clone(&hb_stop);
            let tok = token.to_string();
            let api = cfg.cloud_api.clone();
            let ns = namespace.clone();
            let wid = cfg.worker_id.clone();
            let wf = wf_id.clone();
            let run = run_id.clone();
            let lease = act.lease_token.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(JOB_HEARTBEAT_SECS));
                tick.tick().await;
                while !stop.load(Ordering::Relaxed) {
                    tick.tick().await;
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let Some(current) = me.lease_credential(&tok).await else {
                        // Do not let the job keep using resources past its lease.
                        canceled.notify_one();
                        break;
                    };
                    let api_c = api.clone();
                    let ns_c = ns.clone();
                    let auth = format!("Bearer {current}");
                    let wid_c = wid.clone();
                    let wf_c = wf.clone();
                    let run_c = run.clone();
                    let lease_c = lease.clone();
                    let beat = tokio::task::spawn_blocking(move || {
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
                    // The engine refuses a heartbeat on a finished or paused activity:
                    // that is how a cancel, pause, or expired lease reaches a running job.
                    if let Ok(Err(e)) = &beat {
                        if e.contains("activity conflict: paused") || e.contains("activity paused") {
                            paused.notify_one();
                        } else if e.contains("activity terminal") {
                            canceled.notify_one();
                        }
                    }
                    let _ = me.heartbeat_only(&current).await;
                }
            })
        };

        // Dropping the run kills the job's whole process group (SIGTERM, then
        // SIGKILL after a grace period so a checkpointing job can save).
        let mut paused_by_operator = false;
        let outcome = tokio::select! {
            r = self.execute_claimed(&act.r#type.name, wf_id, run_id, act.attempt.max(1), &act.input, cfg, token, is_queue_job, by_owner, by_org_member, by_grant, target_gpu_index) => r,
            _ = paused.notified() => {
                paused_by_operator = true;
                Err("paused".to_string())
            }
            _ = canceled.notified() => Err("canceled".to_string()),
            _ = tokio::time::sleep(slice_limit.unwrap_or_default()), if slice_limit.is_some() => Err("research window ended".to_string()),
        };
        hb_stop.store(true, Ordering::Relaxed);
        hb_handle.abort();

        // Operator paused this running activity: the subprocess has already been
        // signaled cleanly to yield GPU resources, and the engine holds the job in
        // PAUSED state until resumed — do NOT mark it failed.
        if paused_by_operator {
            return Ok(true);
        }

        // Only the bridge above writes these; a submitter-supplied value would be
        // spliced into a URL carrying this worker's token. Queue jobs have
        // no bridge, and anywhere else the value must be a plain identifier.
        let bridge_id = |k: &str| {
            act.input
                .get(k)
                .and_then(Value::as_str)
                .filter(|v| !is_queue_job && safe_id(v))
                .map(str::to_owned)
        };
        let bridge_wf = bridge_id("_bridge_wf_id");
        let bridge_run = bridge_id("_bridge_run_id");

        let api = cfg.cloud_api.clone();
        let wid = cfg.worker_id.clone();
        let lease = self
            .lease_credential(token)
            .await
            .ok_or_else(|| "no matching worker credential for result delivery".to_string())?;
        let auth = format!("Bearer {lease}");
        let (path, payload, bridge_reason, succeeded) =
            terminal_report(namespace, wf_id, run_id, &wid, &act.lease_token, outcome);
        let api_term = api.clone();
        let auth_term = auth.clone();
        let delivered = tokio::task::spawn_blocking(move || {
            post_terminal_with_retry(
                &api,
                &auth,
                &path,
                &payload,
                TERMINAL_DELIVERY_ATTEMPTS,
                TERMINAL_DELIVERY_BASE_BACKOFF,
            )
        })
        .await
        .map_err(|e| format!("terminal delivery task failed: {e}"))?;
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
                "{ENGINE_API}/namespaces/{namespace}/workflows/{bwf}/terminate?runId={brun}"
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

    #[allow(clippy::too_many_arguments)]
    async fn execute_claimed(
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
    ) -> Result<Value, String> {
        if is_queue_job {
            // A queue job runs a command and nothing else: no model-driven coding
            // turns, bot or team tasks, and no submitter-chosen workspace.
            if !matches!(act_type, "hanzod.run" | "echo") {
                return Err(format!("InvalidConfig: queue workers run hanzod.run only, not {act_type}"));
            }
            if act_type == "hanzod.run" && input.get("memory_gb").and_then(Value::as_u64).is_none() {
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
                            let camp = input
                                .get("campaign")
                                .and_then(Value::as_str)
                                .unwrap_or("");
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
                // The owner's own job, a listed trusted submitter's, a cloud-vouched
                // same-org member's (when `accept_org_members` is on), or one an active
                // scoped TrustedGrant covers runs on the host GPU for non-queue lanes
                // (e.g. `gpu-jobs`, `gpu:<device id>`). Cloud vouches for who sent it
                // and which org it belongs to on the claim; the job's own `_submitter`
                // is never read. Non-owner org members and scoped grantees still cannot
                // pick arbitrary host `workspace` or `project` paths.
                let host_authorized = by_owner || by_org_member || by_grant;
                let owner_host = !is_queue_job && cfg.owner_runs && host_authorized;
                // A queue job learns who it is and where to checkpoint. The
                // directory is stable across attempts, so a job requeued after a
                // lost worker (P2/P3) resumes instead of restarting.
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
                    system: input.get("system").and_then(Value::as_str).map(str::trim)
                        .filter(|s| !s.is_empty() && s.len() <= 128).unwrap_or(&cfg.worker_id).to_string(),
                    workspace: chosen_workspace(input, by_owner).filter(|_| !is_queue_job),
                    command,
                    artifact_paths,
                    max_compute_seconds: input.get("max_compute_seconds").and_then(Value::as_u64),
                    questions: input.get("questions").and_then(Value::as_i64),
                    // The operator, not the submitter, picks the sandbox on a queue
                    // job (while preserving explicit CPU VM isolation). The machine
                    // owner's own (or scoped-grant-authorized) non-queue jobs may run
                    // on the host unless they explicitly request hanzo-vm isolation.
                    sandbox: job_sandbox(input, is_queue_job, host_authorized, owner_host),
                    owner_host,
                    env: gpu_visibility_env(&self.hw, target_gpu_index),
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
                    // A failed activity has no result payload. Keep the exact
                    // receipt discoverable even after another claim succeeds.
                    let cause = run.error.unwrap_or_else(|| format!("command exited with {:?}", run.exit_code));
                    Err(format!("{} (attempt {attempt}): {cause}", run.id))
                }
            }
            super::eval::TYPE => {
                let live = super::eval::Live::new(Arc::clone(self), cfg.cloud_api.clone(), token.to_owned());
                super::eval::run(&live, input, super::eval::ITEM_TIMEOUT).await
            }
            other => Err(format!("UnsupportedActivity: {other}")),
        }
    }
}

/// Holds a job's declared needs against what the node capacity policy allows
/// now (`cap`) on this machine (`physical`). A job that cannot fit is released
/// unfailed, with the delay before it is offered again: GPU work waits while a
/// GPU the machine has is offline, and a job declaring more `cpus` or
/// `memory_gb` (`min_memory_gb`) than allowed waits for a device that can hold it.
/// A job that names a GPU backend needs the GPU; one that names none, or `CPU`,
/// is CPU work.
pub(super) fn capacity_mismatch(
    job: &serde_json::Map<String, Value>,
    physical: Capacity,
    cap: Capacity,
) -> Option<(String, u64)> {
    let needs_gpu = job
        .get("required_backend")
        .and_then(Value::as_str)
        .map(str::trim)
        .is_some_and(|b| !b.is_empty() && !b.eq_ignore_ascii_case("CPU"));
    if needs_gpu && physical.gpus > 0 && cap.gpus == 0 {
        return Some(("capacity:gpu_offline".to_string(), 60));
    }
    if let Some(n) = job.get("cpus").and_then(Value::as_u64) {
        if n > cap.cpus as u64 {
            return Some((format!("capacity:cpus:{n}>{}", cap.cpus), 30));
        }
    }
    let gib = cap.memory_bytes >> 30;
    if let Some(gb) = job.get("memory_gb").and_then(Value::as_u64) {
        if cap.memory_bytes > 0 && gb.saturating_mul(1 << 30) > cap.memory_bytes {
            return Some((format!("capacity:memory:{gb}GB>{gib}GB"), 30));
        }
    }
    if let Some(min_gb) = job.get("min_memory_gb").and_then(Value::as_u64) {
        if cap.memory_bytes > 0 && cap.memory_bytes < min_gb.saturating_mul(1 << 30) {
            return Some((format!("insufficient_memory:{min_gb}GB"), 10));
        }
    }
    None
}

pub(super) fn http_json_post(
    api: &str,
    auth: &str,
    path: &str,
    body: &Value,
) -> Result<Value, String> {
    let url = format!("{api}{path}");
    match ureq::post(&url)
        .timeout(Duration::from_secs(12))
        .set("Authorization", auth)
        .set("Content-Type", "application/json")
        .send_string(&body.to_string())
    {
        Ok(resp) => {
            if resp.status() == 204 {
                return Ok(Value::Null);
            }
            Ok(serde_json::from_reader(resp.into_reader()).unwrap_or(Value::Null))
        }
        Err(ureq::Error::Status(code, resp)) => {
            let txt = resp.into_string().unwrap_or_default();
            Err(format!("HTTP {code} on {path}: {txt}"))
        }
        Err(e) => Err(format!("{path}: {e}")),
    }
}

enum ClaimOutcome {
    Claimed(ClaimedActivity),
    Empty,
    Missing,
    Forbidden(String),
}

fn claim_one(
    api: &str,
    token: &str,
    namespace: &str,
    queue: &str,
    worker_id: &str,
    lease_secs: u64,
    wait_secs: u64,
) -> Result<ClaimOutcome, String> {
    let url = format!("{api}{ENGINE_API}/namespaces/{namespace}/activities/claim");
    let body = json!({
        "taskQueue": queue,
        "identity": worker_id,
        "leaseSeconds": lease_secs,
        "waitSeconds": wait_secs,
    });
    match ureq::post(&url)
        .timeout(Duration::from_secs(wait_secs + 10))
        .set("Authorization", &format!("Bearer {token}"))
        .set("Content-Type", "application/json")
        .send_string(&body.to_string())
    {
        Ok(resp) => {
            if resp.status() == 204 {
                return Ok(ClaimOutcome::Empty);
            }
            let act: ClaimedActivity =
                serde_json::from_reader(resp.into_reader()).map_err(|e| e.to_string())?;
            Ok(ClaimOutcome::Claimed(act))
        }
        Err(ureq::Error::Status(404, _)) => Ok(ClaimOutcome::Missing),
        Err(ureq::Error::Status(403, resp)) => {
            let txt = resp.into_string().unwrap_or_default();
            Ok(ClaimOutcome::Forbidden(format!(
                "claim {queue} HTTP 403: {txt}"
            )))
        }
        Err(ureq::Error::Status(code, resp)) => {
            let txt = resp.into_string().unwrap_or_default();
            Err(format!("claim {queue} HTTP {code}: {txt}"))
        }
        Err(e) => Err(format!("claim {queue}: {e}")),
    }
}

/// A workflow or run id as the engine mints them: short, no path syntax.
pub(crate) fn safe_id(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && !v.contains("..")
        && v.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

const TERMINAL_DELIVERY_ATTEMPTS: usize = 4;
const TERMINAL_DELIVERY_BASE_BACKOFF: Duration = Duration::from_millis(250);

/// A running job's heartbeat: the claimant and the lease the claim holds, which cloud checks.
pub(super) fn heartbeat_body(wid: &str, lease: &str) -> Value {
    json!({
        "identity": wid,
        "leaseToken": lease,
        "details": { "worker": wid, "ts": rfc3339_now() },
    })
}

/// What a job's end is reported with: the verb's path, its body (the claimant and the lease
/// the claim holds, which cloud checks), why a bridged workflow is closed, and whether it
/// succeeded.
fn terminal_report(
    namespace: &str,
    wf_id: &str,
    run_id: &str,
    wid: &str,
    lease: &str,
    outcome: Result<Value, String>,
) -> (String, Value, String, bool) {
    let verb =
        |v: &str| format!("{ENGINE_API}/namespaces/{namespace}/activities/{wf_id}/{run_id}/{v}");
    match outcome {
        Ok(result) => (
            verb("complete"),
            json!({ "result": result, "identity": wid, "leaseToken": lease }),
            "completed via linked hanzod activity".to_string(),
            true,
        ),
        Err(cause) => (
            verb("fail"),
            json!({ "cause": cause, "identity": wid, "leaseToken": lease }),
            format!("activity failed: {cause}"),
            false,
        ),
    }
}

fn is_idempotent_terminal_ack(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("activity terminal") || lower.contains("already completed") || lower.contains("already terminal")
}

fn is_retryable_delivery_error(err: &str) -> bool {
    if let Some(rest) = err.strip_prefix("HTTP ") {
        if let Some(code_str) = rest.split_whitespace().next() {
            if let Ok(code) = code_str.parse::<u16>() {
                return code == 408 || code == 429 || code >= 500;
            }
        }
    }
    true
}

fn post_terminal_with_retry(
    api: &str,
    auth: &str,
    path: &str,
    body: &Value,
    max_attempts: usize,
    base_backoff: Duration,
) -> Result<(), String> {
    let attempts = max_attempts.max(1);
    let mut last_err = String::new();
    for attempt in 0..attempts {
        match http_json_post(api, auth, path, body) {
            Ok(_) => return Ok(()),
            Err(e) if is_idempotent_terminal_ack(&e) => return Ok(()),
            Err(e) => {
                let retryable = is_retryable_delivery_error(&e);
                last_err = e;
                if !retryable || attempt + 1 >= attempts {
                    break;
                }
                let shift = (attempt as u32).min(4);
                std::thread::sleep(base_backoff.saturating_mul(1u32 << shift));
            }
        }
    }
    Err(last_err)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn deliver_terminal_outcome(
    api: &str,
    auth: &str,
    wf_id: &str,
    run_id: &str,
    wid: &str,
    lease: &str,
    outcome: Result<Value, String>,
    bridge_wf: Option<&str>,
    bridge_run: Option<&str>,
    metrics: &super::WorkerMetrics,
    max_attempts: usize,
    base_backoff: Duration,
) -> Result<(), String> {
    let (path, payload, bridge_reason, succeeded) =
        terminal_report(JOBS_NS, wf_id, run_id, wid, lease, outcome);

    // Persist the terminal activity result BEFORE counting completion or
    // terminating any bridged workflow. If persistence fails, leave metrics
    // unchanged and the bridged workflow intact so the work remains recoverable.
    post_terminal_with_retry(api, auth, &path, &payload, max_attempts, base_backoff)?;

    if succeeded {
        metrics.jobs_completed.fetch_add(1, Ordering::Relaxed);
    } else {
        metrics.jobs_failed.fetch_add(1, Ordering::Relaxed);
    }

    if let (Some(bwf), Some(brun)) = (bridge_wf, bridge_run) {
        let term_path =
            format!("{ENGINE_API}/namespaces/{JOBS_NS}/workflows/{bwf}/terminate?runId={brun}");
        let term_body = json!({ "reason": bridge_reason, "identity": wid });
        if let Err(e) =
            post_terminal_with_retry(api, auth, &term_path, &term_body, max_attempts, base_backoff)
        {
            eprintln!("hanzod tasks_worker: failed to terminate bridged workflow {bwf}/{brun}: {e}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    fn spawn_scripted_server(
        responses: Vec<(u16, &'static str)>,
    ) -> (String, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_bg = seen.clone();
        let handle = std::thread::spawn(move || {
            for (status, body) in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = stream.read(&mut tmp) {
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let hdrs = String::from_utf8_lossy(&req_buf[..pos]);
                            for line in hdrs.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if req_buf.len() >= end + content_len {
                            break;
                        }
                    }
                }
                let req = String::from_utf8_lossy(&req_buf);
                if let Some(first_line) = req.lines().next() {
                    seen_bg.lock().unwrap().push(first_line.to_string());
                }
                let reason = match status {
                    200 => "OK",
                    409 => "Conflict",
                    503 => "Service Unavailable",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            }
        });
        (format!("http://{addr}"), seen, handle)
    }

    #[test]
    fn terminal_delivery_retries_transient_error_then_counts_and_terminates_bridge() {
        let (api, seen, handle) = spawn_scripted_server(vec![
            (503, r#"{"error":"transient"}"#),
            (200, r#"{"ok":true}"#),
            (200, r#"{"terminated":true}"#),
        ]);
        let metrics = super::super::WorkerMetrics::default();
        let res = deliver_terminal_outcome(
            &api,
            "Bearer tok",
            "wf-1",
            "run-1",
            "worker-1",
            "lease-1",
            Ok(json!({"answer": 42})),
            Some("bridge-wf"),
            Some("bridge-run"),
            &metrics,
            3,
            Duration::from_millis(5),
        );
        handle.join().unwrap();
        assert!(res.is_ok(), "expected retry to succeed: {res:?}");
        assert_eq!(metrics.jobs_completed.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.jobs_failed.load(Ordering::Relaxed), 0);
        let paths = seen.lock().unwrap();
        assert_eq!(paths.len(), 3);
        assert!(paths[0].contains("/activities/wf-1/run-1/complete"));
        assert!(paths[1].contains("/activities/wf-1/run-1/complete"));
        assert!(paths[2].contains("/workflows/bridge-wf/terminate?runId=bridge-run"));
    }

    #[test]
    fn terminal_delivery_failure_does_not_count_or_terminate_bridge() {
        let (api, seen, handle) = spawn_scripted_server(vec![
            (503, r#"{"error":"down"}"#),
            (503, r#"{"error":"down"}"#),
        ]);
        let metrics = super::super::WorkerMetrics::default();
        let res = deliver_terminal_outcome(
            &api,
            "Bearer tok",
            "wf-2",
            "run-2",
            "worker-1",
            "lease-1",
            Ok(json!({"ok": true})),
            Some("bridge-wf"),
            Some("bridge-run"),
            &metrics,
            2,
            Duration::from_millis(5),
        );
        handle.join().unwrap();
        assert!(res.is_err(), "persistent 503 must return Err");
        assert_eq!(
            metrics.jobs_completed.load(Ordering::Relaxed),
            0,
            "must not count completion when persistence failed"
        );
        let paths = seen.lock().unwrap();
        assert_eq!(paths.len(), 2);
        assert!(
            paths.iter().all(|p| !p.contains("/terminate")),
            "must not terminate bridged workflow when completion write failed: {paths:?}"
        );
    }

    #[test]
    fn terminal_delivery_treats_already_terminal_as_idempotent_ack() {
        let (api, seen, handle) = spawn_scripted_server(vec![
            (409, r#"{"error":"activity terminal"}"#),
            (200, r#"{"terminated":true}"#),
        ]);
        let metrics = super::super::WorkerMetrics::default();
        let res = deliver_terminal_outcome(
            &api,
            "Bearer tok",
            "wf-3",
            "run-3",
            "worker-1",
            "lease-1",
            Ok(json!({"ok": true})),
            Some("bridge-wf"),
            Some("bridge-run"),
            &metrics,
            3,
            Duration::from_millis(5),
        );
        handle.join().unwrap();
        assert!(res.is_ok(), "idempotent already-terminal must succeed: {res:?}");
        assert_eq!(metrics.jobs_completed.load(Ordering::Relaxed), 1);
        let paths = seen.lock().unwrap();
        assert_eq!(paths.len(), 2);
        assert!(paths[1].contains("/workflows/bridge-wf/terminate?runId=bridge-run"));
    }

    #[test]
    fn terminal_fail_delivery_does_not_count_or_terminate_on_error() {
        let (api, seen, handle) = spawn_scripted_server(vec![
            (503, r#"{"error":"unavailable"}"#),
            (503, r#"{"error":"unavailable"}"#),
        ]);
        let metrics = super::super::WorkerMetrics::default();
        let res = deliver_terminal_outcome(
            &api,
            "Bearer tok",
            "wf-4",
            "run-4",
            "worker-1",
            "lease-1",
            Err("boom".to_string()),
            Some("bridge-wf"),
            Some("bridge-run"),
            &metrics,
            2,
            Duration::from_millis(5),
        );
        handle.join().unwrap();
        assert!(res.is_err());
        assert_eq!(metrics.jobs_failed.load(Ordering::Relaxed), 0);
        let paths = seen.lock().unwrap();
        assert_eq!(paths.len(), 2);
        assert!(paths.iter().all(|p| p.contains("/fail") && !p.contains("/terminate")));
    }
}

/// Whether a claimed job uses the GPU. Only a job that says it does not
/// (`required_backend: "CPU"` or `cpu_only: true`) is CPU-only; anything else is
/// treated as GPU work and waits for the GPU as before.
pub(super) fn needs_gpu(input: &Value) -> bool {
    let cpu_backend = input
        .get("required_backend")
        .and_then(Value::as_str)
        .is_some_and(|b| b.trim().eq_ignore_ascii_case("CPU"));
    let cpu_only = input.get("cpu_only").and_then(Value::as_bool).unwrap_or(false);
    !(cpu_backend || cpu_only)
}

/// Whether cloud vouches that `owner` (the vault's `sub`) or an explicitly configured
/// `trusted_submitters` entry sent this job. No voucher (or an empty one) is never a
/// match; when `trusted_submitters` is empty, only the signed-in owner matches.
pub(super) fn owner_submitted(
    sender: Option<&str>,
    owner: Option<&str>,
    trusted_submitters: &[String],
) -> bool {
    let Some(sender) = sender.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    if owner
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|o| o == sender)
    {
        return true;
    }
    trusted_submitters
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .any(|trusted| trusted == sender)
}

/// Whether cloud cryptographically vouches that `sender` is a member of this worker's
/// org (`worker_org`) and org-member acceptance is enabled. Fail-closed: requires
/// `accept_org_members`, a non-empty cloud-vouched `sender`, a non-empty cloud-vouched
/// `sender_org`, a non-empty `worker_org`, and an ASCII case-insensitive match between
/// `sender_org` and `worker_org`.
pub(super) fn org_member_submitted(
    sender: Option<&str>,
    sender_org: Option<&str>,
    worker_org: Option<&str>,
    accept_org_members: bool,
) -> bool {
    if !accept_org_members {
        return false;
    }
    let Some(_) = sender.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Some(sorg) = sender_org.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Some(worg) = worker_org.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    sorg.eq_ignore_ascii_case(worg)
}

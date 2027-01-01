// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! GPU run claim wire types (`/v1/gpus/runs`), capacity mismatch checks, and
//! terminal delivery retries.

use super::{rfc3339_now, GPU_RUNS_API, JOBS_NS};
use crate::capacity::Capacity;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

/// Returns true when an SSE `data:` payload belongs to a job-worker namespace
/// (`gpu`), or carries no namespace field (fail-open). Filtering out
/// unrelated namespaces (`fleet`, `default`, etc.) stops every machine in the fleet
/// from firing a multi-queue `/activities/claim` storm on heartbeats and cron ticks.
#[allow(dead_code)]
pub(super) fn sse_data_matches_job_namespace(raw: &str) -> bool {
    if raw.is_empty() {
        return true;
    }
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return true;
    };
    let ns = val
        .get("namespace")
        .and_then(Value::as_str)
        .or_else(|| val.get("ns").and_then(Value::as_str));
    match ns {
        Some(n) if !n.is_empty() => n == JOBS_NS,
        _ => true,
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct ClaimedActivity {
    #[serde(default)]
    pub(super) job_id: String,
    pub(super) execution: ExecutionRef,
    pub(super) r#type: TypeRef,
    #[serde(default)]
    pub(super) input: Value,
    #[serde(rename = "taskQueue", alias = "task_queue", default)]
    pub(super) task_queue: String,
    #[serde(default)]
    pub(super) attempt: u32,
    /// Monotonic Quasar fencing token issued on claim and strictly advanced on every renew.
    #[serde(default)]
    pub(super) fencing_token: u64,
    /// The lease key/token this claim holds; every report on the job carries it back.
    #[serde(rename = "leaseToken", alias = "lease_key", default)]
    pub(super) lease_token: String,
    /// When that lease ends and when it was granted, both on the control plane's clock.
    #[serde(rename = "leaseExpiry", alias = "expires_at", default)]
    pub(super) lease_expiry: String,
    #[serde(rename = "lastHeartbeatTime", alias = "claimed_at", default)]
    pub(super) last_heartbeat: String,
    /// The lease the job's sender asked for, which every accepted heartbeat grants again.
    #[serde(rename = "heartbeatTimeout", alias = "heartbeat_timeout", default)]
    pub(super) heartbeat_timeout: String,
    /// Set by cloud's gate on the claim, never by a client: who sent the job.
    #[serde(default)]
    pub(super) vouched: Option<Vouched>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct Vouched {
    #[serde(default)]
    pub(super) submitter: String,
    #[serde(default)]
    pub(super) org: String,
    /// Optional cloud-vouched org role (`"owner"`, `"admin"`, `"member"`, etc.).
    #[serde(default)]
    pub(super) role: String,
    /// Optional cloud-vouched org-admin flag.
    #[serde(default, alias = "isAdmin")]
    pub(super) is_admin: bool,
}

impl ClaimedActivity {
    /// Who cloud vouches sent the job. The job's own `_submitter` is not read: it is in
    /// the input, which the sender wrote.
    pub(super) fn sender(&self) -> Option<&str> {
        self.vouched
            .as_ref()
            .map(|v| v.submitter.trim())
            .filter(|s| !s.is_empty())
    }

    /// Which org cloud vouches the job belongs to (validated via HMAC `_stamp` on the
    /// org shard). Never read from job input.
    pub(super) fn sender_org(&self) -> Option<&str> {
        self.vouched
            .as_ref()
            .map(|v| v.org.trim())
            .filter(|s| !s.is_empty())
    }

    /// Whether cloud cryptographically vouches that the submitter is an admin or owner
    /// of `vouched.org`. Never read from job input.
    pub(super) fn sender_is_org_admin(&self) -> bool {
        let Some(v) = self.vouched.as_ref() else {
            return false;
        };
        if v.submitter.trim().is_empty() || v.org.trim().is_empty() {
            return false;
        }
        if v.is_admin {
            return true;
        }
        matches!(
            v.role.trim().to_ascii_lowercase().as_str(),
            "admin" | "owner" | "org_admin" | "org-admin" | "superadmin" | "super_admin"
        )
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct ExecutionRef {
    #[serde(rename = "workflowId")]
    pub(super) workflow_id: String,
    #[serde(rename = "runId")]
    pub(super) run_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct TypeRef {
    pub(super) name: String,
}

/// Holds a job's declared needs against what the node capacity policy allows
/// now (`cap`) on this machine (`physical`).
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

/// Returns `true` iff `url` uses `http://` targeting a loopback host
/// (`127.0.0.1`, `localhost`, or `[::1]`).
pub(crate) fn is_loopback_http(url: &str) -> bool {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((host, tail)) = after_bracket.split_once(']') else {
            return false;
        };
        if !tail.is_empty() && !tail.starts_with(':') {
            return false;
        }
        return host == "::1";
    }
    let host = authority.split(':').next().unwrap_or("");
    matches!(host, "127.0.0.1" | "localhost")
}

/// Fail-closed Pure-PQ ZAP transport guard for `tasks_worker`.
///
/// Rules:
/// - `zap://` is unconditionally Pure-PQ strict (`ML-KEM-1024 + ML-DSA-65`), with
///   `zap+pq://` and `zap+purepq://` accepted as backward-compatible aliases; all require
///   a non-empty host authority.
/// - Plaintext ZAP downgrades (`zap+plain://`, `zap+insecure://`) and non-loopback `http://`
///   are ALWAYS rejected fail-closed.
/// - When `pq_zap_configured` is `true`, only a ZAP scheme (or local loopback `http://` for
///   in-process test harnesses) is permitted; non-PQ `https://` downgrades are rejected.
pub(crate) fn validate_transport_endpoint(
    url: &str,
    pq_zap_configured: bool,
) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("fail-closed: transport endpoint must not be empty".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains(".svc.cluster.local") {
        return Err(format!(
            "fail-closed: .svc.cluster.local is forbidden ({trimmed}); use native Zero-Trust .zt over zap://"
        ));
    }
    if lower.starts_with("zap+plain://") || lower.starts_with("zap+insecure://") {
        return Err(format!(
            "fail-closed: plaintext ZAP downgrade is forbidden ({trimmed}); use zap:// (ML-KEM-1024 + ML-DSA-65)"
        ));
    }
    if let Some(rest) = crate::zap_ws::strip_zap_scheme(trimmed) {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() {
            return Err("fail-closed: zap:// endpoint is missing host".to_string());
        }
        return Ok(());
    }
    if lower.starts_with("http://") {
        if is_loopback_http(trimmed) {
            return Ok(());
        }
        return Err(format!(
            "fail-closed: non-loopback plaintext http:// transport is forbidden ({trimmed}); use zap://"
        ));
    }
    if let Some(rest) = lower.strip_prefix("https://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() {
            return Err("fail-closed: https:// endpoint is missing host".to_string());
        }
        if pq_zap_configured {
            return Err(format!(
                "fail-closed: Pure-PQ ZAP is configured; refusing non-PQ https:// endpoint ({trimmed})"
            ));
        }
        return Ok(());
    }
    Err(format!(
        "fail-closed: unsupported transport scheme ({trimmed}); expected zap://"
    ))
}

/// Validates an explicit ZAP endpoint value: must use `zap://` (or aliases `zap+pq://`,
/// `zap+purepq://`) with a non-empty host authority.
pub(crate) fn validate_pq_zap_endpoint(url: &str) -> Result<(), String> {
    let trimmed = url.trim();
    if !crate::zap_ws::is_zap_scheme(trimmed) {
        return Err(format!(
            "fail-closed: ZAP endpoint must use zap:// (ML-KEM-1024 + ML-DSA-65), got {trimmed}"
        ));
    }
    validate_transport_endpoint(trimmed, true)
}

pub(super) fn http_json_get(api: &str, auth: &str, path: &str) -> Result<Value, String> {
    validate_transport_endpoint(api, false)?;
    let url = format!("{api}{path}");
    match crate::zap_client::shared_http_agent()
        .get(&url)
        .timeout(Duration::from_secs(12))
        .set("Authorization", auth)
        .call()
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

pub(super) fn http_json_post(
    api: &str,
    auth: &str,
    path: &str,
    body: &Value,
) -> Result<Value, String> {
    validate_transport_endpoint(api, false)?;
    let url = format!("{api}{path}");
    match crate::zap_client::shared_http_agent()
        .post(&url)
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

pub(super) enum ClaimOutcome {
    Claimed(ClaimedActivity),
    Empty,
    Missing,
    Forbidden(String),
}

/// What this machine can run, told with every claim so that Cloud hands out only that and
/// leaves the rest to the machines it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Ability {
    pub(super) backends: Vec<String>,
    /// The most memory a job may ask for; 0 when the machine's memory is not known.
    pub(super) memory_gb: u64,
}

/// Canonical GPU run capability types supported by `hanzod`'s embedded tasks worker.
pub(super) fn is_supported_gpu_run_type(run_type: &str) -> bool {
    matches!(
        run_type,
        "hanzod.run"
            | "research.bench"
            | "research.tick"
            | "fn.run"
            | "eval.run"
            | "coding.run"
            | "bot.run"
            | "team.task"
            | "gen.run"
            | "engine.serve"
            | "zen7.serve"
            | "studio.render"
            | "echo"
    )
}

fn run_type_of(v: &Value) -> &str {
    v.get("type")
        .and_then(|t| t.as_str().or_else(|| t.get("name").and_then(Value::as_str)))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("hanzod.run")
}

fn run_id_of(v: &Value) -> Option<&str> {
    v.get("id")
        .or_else(|| v.get("job_id"))
        .or_else(|| v.pointer("/execution/workflowId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn run_task_queue_of(v: &Value) -> &str {
    v.get("task_queue")
        .or_else(|| v.get("taskQueue"))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
}

fn queue_priority_rank(task_queue: &str, allowed_queues: &[String]) -> usize {
    if !task_queue.is_empty() {
        if let Some(pos) = allowed_queues.iter().position(|q| q == task_queue) {
            return pos;
        }
        if task_queue.ends_with(".p1") {
            return 0;
        }
        if task_queue.ends_with(".p2") {
            return 1;
        }
        if task_queue.ends_with(".p3") {
            return 2;
        }
        if task_queue.ends_with(".p4") {
            return 3;
        }
        if task_queue.ends_with(".high") {
            return 4;
        }
        if task_queue.ends_with(".low") {
            return allowed_queues.len() + 2;
        }
    }
    allowed_queues.len() + 1
}

/// Parses a `POST /v1/gpus/runs/{id}/claim` JSON response into `ClaimedActivity`.
pub(super) fn parse_claimed_gpu_run(
    val: Value,
    fallback_id: &str,
    fallback_queue: &str,
) -> Result<ClaimedActivity, String> {
    let job_id = val
        .get("job_id")
        .or_else(|| val.get("id"))
        .or_else(|| val.pointer("/execution/workflowId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_id)
        .to_string();
    let run_id = val
        .get("run_id")
        .or_else(|| val.pointer("/execution/runId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&job_id)
        .to_string();
    let type_name = run_type_of(&val).to_string();
    let task_queue = {
        let q = run_task_queue_of(&val);
        if !q.is_empty() {
            q.to_string()
        } else if !fallback_queue.is_empty() {
            fallback_queue.to_string()
        } else if let Some(dev) = val
            .get("device_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            format!("gpu:{dev}")
        } else {
            String::new()
        }
    };
    let attempt = val
        .get("attempt")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .max(1) as u32;
    let fencing_token = val
        .get("fencing_token")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    let lease_token = val
        .get("lease_key")
        .or_else(|| val.get("leaseToken"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let lease_expiry = val
        .get("expires_at")
        .or_else(|| val.get("leaseExpiry"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let last_heartbeat = val
        .get("claimed_at")
        .or_else(|| val.get("lastHeartbeatTime"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let heartbeat_timeout = val
        .get("heartbeat_timeout")
        .or_else(|| val.get("heartbeatTimeout"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let input = val.get("input").cloned().unwrap_or_else(|| json!({}));
    let mut vouched: Option<Vouched> = val
        .get("vouched")
        .and_then(|v| (!v.is_null()).then(|| serde_json::from_value(v.clone()).ok()).flatten());
    if let Some(ref mut v) = vouched {
        if v.org.trim().is_empty() {
            if let Some(org) = val.get("org").and_then(Value::as_str) {
                v.org = org.trim().to_string();
            }
        }
    }
    Ok(ClaimedActivity {
        job_id: job_id.clone(),
        execution: ExecutionRef {
            workflow_id: job_id,
            run_id,
        },
        r#type: TypeRef { name: type_name },
        input,
        task_queue,
        attempt,
        fencing_token,
        lease_token,
        lease_expiry,
        last_heartbeat,
        heartbeat_timeout,
        vouched,
    })
}

/// Lists queued GPU runs for `gpu_target` (`GET /v1/gpus/runs?gpu={gpu_target}&status=queued`),
/// filters to supported capabilities & allowed queues, sorts by priority tier, and claims the
/// first available candidate via `POST /v1/gpus/runs/{id}/claim` (skipping `409 Conflict`).
#[allow(clippy::too_many_arguments)]
pub(super) fn claim_next_gpu_run(
    api: &str,
    token: &str,
    gpu_target: &str,
    device_id: &str,
    worker_id: &str,
    lease_secs: u64,
    queue_only: bool,
    allowed_queues: &[String],
) -> Result<ClaimOutcome, String> {
    validate_transport_endpoint(api, false)?;
    let list_path = format!("{GPU_RUNS_API}?gpu={gpu_target}&status=queued");
    let list_url = format!("{api}{list_path}");
    let auth = format!("Bearer {token}");
    let listed: Value = match crate::zap_client::shared_http_agent()
        .get(&list_url)
        .timeout(Duration::from_secs(12))
        .set("Authorization", &auth)
        .call()
    {
        Ok(resp) => {
            if resp.status() == 204 {
                return Ok(ClaimOutcome::Empty);
            }
            serde_json::from_reader(resp.into_reader()).unwrap_or(Value::Null)
        }
        Err(ureq::Error::Status(404, _)) => return Ok(ClaimOutcome::Missing),
        Err(ureq::Error::Status(403, resp)) => {
            let txt = resp.into_string().unwrap_or_default();
            let msg = format!("list {gpu_target} HTTP 403: {txt}");
            if crate::me::is_http_401(&msg) {
                return Err(msg);
            }
            return Ok(ClaimOutcome::Forbidden(msg));
        }
        Err(ureq::Error::Status(code, resp)) => {
            let txt = resp.into_string().unwrap_or_default();
            return Err(format!("list {gpu_target} HTTP {code}: {txt}"));
        }
        Err(e) => return Err(format!("list {gpu_target}: {e}")),
    };

    let empty = Vec::new();
    let raw_runs = listed
        .get("runs")
        .and_then(Value::as_array)
        .or_else(|| listed.as_array())
        .unwrap_or(&empty);
    if raw_runs.is_empty() {
        return Ok(ClaimOutcome::Empty);
    }

    let mut candidates: Vec<(usize, usize, String, String, u32)> = Vec::new();
    for (idx, run) in raw_runs.iter().enumerate() {
        let Some(id) = run_id_of(run) else {
            continue;
        };
        if !safe_id(id) {
            continue;
        }
        let rtype = run_type_of(run);
        if !is_supported_gpu_run_type(rtype) {
            continue;
        }
        let tq = run_task_queue_of(run);
        if !tq.is_empty() {
            if queue_only && !tq.starts_with("queue:") {
                continue;
            }
            if gpu_target == device_id
                && !allowed_queues.is_empty()
                && !allowed_queues.iter().any(|q| q == tq)
            {
                continue;
            }
        }
        let attempt = run
            .get("attempt")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .max(1) as u32;
        let rank = queue_priority_rank(tq, allowed_queues);
        candidates.push((rank, idx, id.to_string(), tq.to_string(), attempt));
    }

    candidates.sort_by_key(|(rank, idx, _, _, _)| (*rank, *idx));

    let mut last_forbidden: Option<String> = None;
    for (_, _, id, tq, attempt) in candidates {
        let claim_path = format!("{GPU_RUNS_API}/{id}/claim");
        let claim_url = format!("{api}{claim_path}");
        let body = json!({
            "worker_id": worker_id,
            "device_id": device_id,
            "lease_seconds": lease_secs,
            "idempotency_key": format!("{worker_id}:{id}:{attempt}"),
        });
        match crate::zap_client::shared_http_agent()
            .post(&claim_url)
            .timeout(Duration::from_secs(12))
            .set("Authorization", &auth)
            .set("Content-Type", "application/json")
            .send_string(&body.to_string())
        {
            Ok(resp) => {
                if resp.status() == 204 {
                    continue;
                }
                let val: Value =
                    serde_json::from_reader(resp.into_reader()).map_err(|e| e.to_string())?;
                let fallback_q = if !tq.is_empty() {
                    tq
                } else {
                    format!("gpu:{device_id}")
                };
                let act = parse_claimed_gpu_run(val, &id, &fallback_q)?;
                return Ok(ClaimOutcome::Claimed(act));
            }
            // 409 Conflict (`job_already_claimed` / `job_terminal`) or 404: skip to next candidate.
            Err(ureq::Error::Status(409 | 404, _)) => continue,
            Err(ureq::Error::Status(403, resp)) => {
                let txt = resp.into_string().unwrap_or_default();
                let msg = format!("claim {id} HTTP 403: {txt}");
                if crate::me::is_http_401(&msg) {
                    return Err(msg);
                }
                last_forbidden = Some(msg);
                continue;
            }
            Err(ureq::Error::Status(code, resp)) => {
                let txt = resp.into_string().unwrap_or_default();
                return Err(format!("claim {id} HTTP {code}: {txt}"));
            }
            Err(e) => return Err(format!("claim {id}: {e}")),
        }
    }

    if let Some(detail) = last_forbidden {
        return Ok(ClaimOutcome::Forbidden(detail));
    }
    Ok(ClaimOutcome::Empty)
}

/// A workflow or run id as the engine mints them: short, no path syntax.
pub(crate) fn safe_id(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && !v.contains("..")
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub(super) const TERMINAL_DELIVERY_ATTEMPTS: usize = 4;
pub(super) const TERMINAL_DELIVERY_BASE_BACKOFF: Duration = Duration::from_millis(250);

/// A running job's lease renewal payload for `POST /v1/gpus/runs/{id}/renew`.
pub(super) fn renew_body(
    wid: &str,
    fencing_token: u64,
    lease_secs: u64,
    output_tail: &str,
) -> Value {
    let mut details = json!({ "worker": wid, "ts": rfc3339_now() });
    if !output_tail.is_empty() {
        details["output_tail"] = json!(output_tail);
    }
    json!({
        "worker_id": wid,
        "fencing_token": fencing_token,
        "lease_seconds": lease_secs,
        "details": details,
    })
}

/// Terminal completion payload for `POST /v1/gpus/runs/{id}/complete`: returns
/// `(path, body, succeeded)`.
pub(super) fn terminal_report(
    job_id: &str,
    wid: &str,
    fencing_token: u64,
    outcome: Result<Value, String>,
    duration_ms: u64,
    gpu_seconds: f64,
) -> (String, Value, bool) {
    let path = format!("{GPU_RUNS_API}/{job_id}/complete");
    let idem = format!("complete:{wid}:{job_id}:{fencing_token}");
    match outcome {
        Ok(result) => (
            path,
            json!({
                "worker_id": wid,
                "fencing_token": fencing_token,
                "status": "succeeded",
                "result": result,
                "duration_ms": duration_ms,
                "gpu_seconds": gpu_seconds,
                "idempotency_key": idem,
            }),
            true,
        ),
        Err(cause) => (
            path,
            json!({
                "worker_id": wid,
                "fencing_token": fencing_token,
                "status": "failed",
                "error_message": cause,
                "result": { "error": cause },
                "duration_ms": duration_ms,
                "gpu_seconds": gpu_seconds,
                "idempotency_key": idem,
            }),
            false,
        ),
    }
}

fn is_idempotent_terminal_ack(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("activity terminal")
        || lower.contains("job_terminal")
        || lower.contains("run_terminal")
        || lower.contains("already completed")
        || lower.contains("already terminal")
        || lower.contains("already_terminal")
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

pub(super) fn post_terminal_with_retry(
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
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    #[allow(clippy::too_many_arguments)]
    fn deliver_terminal_outcome(
        api: &str,
        auth: &str,
        job_id: &str,
        wid: &str,
        fencing_token: u64,
        outcome: Result<Value, String>,
        metrics: &super::super::WorkerMetrics,
        max_attempts: usize,
        base_backoff: Duration,
    ) -> Result<(), String> {
        let (path, payload, succeeded) =
            terminal_report(job_id, wid, fencing_token, outcome, 125, 0.125);

        post_terminal_with_retry(api, auth, &path, &payload, max_attempts, base_backoff)?;

        if succeeded {
            metrics.jobs_completed.fetch_add(1, Ordering::Relaxed);
        } else {
            metrics.jobs_failed.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    fn spawn_scripted_server(
        responses: Vec<(u16, &'static str)>,
    ) -> (
        String,
        Arc<Mutex<Vec<(String, Value)>>>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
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
                let first_line = req.lines().next().unwrap_or("").to_string();
                let req_body = req
                    .split_once("\r\n\r\n")
                    .and_then(|(_, b)| serde_json::from_str::<Value>(b).ok())
                    .unwrap_or(Value::Null);
                seen_bg.lock().unwrap().push((first_line, req_body));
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
    fn terminal_delivery_retries_transient_error_then_counts() {
        let (api, seen, handle) = spawn_scripted_server(vec![
            (503, r#"{"error":"transient"}"#),
            (200, r#"{"ok":true}"#),
        ]);
        let metrics = super::super::WorkerMetrics::default();
        let res = deliver_terminal_outcome(
            &api,
            "Bearer tok",
            "job-1",
            "worker-1",
            7,
            Ok(json!({"answer": 42})),
            &metrics,
            3,
            Duration::from_millis(5),
        );
        handle.join().unwrap();
        assert!(res.is_ok(), "expected retry to succeed: {res:?}");
        assert_eq!(metrics.jobs_completed.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.jobs_failed.load(Ordering::Relaxed), 0);
        let reqs = seen.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].0.contains("/v1/gpus/runs/job-1/complete"));
        assert!(reqs[1].0.contains("/v1/gpus/runs/job-1/complete"));
        assert_eq!(reqs[1].1["status"], "succeeded");
        assert_eq!(reqs[1].1["fencing_token"], 7);
        assert_eq!(reqs[1].1["idempotency_key"], "complete:worker-1:job-1:7");
    }

    #[test]
    fn terminal_delivery_failure_does_not_count() {
        let (api, seen, handle) = spawn_scripted_server(vec![
            (503, r#"{"error":"down"}"#),
            (503, r#"{"error":"down"}"#),
        ]);
        let metrics = super::super::WorkerMetrics::default();
        let res = deliver_terminal_outcome(
            &api,
            "Bearer tok",
            "job-2",
            "worker-1",
            3,
            Ok(json!({"ok": true})),
            &metrics,
            2,
            Duration::from_millis(5),
        );
        handle.join().unwrap();
        assert!(res.is_err(), "persistent 503 must return Err");
        assert_eq!(metrics.jobs_completed.load(Ordering::Relaxed), 0);
        let reqs = seen.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs
            .iter()
            .all(|(p, _)| p.contains("/v1/gpus/runs/job-2/complete")));
    }

    #[test]
    fn terminal_delivery_treats_job_terminal_as_idempotent_ack() {
        let (api, seen, handle) =
            spawn_scripted_server(vec![(409, r#"{"error":"job_terminal"}"#)]);
        let metrics = super::super::WorkerMetrics::default();
        let res = deliver_terminal_outcome(
            &api,
            "Bearer tok",
            "job-3",
            "worker-1",
            4,
            Ok(json!({"ok": true})),
            &metrics,
            3,
            Duration::from_millis(5),
        );
        handle.join().unwrap();
        assert!(res.is_ok());
        assert_eq!(metrics.jobs_completed.load(Ordering::Relaxed), 1);
        let reqs = seen.lock().unwrap();
        assert_eq!(reqs.len(), 1);
    }

    #[test]
    fn terminal_fail_delivery_sends_failed_status_to_complete_endpoint() {
        let (api, seen, handle) = spawn_scripted_server(vec![
            (503, r#"{"error":"unavailable"}"#),
            (503, r#"{"error":"unavailable"}"#),
        ]);
        let metrics = super::super::WorkerMetrics::default();
        let res = deliver_terminal_outcome(
            &api,
            "Bearer tok",
            "job-4",
            "worker-1",
            5,
            Err("boom".to_string()),
            &metrics,
            2,
            Duration::from_millis(5),
        );
        handle.join().unwrap();
        assert!(res.is_err());
        assert_eq!(metrics.jobs_failed.load(Ordering::Relaxed), 0);
        let reqs = seen.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs.iter().all(|(p, b)| {
            p.contains("/v1/gpus/runs/job-4/complete")
                && b["status"] == "failed"
                && b["error_message"] == "boom"
                && b["result"]["error"] == "boom"
                && b["fencing_token"] == 5
        }));
    }
}

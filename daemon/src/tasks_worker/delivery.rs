// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Activity claim wire types, capacity mismatch checks, and terminal delivery retries.

use super::{rfc3339_now, ENGINE_API, JOBS_NS};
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
    pub(super) execution: ExecutionRef,
    pub(super) r#type: TypeRef,
    #[serde(default)]
    pub(super) input: Value,
    #[serde(rename = "taskQueue", default)]
    pub(super) task_queue: String,
    #[serde(default)]
    pub(super) attempt: u32,
    /// The lease this claim holds; every report on the job carries it back.
    #[serde(rename = "leaseToken", default)]
    pub(super) lease_token: String,
    /// When that lease ends and when it was granted, both on the control plane's clock.
    #[serde(rename = "leaseExpiry", default)]
    pub(super) lease_expiry: String,
    #[serde(rename = "lastHeartbeatTime", default)]
    pub(super) last_heartbeat: String,
    /// The lease the job's sender asked for, which every accepted heartbeat grants again.
    #[serde(rename = "heartbeatTimeout", default)]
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

#[allow(clippy::too_many_arguments)]
pub(super) fn claim_one(
    api: &str,
    token: &str,
    namespace: &str,
    queue: &str,
    worker_id: &str,
    lease_secs: u64,
    wait_secs: u64,
    can: &Ability,
) -> Result<ClaimOutcome, String> {
    validate_transport_endpoint(api, false)?;
    let url = format!("{api}{ENGINE_API}/namespaces/{namespace}/activities/claim");
    let body = json!({
        "taskQueue": queue,
        "identity": worker_id,
        "leaseSeconds": lease_secs,
        "waitSeconds": wait_secs,
        "backends": can.backends,
        "memoryGb": can.memory_gb,
    });
    match crate::zap_client::shared_http_agent()
        .post(&url)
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
            let msg = format!("claim {queue} HTTP 403: {txt}");
            if crate::me::is_http_401(&msg) {
                return Err(msg);
            }
            Ok(ClaimOutcome::Forbidden(msg))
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
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub(super) const TERMINAL_DELIVERY_ATTEMPTS: usize = 4;
pub(super) const TERMINAL_DELIVERY_BASE_BACKOFF: Duration = Duration::from_millis(250);

/// A running job's heartbeat: the claimant and the lease the claim holds, which cloud
/// checks, and the end of what the job has written.
pub(super) fn heartbeat_body(wid: &str, lease: &str, output_tail: &str) -> Value {
    let mut details = json!({ "worker": wid, "ts": rfc3339_now() });
    if !output_tail.is_empty() {
        details["output_tail"] = json!(output_tail);
    }
    json!({ "identity": wid, "leaseToken": lease, "details": details })
}

/// What a job's end is reported with: the verb's path, its body, why a bridged workflow is
/// closed, and whether it succeeded.
pub(super) fn terminal_report(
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
    lower.contains("activity terminal")
        || lower.contains("already completed")
        || lower.contains("already terminal")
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
    use crate::tasks_worker::JOBS_NS;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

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
        metrics: &super::super::WorkerMetrics,
        max_attempts: usize,
        base_backoff: Duration,
    ) -> Result<(), String> {
        let (path, payload, bridge_reason, succeeded) =
            terminal_report(JOBS_NS, wf_id, run_id, wid, lease, outcome);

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
            if let Err(e) = post_terminal_with_retry(
                api,
                auth,
                &term_path,
                &term_body,
                max_attempts,
                base_backoff,
            ) {
                eprintln!(
                    "hanzod tasks_worker: failed to terminate bridged workflow {bwf}/{brun}: {e}"
                );
            }
        }
        Ok(())
    }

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
        assert_eq!(metrics.jobs_completed.load(Ordering::Relaxed), 0);
        let paths = seen.lock().unwrap();
        assert_eq!(paths.len(), 2);
        assert!(paths.iter().all(|p| !p.contains("/terminate")));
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
        assert!(res.is_ok());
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
        assert!(paths
            .iter()
            .all(|p| p.contains("/fail") && !p.contains("/terminate")));
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The `/v1/gpus/runs` control plane mock the worker's tests run against.

use super::*;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::AtomicU64;

pub(super) struct MockTasksServer {
    /// Holds back the answer to a claim.
    pub(super) claim_delay_ms: Arc<AtomicU64>,
    pub(super) heartbeat_script: Arc<Mutex<Vec<(u16, String)>>>,
    pub(super) heartbeats: Arc<AtomicU64>,
    pub(super) addr: String,
    pub(super) queued: Arc<Mutex<Vec<(String, Value)>>>,
    /// Optional per-target HTTP status overrides for `/v1/gpus/runs`: `(target_or_star, status, body)`.
    pub(super) claim_status_overrides: Arc<Mutex<Vec<(String, u16, String)>>>,
    /// Ordered list of `gpu=` targets polled via `GET /v1/gpus/runs`.
    pub(super) polled_queues: Arc<Mutex<Vec<String>>>,
    /// Ordered list of `(namespace, target)` pairs polled via `GET /v1/gpus/runs`.
    pub(super) polled_claims: Arc<Mutex<Vec<(String, String)>>>,
    pub(super) claims: Arc<AtomicU64>,
    pub(super) releases: Arc<AtomicU64>,
    pub(super) fails: Arc<AtomicU64>,
    pub(super) failure_causes: Arc<Mutex<Vec<String>>>,
    pub(super) completes: Arc<AtomicU64>,
    pub(super) fleet_regs: Arc<AtomicU64>,
    pub(super) fleet_hbs: Arc<AtomicU64>,
    pub(super) fleet_hb_bodies: Arc<Mutex<Vec<Value>>>,
    pub(super) research_runs: Arc<Mutex<Vec<Value>>>,
    /// Every artifact body filed.
    pub(super) uploads: Arc<Mutex<Vec<Value>>>,
    /// Every report a worker sent on a job: its path and body.
    pub(super) reports: Arc<Mutex<Vec<(String, Value)>>>,
    /// The `device_id` every `/v1/gpus/runs/{id}/claim` was made under.
    pub(super) claimants: Arc<Mutex<Vec<String>>>,
    /// Observed fencing tokens sent on `/v1/gpus/runs/{id}/renew`.
    pub(super) renew_tokens: Arc<Mutex<Vec<u64>>>,
    /// Raw request lines (`METHOD /path`) seen by the server (verifies zero `/v1/workflow/namespaces/*`).
    pub(super) seen_paths: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
}

fn item_id(act: &Value) -> String {
    act.get("job_id")
        .or_else(|| act.get("id"))
        .or_else(|| act.pointer("/execution/workflowId"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn queue_matches_gpu_target(queue: &str, gpu_target: &str) -> bool {
    if gpu_target == "shared" {
        return queue == "shared";
    }
    if queue == gpu_target {
        return true;
    }
    if let Some(rest) = queue.strip_prefix("gpu:") {
        let dev = rest.split('.').next().unwrap_or("");
        return dev == gpu_target || dev.starts_with(&format!("{gpu_target}-gpu"));
    }
    if let Some(rest) = queue.strip_prefix("hanzod:") {
        let dev = rest.split('.').next().unwrap_or("");
        return dev == gpu_target;
    }
    if let Some(rest) = queue.strip_prefix("queue:") {
        let dev = rest.split('.').next().unwrap_or("");
        return dev == gpu_target;
    }
    false
}

fn parse_query_param<'a>(path: &'a str, key: &str) -> Option<&'a str> {
    let (_, query) = path.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

impl MockTasksServer {
    pub(super) fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let queued: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let claim_status_overrides: Arc<Mutex<Vec<(String, u16, String)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let polled_queues: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let polled_claims: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let claims = Arc::new(AtomicU64::new(0));
        let releases = Arc::new(AtomicU64::new(0));
        let fails = Arc::new(AtomicU64::new(0));
        let failure_causes = Arc::new(Mutex::new(Vec::new()));
        let completes = Arc::new(AtomicU64::new(0));
        let fleet_regs = Arc::new(AtomicU64::new(0));
        let fleet_hbs = Arc::new(AtomicU64::new(0));
        let fleet_hb_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let research_runs: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let reports: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let claimants: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let renew_tokens: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let uploads: Arc<Mutex<Vec<Value>>> = Arc::default();
        let up_c = Arc::clone(&uploads);
        let stop = Arc::new(AtomicBool::new(false));

        let q_c = Arc::clone(&queued);
        let cso_c = Arc::clone(&claim_status_overrides);
        let pq_c = Arc::clone(&polled_queues);
        let pc_c = Arc::clone(&polled_claims);
        let cl_c = Arc::clone(&claims);
        let rel_c = Arc::clone(&releases);
        let fl_c = Arc::clone(&fails);
        let causes = Arc::clone(&failure_causes);
        let cp_c = Arc::clone(&completes);
        let fh_c = Arc::clone(&fleet_hbs);
        let rr_c = Arc::clone(&research_runs);
        let rp_c = Arc::clone(&reports);
        let cn_c = Arc::clone(&claimants);
        let rt_c = Arc::clone(&renew_tokens);
        let sp_c = Arc::clone(&seen_paths);
        let st_c = Arc::clone(&stop);
        let claim_delay_ms = Arc::new(AtomicU64::new(0));
        let cd_c = Arc::clone(&claim_delay_ms);
        let heartbeat_script: Arc<Mutex<Vec<(u16, String)>>> = Arc::default();
        let heartbeats = Arc::new(AtomicU64::new(0));
        let hs_c = Arc::clone(&heartbeat_script);
        let hb_c = Arc::clone(&heartbeats);

        std::thread::spawn(move || {
            let mut active_tokens: HashMap<String, u64> = HashMap::new();
            while !st_c.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                // macOS hands back the listener's non-blocking mode; reads would return at once.
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 16 * 1024];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(k) => buf.extend_from_slice(&chunk[..k]),
                    }
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let want = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if body.len() >= want {
                            break;
                        }
                    }
                }
                let n = buf.len();
                if n == 0 {
                    continue;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let (head, body_str) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                let first_line = head.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                sp_c.lock().unwrap().push(format!("{method} {path}"));

                let (status, resp_body) = if path.starts_with("/v1/workflow/namespaces/") {
                    // Retired workflow namespace endpoints ALWAYS return 410 Gone.
                    (410, r#"{"error":"workflow namespaces retired"}"#.to_string())
                } else if method == "GET" && (path == "/v1/gpus" || path.starts_with("/v1/gpus?")) {
                    fh_c.fetch_add(1, Ordering::SeqCst);
                    (200, r#"{"gpus":[]}"#.to_string())
                } else if method == "GET"
                    && (path == "/v1/gpus/runs" || path.starts_with("/v1/gpus/runs?"))
                {
                    let gpu_target = parse_query_param(path, "gpu").unwrap_or("shared");
                    fh_c.fetch_add(1, Ordering::SeqCst);
                    pq_c.lock().unwrap().push(gpu_target.to_owned());
                    pc_c.lock().unwrap().push(("gpu".to_string(), gpu_target.to_owned()));
                    let override_resp = cso_c
                        .lock()
                        .unwrap()
                        .iter()
                        .find(|(q, _, _)| {
                            q == gpu_target || q == "*" || q == &format!("gpu:{gpu_target}")
                        })
                        .map(|(_, code, body)| (*code, body.clone()));
                    if let Some((code, body)) = override_resp {
                        (code, body)
                    } else {
                        let q = q_c.lock().unwrap();
                        let runs: Vec<Value> = q
                            .iter()
                            .filter(|(tq, _)| queue_matches_gpu_target(tq, gpu_target))
                            .map(|(tq, act)| {
                                let id = item_id(act);
                                let run_id = act
                                    .get("run_id")
                                    .or_else(|| act.pointer("/execution/runId"))
                                    .and_then(Value::as_str)
                                    .unwrap_or(&id);
                                let rtype = act
                                    .get("type")
                                    .and_then(|t| {
                                        t.as_str()
                                            .or_else(|| t.get("name").and_then(Value::as_str))
                                    })
                                    .unwrap_or("hanzod.run");
                                let attempt = act
                                    .get("attempt")
                                    .and_then(Value::as_u64)
                                    .unwrap_or(1);
                                json!({
                                    "id": id,
                                    "job_id": id,
                                    "run_id": run_id,
                                    "type": rtype,
                                    "task_queue": act.get("taskQueue").or_else(|| act.get("task_queue")).and_then(Value::as_str).unwrap_or(tq),
                                    "attempt": attempt,
                                    "state": "queued",
                                })
                            })
                            .collect();
                        (200, json!({ "runs": runs }).to_string())
                    }
                } else if method == "POST"
                    && path.starts_with("/v1/gpus/runs/")
                    && path.ends_with("/claim")
                {
                    cl_c.fetch_add(1, Ordering::SeqCst);
                    let id = path
                        .strip_prefix("/v1/gpus/runs/")
                        .and_then(|r| r.strip_suffix("/claim"))
                        .unwrap_or("");
                    let req_json: Value = serde_json::from_str(body_str).unwrap_or_default();
                    let dev_id = req_json
                        .get("device_id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let wid = req_json
                        .get("worker_id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    cn_c.lock().unwrap().push(dev_id.clone());

                    let popped = {
                        let mut q = q_c.lock().unwrap();
                        q.iter()
                            .position(|(_, act)| item_id(act) == id)
                            .map(|pos| q.remove(pos))
                    };
                    if let Some((tq, act)) = popped {
                        let ft = act
                            .get("fencing_token")
                            .and_then(Value::as_u64)
                            .unwrap_or(1);
                        active_tokens.insert(id.to_string(), ft);
                        let run_id = act
                            .get("run_id")
                            .or_else(|| act.pointer("/execution/runId"))
                            .and_then(Value::as_str)
                            .unwrap_or(id);
                        let rtype = act
                            .get("type")
                            .and_then(|t| {
                                t.as_str().or_else(|| t.get("name").and_then(Value::as_str))
                            })
                            .unwrap_or("hanzod.run");
                        let task_queue = act
                            .get("taskQueue")
                            .or_else(|| act.get("task_queue"))
                            .and_then(Value::as_str)
                            .unwrap_or(&tq);
                        let lease_key = act
                            .get("lease_key")
                            .or_else(|| act.get("leaseToken"))
                            .and_then(Value::as_str)
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("lease-{id}"));
                        let vouched = match act.get("vouched") {
                            Some(v) => v.clone(),
                            None => json!({"submitter": "sub-test-owner"}),
                        };
                        let expires_at = act
                            .get("expires_at")
                            .or_else(|| act.get("leaseExpiry"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let claimed_at = act
                            .get("claimed_at")
                            .or_else(|| act.get("lastHeartbeatTime"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let hb_timeout = act
                            .get("heartbeat_timeout")
                            .or_else(|| act.get("heartbeatTimeout"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let attempt = act.get("attempt").and_then(Value::as_u64).unwrap_or(1);
                        let resp = json!({
                            "job_id": id,
                            "run_id": run_id,
                            "org": act.get("org").and_then(Value::as_str).unwrap_or(""),
                            "device_id": dev_id,
                            "worker_id": wid,
                            "attempt": attempt,
                            "state": "running",
                            "fencing_token": ft,
                            "lease_key": lease_key,
                            "claimed_at": claimed_at,
                            "expires_at": expires_at,
                            "type": rtype,
                            "task_queue": task_queue,
                            "heartbeat_timeout": hb_timeout,
                            "input": act.get("input").cloned().unwrap_or_else(|| json!({})),
                            "vouched": vouched,
                        });
                        let held = cd_c.load(Ordering::SeqCst);
                        if held > 0 {
                            std::thread::sleep(Duration::from_millis(held));
                        }
                        (200, resp.to_string())
                    } else {
                        (409, r#"{"error":"job_already_claimed","code":409}"#.to_string())
                    }
                } else if method == "POST"
                    && path.starts_with("/v1/gpus/runs/")
                    && path.ends_with("/renew")
                {
                    let id = path
                        .strip_prefix("/v1/gpus/runs/")
                        .and_then(|r| r.strip_suffix("/renew"))
                        .unwrap_or("");
                    let body: Value = serde_json::from_str(body_str).unwrap_or_default();
                    let sent_ft = body.get("fencing_token").and_then(Value::as_u64).unwrap_or(0);
                    rt_c.lock().unwrap().push(sent_ft);
                    let mut script = hs_c.lock().unwrap();
                    hb_c.fetch_add(1, Ordering::SeqCst);
                    match script.len() {
                        0 => {
                            let expected = active_tokens.get(id).copied().unwrap_or(sent_ft);
                            if sent_ft < expected {
                                (
                                    409,
                                    r#"{"error":"stale_fencing_token","code":409}"#.to_string(),
                                )
                            } else {
                                let next_ft = expected.saturating_add(1);
                                active_tokens.insert(id.to_string(), next_ft);
                                (
                                    200,
                                    json!({
                                        "job_id": id,
                                        "fencing_token": next_ft,
                                        "ok": true,
                                    })
                                    .to_string(),
                                )
                            }
                        }
                        1 => script[0].clone(),
                        _ => script.remove(0),
                    }
                } else if method == "POST"
                    && path.starts_with("/v1/gpus/runs/")
                    && path.ends_with("/release")
                {
                    rp_c.lock().unwrap().push((
                        path.to_owned(),
                        serde_json::from_str(body_str).unwrap_or_default(),
                    ));
                    rel_c.fetch_add(1, Ordering::SeqCst);
                    (200, r#"{"state":"queued"}"#.to_string())
                } else if method == "POST"
                    && path.starts_with("/v1/gpus/runs/")
                    && path.ends_with("/complete")
                {
                    let body: Value = serde_json::from_str(body_str).unwrap_or_default();
                    rp_c.lock().unwrap().push((path.to_owned(), body.clone()));
                    if body.get("status").and_then(Value::as_str) == Some("failed") {
                        let cause = body
                            .get("error_message")
                            .or_else(|| body.pointer("/result/error"))
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        causes.lock().unwrap().push(cause);
                        fl_c.fetch_add(1, Ordering::SeqCst);
                        (200, r#"{"state":"failed"}"#.to_string())
                    } else {
                        cp_c.fetch_add(1, Ordering::SeqCst);
                        (200, r#"{"state":"succeeded"}"#.to_string())
                    }
                } else if method == "POST" && path == "/v1/research/runs" {
                    let payload: Value = serde_json::from_str(body_str).unwrap_or_default();
                    rr_c.lock().unwrap().push(payload);
                    (200, r#"{"recorded":1}"#.to_string())
                } else if method == "POST" && path == "/v1/research/artifacts" {
                    let payload: Value = serde_json::from_str(body_str).unwrap();
                    up_c.lock().unwrap().push(payload.clone());
                    let sha = payload["sha256"].as_str().unwrap();
                    (
                        200,
                        json!({"sha256": sha, "ref": format!("sha256:{sha}")}).to_string(),
                    )
                } else {
                    (200, r#"{"ok":true}"#.to_string())
                };

                let status_text = match status {
                    200 => "200 OK",
                    204 => "204 No Content",
                    401 => "401 Unauthorized",
                    403 => "403 Forbidden",
                    404 => "404 Not Found",
                    409 => "409 Conflict",
                    410 => "410 Gone",
                    500 => "500 Internal Server Error",
                    503 => "503 Service Unavailable",
                    _ => "500 Error",
                };
                let reply = format!(
                    "HTTP/1.1 {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(reply.as_bytes());
            }
        });

        Self {
            claim_delay_ms,
            addr,
            queued,
            claim_status_overrides,
            polled_queues,
            polled_claims,
            claims,
            releases,
            fails,
            failure_causes,
            completes,
            fleet_regs,
            fleet_hbs,
            fleet_hb_bodies,
            research_runs,
            reports,
            claimants,
            renew_tokens,
            seen_paths,
            uploads,
            stop,
            heartbeat_script,
            heartbeats,
        }
    }
}

impl Drop for MockTasksServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

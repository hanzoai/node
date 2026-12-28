// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The control plane the worker's tests run against.

use super::*;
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
    /// Activities queued strictly on the legacy `gpu-jobs` namespace (for rolling migration tests).
    pub(super) legacy_queued: Arc<Mutex<Vec<(String, Value)>>>,
    /// Optional per-queue HTTP status overrides for `/activities/claim`: `(queue_or_star, status, body)`.
    pub(super) claim_status_overrides: Arc<Mutex<Vec<(String, u16, String)>>>,
    /// Ordered list of `taskQueue` names polled via `/activities/claim`.
    pub(super) polled_queues: Arc<Mutex<Vec<String>>>,
    /// Ordered list of `(namespace, taskQueue)` pairs polled via `/activities/claim`.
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
    /// Every report a worker sent on a job: its path and body.
    pub(super) reports: Arc<Mutex<Vec<(String, Value)>>>,
    /// The identity every claim was made under.
    pub(super) claimants: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
}

impl MockTasksServer {
    pub(super) fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let queued: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let legacy_queued: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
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
        let stop = Arc::new(AtomicBool::new(false));

        let q_c = Arc::clone(&queued);
        let lq_c = Arc::clone(&legacy_queued);
        let cso_c = Arc::clone(&claim_status_overrides);
        let pq_c = Arc::clone(&polled_queues);
        let pc_c = Arc::clone(&polled_claims);
        let cl_c = Arc::clone(&claims);
        let rel_c = Arc::clone(&releases);
        let fl_c = Arc::clone(&fails);
        let causes = Arc::clone(&failure_causes);
        let cp_c = Arc::clone(&completes);
        let fr_c = Arc::clone(&fleet_regs);
        let fh_c = Arc::clone(&fleet_hbs);
        let fhb_c = Arc::clone(&fleet_hb_bodies);
        let rr_c = Arc::clone(&research_runs);
        let rp_c = Arc::clone(&reports);
        let cn_c = Arc::clone(&claimants);
        let st_c = Arc::clone(&stop);
        let claim_delay_ms = Arc::new(AtomicU64::new(0));
        let cd_c = Arc::clone(&claim_delay_ms);
        let heartbeat_script: Arc<Mutex<Vec<(u16, String)>>> = Arc::default();
        let heartbeats = Arc::new(AtomicU64::new(0));
        let hs_c = Arc::clone(&heartbeat_script);
        let hb_c = Arc::clone(&heartbeats);

        std::thread::spawn(move || {
            while !st_c.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                // macOS hands back the listener's non-blocking mode; reads would return at once.
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                // A request can arrive in several segments (headers, then body): read
                // until the declared body is complete, or the peer goes quiet.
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

                let (status, resp_body) = if method == "GET" && path.ends_with("/events") {
                    let sse = ": ok\n\nevent: activity.scheduled\ndata: {\"kind\":\"activity.scheduled\"}\n\n";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        sse.len(),
                        sse
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    continue;
                } else if path.contains("/namespaces/fleet/activities/")
                    && path.ends_with("/heartbeat")
                {
                    fh_c.fetch_add(1, Ordering::SeqCst);
                    if let Ok(v) = serde_json::from_str::<Value>(body_str) {
                        fhb_c.lock().unwrap().push(v);
                    }
                    (
                        200,
                        r#"{"status":"ACTIVITY_TASK_STATE_STARTED"}"#.to_string(),
                    )
                } else if method == "POST" && path.ends_with("/namespaces/fleet/activities") {
                    fr_c.fetch_add(1, Ordering::SeqCst);
                    (
                        200,
                        r#"{"status":"ACTIVITY_TASK_STATE_SCHEDULED"}"#.to_string(),
                    )
                } else if method == "POST" && path.ends_with("/activities/claim") {
                    cl_c.fetch_add(1, Ordering::SeqCst);
                    let ns = path
                        .strip_prefix("/v1/workflow/namespaces/")
                        .and_then(|rest| rest.split('/').next())
                        .unwrap_or("")
                        .to_owned();
                    let req_json: Value = serde_json::from_str(body_str).unwrap_or_default();
                    cn_c.lock().unwrap().push(
                        req_json
                            .get("identity")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned(),
                    );
                    let want_q = req_json
                        .get("taskQueue")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    pq_c.lock().unwrap().push(want_q.to_owned());
                    pc_c.lock().unwrap().push((ns.clone(), want_q.to_owned()));
                    let override_resp = cso_c
                        .lock()
                        .unwrap()
                        .iter()
                        .find(|(q, _, _)| q == want_q || q == "*")
                        .map(|(_, code, body)| (*code, body.clone()));
                    if let Some((code, body)) = override_resp {
                        (code, body)
                    } else {
                        let popped = if ns == LEGACY_JOBS_NS {
                            let mut lq = lq_c.lock().unwrap();
                            if let Some(pos) = lq.iter().position(|(tq, _)| tq == want_q) {
                                Some(lq.remove(pos).1)
                            } else {
                                drop(lq);
                                let mut q = q_c.lock().unwrap();
                                q.iter()
                                    .position(|(tq, _)| tq == want_q)
                                    .map(|pos| q.remove(pos).1)
                            }
                        } else {
                            let mut q = q_c.lock().unwrap();
                            q.iter()
                                .position(|(tq, _)| tq == want_q)
                                .map(|pos| q.remove(pos).1)
                        };
                        if let Some(mut act) = popped {
                            // What cloud's gate adds to a claim: the lease, and who sent the
                            // job. A job states `vouched` itself (null for none) to be
                            // someone else's; otherwise the machine's owner sent it.
                            if let Some(o) = act.as_object_mut() {
                                let id = o["execution"]["workflowId"]
                                    .as_str()
                                    .unwrap_or("")
                                    .to_owned();
                                o.entry("leaseToken")
                                    .or_insert_with(|| json!(format!("lease-{id}")));
                                o.entry("vouched")
                                    .or_insert_with(|| json!({"submitter": "sub-test-owner"}));
                            }
                            let held = cd_c.load(Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(held));
                            (200, act.to_string())
                        } else {
                            (204, String::new())
                        }
                    }
                } else if path.starts_with("/v1/workflow/namespaces/")
                    && path.contains("/activities/")
                    && path.ends_with("/heartbeat")
                {
                    // A job's own beats only: telemetry posts to a `/heartbeat` of its own.
                    // One answer a beat, the last one for ever; accepted when unscripted.
                    let mut script = hs_c.lock().unwrap();
                    hb_c.fetch_add(1, Ordering::SeqCst);
                    match script.len() {
                        0 => (200, r#"{"ok":true}"#.to_string()),
                        1 => script[0].clone(),
                        _ => script.remove(0),
                    }
                } else if method == "POST" && path.ends_with("/release") {
                    rp_c.lock().unwrap().push((
                        path.to_owned(),
                        serde_json::from_str(body_str).unwrap_or_default(),
                    ));
                    rel_c.fetch_add(1, Ordering::SeqCst);
                    (
                        200,
                        r#"{"status":"ACTIVITY_TASK_STATE_SCHEDULED"}"#.to_string(),
                    )
                } else if method == "POST" && path.ends_with("/complete") {
                    rp_c.lock().unwrap().push((
                        path.to_owned(),
                        serde_json::from_str(body_str).unwrap_or_default(),
                    ));
                    cp_c.fetch_add(1, Ordering::SeqCst);
                    (
                        200,
                        r#"{"status":"ACTIVITY_TASK_STATE_COMPLETED"}"#.to_string(),
                    )
                } else if method == "POST" && path.ends_with("/fail") {
                    let body: Value = serde_json::from_str(body_str).unwrap_or_default();
                    rp_c.lock().unwrap().push((path.to_owned(), body.clone()));
                    causes
                        .lock()
                        .unwrap()
                        .push(body["cause"].as_str().unwrap_or_default().to_owned());
                    fl_c.fetch_add(1, Ordering::SeqCst);
                    (
                        200,
                        r#"{"status":"ACTIVITY_TASK_STATE_FAILED"}"#.to_string(),
                    )
                } else if method == "POST" && path == "/v1/research/runs" {
                    let payload: Value = serde_json::from_str(body_str).unwrap_or_default();
                    rr_c.lock().unwrap().push(payload);
                    (200, r#"{"recorded":1}"#.to_string())
                } else if method == "POST" && path == "/v1/research/artifacts" {
                    let payload: Value = serde_json::from_str(body_str).unwrap();
                    let sha = payload["sha256"].as_str().unwrap();
                    (
                        200,
                        json!({"sha256": sha, "ref": format!("sha256:{sha}")}).to_string(),
                    )
                } else if method == "GET" && path.contains("/workflows") {
                    (200, r#"{"executions":[]}"#.to_string())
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
            legacy_queued,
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

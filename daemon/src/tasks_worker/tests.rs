// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;
use crate::ledger::Ledger;
use crate::pins::Pins;
use std::io::{Read, Write};
use std::net::TcpListener;

// A task worker in a fixture has the fixture's disk and pressure readings.
pub(super) fn storage(id: &str, bytes: u64) -> Result<(), String> {
    use crate::storage_admission::{evaluate_admission_with_hysteresis, tests, StoragePolicy};
    evaluate_admission_with_hysteresis(
        &tests::healthy_metrics(),
        &[],
        &StoragePolicy::default(),
        id,
        bytes,
        1,
        0,
    )
    .0
}

#[test]
fn gpu_load_requires_every_device_reading() {
    assert_eq!(gpu_load("0\n 4 \n1\n"), Some(4.0));
    for invalid in ["", "0\nN/A", "0\n-1", "0\n101", "NaN", "4\n\n5"] {
        assert_eq!(gpu_load(invalid), None);
    }
}

#[tokio::test]
async fn missing_storage_readings_block_even_cpu_claims() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (mut worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    Arc::get_mut(&mut worker).unwrap().storage = |_, _| Err("missing PSI".into());
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.claims.load(Ordering::SeqCst), 0);
    assert_eq!(worker.metrics.busy_skips.load(Ordering::SeqCst), 1);
    assert_eq!(worker.status_json()["busy_reason"], "storage_admission: missing PSI");
}

macro_rules! device {
    () => {
        "dev_0123456789abcdef0123456789abcdef"
    };
}

/// The id the registry issued the host the tests stand on.
pub(super) const DEVICE: &str = device!();
const GPU: &str = concat!("gpu:", device!());
const GPU_HIGH: &str = concat!("gpu:", device!(), ".high");
const P1: &str = concat!("queue:", device!(), ".p1");
const P_ALL: &str = concat!("queue:", device!(), ".*");
const P2: &str = concat!("queue:", device!(), ".p2");
const P3: &str = concat!("queue:", device!(), ".p3");
const P4: &str = concat!("queue:", device!(), ".p4");
/// Another machine's id, which this host's worker must never take work from.
const OTHER_DEVICE: &str = "dev_fedcba9876543210fedcba9876543210";

struct MockTasksServer {
    addr: String,
    queued: Arc<Mutex<Vec<(String, Value)>>>,
    /// Activities queued strictly on the legacy `gpu-jobs` namespace (for rolling migration tests).
    legacy_queued: Arc<Mutex<Vec<(String, Value)>>>,
    /// Optional per-queue HTTP status overrides for `/activities/claim`: `(queue_or_star, status, body)`.
    claim_status_overrides: Arc<Mutex<Vec<(String, u16, String)>>>,
    /// Ordered list of `taskQueue` names polled via `/activities/claim`.
    polled_queues: Arc<Mutex<Vec<String>>>,
    /// Ordered list of `(namespace, taskQueue)` pairs polled via `/activities/claim`.
    polled_claims: Arc<Mutex<Vec<(String, String)>>>,
    claims: Arc<AtomicU64>,
    releases: Arc<AtomicU64>,
    fails: Arc<AtomicU64>,
    failure_causes: Arc<Mutex<Vec<String>>>,
    completes: Arc<AtomicU64>,
    fleet_regs: Arc<AtomicU64>,
    fleet_hbs: Arc<AtomicU64>,
    research_runs: Arc<Mutex<Vec<Value>>>,
    /// Every report a worker sent on a job: its path and body.
    reports: Arc<Mutex<Vec<(String, Value)>>>,
    /// The identity every claim was made under.
    claimants: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
}

impl MockTasksServer {
    fn start() -> Self {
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
        let rr_c = Arc::clone(&research_runs);
        let rp_c = Arc::clone(&reports);
        let cn_c = Arc::clone(&claimants);
        let st_c = Arc::clone(&stop);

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
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()))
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
                    (200, r#"{"status":"ACTIVITY_TASK_STATE_STARTED"}"#.to_string())
                } else if method == "POST" && path.ends_with("/namespaces/fleet/activities") {
                    fr_c.fetch_add(1, Ordering::SeqCst);
                    (200, r#"{"status":"ACTIVITY_TASK_STATE_SCHEDULED"}"#.to_string())
                } else if method == "POST" && path.ends_with("/activities/claim") {
                    cl_c.fetch_add(1, Ordering::SeqCst);
                    let ns = path
                        .strip_prefix("/v1/workflow/namespaces/")
                        .and_then(|rest| rest.split('/').next())
                        .unwrap_or("")
                        .to_owned();
                    let req_json: Value = serde_json::from_str(body_str).unwrap_or_default();
                    cn_c.lock().unwrap().push(
                        req_json.get("identity").and_then(Value::as_str).unwrap_or("").to_owned(),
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
                                let id = o["execution"]["workflowId"].as_str().unwrap_or("").to_owned();
                                o.entry("leaseToken").or_insert_with(|| json!(format!("lease-{id}")));
                                o.entry("vouched").or_insert_with(|| json!({"submitter": "sub-test-owner"}));
                            }
                            (200, act.to_string())
                        } else {
                            (204, String::new())
                        }
                    }
                } else if method == "POST" && path.ends_with("/release") {
                    rp_c.lock().unwrap().push((path.to_owned(), serde_json::from_str(body_str).unwrap_or_default()));
                    rel_c.fetch_add(1, Ordering::SeqCst);
                    (200, r#"{"status":"ACTIVITY_TASK_STATE_SCHEDULED"}"#.to_string())
                } else if method == "POST" && path.ends_with("/complete") {
                    rp_c.lock().unwrap().push((path.to_owned(), serde_json::from_str(body_str).unwrap_or_default()));
                    cp_c.fetch_add(1, Ordering::SeqCst);
                    (200, r#"{"status":"ACTIVITY_TASK_STATE_COMPLETED"}"#.to_string())
                } else if method == "POST" && path.ends_with("/fail") {
                    let body: Value = serde_json::from_str(body_str).unwrap_or_default();
                    rp_c.lock().unwrap().push((path.to_owned(), body.clone()));
                    causes.lock().unwrap().push(body["cause"].as_str().unwrap_or_default().to_owned());
                    fl_c.fetch_add(1, Ordering::SeqCst);
                    (200, r#"{"status":"ACTIVITY_TASK_STATE_FAILED"}"#.to_string())
                } else if method == "POST" && path == "/v1/research/runs" {
                    let payload: Value = serde_json::from_str(body_str).unwrap_or_default();
                    rr_c.lock().unwrap().push(payload);
                    (200, r#"{"recorded":1}"#.to_string())
                } else if method == "POST" && path == "/v1/research/artifacts" {
                    let payload: Value = serde_json::from_str(body_str).unwrap();
                    let sha = payload["sha256"].as_str().unwrap();
                    (200, json!({"sha256": sha, "ref": format!("sha256:{sha}")}).to_string())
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
            research_runs,
            reports,
            claimants,
            stop,
        }
    }
}

impl Drop for MockTasksServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn build_test_worker(
    dir: &std::path::Path,
    api: &str,
) -> (Arc<TasksWorker>, Arc<Research>, Arc<Notify>) {
    let ledger = Arc::new(Ledger::open(dir.join("ledger")));
    let pins = Arc::new(Pins::load(&dir.join("pins.json")));
    let engine = Arc::new(Engine::new(pins));
    let notify = Arc::new(Notify::new());
    let dev = Arc::new(Dev::with_notify(
        ledger.clone(),
        Some(engine.clone()),
        notify.clone(),
    ));
    let research = Arc::new(
        Research::with_db_path_and_notify(
            dir.join("research.sqlite"),
            ledger.clone(),
            notify.clone(),
        )
        .allow_workspace_for_test(),
    );
    let bot = Arc::new(Bot::with_db_path(
        dir.join("bot.sqlite"),
        ledger.clone(),
        engine.clone(),
        Some(api.into()),
    ));
    let upstream = Arc::new(Mutex::new(None));
    let team = Arc::new(Team::with_db_path(
        dir.join("team.sqlite"),
        ledger.clone(),
        upstream.clone(),
        Some(api.into()),
    ));
    let cluster = ClusterCore::new(ledger, upstream);

    let hw = HardwareInventory {
        hostname: "dgx".into(),
        os: "linux".into(),
        arch: "aarch64".into(),
        cpus: 20,
        cpu_model: "Cortex-X925".into(),
        memory_bytes: 128 << 30,
        cuda: "13.0".into(),
        driver: "580.178".into(),
        rocm: String::new(),
        gpus: vec![GpuInventory {
            name: "NVIDIA GB10".into(),
            memory_total: "131072 MiB".into(),
            arch: "sm_121".into(),
            unified: true,
            uuid: "GPU-test-gb10-0".into(),
        }],
        backends: vec!["CPU".into(), "CUDA".into(), "VULKAN".into()],
    };
    let cfg = WorkerConfig {
        enabled: true,
        cloud_api: api.to_string(),
        worker_id: "dgx-hanzod".into(),
        when_idle_only: true,
        targeted_only: false,
        max_gpu_util_pct: 75.0,
        probe_gpu_util: false,
        max_job_memory_gb: None,
        min_free_memory_gb: 0,
        min_free_disk_gb: None,
        queue_only: false,
        p1_reserve_gb: 0,
        gpu_lock_path: None,
        tiers: vec![],
        force_busy_reason: None,
        owner_runs: true,
        cpu_slots: 2,
        accept_org_members: true,
        // The fixture takes any job, so a test is about what it says; the tests of
        // whose jobs a machine runs turn this off.
        accept_others: true,
        trusted_submitters: vec![],
        trusted_grants: vec![],
        compat_legacy_gpu_jobs: true,
    };
    let worker = TasksWorker::for_test(
        cfg,
        hw,
        dev,
        research.clone(),
        bot,
        team,
        engine,
        cluster,
        notify.clone(),
        "test-jwt-token",
        dir.join("gpu.lock"),
    );
    (worker, research, notify)
}

#[tokio::test]
async fn fleet_registration_and_heartbeat_link_worker() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    worker.register_and_heartbeat("test-jwt-token").await.unwrap();
    let st = worker.status_json();
    assert_eq!(st["linked"], true);
    assert_eq!(st["worker_id"], "dgx-hanzod");
    assert!(
        st["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("gen.run")),
        "capabilities must include gen.run"
    );
    assert_eq!(srv.fleet_regs.load(Ordering::SeqCst), 1);
    assert_eq!(srv.fleet_hbs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn busy_research_run_skips_claim_then_idle_notify_completes_automatically() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, research, _) = build_test_worker(dir.path(), &srv.addr);

    srv.queued.lock().unwrap().push((
        GPU.into(),
        json!({
            "execution": { "workflowId": "bench-1", "runId": "run-1" },
            "type": { "name": "research.bench" },
            "taskQueue": GPU,
            "input": {
                "benchmark": "arc-mini",
                "command": "printf '{\"measures\":[{\"metric\":\"score\",\"value\":1.0}]}\\n'",
                "sandbox": "workspace"
            }
        }),
    ));

    let busy_guard = research.hold_active_guard();
    let claimed_while_busy = worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap();
    assert!(!claimed_while_busy);
    assert_eq!(
        srv.claims.load(Ordering::SeqCst),
        0,
        "must not call /claim when busy"
    );
    assert_eq!(worker.metrics.busy_skips.load(Ordering::SeqCst), 1);

    let handle = worker.spawn();
    let t0 = Instant::now();
    drop(busy_guard);

    let deadline = Instant::now() + Duration::from_secs(3);
    while srv.completes.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert!(t0.elapsed() < Duration::from_secs(2));
    worker.shutdown();
    let _ = handle.await;
}

#[tokio::test]
async fn gpu_research_retry_keeps_the_original_fault_and_files_nothing() {
    for kind in ["research.tick", "research.bench"] {
        let srv = MockTasksServer::start();
        let dir = tempfile::tempdir().unwrap();
        let (worker, research, _) = build_test_worker(dir.path(), &srv.addr);
        // Same input on both claims. A marker in this test's temporary directory
        // simulates a transient error without sharing the two run workspaces.
        let marker = dir.path().join("first");
        let command = format!("if mkdir '{}' 2>/dev/null; then exit 7; fi; exit 0", marker.display());
        for attempt in [1, 2] {
            srv.queued.lock().unwrap().push((
                GPU.into(),
                json!({
                    "execution": {"workflowId": "retry-wf", "runId": "retry-wf"},
                    "type": {"name": kind},
                    "taskQueue": GPU,
                    "attempt": attempt,
                    "input": {"command": command, "sandbox": "workspace",
                              "sync_cloud": true, "_attempt": 99}
                }),
            ));
            assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
            assert_eq!(srv.fails.load(Ordering::SeqCst), 1);
            assert_eq!(srv.completes.load(Ordering::SeqCst), attempt - 1);
        }

        // Each attempt is its own local run; a `sync_cloud` the job names is not read, and
        // nothing reaches cloud's research routes.
        assert!(srv.research_runs.lock().unwrap().is_empty(), "a run was filed");
        let runs = research.list_runs().unwrap(); // newest first
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[1].id, "task_retry-wf");
        assert!(runs[0].id.starts_with("attempt_") && runs[0].id.ends_with("_2"), "{}", runs[0].id);
        for (index, run) in [&runs[1], &runs[0]].into_iter().enumerate() {
            assert_eq!(run.benchmark, kind);
            assert_eq!(run.exit_code, Some(if index == 0 { 7 } else { 0 }));
            assert_eq!(run.status, if index == 0 { "faulted" } else { "complete" });
        }
        let failures = srv.failure_causes.lock().unwrap();
        assert_eq!(failures.len(), 1);
        assert!(failures[0].contains("task_retry-wf (attempt 1): command exited with status 7"));
    }
}

#[tokio::test]
async fn backend_mismatch_releases_without_failing() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    srv.queued.lock().unwrap().push((
        GPU.into(),
        json!({
            "execution": { "workflowId": "metal-only-1", "runId": "r-metal" },
            "type": { "name": "hanzod.run" },
            "taskQueue": GPU,
            "input": {
                "required_backend": "METAL",
                "command": "echo hi"
            }
        }),
    ));

    let ran = worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap();
    assert!(!ran);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1);
    assert_eq!(
        srv.fails.load(Ordering::SeqCst),
        0,
        "mismatch must yield, never fail"
    );
    assert_eq!(worker.metrics.deferred_busy.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn claim_order_is_ordered_p1_to_p4_then_high_normal_low() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    let own = |tier: &str| format!("queue:{DEVICE}.{tier}");
    let gpu0 = |tier: &str| format!("gpu:{DEVICE}-gpu0{tier}");
    let gpu = |tier: &str| format!("gpu:{DEVICE}{tier}");
    let host = |tier: &str| format!("hanzod:{DEVICE}{tier}");
    assert_eq!(
        worker.claim_queues(),
        vec![
            own("p1"),
            "queue:any.p1".into(),
            own("p2"),
            "queue:any.p2".into(),
            own("p3"),
            "queue:any.p3".into(),
            own("p4"),
            "queue:any.p4".into(),
            gpu0(".high"),
            gpu(".high"),
            host(".high"),
            "gpu:any.high".into(),
            "gpu.high".into(),
            gpu0(""),
            gpu(""),
            host(""),
            "gpu:any".into(),
            "gpu".into(),
            gpu0(".low"),
            gpu(".low"),
            host(".low"),
            "gpu:any.low".into(),
            "gpu.low".into(),
        ]
    );
}

#[tokio::test]
async fn a_machines_name_is_no_queue() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    // Neither the worker id nor the hostname nor an org slug addresses a queue.
    worker.cfg.lock().unwrap().worker_id = "lab".into();
    let q = worker.claim_queues();
    for n in &q {
        assert!(
            !n.contains("dgx") && !n.contains("lab"),
            "a name reached a queue: {n} in {q:?}"
        );
    }
}

#[tokio::test]
async fn a_host_that_is_not_linked_serves_only_the_shared_lanes() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    let q = worker.claim_queues_for(None);
    assert!(
        q.iter()
            .all(|n| n.starts_with("queue:any.") || n.starts_with("gpu:any") || n == "gpu" || n.starts_with("gpu.")),
        "{q:?}"
    );
    assert_eq!(&q[..4], &["queue:any.p1", "queue:any.p2", "queue:any.p3", "queue:any.p4"]);
    // Targeted-only and unlinked: nothing to take.
    worker.cfg.lock().unwrap().targeted_only = true;
    assert!(worker.claim_queues_for(None).is_empty());
    // Anything that is not a registry id is not put in a queue name.
    for bad in [
        "dgx",
        "dev_short",
        "dev_0123456789ABCDEF0123456789abcdef",
        "dev_0123456789abcdef0123456789abcdef.p1",
        "queue:dev_0123456789abcdef0123456789abcdef",
        "dev_0123456789abcdef0123456789abcdef\n",
    ] {
        assert!(worker.claim_queues_for(Some(bad)).is_empty(), "{bad:?} became a queue");
    }
}

#[test]
fn a_wildcard_grant_never_reaches_a_shared_lane() {
    use super::claim::{foreign_refusal, queue_matches_pattern};
    for shared in [
        "gpu",
        "gpu.high",
        "gpu.low",
        "gpu:any",
        "gpu:any.high",
        "gpu:any.low",
        "gpu-jobs",
        "gpu-jobs.high",
        "gpu-jobs.low",
        "queue:any.p1",
        "queue:any.p4",
    ] {
        for pattern in [
            "gpu*",
            "gpu:*",
            "gpu-*",
            "gpu-jobs*",
            "queue:*",
            "queue:a*",
            "queue:any.*",
            "g*",
        ] {
            assert!(!queue_matches_pattern(pattern, shared), "{pattern} reached {shared}");
        }
    }
    // A grant on a shared lane names it.
    assert!(queue_matches_pattern("gpu", "gpu"));
    assert!(queue_matches_pattern("gpu:any", "gpu:any"));
    assert!(queue_matches_pattern("gpu-jobs", "gpu-jobs"));
    assert!(queue_matches_pattern("queue:any.p2", "queue:any.p2"));
    // The machine's own queues stay reachable by a wildcard that names its id.
    assert!(queue_matches_pattern(&format!("queue:{DEVICE}.*"), &format!("queue:{DEVICE}.p3")));
    assert!(queue_matches_pattern("gpu:dev_*", &format!("gpu:{DEVICE}")));
    assert!(queue_matches_pattern("queue:*", &format!("queue:{DEVICE}.p1")));

    // A scoped grant of `gpu*` runs nothing from the shared lane for its grantee.
    let sub = "b474eaa5-e000-474d-b317-c37bbd9a6945";
    let grant = vec![TrustedGrant {
        sub: sub.into(),
        queues: vec!["gpu*".into()],
        act_types: vec![],
        expires_at: None,
        revoked: false,
        label: None,
        granted_by: None,
        created_at: None,
    }];
    let job = json!({"command": "nvidia-smi", "memory_gb": 16});
    for lane in ["gpu-jobs", "gpu-jobs.high"] {
        assert_eq!(
            foreign_refusal("hanzod.run", lane, &job, false, Some(sub), None, Some("sub-zach"), None, &[], &grant, true, false, 0),
            Some("grant_scope_mismatch"),
            "{lane}"
        );
    }
    assert_eq!(
        foreign_refusal("hanzod.run", &format!("gpu:{DEVICE}"), &job, false, Some(sub), None, Some("sub-zach"), None, &[], &grant, true, false, 0),
        None
    );
}

#[tokio::test]
async fn a_worker_never_claims_another_machines_queue() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    let other = worker.claim_queues_for(Some(OTHER_DEVICE));
    let own = worker.claim_queues();
    assert!(other.iter().all(|n| !own.contains(n)
        || n.starts_with("queue:any.")
        || n.starts_with("gpu:any")
        || n == "gpu"
        || n.starts_with("gpu.")));
    assert!(!own.iter().any(|n| n.contains(OTHER_DEVICE)));
    srv.queued.lock().unwrap().push((
        format!("queue:{OTHER_DEVICE}.p3"),
        json!({
            "execution": { "workflowId": "not-mine", "runId": "r-other" },
            "type": { "name": "echo" },
            "taskQueue": format!("queue:{OTHER_DEVICE}.p3"),
            "input": {}
        }),
    ));
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_job_on_this_machines_id_queue_runs_before_the_legacy_queues() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    let own = format!("queue:{DEVICE}.p1");
    let legacy = format!("gpu:{DEVICE}");
    srv.queued.lock().unwrap().push((
        legacy.clone(),
        json!({
            "execution": { "workflowId": "legacy-job", "runId": "r-leg" },
            "type": { "name": "echo" },
            "taskQueue": legacy,
            "input": {}
        }),
    ));
    srv.queued.lock().unwrap().push((
        own.clone(),
        json!({
            "execution": { "workflowId": "p1-job", "runId": "r-p1" },
            "type": { "name": "hanzod.run" },
            "taskQueue": own,
            "input": {
                "memory_gb": 0,
                "command": "printf 'HANZO_MEASURES: [{\"category\":\"all\",\"metric\":\"acc\",\"value\":1.0}]\\n'",
                "benchmark": "org.p1.test"
            }
        }),
    ));
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    let left: Vec<String> = srv.queued.lock().unwrap().iter().map(|(tq, _)| tq.clone()).collect();
    assert_eq!(left, vec![legacy], "the P1 job must drain before legacy");
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert!(srv.research_runs.lock().unwrap().is_empty(), "a run was filed");
}

#[tokio::test]
async fn embedded_worker_claims_the_gpu_queue_of_its_device_id() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    // A different name on the host or the worker changes nothing about where work arrives.
    worker.cfg.lock().unwrap().worker_id = "lab".into();

    srv.queued.lock().unwrap().push((
        GPU.into(),
        json!({
            "execution": { "workflowId": "by-id-1", "runId": "r-id" },
            "type": { "name": "echo" },
            "taskQueue": GPU,
            "input": {}
        }),
    ));
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 0);
    // Cloud holds a machine under a reservation by the id it claims under, not its name.
    let claimants = srv.claimants.lock().unwrap();
    assert!(!claimants.is_empty() && claimants.iter().all(|c| c == DEVICE), "{claimants:?}");
}

#[tokio::test]
async fn a_linked_host_never_claims_under_its_name_and_an_unlinked_one_still_does() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (mut worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.cfg.lock().unwrap().worker_id = "lab".into();
    let job = || {
        json!({
            "execution": { "workflowId": "shared", "runId": "r-shared" },
            "type": { "name": "echo" },
            "taskQueue": "gpu-jobs",
            "input": {},
            "vouched": { "submitter": "sub-test-owner" }
        })
    };
    srv.queued.lock().unwrap().push(("gpu-jobs".into(), job()));

    // Linked, but the id the key on disk answers is no registry id: nothing is claimed, and
    // the name is not offered in its place.
    Arc::get_mut(&mut worker).unwrap().device = || Some("lab".to_string());
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert!(srv.claimants.lock().unwrap().is_empty(), "{:?}", srv.claimants.lock().unwrap());
    assert!(srv.polled_queues.lock().unwrap().is_empty());

    // Linked with a registry id: every claim, on the shared lane too, carries it.
    Arc::get_mut(&mut worker).unwrap().device = || Some(DEVICE.to_string());
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    {
        let claimants = srv.claimants.lock().unwrap();
        assert!(!claimants.is_empty() && claimants.iter().all(|c| c == DEVICE), "{claimants:?}");
    }

    // Not linked: it has only its name, and the shared lanes.
    srv.claimants.lock().unwrap().clear();
    srv.queued.lock().unwrap().push(("gpu-jobs".into(), job()));
    Arc::get_mut(&mut worker).unwrap().device = || None;
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    let claimants = srv.claimants.lock().unwrap();
    assert!(!claimants.is_empty() && claimants.iter().all(|c| c == "lab"), "{claimants:?}");
}

#[tokio::test]
async fn high_priority_job_is_claimed_before_an_older_normal_one() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    let job = |id: &str, tq: &str| {
        json!({
            "execution": { "workflowId": id, "runId": format!("r-{id}") },
            "type": { "name": "echo" },
            "taskQueue": tq,
            "input": {}
        })
    };
    {
        let mut q = srv.queued.lock().unwrap();
        q.push((GPU.into(), job("older-normal", GPU)));
        q.push((GPU_HIGH.into(), job("newer-high", GPU_HIGH)));
    }
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    let left: Vec<String> = srv.queued.lock().unwrap().iter().map(|(q, _)| q.clone()).collect();
    assert_eq!(left, vec![GPU.to_string()], "high ran first");
}

#[tokio::test]
async fn job_that_cannot_fit_waits_unfailed() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.queue_only();
    // Check the production floor, then isolate this mock from host RAM pressure.
    assert_eq!(worker.cfg.lock().unwrap().min_free_memory_gb, 24);
    worker.cfg.lock().unwrap().min_free_memory_gb = 0;
    srv.queued.lock().unwrap().push((
        P3.into(),
        json!({
            "execution": { "workflowId": "huge", "runId": "r-huge" },
            "type": { "name": "hanzod.run" },
            "taskQueue": P3,
            "input": { "memory_gb": 1048576, "command": "echo never" }
        }),
    ));
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0, "must wait, never fail");
}

#[tokio::test]
async fn device_cap_releases_oversized_job() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.queue_only();
    // Check the production floor, then isolate this mock from host RAM pressure.
    assert_eq!(worker.cfg.lock().unwrap().min_free_memory_gb, 24);
    worker.cfg.lock().unwrap().min_free_memory_gb = 0;
    worker.cfg.lock().unwrap().max_job_memory_gb = Some(8);
    srv.queued.lock().unwrap().push((
        P3.into(),
        json!({
            "execution": { "workflowId": "big", "runId": "r-big" },
            "type": { "name": "hanzod.run" },
            "taskQueue": P3,
            "input": { "memory_gb": 9, "command": "echo never" }
        }),
    ));
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn queue_only_worker_serves_only_ordered_queue_tiers_while_embedded_includes_both() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (embedded, _, _) = build_test_worker(dir.path(), &srv.addr);
    let dir2 = tempfile::tempdir().unwrap();
    let (queue, _, _) = build_test_worker(dir2.path(), &srv.addr);
    queue.queue_only();
    let e = embedded.claim_queues();
    let q = queue.claim_queues();
    assert!(q.iter().all(|n| n.starts_with("queue:")), "{q:?}");
    assert_eq!(q.first().unwrap(), P1);
    assert_eq!(q.last().unwrap(), "queue:any.p4");
    assert!(
        !q.iter().any(|n| n.starts_with("gpu:") || n.starts_with("hanzod:") || n.starts_with("gpu-jobs")),
        "queue_only must never claim legacy queues: {q:?}"
    );
    // Unified 1-device-1-hanzod embedded worker claims all P1-P4 `queue:*` tiers first,
    // followed by legacy queues.
    assert_eq!(&e[..q.len()], &q[..]);
    assert!(e.len() > q.len(), "embedded worker also serves legacy queues: {e:?}");
}

#[tokio::test]
async fn a_device_serves_only_its_configured_tiers() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (w, _, _) = build_test_worker(dir.path(), &srv.addr);
    w.queue_only();
    w.cfg.lock().unwrap().tiers = vec!["p4".into()];
    assert_eq!(w.claim_queues(), vec![P4, "queue:any.p4"]);
}

#[tokio::test]
async fn targeted_worker_takes_its_own_id_queue_without_the_general_queue() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (w, _, _) = build_test_worker(dir.path(), &srv.addr);
    {
        let mut cfg = w.cfg.lock().unwrap();
        cfg.worker_id = "lab".into();
        cfg.targeted_only = true;
        cfg.tiers = vec!["p4".into()];
    }
    assert_eq!(w.claim_queues(), vec![P4]);
}

#[test]
fn bridge_ids_cannot_carry_path_syntax() {
    assert!(claim::safe_id("16d161dd-9838-4164-b3f4-29526ca55361"));
    assert!(!claim::safe_id("../../../../v1/iam/x?"));
    assert!(!claim::safe_id("a/b"));
    assert!(!claim::safe_id(""));
}

#[tokio::test]
async fn queue_worker_runs_hanzod_run_only_and_requires_memory() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.queue_only();
    // Check the production floor, then isolate this mock from host RAM pressure.
    assert_eq!(worker.cfg.lock().unwrap().min_free_memory_gb, 24);
    worker.cfg.lock().unwrap().min_free_memory_gb = 0;
    let job = |id: &str, ty: &str, input: Value| {
        json!({
            "execution": { "workflowId": id, "runId": format!("r-{id}") },
            "type": { "name": ty },
            "taskQueue": P3,
            "input": input
        })
    };
    {
        let mut q = srv.queued.lock().unwrap();
        q.push((P3.into(), job("coding", "coding.run", json!({"prompt": "rm -rf"}))));
        q.push((P3.into(), job("nomem", "hanzod.run", json!({"command": "true"}))));
        q.push((P3.into(), job("floatmem", "hanzod.run", json!({"command": "true", "memory_gb": 30.5}))));
    }
    for _ in 0..3 {
        worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap();
    }
    assert_eq!(srv.fails.load(Ordering::SeqCst), 3, "all three refused, none ran");
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unsafe_activity_ids_are_never_used_in_a_url() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    srv.queued.lock().unwrap().push((
        GPU.into(),
        json!({
            "execution": { "workflowId": "x/../../../v1/iam/y", "runId": "r" },
            "type": { "name": "echo" },
            "taskQueue": GPU,
            "input": {}
        }),
    ));
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn queue_job_waits_while_the_gpu_lock_is_held_and_holds_it_while_running() {
    use std::os::unix::io::AsRawFd;
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.queue_only();
    // Check the production floor, then isolate this mock from host RAM pressure.
    assert_eq!(worker.cfg.lock().unwrap().min_free_memory_gb, 24);
    worker.cfg.lock().unwrap().min_free_memory_gb = 0;
    let lock = dir.path().join("gpu.lock");
    let holder = std::fs::OpenOptions::new().create(true).write(true).open(&lock).unwrap();
    assert_eq!(unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    let job = (
        P3.to_string(),
        json!({
            "execution": { "workflowId": "j1", "runId": "r1" },
            "type": { "name": "echo" },
            "taskQueue": P3,
            "input": {}
        }),
    );
    srv.queued.lock().unwrap().push(job.clone());
    // Someone else holds the lock: the GPU job is claimed and released (not failed or run)
    // so CPU-only jobs can still bypass the GPU gate.
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1);
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
    drop(holder);
    // Simulate the Tasks server re-offering the released activity once the lock clears.
    srv.queued.lock().unwrap().push(job);
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    // And it let go afterwards. A concurrent test's fork can share the descriptor
    // until its exec, so allow it a moment.
    let mut freed = false;
    for _ in 0..40 {
        if worker.hold_gpu_lock().is_ok() {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(freed, "lock released after the job");
}

#[tokio::test]
async fn cpu_queue_job_runs_while_the_gpu_lock_is_held() {
    use std::os::unix::io::AsRawFd;
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.queue_only();
    worker.cfg.lock().unwrap().min_free_memory_gb = 0;
    let lock = dir.path().join("gpu.lock");
    let holder = std::fs::OpenOptions::new().create(true).write(true).open(&lock).unwrap();
    assert_eq!(unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    let job = |backend: &str| {
        (
            P3.to_string(),
            json!({
                "execution": { "workflowId": "c1", "runId": "c1" },
                "type": { "name": "echo" },
                "taskQueue": P3,
                "input": { "required_backend": backend }
            }),
        )
    };
    // The GPU's lock is someone else's: a CPU job is run, not released.
    srv.queued.lock().unwrap().push(job("CPU"));
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 0);
    // A job for the GPU backend still waits behind that lock.
    srv.queued.lock().unwrap().push(job("CUDA"));
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1);
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    drop(holder);
}

#[tokio::test]
async fn queue_only_worker_files_nothing_and_keeps_the_run_context_local() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, research, _) = build_test_worker(dir.path(), &srv.addr);
    worker.queue_only();
    worker.cfg.lock().unwrap().min_free_memory_gb = 0;

    // A concurrent test's fork can briefly inherit the flock fd until exec.
    async fn wait_lock_free(w: &TasksWorker) {
        for _ in 0..40 {
            if w.hold_gpu_lock().is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    let cmd = "printf 'HANZO_MEASURES: [{\"category\":\"all\",\"metric\":\"score\",\"value\":0.91}]\\n'";

    // 1. A default queue job runs and leaves a local run.
    srv.queued.lock().unwrap().push((
        P3.into(),
        json!({
            "execution": { "workflowId": "q-default", "runId": "q-default" },
            "type": { "name": "hanzod.run" },
            "taskQueue": P3,
            "input": { "memory_gb": 0, "command": cmd }
        }),
    ));
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    let def_run = research.get_run("task_q-default").unwrap().unwrap();
    assert_eq!(def_run.status, "complete");

    // 2. The context a job names (--candidate / --study / --benchmark / --hypothesis) stays on
    //    the local run while the submitter's workspace and sandbox are ignored. A `sync_cloud`
    //    and a score the command prints are read by nothing.
    wait_lock_free(&worker).await;
    srv.queued.lock().unwrap().push((
        P1.into(),
        json!({
            "execution": { "workflowId": "q-synced", "runId": "q-synced" },
            "type": { "name": "hanzod.run" },
            "taskQueue": P1,
            "input": {
                "memory_gb": 0,
                "command": cmd,
                "candidate_id": "cand-101",
                "study_id": "study-7",
                "system": "zen7",
                "benchmark": "zen7-eval",
                "hypothesis_id": "hyp-3",
                "sync_cloud": true,
                "workspace": "/tmp/must-be-ignored",
                "sandbox": "hanzo-vm"
            }
        }),
    ));
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    let kept = research.get_run("task_q-synced").unwrap().unwrap();
    assert_eq!(kept.status, "complete", "error={:?}", kept.error);
    assert_eq!(kept.candidate_id.as_deref(), Some("cand-101"));
    assert_eq!(kept.study_id.as_deref(), Some("study-7"));
    assert_eq!(kept.hypothesis_id.as_deref(), Some("hyp-3"));
    assert_eq!(kept.benchmark, "zen7-eval");
    assert_ne!(kept.workspace, "/tmp/must-be-ignored");
    assert_eq!(kept.sandbox, "workspace");
    let record = serde_json::to_value(&kept).unwrap();
    assert!(record.get("measures").is_none() && record.get("cloud_synced").is_none(), "{record}");

    // 3. A retry keeps the checkpoint key but reserves another immutable row.
    wait_lock_free(&worker).await;
    srv.queued.lock().unwrap().push((P1.into(), json!({
        "execution":{"workflowId":"q-synced","runId":"q-synced"},
        "attempt":2,"type":{"name":"hanzod.run"},"taskQueue":P1,
        "input":{"memory_gb":0,"command":cmd,"benchmark":"zen7-eval","system":"zen7","study_id":"study-7"}
    })));
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    let retry = research.list_runs().unwrap().into_iter().next().unwrap(); // newest first
    assert!(retry.id.starts_with("attempt_") && retry.id.ends_with("_2"), "{}", retry.id);
    assert_eq!(retry.status, "complete");
    assert_ne!(retry.id, kept.id);

    // Nothing was filed with cloud, whatever the job asked.
    assert!(srv.research_runs.lock().unwrap().is_empty(), "a run was filed");
}

#[test]
fn capacity_admits_cpu_work_and_holds_gpu_work_while_the_gpu_is_offline() {
    use crate::capacity::Capacity;
    const GIB: u64 = 1 << 30;
    let job = |v: Value| v.as_object().unwrap().clone();
    let physical = Capacity { gpus: 1, cpus: 16, memory_bytes: 128 * GIB };
    let offline = Capacity { gpus: 0, cpus: 8, memory_bytes: 48 * GIB };

    // GPU offline: GPU work waits, CPU work (no backend, or CPU) runs.
    let gpu_job = job(json!({ "required_backend": "CUDA", "memory_gb": 8 }));
    assert_eq!(
        claim::capacity_mismatch(&gpu_job, physical, offline),
        Some(("capacity:gpu_offline".to_string(), 60))
    );
    assert_eq!(claim::capacity_mismatch(&gpu_job, physical, physical), None);
    assert_eq!(claim::capacity_mismatch(&job(json!({ "command": "make" })), physical, offline), None);
    assert_eq!(
        claim::capacity_mismatch(&job(json!({ "required_backend": "cpu", "cpus": 8 })), physical, offline),
        None
    );
    // A machine with no GPU is not "offline": the backend check answers for it.
    let cpu_box = Capacity { gpus: 0, ..physical };
    assert_eq!(claim::capacity_mismatch(&gpu_job, cpu_box, cpu_box), None);

    // Declared CPUs and memory are held against what is allowed now.
    assert_eq!(
        claim::capacity_mismatch(&job(json!({ "cpus": 9 })), physical, offline),
        Some(("capacity:cpus:9>8".to_string(), 30))
    );
    assert_eq!(
        claim::capacity_mismatch(&job(json!({ "memory_gb": 49 })), physical, offline),
        Some(("capacity:memory:49GB>48GB".to_string(), 30))
    );
    assert_eq!(claim::capacity_mismatch(&job(json!({ "memory_gb": 48 })), physical, offline), None);
    assert_eq!(
        claim::capacity_mismatch(&job(json!({ "min_memory_gb": 64 })), physical, offline),
        Some(("insufficient_memory:64GB".to_string(), 10))
    );
}

#[tokio::test]
async fn fleet_registration_advertises_capacity_with_the_physical_machine() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    let reg = worker.registration_payload("dgx-hanzod");
    assert_eq!(reg["physical"]["gpus"], 1);
    assert_eq!(reg["physical"]["cpus"], 20);
    assert_eq!(reg["physical"]["memory_bytes"], 128u64 << 30);
    let cap = worker.effective();
    assert_eq!(reg["cpus"], cap.cpus);
    assert_eq!(reg["memory"], cap.memory_bytes);
    assert_eq!(reg["gpus"].as_array().unwrap().len(), cap.gpus);
}

#[test]
fn cpu_only_jobs_do_not_wait_for_the_gpu() {
    use super::claim::needs_gpu;
    assert!(needs_gpu(&serde_json::json!({"command": "nvidia-smi"})));
    assert!(needs_gpu(&serde_json::json!({"required_backend": "CUDA"})));
    assert!(!needs_gpu(&serde_json::json!({"required_backend": "cpu"})));
    assert!(!needs_gpu(&serde_json::json!({"cpu_only": true})));
    assert!(needs_gpu(&serde_json::json!({"cpu_only": false})));
}

#[test]
fn only_the_owner_cloud_vouches_for_runs_on_the_host() {
    use super::claim::owner_submitted;
    assert!(owner_submitted(Some("sub-zach"), Some("sub-zach"), &[]));
    assert!(!owner_submitted(Some("sub-denis"), Some("sub-zach"), &[]));
    // No voucher is nobody's job, whatever the job's own input says.
    assert!(!owner_submitted(None, Some("sub-zach"), &[]));
    // Nobody signed in here owns anything, not even an empty voucher.
    assert!(!owner_submitted(Some("sub-zach"), None, &[]));
    assert!(!owner_submitted(Some(""), Some(""), &[]));
}

#[test]
fn a_machine_takes_only_its_own_work_unless_told_otherwise() {
    assert!(targeted_by_default(&json!({})));
    assert!(targeted_by_default(&json!({"enabled": true})));
    assert!(!targeted_by_default(&json!({"targeted_only": false})));
    assert!(accepts_org_members(&json!({})));
    assert!(accepts_org_members(&json!({"accept_org_members": true})));
    assert!(!accepts_org_members(&json!({"accept_org_members": false})));
    assert!(!accepts_others(&json!({})));
    assert!(accepts_others(&json!({"accept_others": true})));
    assert!(parse_trusted_submitters(&json!({})).is_empty());
    assert_eq!(
        parse_trusted_submitters(&json!({
            "trusted_submitters": [" sub-antje ", "", "   ", "sub-antje", "sub-zach", 42]
        })),
        vec!["sub-antje".to_string(), "sub-zach".to_string()]
    );
}

#[test]
fn only_the_owners_jobs_and_echo_are_run_without_an_opt_in() {
    use super::claim::foreign_refusal;
    let job = json!({"command": "true"});
    let (mine, theirs, nobody, owner) = (Some("sub-zach"), Some("sub-denis"), None, Some("sub-zach"));
    let now = 1_800_000_000;
    for ty in ["hanzod.run", "research.bench", "research.tick", "fn.run", "coding.run", "gen.run", "bot.run", "team.task"] {
        assert_eq!(foreign_refusal(ty, "gpu:dgx", &job, false, mine, None, owner, None, &[], &[], true, false, now), None, "{ty}: the owner's own");
        assert_eq!(foreign_refusal(ty, "gpu:dgx", &job, false, theirs, None, owner, None, &[], &[], true, false, now), Some("submitter_not_owner"), "{ty}: another person's");
        assert_eq!(foreign_refusal(ty, "gpu:dgx", &job, false, nobody, None, owner, None, &[], &[], true, false, now), Some("submitter_not_owner"), "{ty}: nobody's");
        assert_eq!(foreign_refusal(ty, "gpu:dgx", &job, false, mine, None, None, None, &[], &[], true, false, now), Some("submitter_not_owner"), "{ty}: no owner signed in");
    }
    assert_eq!(foreign_refusal("echo", "gpu:dgx", &job, false, theirs, None, owner, None, &[], &[], true, false, now), None);
    assert_eq!(foreign_refusal("echo", "gpu:dgx", &job, false, nobody, None, owner, None, &[], &[], true, false, now), None);
}

#[test]
fn another_persons_job_runs_after_an_opt_in_only_inside_the_vm() {
    use super::claim::foreign_refusal;
    let job = json!({"command": "true", "sandbox": "workspace", "workspace": "/"});
    let (theirs, nobody, owner) = (Some("sub-denis"), None, Some("sub-zach"));
    let now = 1_800_000_000;
    // A command off a queue runs in the VM whatever it asked for; so does anyone's.
    for ty in ["hanzod.run", "research.bench", "research.tick", "fn.run"] {
        assert_eq!(foreign_refusal(ty, "gpu:dgx", &job, false, theirs, None, owner, None, &[], &[], true, true, now), None, "{ty}");
        assert_eq!(foreign_refusal(ty, "gpu:dgx", &job, false, nobody, None, owner, None, &[], &[], true, true, now), None, "{ty}: unvouched");
    }
    // What runs on the host (a coding turn's tools, a bot's, a team's) is the owner's alone.
    for ty in ["coding.run", "gen.run", "bot.run", "team.task", "unheard.of"] {
        assert_eq!(foreign_refusal(ty, "gpu:dgx", &job, false, theirs, None, owner, None, &[], &[], true, true, now), Some("foreign_job_needs_vm"), "{ty}");
    }
    // A queue job runs where the operator put it: the host, unless a CPU job asked for the VM.
    assert_eq!(foreign_refusal("hanzod.run", "queue:dgx.p1", &job, true, theirs, None, owner, None, &[], &[], true, true, now), Some("foreign_job_needs_vm"));
    let gpu = json!({"command": "true", "gpu_count": 1, "sandbox": "hanzo-vm"});
    assert_eq!(foreign_refusal("hanzod.run", "queue:dgx.p1", &gpu, true, theirs, None, owner, None, &[], &[], true, true, now), Some("foreign_job_needs_vm"));
    let cpu = json!({"command": "true", "gpu_count": 0, "sandbox": "hanzo-vm"});
    assert_eq!(foreign_refusal("hanzod.run", "queue:dgx.p1", &cpu, true, theirs, None, owner, None, &[], &[], true, true, now), None);
}

#[test]
fn nobody_but_the_owner_picks_a_folder_or_a_sandbox() {
    use super::claim::{chosen_workspace, job_sandbox};
    let asks = json!({"workspace": "/home/zach", "dir": "/etc", "sandbox": "workspace"});
    assert_eq!(chosen_workspace(&asks, true).as_deref(), Some("/home/zach"));
    assert_eq!(chosen_workspace(&asks, false), None);
    assert_eq!(chosen_workspace(&json!({"dir": "/srv"}), true).as_deref(), Some("/srv"));
    assert_eq!(chosen_workspace(&json!({"dir": "/srv"}), false), None);

    // Off a queue, another person's job runs in the VM whatever it asks for.
    for asked in [json!({}), asks.clone(), json!({"sandbox": "hanzo-vm"}), json!({"sandbox": "host"})] {
        assert_eq!(job_sandbox(&asked, false, false, false).as_deref(), Some("hanzo-vm"));
    }
    // The owner's own job keeps their choice, and runs on the host when theirs to run.
    assert_eq!(job_sandbox(&json!({}), false, true, false), None);
    assert_eq!(job_sandbox(&asks, false, true, true).as_deref(), Some("workspace"));
    assert_eq!(
        job_sandbox(&json!({"sandbox": "hanzo-vm"}), false, true, true).as_deref(),
        Some("hanzo-vm")
    );
    // A queue job's sandbox is the operator's: the host, or a CPU VM it asked for.
    assert_eq!(job_sandbox(&asks, true, false, false).as_deref(), Some("workspace"));
    assert_eq!(
        job_sandbox(&json!({"gpu_count": 0, "sandbox": "hanzo-vm"}), true, false, false).as_deref(),
        Some("hanzo-vm")
    );
}

#[tokio::test]
async fn a_job_its_owner_did_not_send_is_released_unrun_unless_the_owner_opted_in() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.cfg.lock().unwrap().accept_others = false;
    let job = |id: &str, ty: &str, input: Value, vouched: Value| {
        (
            "gpu-jobs".to_string(),
            json!({
                "execution": { "workflowId": id, "runId": format!("r-{id}") },
                "type": { "name": ty },
                "taskQueue": "gpu-jobs",
                "input": input,
                "vouched": vouched,
            }),
        )
    };
    let denis = json!({"submitter": "sub-denis"});
    {
        let mut q = srv.queued.lock().unwrap();
        q.push(job("theirs", "hanzod.run", json!({"command": "true"}), denis.clone()));
        q.push(job("nobody", "research.bench", json!({"command": "true"}), Value::Null));
        q.push(job("agent", "coding.run", json!({"prompt": "list files", "workspace": "/"}), denis.clone()));
        // The job says the owner sent it. The input is the sender's to write, so it is not read.
        let owner = "sub-test-owner";
        q.push(job("forged", "hanzod.run", json!({"command": "true", "_submitter": owner}), denis.clone()));
        q.push(job("unvouched", "hanzod.run", json!({"command": "true", "_submitter": owner}), Value::Null));
        q.push(job("blank", "hanzod.run", json!({"command": "true"}), json!({"submitter": ""})));
    }
    for _ in 0..6 {
        let ran = worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap();
        assert!(!ran);
    }
    assert_eq!(srv.releases.load(Ordering::SeqCst), 6, "all six left for another machine");
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0, "yielded, never failed");
    assert!(srv.research_runs.lock().unwrap().is_empty(), "nothing ran");

    // With the owner's opt-in the machine takes another person's echo, and a command in
    // the VM, but not what would run on the host.
    worker.cfg.lock().unwrap().accept_others = true;
    srv.queued.lock().unwrap().push(job("echoed", "echo", json!({}), denis.clone()));
    worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap();
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    srv.queued.lock().unwrap().push(job("agent2", "coding.run", json!({"prompt": "list files"}), denis));
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.releases.load(Ordering::SeqCst), 7, "a coding turn is not run for another person");
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_job_cloud_vouches_for_as_the_owners_runs_and_every_report_carries_its_lease() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.cfg.lock().unwrap().accept_others = false;
    let job = |id: &str, ty: &str, input: Value| {
        (
            "gpu-jobs".to_string(),
            json!({
                "execution": { "workflowId": id, "runId": format!("r-{id}") },
                "type": { "name": ty },
                "taskQueue": "gpu-jobs",
                "input": input,
                "leaseToken": format!("held-{id}"),
                "vouched": {"submitter": "sub-test-owner"},
            }),
        )
    };
    {
        let mut q = srv.queued.lock().unwrap();
        q.push(job("done", "echo", json!({})));
        q.push(job("broken", "no.such.type", json!({})));
        q.push(job("later", "hanzod.run", json!({"command": "true", "required_backend": "METAL"})));
    }
    for _ in 0..3 {
        let _ = worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap();
    }
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 1);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1);
    let reports = srv.reports.lock().unwrap();
    assert_eq!(reports.len(), 3);
    for (path, body) in reports.iter() {
        let id = path.split('/').nth(6).unwrap();
        assert_eq!(body["leaseToken"], format!("held-{id}"), "{path}: the lease the claim holds");
        assert_eq!(body["identity"], "dgx-hanzod", "{path}");
    }
}

#[test]
fn a_heartbeat_carries_the_claimant_and_the_lease() {
    let beat = claim::heartbeat_body("dgx-hanzod", "held-1");
    assert_eq!(beat["identity"], "dgx-hanzod");
    assert_eq!(beat["leaseToken"], "held-1");
}

#[tokio::test]
async fn echo_runs_anywhere_with_no_opt_in() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.cfg.lock().unwrap().accept_others = false;
    srv.queued.lock().unwrap().push((
        "gpu-jobs".into(),
        json!({
            "execution": { "workflowId": "ping", "runId": "r-ping" },
            "type": { "name": "echo" },
            "taskQueue": "gpu-jobs",
            "input": {},
            "vouched": { "submitter": "sub-denis" }
        }),
    ));
    worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap();
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 0);
}

#[test]
fn claim_lease_provides_180s_tolerance_over_15s_heartbeat() {
    assert_eq!(CLAIM_LEASE_SECS, 180);
    assert!(
        CLAIM_LEASE_SECS >= JOB_HEARTBEAT_SECS * 8,
        "claim lease ({CLAIM_LEASE_SECS}s) must give >=8x margin over heartbeat ({JOB_HEARTBEAT_SECS}s)"
    );
}

#[test]
fn trusted_submitters_gate_authorizes_only_exact_vouched_entries() {
    use super::claim::{foreign_refusal, owner_submitted};
    let owner = Some("sub-owner");
    let trusted = vec![" sub-antje ".to_string(), "".to_string(), "   ".to_string()];
    let gpu_job = json!({"command": "nvidia-smi", "gpu_count": 1, "memory_gb": 16});
    let now = 1_800_000_000;

    // Default empty trusted_submitters still refuses foreign submitters with submitter_not_owner.
    assert!(!owner_submitted(Some("sub-antje"), owner, &[]));
    assert_eq!(
        foreign_refusal("hanzod.run", "queue:dgx.p1", &gpu_job, true, Some("sub-antje"), None, owner, None, &[], &[], true, false, now),
        Some("submitter_not_owner")
    );

    // Listed trusted submitter (trimmed exact match) is authorized for both queued and host jobs.
    assert!(owner_submitted(Some("sub-antje"), owner, &trusted));
    assert!(owner_submitted(Some(" sub-antje "), owner, &trusted));
    assert!(owner_submitted(Some("sub-antje"), None, &trusted));
    assert_eq!(
        foreign_refusal("hanzod.run", "queue:dgx.p1", &gpu_job, true, Some("sub-antje"), None, owner, None, &trusted, &[], true, false, now),
        None
    );
    assert_eq!(
        foreign_refusal("hanzod.run", "gpu:dgx", &gpu_job, false, Some("sub-antje"), None, owner, None, &trusted, &[], true, false, now),
        None
    );
    assert_eq!(
        foreign_refusal("coding.run", "gpu:dgx", &json!({"prompt": "hi"}), false, Some("sub-antje"), None, owner, None, &trusted, &[], true, false, now),
        None
    );

    // Signed-in owner remains authorized.
    assert!(owner_submitted(Some("sub-owner"), owner, &trusted));

    // Unvouched / empty sender is ALWAYS refused even when trusted_submitters has blank entries.
    assert!(!owner_submitted(None, owner, &trusted));
    assert!(!owner_submitted(Some(""), owner, &trusted));
    assert!(!owner_submitted(Some("   "), owner, &trusted));
    assert_eq!(
        foreign_refusal("hanzod.run", "queue:dgx.p1", &gpu_job, true, None, None, owner, None, &trusted, &[], true, false, now),
        Some("submitter_not_owner")
    );
    assert_eq!(
        foreign_refusal("hanzod.run", "gpu:dgx", &gpu_job, false, Some(""), None, owner, None, &trusted, &[], true, false, now),
        Some("submitter_not_owner")
    );

    // Other non-listed subs (including superstrings/prefixes) are still refused.
    for other in ["sub-denis", "sub-antje-2", "sub-antj"] {
        assert!(!owner_submitted(Some(other), owner, &trusted), "{other}");
        assert_eq!(
            foreign_refusal("hanzod.run", "queue:dgx.p1", &gpu_job, true, Some(other), None, owner, None, &trusted, &[], true, false, now),
            Some("submitter_not_owner"),
            "{other}"
        );
    }
}

#[tokio::test]
async fn trusted_submitters_end_to_end_admits_listed_gpu_host_jobs_and_refuses_unvouched_or_unlisted() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.cfg.lock().unwrap().accept_others = false;

    let make_job = |id: &str, tq: &str, input: Value, vouched: Value| {
        (
            tq.to_string(),
            json!({
                "execution": { "workflowId": id, "runId": format!("r-{id}") },
                "type": { "name": "hanzod.run" },
                "taskQueue": tq,
                "input": input,
                "vouched": vouched,
            }),
        )
    };

    // 1. Default empty trusted_submitters refuses foreign GPU/host job with submitter_not_owner.
    srv.queued.lock().unwrap().push(make_job(
        "default-foreign",
        P1,
        json!({"command": "true", "memory_gb": 0, "gpu_count": 1}),
        json!({"submitter": "sub-antje"}),
    ));
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1);
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
    {
        let reports = srv.reports.lock().unwrap();
        assert_eq!(reports.last().unwrap().1["reason"], "submitter_not_owner");
    }

    // 2. Opt-in via patch: trusted_submitters admits exact cloud-vouched sub for both
    //    GPU queue jobs and direct host jobs even while accept_others remains false.
    let patched = worker
        .apply_patch(
            WorkerConfigPatch {
                trusted_submitters: Some(vec![" sub-antje ".into(), "".into(), "sub-antje".into()]),
                ..Default::default()
            },
            false,
        )
        .unwrap();
    assert_eq!(patched["trusted_submitters"], json!(["sub-antje"]));

    srv.queued.lock().unwrap().push(make_job(
        "trusted-gpu-queue",
        P1,
        json!({"command": "true", "memory_gb": 0, "gpu_count": 1, "sync_cloud": false}),
        json!({"submitter": "sub-antje"}),
    ));
    srv.queued.lock().unwrap().push(make_job(
        "trusted-host",
        GPU,
        json!({"command": "true", "sync_cloud": false}),
        json!({"submitter": "sub-antje"}),
    ));
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1);

    // 3. Unvouched jobs (even with spoofed `_submitter` matching trusted sub or owner)
    //    and unlisted subs are STILL refused with submitter_not_owner.
    {
        let mut q = srv.queued.lock().unwrap();
        q.push(make_job(
            "spoofed-trusted-unvouched",
            P1,
            json!({"command": "true", "memory_gb": 0, "_submitter": "sub-antje"}),
            Value::Null,
        ));
        q.push(make_job(
            "spoofed-owner-unvouched",
            GPU,
            json!({"command": "true", "_submitter": "sub-test-owner"}),
            json!({"submitter": ""}),
        ));
        q.push(make_job(
            "unlisted-sub",
            P1,
            json!({"command": "true", "memory_gb": 0, "_submitter": "sub-antje"}),
            json!({"submitter": "sub-stranger"}),
        ));
    }
    let before_reports = srv.reports.lock().unwrap().len();
    for _ in 0..3 {
        assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    }
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 4);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
    let reports = srv.reports.lock().unwrap();
    for (_, body) in &reports[before_reports..] {
        assert_eq!(body["reason"], "submitter_not_owner");
    }
}

#[test]
fn trusted_submitters_config_load_and_persist_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("hanzod.json");
    let hw = HardwareInventory {
        hostname: "dgx".into(),
        os: "linux".into(),
        arch: "aarch64".into(),
        cpus: 20,
        cpu_model: "Cortex-X925".into(),
        memory_bytes: 128 << 30,
        cuda: "13.0".into(),
        driver: "580.178".into(),
        rocm: String::new(),
        gpus: vec![],
        backends: vec!["CPU".into(), "CUDA".into()],
    };

    // Missing file defaults trusted_submitters to empty.
    let default_cfg = load_worker_config_at(&cfg_path, &hw);
    assert!(default_cfg.trusted_submitters.is_empty());

    // Serde deserialization of WorkerConfig without trusted_submitters defaults to empty.
    let mut cfg_val = serde_json::to_value(&default_cfg).unwrap();
    cfg_val.as_object_mut().unwrap().remove("trusted_submitters");
    let deserialized: WorkerConfig = serde_json::from_value(cfg_val).unwrap();
    assert!(deserialized.trusted_submitters.is_empty());

    // Persist populated trusted_submitters and reload cleanly.
    let mut to_save = default_cfg;
    to_save.trusted_submitters = normalize_trusted_submitters(vec![
        " sub-antje ".into(),
        "".into(),
        "sub-zach".into(),
        "sub-antje".into(),
    ]);
    persist_worker_config_at(&cfg_path, &to_save).unwrap();

    let raw: Value = serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
    assert_eq!(
        raw["tasks_worker"]["trusted_submitters"],
        json!(["sub-antje", "sub-zach"])
    );

    let reloaded = load_worker_config_at(&cfg_path, &hw);
    assert_eq!(
        reloaded.trusted_submitters,
        vec!["sub-antje".to_string(), "sub-zach".to_string()]
    );

    // Clearing trusted_submitters persists empty [] and reloads empty.
    let mut cleared = reloaded;
    cleared.trusted_submitters.clear();
    persist_worker_config_at(&cfg_path, &cleared).unwrap();
    let reloaded_empty = load_worker_config_at(&cfg_path, &hw);
    assert!(reloaded_empty.trusted_submitters.is_empty());
}

#[test]
fn trusted_grants_scope_queue_act_type_expiry_and_revocation() {
    use super::claim::{foreign_refusal, queue_matches_pattern};

    // Queue pattern matching: exact + non-empty suffix wildcard; empty and bare "*" fail closed.
    assert!(queue_matches_pattern("gpu:dgx", "gpu:dgx"));
    assert!(!queue_matches_pattern("gpu:dgx", "gpu:dgx.high"));
    assert!(!queue_matches_pattern("gpu:dgx", "gpu:evo"));
    assert!(queue_matches_pattern("queue:dgx.*", "queue:dgx.p1"));
    assert!(queue_matches_pattern("queue:dgx.*", "queue:dgx.p4"));
    assert!(!queue_matches_pattern("queue:dgx.*", "queue:dgx."));
    assert!(!queue_matches_pattern("queue:dgx.*", "queue:evo.p1"));
    assert!(!queue_matches_pattern("*", "gpu:dgx"));
    assert!(!queue_matches_pattern("", "gpu:dgx"));
    assert!(!queue_matches_pattern("gpu:dgx", ""));

    let owner = Some("sub-zach");
    let sub_a = "b474eaa5-e000-474d-b317-c37bbd9a6945";
    let job = json!({"command": "nvidia-smi", "memory_gb": 16});
    let exp_ts = "2026-12-31T00:00:00Z";
    let exp_secs = parse_rfc3339_utc_secs(exp_ts).unwrap();
    let before_exp = exp_secs - 60;

    // 1. Scoped grant with explicit act_types: allows matching queue + act_type, rejects out-of-scope queue/act_type.
    let explicit_grant = vec![TrustedGrant {
        sub: format!(" {sub_a} "),
        queues: vec!["gpu:dgx".into(), "queue:dgx.*".into()],
        act_types: vec!["hanzod.run".into(), "research.bench".into()],
        expires_at: Some(exp_ts.into()),
        revoked: false,
        label: Some("a@hanzo.ai DGX".into()),
        granted_by: Some("hanzo/zach".into()),
        created_at: Some("2026-12-20T00:00:00Z".into()),
    }];

    assert_eq!(
        foreign_refusal("hanzod.run", "gpu:dgx", &job, false, Some(sub_a), None, owner, None, &[], &explicit_grant, true, false, before_exp),
        None
    );
    assert_eq!(
        foreign_refusal("research.bench", "gpu:dgx", &job, false, Some(sub_a), None, owner, None, &[], &explicit_grant, true, false, before_exp),
        None
    );
    assert_eq!(
        foreign_refusal("hanzod.run", "queue:dgx.p1", &job, true, Some(sub_a), None, owner, None, &[], &explicit_grant, true, false, before_exp),
        None
    );
    assert_eq!(
        foreign_refusal("hanzod.run", "queue:dgx.p4", &job, true, Some(sub_a), None, owner, None, &[], &explicit_grant, true, false, before_exp),
        None
    );

    // Out-of-scope queues -> grant_scope_mismatch.
    for bad_q in ["gpu:evo", "gpu:dgx.high", "queue:evo.p1", "queue:any.p1", "gpu-jobs"] {
        assert_eq!(
            foreign_refusal("hanzod.run", bad_q, &job, bad_q.starts_with("queue:"), Some(sub_a), None, owner, None, &[], &explicit_grant, true, false, before_exp),
            Some("grant_scope_mismatch"),
            "queue={bad_q}"
        );
    }

    // Out-of-scope activity types (including coding.run and ungranted fn.run) -> grant_scope_mismatch.
    for bad_act in ["coding.run", "gen.run", "bot.run", "team.task", "fn.run", "research.tick"] {
        assert_eq!(
            foreign_refusal(bad_act, "gpu:dgx", &job, false, Some(sub_a), None, owner, None, &[], &explicit_grant, true, false, before_exp),
            Some("grant_scope_mismatch"),
            "act={bad_act}"
        );
    }

    // 2. Empty act_types defaults strictly to safe compute COMMANDS only, NEVER coding.run/gen.run/bot.run/team.task.
    let default_acts_grant = vec![TrustedGrant {
        sub: sub_a.into(),
        queues: vec!["gpu:dgx".into()],
        act_types: vec![],
        expires_at: None,
        revoked: false,
        label: None,
        granted_by: None,
        created_at: None,
    }];
    for safe in ["hanzod.run", "research.bench", "research.tick", "fn.run"] {
        assert_eq!(
            foreign_refusal(safe, "gpu:dgx", &job, false, Some(sub_a), None, owner, None, &[], &default_acts_grant, true, false, before_exp),
            None,
            "{safe}"
        );
    }
    for unsafe_act in ["coding.run", "gen.run", "bot.run", "team.task", "unknown.act"] {
        assert_eq!(
            foreign_refusal(unsafe_act, "gpu:dgx", &job, false, Some(sub_a), None, owner, None, &[], &default_acts_grant, true, false, before_exp),
            Some("grant_scope_mismatch"),
            "{unsafe_act}"
        );
    }

    // 3. Empty queues denies all queues (fail-closed!).
    let empty_queues = vec![TrustedGrant {
        sub: sub_a.into(),
        queues: vec![],
        act_types: vec!["hanzod.run".into()],
        expires_at: None,
        revoked: false,
        label: None,
        granted_by: None,
        created_at: None,
    }];
    assert_eq!(
        foreign_refusal("hanzod.run", "gpu:dgx", &job, false, Some(sub_a), None, owner, None, &[], &empty_queues, true, false, before_exp),
        Some("grant_scope_mismatch")
    );

    // 4. Expiry enforcement: now == expires_at and now > expires_at -> grant_expired.
    assert_eq!(
        foreign_refusal("hanzod.run", "gpu:dgx", &job, false, Some(sub_a), None, owner, None, &[], &explicit_grant, true, false, exp_secs),
        Some("grant_expired")
    );
    assert_eq!(
        foreign_refusal("hanzod.run", "gpu:dgx", &job, false, Some(sub_a), None, owner, None, &[], &explicit_grant, true, false, exp_secs + 1),
        Some("grant_expired")
    );
    // Malformed expires_at fails closed as grant_expired.
    let malformed_exp = vec![TrustedGrant {
        expires_at: Some("not-a-timestamp".into()),
        ..explicit_grant[0].clone()
    }];
    assert_eq!(
        foreign_refusal("hanzod.run", "gpu:dgx", &job, false, Some(sub_a), None, owner, None, &[], &malformed_exp, true, false, before_exp),
        Some("grant_expired")
    );

    // 5. Immediate revocation -> grant_revoked (even when accept_others is true!).
    let revoked_grant = vec![TrustedGrant {
        revoked: true,
        ..explicit_grant[0].clone()
    }];
    assert_eq!(
        foreign_refusal("hanzod.run", "gpu:dgx", &job, false, Some(sub_a), None, owner, None, &[], &revoked_grant, true, false, before_exp),
        Some("grant_revoked")
    );
    assert_eq!(
        foreign_refusal("hanzod.run", "gpu:dgx", &job, false, Some(sub_a), None, owner, None, &[], &revoked_grant, true, true, before_exp),
        Some("grant_revoked")
    );

    // 6. Unvouched job (sender = None or empty, even with spoofed `_submitter`) -> submitter_not_owner.
    let spoofed = json!({"command": "true", "_submitter": sub_a});
    assert_eq!(
        foreign_refusal("hanzod.run", "gpu:dgx", &spoofed, false, None, None, owner, None, &[], &explicit_grant, true, false, before_exp),
        Some("submitter_not_owner")
    );
    assert_eq!(
        foreign_refusal("hanzod.run", "gpu:dgx", &spoofed, false, Some(""), None, owner, None, &[], &explicit_grant, true, false, before_exp),
        Some("submitter_not_owner")
    );
    assert_eq!(
        foreign_refusal("hanzod.run", "gpu:dgx", &spoofed, false, Some("sub-stranger"), None, owner, None, &[], &explicit_grant, true, false, before_exp),
        Some("submitter_not_owner")
    );
}

#[tokio::test]
async fn trusted_grants_end_to_end_scoped_gpu_execution_and_live_revocation() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, research, _) = build_test_worker(dir.path(), &srv.addr);
    worker.cfg.lock().unwrap().accept_others = false;
    let sub_a = "b474eaa5-e000-474d-b317-c37bbd9a6945";

    // Grant a@hanzo.ai scoped strictly to the device's gpu lane and queue:<device id>.* for hanzod.run & research.bench.
    let (saved, list) = worker
        .upsert_grant(
            TrustedGrant {
                sub: sub_a.into(),
                queues: vec![GPU.into(), P_ALL.into()],
                act_types: vec!["hanzod.run".into(), "research.bench".into()],
                expires_at: Some("2099-12-31T23:59:59Z".into()),
                revoked: false,
                label: Some("a@hanzo.ai DGX GPU eval".into()),
                granted_by: None,
                created_at: None,
            },
            "hanzo/zach",
            false,
        )
        .unwrap();
    assert_eq!(saved.sub, sub_a);
    assert_eq!(saved.granted_by.as_deref(), Some("hanzo/zach"));
    assert!(saved.created_at.is_some());
    assert_eq!(list.len(), 1);
    assert_eq!(worker.status_json()["trusted_grants"][0]["sub"], sub_a);

    let make_job = |id: &str, tq: &str, ty: &str, input: Value, vouched: Value| {
        (
            tq.to_string(),
            json!({
                "execution": { "workflowId": id, "runId": id },
                "type": { "name": ty },
                "taskQueue": tq,
                "input": input,
                "vouched": vouched,
            }),
        )
    };

    // 1. In-scope host GPU job on the gpu lane executes on host workspace, ignoring grantee-chosen workspace.
    srv.queued.lock().unwrap().push(make_job(
        "grant-gpu-dgx",
        GPU,
        "research.bench",
        json!({
            "command": "true",
            "workspace": "/tmp/must-be-ignored-for-grantee",
            "sync_cloud": false
        }),
        json!({"submitter": sub_a}),
    ));
    // 2. In-scope P1 queue job on the device P1 queue executes.
    srv.queued.lock().unwrap().push(make_job(
        "grant-queue-p1",
        P1,
        "hanzod.run",
        json!({"command": "true", "memory_gb": 0, "gpu_count": 1, "sync_cloud": false}),
        json!({"submitter": sub_a}),
    ));
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 0);
    let run = research.get_run("task_grant-gpu-dgx").unwrap().unwrap();
    assert_eq!(run.sandbox, "workspace");
    assert_ne!(run.workspace, "/tmp/must-be-ignored-for-grantee");

    // 3. Out-of-scope queue (gpu-jobs), out-of-scope act_type (coding.run), and unvouched spoof are refused.
    {
        let mut q = srv.queued.lock().unwrap();
        q.push(make_job(
            "wrong-queue",
            "gpu-jobs",
            "hanzod.run",
            json!({"command": "true"}),
            json!({"submitter": sub_a}),
        ));
        q.push(make_job(
            "wrong-act",
            GPU,
            "coding.run",
            json!({"prompt": "rm -rf /"}),
            json!({"submitter": sub_a}),
        ));
        q.push(make_job(
            "unvouched-spoof",
            GPU,
            "hanzod.run",
            json!({"command": "true", "_submitter": sub_a}),
            Value::Null,
        ));
    }
    let before = srv.reports.lock().unwrap().len();
    for _ in 0..3 {
        assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    }
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 3);
    {
        let reports = srv.reports.lock().unwrap();
        let reasons: Vec<&str> = reports[before..]
            .iter()
            .map(|(_, b)| b["reason"].as_str().unwrap_or(""))
            .collect();
        // the gpu lane is polled before gpu-jobs, so wrong-act & unvouched-spoof are claimed before wrong-queue.
        assert_eq!(
            reasons,
            vec!["grant_scope_mismatch", "submitter_not_owner", "grant_scope_mismatch"]
        );
    }

    // 4. Immediate live revocation without daemon restart: next in-scope job is refused with grant_revoked.
    let (revoked, _) = worker.revoke_grant(sub_a, false).unwrap();
    assert!(revoked.revoked);
    srv.queued.lock().unwrap().push(make_job(
        "after-revoke",
        GPU,
        "hanzod.run",
        json!({"command": "true"}),
        json!({"submitter": sub_a}),
    ));
    let before_rev = srv.reports.lock().unwrap().len();
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    assert_eq!(
        srv.reports.lock().unwrap()[before_rev].1["reason"],
        "grant_revoked"
    );

    // 5. Expired grant refused with grant_expired.
    worker
        .upsert_grant(
            TrustedGrant {
                sub: sub_a.into(),
                queues: vec![GPU.into()],
                act_types: vec!["hanzod.run".into()],
                expires_at: Some("2020-01-01T00:00:00Z".into()),
                revoked: false,
                label: None,
                granted_by: None,
                created_at: None,
            },
            "hanzo/zach",
            false,
        )
        .unwrap();
    srv.queued.lock().unwrap().push(make_job(
        "after-expire",
        GPU,
        "hanzod.run",
        json!({"command": "true"}),
        json!({"submitter": sub_a}),
    ));
    let before_exp = srv.reports.lock().unwrap().len();
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(
        srv.reports.lock().unwrap()[before_exp].1["reason"],
        "grant_expired"
    );
}

#[test]
fn trusted_grants_config_load_and_persist_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("hanzod.json");
    let hw = HardwareInventory {
        hostname: "dgx".into(),
        os: "linux".into(),
        arch: "aarch64".into(),
        cpus: 20,
        cpu_model: "Cortex-X925".into(),
        memory_bytes: 128 << 30,
        cuda: "13.0".into(),
        driver: "580.178".into(),
        rocm: String::new(),
        gpus: vec![],
        backends: vec!["CPU".into(), "CUDA".into()],
    };

    // Missing file defaults trusted_grants to empty.
    let default_cfg = load_worker_config_at(&cfg_path, &hw);
    assert!(default_cfg.trusted_grants.is_empty());

    // Serde deserialization of WorkerConfig without trusted_grants defaults to empty.
    let mut cfg_val = serde_json::to_value(&default_cfg).unwrap();
    cfg_val.as_object_mut().unwrap().remove("trusted_grants");
    let deserialized: WorkerConfig = serde_json::from_value(cfg_val).unwrap();
    assert!(deserialized.trusted_grants.is_empty());

    // Persist populated trusted_grants and reload cleanly.
    let grant = TrustedGrant {
        sub: "b474eaa5-e000-474d-b317-c37bbd9a6945".into(),
        queues: vec!["gpu:dgx".into(), "queue:dgx.*".into()],
        act_types: vec!["hanzod.run".into(), "research.bench".into(), "fn.run".into()],
        expires_at: Some("2099-12-31T23:59:59Z".into()),
        revoked: false,
        label: Some("a@hanzo.ai DGX".into()),
        granted_by: Some("hanzo/zach".into()),
        created_at: Some("2026-12-20T05:55:00Z".into()),
    };
    let mut to_save = default_cfg;
    to_save.trusted_grants = vec![grant.clone()];
    persist_worker_config_at(&cfg_path, &to_save).unwrap();

    let raw: Value = serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
    assert_eq!(raw["tasks_worker"]["trusted_grants"].as_array().unwrap().len(), 1);
    assert_eq!(raw["tasks_worker"]["trusted_grants"][0]["sub"], grant.sub);

    let reloaded = load_worker_config_at(&cfg_path, &hw);
    assert_eq!(reloaded.trusted_grants, vec![grant]);
}

fn build_named_test_worker(
    dir: &std::path::Path,
    api: &str,
    worker_id: &str,
    hostname: &str,
    tiers: Vec<String>,
) -> Arc<TasksWorker> {
    let ledger = Arc::new(Ledger::open(dir.join("ledger")));
    let pins = Arc::new(Pins::load(&dir.join("pins.json")));
    let engine = Arc::new(Engine::new(pins));
    let notify = Arc::new(Notify::new());
    let dev = Arc::new(Dev::with_notify(
        ledger.clone(),
        Some(engine.clone()),
        notify.clone(),
    ));
    let research = Arc::new(
        Research::with_db_path_and_notify(
            dir.join("research.sqlite"),
            ledger.clone(),
            notify.clone(),
        )
        .allow_workspace_for_test(),
    );
    let bot = Arc::new(Bot::with_db_path(
        dir.join("bot.sqlite"),
        ledger.clone(),
        engine.clone(),
        Some(api.into()),
    ));
    let upstream = Arc::new(Mutex::new(None));
    let team = Arc::new(Team::with_db_path(
        dir.join("team.sqlite"),
        ledger.clone(),
        upstream.clone(),
        Some(api.into()),
    ));
    let cluster = ClusterCore::new(ledger, upstream);

    let hw = HardwareInventory {
        hostname: hostname.into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        cpus: 16,
        cpu_model: "EPYC".into(),
        memory_bytes: 128 << 30,
        cuda: "12.8".into(),
        driver: "570.0".into(),
        rocm: String::new(),
        gpus: vec![],
        backends: vec!["CPU".into(), "CUDA".into()],
    };
    let cfg = WorkerConfig {
        enabled: true,
        cloud_api: api.to_string(),
        worker_id: worker_id.into(),
        when_idle_only: false,
        targeted_only: true,
        max_gpu_util_pct: 75.0,
        probe_gpu_util: false,
        max_job_memory_gb: None,
        min_free_memory_gb: 0,
        min_free_disk_gb: None,
        queue_only: false,
        p1_reserve_gb: 0,
        gpu_lock_path: None,
        tiers,
        force_busy_reason: None,
        owner_runs: true,
        cpu_slots: 4,
        accept_org_members: true,
        accept_others: false,
        trusted_submitters: vec![],
        trusted_grants: vec![],
        compat_legacy_gpu_jobs: true,
    };
    TasksWorker::for_test(
        cfg,
        hw,
        dev,
        research,
        bot,
        team,
        engine,
        cluster,
        notify,
        "test-jwt-token",
        dir.join("gpu.lock"),
    )
}

#[tokio::test]
async fn placement_requires_a_recent_idle_poll_of_the_registered_gpu_queue() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let worker = build_named_test_worker(dir.path(), &srv.addr, "dgx", "dgx", vec!["normal".into()]);
    let cfg = worker.cfg.lock().unwrap().clone();
    assert!(worker.placement(&cfg).await.is_null());
    for code in [204, 403, 404, 500, 204] {
        *srv.claim_status_overrides.lock().unwrap() = vec![(GPU.into(), code, String::new())];
        let poll = worker.poll_and_execute_once("test-jwt-token", 0).await;
        assert_eq!(poll.is_err(), code == 500);
        let card = worker.placement(&cfg).await;
        if code == 204 {
            assert_eq!(card["queue"], GPU);
        } else {
            assert!(card.is_null(), "advertised after HTTP {code}");
        }
    }
    worker.state.lock().unwrap().idle_queue = Some((GPU_HIGH.into(), Instant::now()));
    assert!(worker.placement(&cfg).await.is_null());
    worker.state.lock().unwrap().idle_queue = Some((
        GPU.into(),
        Instant::now() - Duration::from_secs(2 * HEARTBEAT_SECS),
    ));
    assert!(worker.placement(&cfg).await.is_null());
}

#[tokio::test]
async fn poll_skips_403_forbidden_queue_and_claims_subsequent_queue() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let worker = build_named_test_worker(
        dir.path(),
        &srv.addr,
        "dgx",
        "dgx",
        vec!["p1".into(), "normal".into()],
    );
    assert_eq!(
        worker.claim_queues(),
        vec![P1.to_string(), GPU.to_string(), format!("hanzod:{DEVICE}")]
    );

    // 1. The P1 queue returns HTTP 403 while the gpu lane has a valid activity.
    // Polling must skip the 403 and execute it.
    srv.claim_status_overrides.lock().unwrap().push((
        P1.into(),
        403,
        r#"{"error":"queue owned by another user"}"#.into(),
    ));
    srv.queued.lock().unwrap().push((
        GPU.into(),
        json!({
            "execution": { "workflowId": "dgx-job-1", "runId": "run-1" },
            "type": { "name": "echo" },
            "taskQueue": GPU,
            "input": { "msg": "hello-dgx" }
        }),
    ));

    let ran = worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .expect("403 on a queue must not abort poll_and_execute_once");
    assert!(ran, "must claim and execute valid activity on the gpu lane");
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert_eq!(*srv.polled_queues.lock().unwrap(), vec![P1, GPU]);
    assert!(
        worker.status_json()["last_error"].is_null(),
        "partial 403 must not pollute last_error when other queues are claimable"
    );

    // 2. When EVERY queue returns 403, poll_and_execute_once returns Ok(false) (no tight spin)
    // and records a clean last_error.
    {
        let mut overrides = srv.claim_status_overrides.lock().unwrap();
        overrides.clear();
        overrides.push((
            "*".into(),
            403,
            r#"{"error":"all queues forbidden"}"#.into(),
        ));
    }
    let ran_all_403 = worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .expect("all-403 must return Ok(false), not Err");
    assert!(!ran_all_403);
    let last_err = worker.status_json()["last_error"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(
        last_err.contains("HTTP 403"),
        "expected HTTP 403 in last_error, got: {last_err:?}"
    );
}

#[tokio::test]
async fn poll_propagates_401_unauthorized_error_fail_closed() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let worker = build_named_test_worker(
        dir.path(),
        &srv.addr,
        "dgx",
        "dgx",
        vec!["p1".into(), "normal".into()],
    );

    // The first queue returns 401 (expired/invalid credentials), while the gpu lane has a queued job.
    srv.claim_status_overrides.lock().unwrap().push((
        P1.into(),
        401,
        r#"{"error":"token expired"}"#.into(),
    ));
    srv.queued.lock().unwrap().push((
        GPU.into(),
        json!({
            "execution": { "workflowId": "should-not-run", "runId": "run-1" },
            "type": { "name": "echo" },
            "taskQueue": GPU,
            "input": { "msg": "must-not-execute" }
        }),
    ));

    let err = worker
        .poll_and_execute_once("expired-jwt-token", 0)
        .await
        .expect_err("HTTP 401 must fail closed and propagate Err");
    assert!(
        err.contains("HTTP 401"),
        "expected HTTP 401 in error, got: {err:?}"
    );
    assert_eq!(
        *srv.polled_queues.lock().unwrap(),
        vec![P1],
        "must stop immediately on 401 without polling subsequent queues"
    );
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
}

/// A research job that runs until `release-<id>` exists, and says so by creating
/// `started-<id>` first. `extra` is merged into its input.
fn held_job(id: &str, dir: &std::path::Path, extra: Value) -> (String, Value) {
    let d = dir.display();
    let mut input = json!({
        "benchmark": "slots",
        "command": format!(
            "touch {d}/started-{id}; while [ ! -e {d}/release-{id} ]; do sleep 0.05; done"
        ),
        "sandbox": "workspace",
        "sync_cloud": false
    });
    input.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
    (
        GPU.to_string(),
        json!({
            "execution": { "workflowId": id, "runId": format!("r-{id}") },
            "type": { "name": "research.bench" },
            "taskQueue": GPU,
            "input": input
        }),
    )
}

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ok() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn cpu() -> Value {
    json!({ "required_backend": "CPU" })
}

fn release(dir: &std::path::Path, id: &str) {
    std::fs::write(dir.join(format!("release-{id}")), "").unwrap();
}

fn started(dir: &std::path::Path, id: &str) -> bool {
    dir.join(format!("started-{id}")).exists()
}

#[tokio::test]
async fn a_cpu_job_runs_to_the_end_while_a_gpu_job_holds_the_lease() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    srv.queued.lock().unwrap().push(held_job("tick", dir.path(), json!({})));
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("the GPU job to start", || started(dir.path(), "tick")).await;

    srv.queued.lock().unwrap().push(held_job("short", dir.path(), cpu()));
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("the CPU job to start", || started(dir.path(), "short")).await;
    release(dir.path(), "short");
    until("the CPU job to complete", || srv.completes.load(Ordering::SeqCst) == 1).await;

    assert!(!dir.path().join("release-tick").exists(), "the GPU job is still running");
    release(dir.path(), "tick");
    until("the GPU job to complete", || srv.completes.load(Ordering::SeqCst) == 2).await;
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_second_gpu_job_is_released_unfailed_while_the_lease_is_held_then_runs() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    srv.queued.lock().unwrap().push(held_job("first", dir.path(), json!({})));
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("the first GPU job to start", || started(dir.path(), "first")).await;

    let second = held_job("second", dir.path(), json!({}));
    srv.queued.lock().unwrap().push(second.clone());
    assert!(!worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1, "released, not failed");
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
    assert!(!started(dir.path(), "second"), "it never ran");

    release(dir.path(), "first");
    until("the first GPU job to complete", || srv.completes.load(Ordering::SeqCst) == 1).await;
    // The server re-offers the released job; the lease is free again.
    srv.queued.lock().unwrap().push(second);
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("the second GPU job to start", || started(dir.path(), "second")).await;
    release(dir.path(), "second");
    until("the second GPU job to complete", || srv.completes.load(Ordering::SeqCst) == 2).await;
}

#[tokio::test]
async fn no_job_is_claimed_while_every_slot_is_taken() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    // Two CPU slots and the GPU lease.
    for id in ["c1", "c2"] {
        srv.queued.lock().unwrap().push(held_job(id, dir.path(), cpu()));
        assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
        until("a CPU job to start", || started(dir.path(), id)).await;
    }
    srv.queued.lock().unwrap().push(held_job("g1", dir.path(), json!({})));
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("the GPU job to start", || started(dir.path(), "g1")).await;
    assert_eq!(
        worker.status_json()["slots"],
        json!({ "cpu": { "limit": 2, "running": 2 }, "gpu": { "limit": 1, "running": 1 } })
    );

    let before = srv.claims.load(Ordering::SeqCst);
    srv.queued.lock().unwrap().push(held_job("c3", dir.path(), cpu()));
    assert!(!worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.claims.load(Ordering::SeqCst), before, "a full worker claims nothing");
    assert_eq!(srv.queued.lock().unwrap().len(), 1, "the job waits on the server");

    // A finished job gives its slot back.
    release(dir.path(), "c1");
    until("a slot to free", || srv.completes.load(Ordering::SeqCst) == 1).await;
    until("the slot to be given back", || worker.slots.take(false).map(drop).is_some()).await;
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("the third CPU job to start", || started(dir.path(), "c3")).await;
    for id in ["c2", "c3", "g1"] {
        release(dir.path(), id);
    }
    until("all jobs to complete", || srv.completes.load(Ordering::SeqCst) == 4).await;
}

#[tokio::test]
async fn the_running_loop_claims_a_short_job_behind_a_long_one() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    srv.queued.lock().unwrap().push(held_job("tick", dir.path(), json!({})));
    let handle = worker.spawn();
    until("the long job to start", || started(dir.path(), "tick")).await;

    srv.queued.lock().unwrap().push(held_job("short", dir.path(), cpu()));
    worker.wake();
    until("the short job to start", || started(dir.path(), "short")).await;
    release(dir.path(), "short");
    until("the short job to complete", || srv.completes.load(Ordering::SeqCst) == 1).await;
    assert!(!dir.path().join("release-tick").exists(), "the long job is still running");

    release(dir.path(), "tick");
    until("the long job to complete", || srv.completes.load(Ordering::SeqCst) == 2).await;
    worker.shutdown();
    let _ = handle.await;
}

#[tokio::test]
async fn a_research_run_that_is_not_the_workers_still_stops_the_claim() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, research, _) = build_test_worker(dir.path(), &srv.addr);

    srv.queued.lock().unwrap().push(held_job("long", dir.path(), json!({})));
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("the job to start", || started(dir.path(), "long")).await;

    let someone_else = research.hold_active_guard();
    srv.queued.lock().unwrap().push(held_job("short", dir.path(), cpu()));
    assert!(!worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    assert_eq!(worker.status_json()["busy_reason"], "active_research_run");
    assert_eq!(srv.queued.lock().unwrap().len(), 1, "nothing was claimed");
    drop(someone_else);

    release(dir.path(), "long");
    until("the job to complete", || srv.completes.load(Ordering::SeqCst) == 1).await;
}

#[test]
fn org_member_submitted_and_foreign_refusal_enforce_vouched_org_boundaries() {
    use super::claim::{foreign_refusal, org_member_submitted};

    // Exact cryptographically-vouched org match (ASCII case-insensitive) with non-empty sender.
    assert!(org_member_submitted(Some("sub-alice"), Some("hanzo"), Some("hanzo"), true));
    assert!(org_member_submitted(Some(" sub-alice "), Some(" HANZO "), Some("hanzo"), true));

    // Fail-closed on opt-out, missing sender, missing sender_org, unlinked worker_org, or cross-org.
    assert!(!org_member_submitted(Some("sub-alice"), Some("hanzo"), Some("hanzo"), false));
    assert!(!org_member_submitted(None, Some("hanzo"), Some("hanzo"), true));
    assert!(!org_member_submitted(Some(""), Some("hanzo"), Some("hanzo"), true));
    assert!(!org_member_submitted(Some("   "), Some("hanzo"), Some("hanzo"), true));
    assert!(!org_member_submitted(Some("sub-alice"), None, Some("hanzo"), true));
    assert!(!org_member_submitted(Some("sub-alice"), Some(""), Some("hanzo"), true));
    assert!(!org_member_submitted(Some("sub-alice"), Some("hanzo"), None, true));
    assert!(!org_member_submitted(Some("sub-alice"), Some("hanzo"), Some(""), true));
    assert!(!org_member_submitted(Some("sub-eve"), Some("other-org"), Some("hanzo"), true));

    let gpu_job = json!({"command": "nvidia-smi", "gpu_count": 1, "memory_gb": 16});
    let owner = Some("sub-zach");
    let now = 1_800_000_000;

    // Same-org member is authorized for inference, training, bench, fn, and run on org queues
    // even when accept_others == false and even on headless fleet nodes (owner == None).
    for ty in ["research.bench", "hanzod.run", "fn.run", "engine.serve", "studio.render", "coding.run", "gen.run"] {
        assert_eq!(
            foreign_refusal(ty, "gpu-jobs", &gpu_job, false, Some("sub-alice"), Some("hanzo"), owner, Some("hanzo"), &[], &[], true, false, now),
            None,
            "same-org member should be accepted on gpu-jobs for {ty}"
        );
        assert_eq!(
            foreign_refusal(ty, "queue:any.p3", &gpu_job, true, Some("sub-alice"), Some("hanzo"), None, Some("hanzo"), &[], &[], true, false, now),
            None,
            "same-org member should be accepted on headless fleet node for {ty}"
        );
    }

    // Cross-org, missing org, unvouched, unlinked worker, and opt-out MUST fail closed.
    assert_eq!(
        foreign_refusal("research.bench", "gpu-jobs", &gpu_job, false, Some("sub-eve"), Some("other"), owner, Some("hanzo"), &[], &[], true, false, now),
        Some("submitter_not_owner")
    );
    assert_eq!(
        foreign_refusal("hanzod.run", "queue:any.p3", &gpu_job, true, Some("sub-eve"), Some("other"), owner, Some("hanzo"), &[], &[], true, true, now),
        Some("foreign_job_needs_vm")
    );
    assert_eq!(
        foreign_refusal("research.bench", "gpu-jobs", &gpu_job, false, Some("sub-alice"), None, owner, Some("hanzo"), &[], &[], true, false, now),
        Some("submitter_not_owner")
    );
    assert_eq!(
        foreign_refusal("research.bench", "gpu-jobs", &json!({"command": "id", "_submitter": "sub-zach", "org": "hanzo"}), false, None, Some("hanzo"), owner, Some("hanzo"), &[], &[], true, false, now),
        Some("submitter_not_owner")
    );
    assert_eq!(
        foreign_refusal("research.bench", "gpu-jobs", &gpu_job, false, Some("sub-alice"), Some("hanzo"), owner, None, &[], &[], true, false, now),
        Some("submitter_not_owner")
    );
    assert_eq!(
        foreign_refusal("research.bench", "gpu-jobs", &gpu_job, false, Some("sub-alice"), Some("hanzo"), owner, Some("hanzo"), &[], &[], false, false, now),
        Some("submitter_not_owner")
    );

    // Explicit kill-switch revocation stays enforced even for a same-org member.
    let revoked = vec![TrustedGrant {
        sub: "sub-alice".into(),
        queues: vec!["gpu-jobs".into()],
        act_types: vec!["hanzod.run".into()],
        expires_at: None,
        revoked: true,
        label: None,
        granted_by: None,
        created_at: None,
    }];
    assert_eq!(
        foreign_refusal("hanzod.run", "gpu-jobs", &gpu_job, false, Some("sub-alice"), Some("hanzo"), owner, Some("hanzo"), &[], &revoked, true, false, now),
        Some("grant_revoked")
    );
}

#[tokio::test]
async fn same_org_members_run_on_org_queue_while_cross_org_unvouched_and_opt_out_fail_closed() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, research, _) = build_test_worker(dir.path(), &srv.addr);
    // accept_others is false; accept_org_members defaults to true (worker org is "hanzo").
    worker.cfg.lock().unwrap().accept_others = false;
    assert_eq!(worker.status_json()["accept_org_members"], json!(true));

    let make_job = |id: &str, ty: &str, input: Value, vouched: Value| {
        (
            "gpu-jobs".to_string(),
            json!({
                "execution": { "workflowId": id, "runId": id },
                "type": { "name": ty },
                "taskQueue": "gpu-jobs",
                "input": input,
                "vouched": vouched,
            }),
        )
    };

    // 1. Same-org teammate (sub-alice, org=hanzo) runs research.bench and hanzod.run on host GPU
    //    workspace, while non-owner arbitrary host workspace choice is still ignored.
    {
        let mut q = srv.queued.lock().unwrap();
        q.push(make_job(
            "org-bench",
            "research.bench",
            json!({
                "command": "true",
                "workspace": "/tmp/must-be-ignored-for-teammate",
                "sync_cloud": false
            }),
            json!({"submitter": "sub-alice", "org": "hanzo"}),
        ));
        q.push(make_job(
            "org-run",
            "hanzod.run",
            json!({"command": "true", "sync_cloud": false}),
            json!({"submitter": "sub-bob", "org": "HANZO"}),
        ));
    }
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 0);
    let run = research.get_run("task_org-bench").unwrap().unwrap();
    assert_eq!(run.sandbox, "workspace");
    assert_ne!(run.workspace, "/tmp/must-be-ignored-for-teammate");

    // 2. Cross-org, missing vouched.org, and unvouched/forged _submitter MUST be refused.
    {
        let mut q = srv.queued.lock().unwrap();
        q.push(make_job(
            "cross-org",
            "research.bench",
            json!({"command": "true"}),
            json!({"submitter": "sub-eve", "org": "other"}),
        ));
        q.push(make_job(
            "missing-org",
            "hanzod.run",
            json!({"command": "true"}),
            json!({"submitter": "sub-alice"}),
        ));
        q.push(make_job(
            "forged-unvouched",
            "hanzod.run",
            json!({"command": "true", "_submitter": "sub-test-owner", "org": "hanzo"}),
            Value::Null,
        ));
    }
    let before = srv.reports.lock().unwrap().len();
    for _ in 0..3 {
        assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    }
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 3);
    {
        let reports = srv.reports.lock().unwrap();
        let reasons: Vec<&str> = reports[before..]
            .iter()
            .map(|(_, b)| b["reason"].as_str().unwrap_or(""))
            .collect();
        assert_eq!(
            reasons,
            vec!["submitter_not_owner", "submitter_not_owner", "submitter_not_owner"]
        );
    }

    // 3. Opt-out via WorkerConfigPatch immediately reverts to strict single-owner mode.
    let patched = worker
        .apply_patch(
            WorkerConfigPatch {
                accept_org_members: Some(false),
                ..Default::default()
            },
            false,
        )
        .unwrap();
    assert_eq!(patched["accept_org_members"], json!(false));
    srv.queued.lock().unwrap().push(make_job(
        "after-opt-out",
        "research.bench",
        json!({"command": "true"}),
        json!({"submitter": "sub-alice", "org": "hanzo"}),
    ));
    let before_opt_out = srv.reports.lock().unwrap().len();
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 4);
    assert_eq!(
        srv.reports.lock().unwrap()[before_opt_out].1["reason"],
        "submitter_not_owner"
    );
}

#[test]
fn accept_org_members_config_defaults_true_and_round_trips_opt_out() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("hanzod.json");
    let hw = HardwareInventory {
        hostname: "dgx".into(),
        os: "linux".into(),
        arch: "aarch64".into(),
        cpus: 20,
        cpu_model: "Cortex-X925".into(),
        memory_bytes: 128 << 30,
        cuda: String::new(),
        driver: String::new(),
        rocm: String::new(),
        gpus: vec![],
        backends: vec!["CPU".into()],
    };

    // Missing config defaults accept_org_members to true.
    let default_cfg = load_worker_config_at(&cfg_path, &hw);
    assert!(default_cfg.accept_org_members);

    // Serde deserialization of WorkerConfig without accept_org_members defaults to true.
    let mut cfg_val = serde_json::to_value(&default_cfg).unwrap();
    cfg_val.as_object_mut().unwrap().remove("accept_org_members");
    let deserialized: WorkerConfig = serde_json::from_value(cfg_val).unwrap();
    assert!(deserialized.accept_org_members);

    // Opt-out persists false and reloads false cleanly.
    let mut opt_out = default_cfg.clone();
    opt_out.accept_org_members = false;
    persist_worker_config_at(&cfg_path, &opt_out).unwrap();
    let reloaded = load_worker_config_at(&cfg_path, &hw);
    assert!(!reloaded.accept_org_members);

    // Re-enabling persists true and reloads true cleanly.
    let mut opt_in = reloaded;
    opt_in.accept_org_members = true;
    persist_worker_config_at(&cfg_path, &opt_in).unwrap();
    let reloaded_on = load_worker_config_at(&cfg_path, &hw);
    assert!(reloaded_on.accept_org_members);
}

fn build_multi_gpu_test_worker(
    dir: &std::path::Path,
    api: &str,
    gpu_count: usize,
    backend: &str,
) -> (Arc<TasksWorker>, Arc<Research>) {
    let ledger = Arc::new(Ledger::open(dir.join("ledger")));
    let pins = Arc::new(Pins::load(&dir.join("pins.json")));
    let engine = Arc::new(Engine::new(pins));
    let notify = Arc::new(Notify::new());
    let dev = Arc::new(Dev::with_notify(
        ledger.clone(),
        Some(engine.clone()),
        notify.clone(),
    ));
    let research = Arc::new(
        Research::with_db_path_and_notify(
            dir.join("research.sqlite"),
            ledger.clone(),
            notify.clone(),
        )
        .allow_workspace_for_test(),
    );
    let bot = Arc::new(Bot::with_db_path(
        dir.join("bot.sqlite"),
        ledger.clone(),
        engine.clone(),
        Some(api.into()),
    ));
    let upstream = Arc::new(Mutex::new(None));
    let team = Arc::new(Team::with_db_path(
        dir.join("team.sqlite"),
        ledger.clone(),
        upstream.clone(),
        Some(api.into()),
    ));
    let cluster = ClusterCore::new(ledger, upstream);

    let (arch, name, mem) = if backend == "ROCM" {
        ("gfx942", "AMD Instinct MI300X", "196608 MiB")
    } else {
        ("sm_90", "NVIDIA H200", "144384 MiB")
    };
    let gpus = (0..gpu_count)
        .map(|i| GpuInventory {
            name: name.into(),
            memory_total: mem.into(),
            arch: arch.into(),
            unified: false,
            uuid: format!("GPU-multi-{i}"),
        })
        .collect();
    let hw = HardwareInventory {
        hostname: "multi-gpu".into(),
        os: "linux".into(),
        arch: "amd64".into(),
        cpus: 64,
        cpu_model: "EPYC".into(),
        memory_bytes: 512 << 30,
        cuda: if backend == "CUDA" { "12.8".into() } else { String::new() },
        driver: "570.124".into(),
        rocm: if backend == "ROCM" { "6.3".into() } else { String::new() },
        gpus,
        backends: vec!["CPU".into(), backend.into()],
    };
    let cfg = WorkerConfig {
        enabled: true,
        cloud_api: api.to_string(),
        worker_id: "multi-gpu".into(),
        when_idle_only: true,
        targeted_only: false,
        max_gpu_util_pct: 75.0,
        probe_gpu_util: false,
        max_job_memory_gb: None,
        min_free_memory_gb: 0,
        min_free_disk_gb: None,
        queue_only: false,
        p1_reserve_gb: 0,
        gpu_lock_path: None,
        tiers: vec![],
        force_busy_reason: None,
        owner_runs: true,
        cpu_slots: 4,
        accept_org_members: true,
        accept_others: true,
        trusted_submitters: vec![],
        trusted_grants: vec![],
        compat_legacy_gpu_jobs: true,
    };
    let worker = TasksWorker::for_test(
        cfg,
        hw,
        dev,
        research.clone(),
        bot,
        team,
        engine,
        cluster,
        notify,
        "test-jwt-token",
        dir.join("gpu.lock"),
    );
    (worker, research)
}

#[tokio::test]
async fn canonical_gpu_namespace_is_default_with_rolling_gpu_jobs_fallback() {
    assert_eq!(JOBS_NS, "gpu");
    assert_eq!(LEGACY_JOBS_NS, "gpu-jobs");

    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    assert_eq!(worker.registration_payload("dgx")["jobQueue"], "gpu");
    assert_eq!(worker.status_json()["namespace"], "gpu");
    assert_eq!(worker.status_json()["compat_legacy_gpu_jobs"], true);

    // 1. When jobs exist in BOTH canonical `gpu` and legacy `gpu-jobs`, canonical `gpu` wins first.
    srv.legacy_queued.lock().unwrap().push((
        "gpu-jobs".into(),
        json!({
            "execution": { "workflowId": "legacy-job-1", "runId": "r-leg-1" },
            "type": { "name": "echo" },
            "taskQueue": "gpu-jobs",
            "input": { "origin": "legacy" }
        }),
    ));
    srv.queued.lock().unwrap().push((
        "gpu:any".into(),
        json!({
            "execution": { "workflowId": "canonical-job-1", "runId": "r-can-1" },
            "type": { "name": "echo" },
            "taskQueue": "gpu:any",
            "input": { "origin": "canonical" }
        }),
    ));

    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    {
        let reports = srv.reports.lock().unwrap();
        assert!(
            reports[0].0.contains("/v1/workflow/namespaces/gpu/activities/canonical-job-1/r-can-1/complete"),
            "canonical job must complete on canonical gpu namespace: {:?}",
            reports[0].0
        );
    }

    // 2. Next poll: canonical `gpu` is empty, so compat_legacy_gpu_jobs=true falls back to `gpu-jobs`
    //    and reports completion back to `/v1/workflow/namespaces/gpu-jobs/...`.
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    {
        let reports = srv.reports.lock().unwrap();
        assert!(
            reports[1].0.contains("/v1/workflow/namespaces/gpu-jobs/activities/legacy-job-1/r-leg-1/complete"),
            "legacy job must complete on legacy gpu-jobs namespace: {:?}",
            reports[1].0
        );
    }

    // 3. Disabling compat_legacy_gpu_jobs stops polling `gpu-jobs` completely.
    worker
        .apply_patch(
            WorkerConfigPatch {
                compat_legacy_gpu_jobs: Some(false),
                ..Default::default()
            },
            false,
        )
        .unwrap();
    assert_eq!(worker.status_json()["compat_legacy_gpu_jobs"], false);
    srv.polled_claims.lock().unwrap().clear();
    srv.legacy_queued.lock().unwrap().push((
        "gpu-jobs".into(),
        json!({
            "execution": { "workflowId": "legacy-ignored", "runId": "r-ign" },
            "type": { "name": "echo" },
            "taskQueue": "gpu-jobs",
            "input": {}
        }),
    ));
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    assert!(
        srv.polled_claims
            .lock()
            .unwrap()
            .iter()
            .all(|(ns, _)| ns == "gpu"),
        "must never poll legacy gpu-jobs when compat_legacy_gpu_jobs is false: {:?}",
        srv.polled_claims.lock().unwrap()
    );
}

#[test]
fn multi_gpu_queue_matching_and_per_gpu_grant_scoping() {
    use super::claim::{foreign_refusal, queue_matches_pattern, resolve_target_gpu_index};

    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _) = build_multi_gpu_test_worker(dir.path(), &srv.addr, 2, "CUDA");

    let gpu0_id = crate::machine::gpu_id(DEVICE, 0);
    let gpu1_id = crate::machine::gpu_id(DEVICE, 1);
    assert!(is_gpu_id(&gpu0_id));
    assert_eq!(parse_gpu_id(&gpu0_id), Some((DEVICE, 0)));
    assert_eq!(parse_gpu_id(&gpu1_id), Some((DEVICE, 1)));
    assert!(!is_gpu_id(DEVICE));

    let queues = worker.claim_queues();
    let g0_q = format!("gpu:{gpu0_id}");
    let g1_q = format!("gpu:{gpu1_id}");
    let dev_q = format!("gpu:{DEVICE}");
    assert!(queues.contains(&g0_q), "missing {g0_q} in {queues:?}");
    assert!(queues.contains(&g1_q), "missing {g1_q} in {queues:?}");
    assert!(queues.contains(&dev_q), "missing {dev_q} in {queues:?}");
    assert!(queues.contains(&"gpu:any".to_string()), "missing gpu:any in {queues:?}");
    assert!(queues.contains(&"gpu".to_string()), "missing gpu in {queues:?}");

    // Per-GPU queues drain ahead of device-level and shared `gpu:any`.
    let pos_g0 = queues.iter().position(|q| q == &g0_q).unwrap();
    let pos_g1 = queues.iter().position(|q| q == &g1_q).unwrap();
    let pos_dev = queues.iter().position(|q| q == &dev_q).unwrap();
    let pos_any = queues.iter().position(|q| q == "gpu:any").unwrap();
    assert!(pos_g0 < pos_g1 && pos_g1 < pos_dev && pos_dev < pos_any);

    // Target GPU resolution across per-GPU, device-level, shared, input, and error paths.
    assert_eq!(resolve_target_gpu_index(&g0_q, &json!({}), Some(DEVICE), 2), Ok(Some(0)));
    assert_eq!(resolve_target_gpu_index(&format!("{g1_q}.high"), &json!({}), Some(DEVICE), 2), Ok(Some(1)));
    assert_eq!(resolve_target_gpu_index(&dev_q, &json!({}), Some(DEVICE), 2), Ok(None));
    assert_eq!(resolve_target_gpu_index("gpu:any", &json!({}), Some(DEVICE), 2), Ok(None));
    assert_eq!(resolve_target_gpu_index(&dev_q, &json!({"gpu_index": 1}), Some(DEVICE), 2), Ok(Some(1)));
    assert_eq!(resolve_target_gpu_index(&dev_q, &json!({"gpu_index": 2}), Some(DEVICE), 2), Err("gpu_index_out_of_range"));
    assert_eq!(
        resolve_target_gpu_index(&format!("gpu:{OTHER_DEVICE}-gpu0"), &json!({}), Some(DEVICE), 2),
        Err("device_mismatch")
    );

    // Scoped grant pinned to gpu0 admits gpu0 and refuses gpu1 and gpu:any.
    assert!(queue_matches_pattern(&g0_q, &g0_q));
    assert!(!queue_matches_pattern(&g0_q, &g1_q));
    assert!(!queue_matches_pattern(&format!("gpu:{DEVICE}*"), "gpu:any"));
    let grant = vec![TrustedGrant {
        sub: "sub-gpu0-user".into(),
        queues: vec![g0_q.clone()],
        act_types: vec!["hanzod.run".into()],
        expires_at: None,
        revoked: false,
        label: None,
        granted_by: None,
        created_at: None,
    }];
    let job = json!({"command": "nvidia-smi", "memory_gb": 16});
    assert_eq!(
        foreign_refusal("hanzod.run", &g0_q, &job, false, Some("sub-gpu0-user"), None, Some("sub-owner"), None, &[], &grant, true, false, 0),
        None
    );
    assert_eq!(
        foreign_refusal("hanzod.run", &g1_q, &job, false, Some("sub-gpu0-user"), None, Some("sub-owner"), None, &[], &grant, true, false, 0),
        Some("grant_scope_mismatch")
    );
    assert_eq!(
        foreign_refusal("hanzod.run", "gpu:any", &job, false, Some("sub-gpu0-user"), None, Some("sub-owner"), None, &[], &grant, true, false, 0),
        Some("grant_scope_mismatch")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn multi_gpu_lock_isolation_and_single_gpu_lock_compatibility() {
    use std::os::unix::io::AsRawFd;

    let base = std::path::Path::new("/tmp/hanzod-test/gpu.lock");
    // Single-GPU and 0-GPU hosts preserve `gpu.lock` verbatim.
    assert_eq!(gpu_lock_path_for_count(base, 0, Some(0)), base);
    assert_eq!(gpu_lock_path_for_count(base, 1, Some(0)), base);
    assert_eq!(gpu_lock_path_for_count(base, 1, None), base);
    // Multi-GPU hosts isolate each GPU into `gpu-<index>.lock`, keeping `gpu.lock` for whole-host.
    assert_eq!(
        gpu_lock_path_for_count(base, 2, Some(0)),
        std::path::PathBuf::from("/tmp/hanzod-test/gpu-0.lock")
    );
    assert_eq!(
        gpu_lock_path_for_count(base, 2, Some(1)),
        std::path::PathBuf::from("/tmp/hanzod-test/gpu-1.lock")
    );
    assert_eq!(gpu_lock_path_for_count(base, 2, None), base);

    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _) = build_multi_gpu_test_worker(dir.path(), &srv.addr, 2, "CUDA");
    assert_eq!(worker.status_json()["slots"]["gpu"]["limit"], 2);

    let g0_q = format!("gpu:{}", crate::machine::gpu_id(DEVICE, 0));
    let g1_q = format!("gpu:{}", crate::machine::gpu_id(DEVICE, 1));

    // Hold gpu-0.lock externally: GPU 0 job is released, GPU 1 job still runs and completes!
    let lock0_path = dir.path().join("gpu-0.lock");
    let holder0 = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .open(&lock0_path)
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(holder0.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );

    srv.queued.lock().unwrap().push((
        g0_q.clone(),
        json!({
            "execution": { "workflowId": "on-gpu0", "runId": "r-g0" },
            "type": { "name": "echo" },
            "taskQueue": g0_q,
            "input": {}
        }),
    ));
    srv.queued.lock().unwrap().push((
        g1_q.clone(),
        json!({
            "execution": { "workflowId": "on-gpu1", "runId": "r-g1" },
            "type": { "name": "echo" },
            "taskQueue": g1_q,
            "input": {}
        }),
    ));

    // First poll claims on-gpu0 -> gpu-0.lock is held -> released unfailed!
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1);
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);

    // Second poll claims on-gpu1 -> gpu-1.lock is free -> executes and completes!
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert!(dir.path().join("gpu-1.lock").exists());

    drop(holder0);

    // Concurrent GPU 0 and GPU 1 jobs both run at once while a second GPU 0 job is held off!
    let mk_held = |id: &str, tq: &str| {
        let d = dir.path().display();
        (
            tq.to_string(),
            json!({
                "execution": { "workflowId": id, "runId": format!("r-{id}") },
                "type": { "name": "research.bench" },
                "taskQueue": tq,
                "input": {
                    "benchmark": "multi-gpu",
                    "command": format!(
                        "touch {d}/started-{id}; while [ ! -e {d}/release-{id} ]; do sleep 0.05; done"
                    ),
                    "sandbox": "workspace",
                    "sync_cloud": false
                }
            }),
        )
    };
    srv.queued.lock().unwrap().push(mk_held("mg0", &g0_q));
    srv.queued.lock().unwrap().push(mk_held("mg1", &g1_q));
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("gpu0 job starts", || started(dir.path(), "mg0")).await;
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("gpu1 job starts concurrently", || started(dir.path(), "mg1")).await;
    assert_eq!(worker.status_json()["slots"]["gpu"]["running"], 2);

    release(dir.path(), "mg0");
    release(dir.path(), "mg1");
    until("both concurrent GPU jobs finish", || srv.completes.load(Ordering::SeqCst) == 3).await;
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn multi_gpu_visibility_scoping_sets_cuda_and_rocm_visible_devices() {
    use super::claim::gpu_visibility_env;

    let srv = MockTasksServer::start();
    let dir_cuda = tempfile::tempdir().unwrap();
    let (cuda_worker, _) = build_multi_gpu_test_worker(dir_cuda.path(), &srv.addr, 2, "CUDA");
    let dir_rocm = tempfile::tempdir().unwrap();
    let (rocm_worker, _) = build_multi_gpu_test_worker(dir_rocm.path(), &srv.addr, 2, "ROCM");
    let dir_single = tempfile::tempdir().unwrap();
    let (single_worker, _) = build_multi_gpu_test_worker(dir_single.path(), &srv.addr, 1, "CUDA");

    // Unit checks for CUDA, ROCm, untargeted, and single-GPU hosts.
    assert_eq!(
        gpu_visibility_env(&cuda_worker.hw, Some(1)),
        vec![("CUDA_VISIBLE_DEVICES".to_string(), "1".to_string())]
    );
    assert_eq!(
        gpu_visibility_env(&rocm_worker.hw, Some(0)),
        vec![("ROCR_VISIBLE_DEVICES".to_string(), "0".to_string())]
    );
    assert!(gpu_visibility_env(&cuda_worker.hw, None).is_empty());
    assert!(gpu_visibility_env(&single_worker.hw, Some(0)).is_empty());

    // End-to-end subprocess check: a job targeting gpu1 on a 2-GPU CUDA worker receives CUDA_VISIBLE_DEVICES=1.
    let marker = dir_cuda.path().join("visible-gpu.txt");
    let g1_q = format!("gpu:{}", crate::machine::gpu_id(DEVICE, 1));
    srv.queued.lock().unwrap().push((
        g1_q.clone(),
        json!({
            "execution": { "workflowId": "cuda-scope-1", "runId": "r-cs-1" },
            "type": { "name": "research.bench" },
            "taskQueue": g1_q,
            "input": {
                "benchmark": "cuda-scope",
                "command": format!("printf '%s' \"$CUDA_VISIBLE_DEVICES\" > '{}'", marker.display()),
                "sandbox": "workspace",
                "sync_cloud": false
            }
        }),
    ));
    assert!(cuda_worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "1");
}

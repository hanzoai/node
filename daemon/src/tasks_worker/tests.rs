// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;
use crate::ledger::Ledger;
use crate::pins::Pins;
use std::io::{Read, Write};
use std::net::TcpListener;

struct MockTasksServer {
    addr: String,
    queued: Arc<Mutex<Vec<(String, Value)>>>,
    claims: Arc<AtomicU64>,
    releases: Arc<AtomicU64>,
    fails: Arc<AtomicU64>,
    completes: Arc<AtomicU64>,
    fleet_regs: Arc<AtomicU64>,
    fleet_hbs: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

impl MockTasksServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let queued: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let claims = Arc::new(AtomicU64::new(0));
        let releases = Arc::new(AtomicU64::new(0));
        let fails = Arc::new(AtomicU64::new(0));
        let completes = Arc::new(AtomicU64::new(0));
        let fleet_regs = Arc::new(AtomicU64::new(0));
        let fleet_hbs = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let q_c = Arc::clone(&queued);
        let cl_c = Arc::clone(&claims);
        let rel_c = Arc::clone(&releases);
        let fl_c = Arc::clone(&fails);
        let cp_c = Arc::clone(&completes);
        let fr_c = Arc::clone(&fleet_regs);
        let fh_c = Arc::clone(&fleet_hbs);
        let st_c = Arc::clone(&stop);

        std::thread::spawn(move || {
            while !st_c.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                let mut buf = vec![0u8; 16 * 1024];
                let n = stream.read(&mut buf).unwrap_or(0);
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
                    let req_json: Value = serde_json::from_str(body_str).unwrap_or_default();
                    let want_q = req_json
                        .get("taskQueue")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let mut q = q_c.lock().unwrap();
                    if let Some(pos) = q.iter().position(|(tq, _)| tq == want_q) {
                        let (_, act) = q.remove(pos);
                        (200, act.to_string())
                    } else {
                        (204, String::new())
                    }
                } else if method == "POST" && path.ends_with("/release") {
                    rel_c.fetch_add(1, Ordering::SeqCst);
                    (200, r#"{"status":"ACTIVITY_TASK_STATE_SCHEDULED"}"#.to_string())
                } else if method == "POST" && path.ends_with("/complete") {
                    cp_c.fetch_add(1, Ordering::SeqCst);
                    (200, r#"{"status":"ACTIVITY_TASK_STATE_COMPLETED"}"#.to_string())
                } else if method == "POST" && path.ends_with("/fail") {
                    fl_c.fetch_add(1, Ordering::SeqCst);
                    (200, r#"{"status":"ACTIVITY_TASK_STATE_FAILED"}"#.to_string())
                } else if method == "GET" && path.contains("/workflows") {
                    (200, r#"{"executions":[]}"#.to_string())
                } else {
                    (200, r#"{"ok":true}"#.to_string())
                };

                let status_text = if status == 204 {
                    "204 No Content"
                } else {
                    "200 OK"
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
            claims,
            releases,
            fails,
            completes,
            fleet_regs,
            fleet_hbs,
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
        tiers: vec![],
        force_busy_reason: None,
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
        "gpu:dgx-hanzod".into(),
        json!({
            "execution": { "workflowId": "bench-1", "runId": "run-1" },
            "type": { "name": "research.bench" },
            "taskQueue": "gpu:dgx-hanzod",
            "input": {
                "benchmark": "arc-mini",
                "command": "printf '{\"measures\":[{\"metric\":\"score\",\"value\":1.0}]}\\n'",
                "sandbox": "workspace",
                "sync_cloud": false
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
async fn backend_mismatch_releases_without_failing() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    srv.queued.lock().unwrap().push((
        "gpu:dgx-hanzod".into(),
        json!({
            "execution": { "workflowId": "metal-only-1", "runId": "r-metal" },
            "type": { "name": "hanzod.run" },
            "taskQueue": "gpu:dgx-hanzod",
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
async fn claim_order_is_high_then_normal_then_low() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    let q = worker.claim_queues();
    assert_eq!(
        q,
        vec![
            "gpu:dgx-hanzod.high",
            "hanzod:dgx.high",
            "gpu-jobs.high",
            "gpu:dgx-hanzod",
            "hanzod:dgx",
            "gpu-jobs",
            "gpu:dgx-hanzod.low",
            "hanzod:dgx.low",
            "gpu-jobs.low",
        ]
    );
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
        q.push(("gpu:dgx-hanzod".into(), job("older-normal", "gpu:dgx-hanzod")));
        q.push(("gpu:dgx-hanzod.high".into(), job("newer-high", "gpu:dgx-hanzod.high")));
    }
    assert!(worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    let left: Vec<String> = srv.queued.lock().unwrap().iter().map(|(q, _)| q.clone()).collect();
    assert_eq!(left, vec!["gpu:dgx-hanzod".to_string()], "high ran first");
}

#[tokio::test]
async fn job_that_cannot_fit_waits_unfailed() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.queue_only();
    srv.queued.lock().unwrap().push((
        "queue:dgx".into(),
        json!({
            "execution": { "workflowId": "huge", "runId": "r-huge" },
            "type": { "name": "hanzod.run" },
            "taskQueue": "queue:dgx",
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
    worker.cfg.lock().unwrap().max_job_memory_gb = Some(8);
    srv.queued.lock().unwrap().push((
        "queue:dgx".into(),
        json!({
            "execution": { "workflowId": "big", "runId": "r-big" },
            "type": { "name": "hanzod.run" },
            "taskQueue": "queue:dgx",
            "input": { "memory_gb": 9, "command": "echo never" }
        }),
    ));
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn queue_only_worker_shares_no_queue_with_the_embedded_worker() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (embedded, _, _) = build_test_worker(dir.path(), &srv.addr);
    let dir2 = tempfile::tempdir().unwrap();
    let (queue, _, _) = build_test_worker(dir2.path(), &srv.addr);
    queue.queue_only();
    let e = embedded.claim_queues();
    let q = queue.claim_queues();
    assert!(q.iter().all(|n| n.starts_with("queue:")), "{q:?}");
    assert!(q.iter().all(|n| !e.contains(n)), "disjoint: {e:?} vs {q:?}");
    assert_eq!(q.first().unwrap(), "queue:dgx.high");
    assert_eq!(q.last().unwrap(), "queue:any.low");
}

#[tokio::test]
async fn a_device_serves_only_its_configured_tiers() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (w, _, _) = build_test_worker(dir.path(), &srv.addr);
    w.queue_only();
    w.cfg.lock().unwrap().tiers = vec!["low".into()];
    assert_eq!(w.claim_queues(), vec!["queue:dgx.low", "queue:any.low"]);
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
    let job = |id: &str, ty: &str, input: Value| {
        json!({
            "execution": { "workflowId": id, "runId": format!("r-{id}") },
            "type": { "name": ty },
            "taskQueue": "queue:dgx",
            "input": input
        })
    };
    {
        let mut q = srv.queued.lock().unwrap();
        q.push(("queue:dgx".into(), job("coding", "coding.run", json!({"prompt": "rm -rf"}))));
        q.push(("queue:dgx".into(), job("nomem", "hanzod.run", json!({"command": "true"}))));
        q.push(("queue:dgx".into(), job("floatmem", "hanzod.run", json!({"command": "true", "memory_gb": 30.5}))));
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
        "gpu:dgx-hanzod".into(),
        json!({
            "execution": { "workflowId": "x/../../../v1/iam/y", "runId": "r" },
            "type": { "name": "echo" },
            "taskQueue": "gpu:dgx-hanzod",
            "input": {}
        }),
    ));
    assert!(!worker.poll_and_execute_once("test-jwt-token", 0).await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 0);
}

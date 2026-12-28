// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Unit & integration tests covering:
//! 1. Unified-memory post-`MemAvailable` OS safety floor & unmanaged large-model deferral;
//! 2. A `hanzod.run` job never unloads the resident engine: it fits beside it or waits;
//! 3. Unix process-group (`-pgid`) teardown on `hanzod.run` timeout (zero surviving children);
//! 4. Reader-Writer multi-tenant GPU lease (4 default / 8 configured concurrent shared
//!    readers, 9th defers at cap, writer preference waits for drain, blocks new readers,
//!    kills `-pgid` on timeout).

use super::gpu_lease::{
    classify_gpu_job, unmanaged_large_model_conflict, GpuJobMode, GpuLeaseCoordinator,
    DEFAULT_MAX_SHARED_READERS_PER_MODEL,
};
use super::tests::{build_test_worker, MockTasksServer, GPU, P3};
use super::*;
use crate::memory_admission::{MemoryLeaseRecord, LARGE_MODEL_THRESHOLD_BYTES};
use serde_json::json;
use std::sync::atomic::AtomicUsize;

const GIB: usize = 1024 * 1024 * 1024;

fn write_ledger_leases(path: &std::path::Path, leases: &[MemoryLeaseRecord]) {
    let payload = json!({
        "version": 1,
        "host_total_bytes": 128usize * GIB,
        "host_budget_bytes": 108usize * GIB,
        "infra_reserve_bytes": 8usize * GIB,
        "leases": leases,
    });
    std::fs::write(path, serde_json::to_vec(&payload).unwrap()).unwrap();
}

#[test]
fn shared_reader_cap_defaults_to_four_and_scales_to_eight_via_patch() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    assert_eq!(
        worker.gpu_lease.max_readers(),
        DEFAULT_MAX_SHARED_READERS_PER_MODEL
    );
    assert_eq!(worker.status_json()["max_shared_readers_per_model"], 4);

    // At default cap 4: 4 readers admitted, 5th defers cleanly.
    let mut guards = Vec::new();
    for _ in 0..4 {
        guards.push(
            worker
                .gpu_lease
                .try_acquire_shared_with(36900, None)
                .expect("reader within default cap 4"),
        );
    }
    assert_eq!(
        worker.gpu_lease.try_acquire_shared_with(36900, None).err(),
        Some("shared_readers_at_cap")
    );
    drop(guards);

    // Control-plane live patch raises cap to 8 without restart.
    let updated = worker
        .apply_patch(
            WorkerConfigPatch {
                max_shared_readers_per_model: Some(8),
                ..Default::default()
            },
            false,
        )
        .unwrap();
    assert_eq!(updated["max_shared_readers_per_model"], 8);
    assert_eq!(worker.gpu_lease.max_readers(), 8);
}

#[tokio::test]
async fn eight_concurrent_shared_readers_admitted_and_ninth_defers_at_cap() {
    let coord = GpuLeaseCoordinator::new(8);

    let mut guards = Vec::new();
    for i in 0..8 {
        let g = coord
            .try_acquire_shared_with(36900, None)
            .unwrap_or_else(|e| panic!("reader {i} should be admitted: {e}"));
        assert_eq!(g.port(), 36900);
        assert_eq!(g.engine_url(), "http://127.0.0.1:36900");
        guards.push(g);
    }
    assert_eq!(coord.active_readers(), 8);
    assert!(!coord.can_admit_shared());

    // 9th reader defers cleanly at the cap.
    assert_eq!(
        coord.try_acquire_shared_with(36900, None).err(),
        Some("shared_readers_at_cap")
    );

    // Dropping one reader immediately opens a slot for the 9th.
    guards.pop();
    assert_eq!(coord.active_readers(), 7);
    let ninth = coord
        .try_acquire_shared_with(36900, None)
        .expect("9th reader admitted once one slot freed");
    assert_eq!(coord.active_readers(), 8);
    drop(ninth);
    drop(guards);
    assert_eq!(coord.active_readers(), 0);
}

#[tokio::test]
async fn exclusive_writer_waits_for_readers_to_drain_and_blocks_new_readers() {
    let coord = GpuLeaseCoordinator::new(8);
    let r1 = coord.try_acquire_shared_with(36900, None).unwrap();
    let r2 = coord.try_acquire_shared_with(36900, None).unwrap();

    // Launch exclusive writer while 2 readers are active.
    let writer_task = tokio::spawn({
        let c = Arc::clone(&coord);
        async move { c.acquire_exclusive(Duration::from_secs(5)).await }
    });

    // Wait until writer registers waiting intent (writer-preference).
    let waiting = crate::proc::until(Duration::from_secs(2), || {
        let c = Arc::clone(&coord);
        async move { c.waiting_writers() == 1 }
    })
    .await;
    assert!(waiting, "writer must register waiting_writers=1");
    assert!(
        !writer_task.is_finished(),
        "writer must wait for active readers"
    );

    // Writer preference: a new reader MUST be blocked immediately so writers never starve.
    assert_eq!(
        coord.try_acquire_shared_with(36900, None).err(),
        Some("gpu_writer_waiting")
    );

    // Drain active readers -> writer immediately acquires exclusive ownership.
    drop(r1);
    assert!(!writer_task.is_finished(), "still 1 reader active");
    drop(r2);

    let writer_guard = tokio::time::timeout(Duration::from_secs(2), writer_task)
        .await
        .expect("writer acquired after drain")
        .unwrap()
        .expect("exclusive lock ok");
    assert!(coord.writer_active());
    assert_eq!(coord.waiting_writers(), 0);

    // While writer runs, new readers are blocked with gpu_exclusive_active.
    assert_eq!(
        coord.try_acquire_shared_with(36900, None).err(),
        Some("gpu_exclusive_active")
    );

    // Releasing writer reopens shared reader admission.
    drop(writer_guard);
    assert!(!coord.writer_active());
    let r3 = coord
        .try_acquire_shared_with(36900, None)
        .expect("readers resume once writer drops");
    drop(r3);
}

#[tokio::test]
async fn unmanaged_large_model_in_ledger_defers_exclusive_gpu_job_cleanly() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    // Record a live peer large model (>= 8 GiB weights) using our own live PID so
    // `is_pid_alive` treats it as an active unmanaged peer (managed engine PID is None).
    write_ledger_leases(
        &worker.ledger_path,
        &[MemoryLeaseRecord {
            lease_id: "unmanaged-peer".into(),
            pid: std::process::id(),
            process_start_ticks: None,
            model_id: "peer-zen7-35b".into(),
            weights_bytes: LARGE_MODEL_THRESHOLD_BYTES.max(28 * GIB),
            kv_bytes: 2 * GIB,
            overhead_bytes: 2 * GIB,
            total_bytes: 32 * GIB,
            updated_at_unix: 1,
        }],
    );

    assert_eq!(
        unmanaged_large_model_conflict(&worker.ledger_path, None, 32),
        Some("large_model_active")
    );
    assert_eq!(
        unmanaged_large_model_conflict(&worker.ledger_path, None, 0),
        Some("large_model_active")
    );
    // Small sidecar (< 8 GiB) is not blocked by max_concurrent_large_models=1.
    assert_eq!(
        unmanaged_large_model_conflict(&worker.ledger_path, None, 2),
        None
    );

    srv.queued.lock().unwrap().push((
        GPU.into(),
        json!({
            "execution": { "workflowId": "gpu-excl-1", "runId": "r-1" },
            "type": { "name": "hanzod.run" },
            "taskQueue": GPU,
            "vouched": { "submitter": "sub-test-owner", "org": "hanzo" },
            "input": { "command": "echo should-defer", "memory_gb": 32 }
        }),
    ));

    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
    let reports = srv.reports.lock().unwrap();
    assert!(
        reports
            .iter()
            .any(|(p, b)| p.contains("/release") && b["reason"] == "large_model_active"),
        "expected clean large_model_active deferral, got {reports:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn hanzod_run_timeout_kills_entire_process_group_leaving_zero_surviving_children() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    let bg_pid_file = dir.path().join("orphan-bg.pid");
    let trap_pid_file = dir.path().join("orphan-trap.pid");
    let cmd = format!(
        "sleep 300 & echo $! > '{}'; \
         sh -c \"trap '' TERM; sleep 300\" & echo $! > '{}'; \
         sleep 300",
        bg_pid_file.display(),
        trap_pid_file.display(),
    );

    srv.queued.lock().unwrap().push((
        GPU.into(),
        json!({
            "execution": { "workflowId": "gpu-timeout-pgid", "runId": "r-pgid" },
            "type": { "name": "hanzod.run" },
            "taskQueue": GPU,
            "vouched": { "submitter": "sub-test-owner", "org": "hanzo" },
            "input": {
                "command": cmd,
                "max_compute_seconds": 1
            }
        }),
    ));

    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(srv.fails.load(Ordering::SeqCst), 1);
    let causes = srv.failure_causes.lock().unwrap().clone();
    assert!(
        causes
            .iter()
            .any(|c| c.contains("timed out") && c.contains("HIP-1403")),
        "expected HIP-1403 timeout failure, got {causes:?}"
    );

    let bg_pid: i32 = std::fs::read_to_string(&bg_pid_file)
        .expect("bg.pid written before timeout")
        .trim()
        .parse()
        .unwrap();
    let trap_pid: i32 = std::fs::read_to_string(&trap_pid_file)
        .expect("trap.pid written before timeout")
        .trim()
        .parse()
        .unwrap();

    // Verify ZERO surviving child processes after timeout teardown.
    assert_ne!(
        unsafe { libc::kill(bg_pid, 0) },
        0,
        "background child {bg_pid} must not survive hanzod.run timeout"
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
    assert_ne!(
        unsafe { libc::kill(trap_pid, 0) },
        0,
        "SIGTERM-trapping child {trap_pid} must not survive hanzod.run timeout"
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn jobs_run_beside_the_resident_engine_or_wait_and_never_unload_it() {
    use std::os::unix::fs::PermissionsExt;

    // Spin up a real fake `hanzo-engine` binary so we exercise REAL resident Engine start,
    // serving Flights, 8 concurrent shared readers receiving HANZO_ENGINE_URL, 9th deferral,
    // writer waiting for reader drain, -pgid kill on timeout, and the resident engine
    // staying up through all of it.
    let dir = tempfile::tempdir().unwrap();
    let bin_dir = dir.path().join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let model_file = dir.path().join("zen7-test.gguf");
    std::fs::write(&model_file, b"").unwrap();
    let free_port = crate::proc::free_port().unwrap();

    let fake_bin = bin_dir.join("hanzo-engine");
    let script = format!(
        r#"#!/usr/bin/env python3
import http.server, json, signal, sys

port = {free_port}
args = sys.argv[1:]
for i, a in enumerate(args):
    if a == "--port" and i + 1 < len(args):
        port = int(args[i + 1])
    elif a.startswith("--port="):
        port = int(a.split("=", 1)[1])

signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path == "/health":
            body = b"ok"
        elif self.path == "/v1/models":
            body = json.dumps({{"data": [{{"id": "zen7-test"}}]}}).encode()
        elif self.path == "/v1/learning/identity":
            body = json.dumps({{
                "model_id": "zen7-test",
                "loaded_models": ["zen7-test"],
                "base_model_sha256": "11" * 32,
                "weights_sha256": "22" * 32,
                "identity_sha256": "33" * 32,
                "binary_sha256": "44" * 32,
                "weights_scheme": "sharded-manifest",
                "git_dirty": False,
                "git_rev": "ab" * 20,
                "runtime_state": [],
                "engine_version": "1.0.0",
            }}).encode()
        else:
            self.send_response(404); self.end_headers(); return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        if ln > 0:
            self.rfile.read(ln)
        body = json.dumps({{"choices": [{{"message": {{"content": "ok"}}}}]}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
"#
    );
    std::fs::write(&fake_bin, script).unwrap();
    let mut perms = std::fs::metadata(&fake_bin).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fake_bin, perms).unwrap();

    let _data = crate::paths::TestData::at(dir.path());
    let cfg_path = dir.path().join("hanzod.json");
    std::fs::write(
        &cfg_path,
        serde_json::to_vec(&json!({
            "engine": {
                "bin": fake_bin,
                "port": free_port,
                "autostart": false,
                "start_timeout_secs": 10
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let pins = Arc::new(crate::pins::Pins::of(
        "{}",
        &json!({ "programs": { "hanzo-engine": {
            crate::pins::target(): crate::pins::sha256_file(&fake_bin).unwrap()
        } } })
        .to_string(),
    ));
    let ledger = Arc::new(crate::ledger::Ledger::open(dir.path().join("ledger")));
    let notify = Arc::new(Notify::new());
    let engine = Arc::new(Engine::new(pins));
    let srv = MockTasksServer::start();
    let dev = Arc::new(crate::dev::Dev::with_notify(
        ledger.clone(),
        Some(engine.clone()),
        notify.clone(),
    ));
    let research = Arc::new(
        crate::research::Research::with_db_path_and_notify(
            dir.path().join("research.sqlite"),
            ledger.clone(),
            notify.clone(),
        )
        .allow_workspace_for_test(),
    );
    let bot = Arc::new(crate::bot::Bot::with_db_path(
        dir.path().join("bot.sqlite"),
        ledger.clone(),
        engine.clone(),
        Some(srv.addr.clone()),
    ));
    let upstream = Arc::new(Mutex::new(None));
    let team = Arc::new(crate::team::Team::with_db_path(
        dir.path().join("team.sqlite"),
        ledger.clone(),
        upstream.clone(),
        Some(srv.addr.clone()),
    ));
    let cluster = crate::cluster::ClusterCore::new(ledger, upstream);
    let hw = HardwareInventory {
        hostname: "dgx".into(),
        os: "linux".into(),
        arch: "aarch64".into(),
        cpus: 20,
        cpu_model: "Cortex-X925".into(),
        memory_bytes: 200_000 << 30,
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
        cloud_api: srv.addr.clone(),
        zap_pq_endpoint: None,
        worker_id: "dgx-hanzod".into(),
        when_idle_only: true,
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
        max_shared_readers_per_model: 8,
        accept_org_members: true,
        accept_others: true,
        worker_org: None,
        trusted_submitters: vec![],
        trusted_grants: vec![],
    };
    let worker = TasksWorker::for_test(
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
        dir.path().join("gpu.lock"),
    );

    // Start the real managed resident engine.
    let initial_port = worker
        .engine
        .start_model(Some(&model_file.display().to_string()))
        .await
        .expect("start fake resident engine");
    let initial_pid = worker.engine.child_pid().expect("resident engine pid");
    assert_eq!(
        classify_gpu_job(
            &json!({"shared_model": true, "memory_gb": 2}),
            &worker.engine,
            None,
        ),
        GpuJobMode::SharedReader {
            engine_url: format!("http://127.0.0.1:{initial_port}"),
        }
    );

    // 1. Dispatch 8 concurrent shared readers simultaneously + a 9th that must defer at cap!
    let barrier_file = dir.path().join("release-readers");
    let urls_dir = dir.path().join("reader-urls");
    std::fs::create_dir_all(&urls_dir).unwrap();
    let active_peak = Arc::new(AtomicUsize::new(0));

    for i in 0..9 {
        let out_file = urls_dir.join(format!("r{i}.url"));
        let cmd = format!(
            "printf '%s' \"$HANZO_ENGINE_URL\" > '{}'; while [ ! -f '{}' ]; do sleep 0.05; done",
            out_file.display(),
            barrier_file.display()
        );
        srv.queued.lock().unwrap().push((
            P3.into(),
            json!({
                "execution": { "workflowId": format!("shared-{i}"), "runId": format!("run-{i}") },
                "type": { "name": "hanzod.run" },
                "taskQueue": P3,
                "vouched": { "submitter": "sub-test-owner", "org": "hanzo" },
                "input": {
                    "shared_model": true,
                    "memory_gb": 1,
                    "command": cmd
                }
            }),
        ));
    }

    for i in 0..8 {
        assert!(
            worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap(),
            "shared reader {i} must be admitted concurrently"
        );
    }
    assert_eq!(worker.gpu_lease.active_readers(), 8);
    assert_eq!(worker.engine.inflight_requests(), 8);
    active_peak.store(worker.gpu_lease.active_readers(), Ordering::SeqCst);

    // 9th shared reader must defer cleanly at cap=8 (zero failures!).
    assert!(
        !worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap(),
        "9th shared reader must defer at cap 8"
    );
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1);
    assert!(srv
        .reports
        .lock()
        .unwrap()
        .iter()
        .any(|(p, b)| p.contains("/release") && b["reason"] == "shared_readers_at_cap"));

    // Verify all 8 concurrent readers received HANZO_ENGINE_URL pointing at the live resident port.
    let expected_url = format!("http://127.0.0.1:{initial_port}");
    let all_wrote = crate::proc::until(Duration::from_secs(5), || {
        let d = urls_dir.clone();
        let exp = expected_url.clone();
        async move {
            (0..8).all(|i| {
                std::fs::read_to_string(d.join(format!("r{i}.url")))
                    .ok()
                    .as_deref()
                    == Some(exp.as_str())
            })
        }
    })
    .await;
    assert!(
        all_wrote,
        "all 8 concurrent shared readers must receive HANZO_ENGINE_URL={expected_url}"
    );

    // 2. Now enqueue an exclusive writer that spawns a background child and times out!
    //    Launch it while the 8 readers are STILL active so we prove:
    //    - writer waits for all 8 readers to drain;
    //    - writer blocks new readers immediately (writer-preference);
    //    - on timeout, writer kills -pgid leaving zero surviving children.
    let orphan_pid_file = dir.path().join("writer-orphan.pid");
    let writer_cmd = format!(
        "sleep 300 & echo $! > '{}'; sleep 300",
        orphan_pid_file.display()
    );
    srv.queued.lock().unwrap().push((
        GPU.into(),
        json!({
            "execution": { "workflowId": "excl-writer", "runId": "r-excl" },
            "type": { "name": "hanzod.run" },
            "taskQueue": GPU,
            "vouched": { "submitter": "sub-test-owner", "org": "hanzo" },
            "input": {
                "exclusive_gpu": true,
                "memory_gb": 1,
                "max_compute_seconds": 1,
                "command": writer_cmd
            }
        }),
    ));

    let writer_handle = tokio::spawn({
        let w = Arc::clone(&worker);
        async move { w.poll_and_execute_once("test-jwt-token", 0).await }
    });

    // Wait for writer to block on reader drain (writer-preference active).
    let writer_waiting = crate::proc::until(Duration::from_secs(3), || {
        let w = Arc::clone(&worker);
        async move { w.gpu_lease.waiting_writers() == 1 }
    })
    .await;
    assert!(
        writer_waiting,
        "exclusive writer must wait for 8 readers to drain"
    );
    assert_eq!(
        worker.gpu_lease.try_acquire_shared(&worker.engine).err(),
        Some("gpu_writer_waiting"),
        "new shared readers must be blocked while writer is waiting"
    );
    assert_eq!(
        worker.engine.child_pid(),
        Some(initial_pid),
        "resident engine must stay up until readers finish draining"
    );

    // Release the 8 shared readers so they finish and drain to 0.
    std::fs::write(&barrier_file, b"go").unwrap();

    // The writer now runs, hits its 1s timeout and is killed with its group.
    let writer_res = tokio::time::timeout(Duration::from_secs(20), writer_handle)
        .await
        .expect("writer finished within 20s")
        .unwrap()
        .unwrap();
    assert!(writer_res, "writer claimed and executed");
    assert_eq!(
        srv.completes.load(Ordering::SeqCst),
        8,
        "all 8 shared readers completed"
    );
    assert_eq!(
        srv.fails.load(Ordering::SeqCst),
        1,
        "timed-out exclusive writer reported failure"
    );

    // Verify writer's background child is DEAD (zero orphans).
    let orphan_pid: i32 = std::fs::read_to_string(&orphan_pid_file)
        .expect("writer wrote orphan pid")
        .trim()
        .parse()
        .unwrap();
    assert_ne!(
        unsafe { libc::kill(orphan_pid, 0) },
        0,
        "writer orphan child {orphan_pid} must be dead after -pgid timeout teardown"
    );

    assert_eq!(worker.gpu_lease.active_readers(), 0);
    assert!(!worker.gpu_lease.writer_active());
    assert_eq!(
        (worker.engine.port(), worker.engine.child_pid()),
        (Some(initial_port), Some(initial_pid)),
        "an exclusive job leaves the resident engine running"
    );

    // 3. A job that does not fit beside the resident waits for memory; one that fits runs
    //    beside it; while an exclusive one runs, a second GPU job waits.
    let job = |id: &str, input: serde_json::Value| {
        (
            GPU.to_string(),
            json!({
                "execution": { "workflowId": id, "runId": format!("r-{id}") },
                "type": { "name": "hanzod.run" },
                "taskQueue": GPU,
                "vouched": { "submitter": "sub-test-owner", "org": "hanzo" },
                "input": input,
            }),
        )
    };
    let released = |workflow: &str| {
        srv.reports
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(p, _)| p.contains("/release") && p.contains(workflow))
            .and_then(|(_, b)| b["reason"].as_str().map(str::to_string))
    };
    let up = |w: &TasksWorker| {
        assert_eq!(w.engine.child_pid(), Some(initial_pid));
        assert!(w.engine.serving().is_some(), "resident engine serves");
    };

    srv.queued.lock().unwrap().push(job(
        "too-big",
        json!({"memory_gb": 100_000, "command": "true"}),
    ));
    assert!(!worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    let why = released("too-big").expect("the job went back to the queue");
    assert!(why.starts_with("headroom:"), "{why}");
    up(&worker);

    let go = dir.path().join("finish");
    srv.queued.lock().unwrap().push(job(
        "fits",
        json!({
            "exclusive_gpu": true,
            "memory_gb": 1,
            "command": format!("while [ ! -f '{}' ]; do sleep 0.05; done", go.display()),
        }),
    ));
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    assert!(worker.gpu_lease.writer_active());
    up(&worker);

    srv.queued
        .lock()
        .unwrap()
        .push(job("second", json!({"memory_gb": 1, "command": "true"})));
    assert!(!worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    assert_eq!(released("second").as_deref(), Some("gpu_exclusive_active"));
    up(&worker);

    std::fs::write(&go, b"go").unwrap();
    let done = crate::proc::until(Duration::from_secs(10), || {
        let done = srv.completes.load(Ordering::SeqCst) == 9 && !worker.gpu_lease.writer_active();
        async move { done }
    })
    .await;
    assert!(done, "the job beside the resident completed");
    up(&worker);

    worker.engine.unload().await;
}

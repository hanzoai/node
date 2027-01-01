// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#[allow(unused_imports)]
use super::tests::{
    build_test_worker, MockTasksServer, DEVICE, GPU, GPU_HIGH, OTHER_DEVICE, P1, P2, P3, P4, P_ALL,
};
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::ledger::Ledger;
#[allow(unused_imports)]
use crate::pins::Pins;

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
        act_types: vec![
            "hanzod.run".into(),
            "research.bench".into(),
            "fn.run".into(),
        ],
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
    assert_eq!(
        raw["tasks_worker"]["trusted_grants"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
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
        zap_pq_endpoint: None,
        worker_id: worker_id.into(),
        when_idle_only: false,
        max_gpu_util_pct: 75.0,
        probe_gpu_util: false,
        max_job_memory_gb: None,
        min_free_memory_gb: 0,
        min_free_disk_gb: None,
        queue_only: false,
        targeted_only: false,
        p1_reserve_gb: 0,
        gpu_lock_path: None,
        tiers,
        force_busy_reason: None,
        owner_runs: true,
        cpu_slots: 4,
        max_shared_readers_per_model: gpu_lease::DEFAULT_MAX_SHARED_READERS_PER_MODEL,
        accept_org_members: true,
        accept_others: false,
        worker_org: None,
        trusted_submitters: vec![],
        trusted_grants: vec![],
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
    let worker =
        build_named_test_worker(dir.path(), &srv.addr, "dgx", "dgx", vec!["normal".into()]);
    let cfg = worker.cfg.lock().unwrap().clone();
    assert!(worker.placement(&cfg).await.is_null());
    for code in [200, 403, 404, 500, 200] {
        let body = if code == 200 {
            r#"{"runs":[]}"#.to_string()
        } else {
            String::new()
        };
        *srv.claim_status_overrides.lock().unwrap() = vec![(DEVICE.into(), code, body)];
        let poll = worker.poll_and_execute_once("test-jwt-token", 0).await;
        assert_eq!(poll.is_err(), code == 500);
        let card = worker.placement(&cfg).await;
        if code == 200 {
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

    // 1. The device target returns HTTP 403 while the shared target has a valid run.
    // Polling must skip the 403 and execute it.
    srv.claim_status_overrides.lock().unwrap().push((
        DEVICE.into(),
        403,
        r#"{"error":"queue owned by another user"}"#.into(),
    ));
    srv.queued.lock().unwrap().push((
        "shared".into(),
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
        .expect("403 on a target must not abort poll_and_execute_once");
    assert!(ran, "must claim and execute valid run on the shared target");
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert_eq!(*srv.polled_queues.lock().unwrap(), vec![DEVICE, "shared"]);
    assert!(
        worker.status_json()["last_error"].is_null(),
        "partial 403 must not pollute last_error when other targets are claimable"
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

    // The first target returns 401 (expired/invalid credentials), while shared has a queued run.
    srv.claim_status_overrides.lock().unwrap().push((
        DEVICE.into(),
        401,
        r#"{"error":"token expired"}"#.into(),
    ));
    srv.queued.lock().unwrap().push((
        "shared".into(),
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
        vec![DEVICE],
        "must stop immediately on 401 without polling subsequent targets"
    );
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn claim_403_identity_required_propagates_auth_refresh_without_blackholing_queues() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let worker = build_named_test_worker(
        dir.path(),
        &srv.addr,
        "evo",
        "evo",
        vec!["p1".into(), "normal".into()],
    );

    srv.claim_status_overrides.lock().unwrap().push((
        DEVICE.into(),
        403,
        r#"{"error":"identity required","code":403}"#.into(),
    ));

    let err = worker
        .poll_and_execute_once("stale-jwt-token", 0)
        .await
        .expect_err("HTTP 403 identity required must propagate Err for reactive token refresh");
    assert!(
        crate::me::is_http_401(&err),
        "403 identity required must trigger reactive token refresh, got: {err:?}"
    );
    assert!(
        worker.forbidden_queues.lock().unwrap().is_empty(),
        "403 identity required must not poison forbidden_queues"
    );
    assert_eq!(
        super::claim::transient_forbidden_cooldown(1),
        Duration::ZERO
    );
    assert_eq!(
        super::claim::transient_forbidden_cooldown(2),
        Duration::from_secs(30)
    );
    assert_eq!(
        super::claim::transient_forbidden_cooldown(3),
        Duration::from_secs(60)
    );
    assert_eq!(
        super::claim::transient_forbidden_cooldown(4),
        Duration::from_secs(120)
    );
    assert_eq!(
        super::claim::transient_forbidden_cooldown(5),
        Duration::from_secs(240)
    );
    assert_eq!(
        super::claim::transient_forbidden_cooldown(6),
        Duration::from_secs(300)
    );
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
    input
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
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

pub(super) async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ok() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn cpu() -> Value {
    json!({ "required_backend": "CPU" })
}

pub(super) fn release(dir: &std::path::Path, id: &str) {
    std::fs::write(dir.join(format!("release-{id}")), "").unwrap();
}

pub(super) fn started(dir: &std::path::Path, id: &str) -> bool {
    dir.join(format!("started-{id}")).exists()
}

#[tokio::test]
async fn a_cpu_job_runs_to_the_end_while_a_gpu_job_holds_the_lease() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    srv.queued
        .lock()
        .unwrap()
        .push(held_job("tick", dir.path(), json!({})));
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("the GPU job to start", || started(dir.path(), "tick")).await;

    srv.queued
        .lock()
        .unwrap()
        .push(held_job("short", dir.path(), cpu()));
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("the CPU job to start", || started(dir.path(), "short")).await;
    release(dir.path(), "short");
    until("the CPU job to complete", || {
        srv.completes.load(Ordering::SeqCst) == 1
    })
    .await;

    assert!(
        !dir.path().join("release-tick").exists(),
        "the GPU job is still running"
    );
    release(dir.path(), "tick");
    until("the GPU job to complete", || {
        srv.completes.load(Ordering::SeqCst) == 2
    })
    .await;
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_second_gpu_job_is_released_unfailed_while_the_lease_is_held_then_runs() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    srv.queued
        .lock()
        .unwrap()
        .push(held_job("first", dir.path(), json!({})));
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("the first GPU job to start", || {
        started(dir.path(), "first")
    })
    .await;

    let second = held_job("second", dir.path(), json!({}));
    srv.queued.lock().unwrap().push(second.clone());
    assert!(!worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    assert_eq!(
        srv.releases.load(Ordering::SeqCst),
        1,
        "released, not failed"
    );
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
    assert!(!started(dir.path(), "second"), "it never ran");

    release(dir.path(), "first");
    until("the first GPU job to complete", || {
        srv.completes.load(Ordering::SeqCst) == 1
    })
    .await;
    // The server re-offers the released job; the lease is free again.
    srv.queued.lock().unwrap().push(second);
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("the second GPU job to start", || {
        started(dir.path(), "second")
    })
    .await;
    release(dir.path(), "second");
    until("the second GPU job to complete", || {
        srv.completes.load(Ordering::SeqCst) == 2
    })
    .await;
}

#[tokio::test]
async fn no_job_is_claimed_while_every_slot_is_taken() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    // Two CPU slots and the GPU lease.
    for id in ["c1", "c2"] {
        srv.queued
            .lock()
            .unwrap()
            .push(held_job(id, dir.path(), cpu()));
        assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
        until("a CPU job to start", || started(dir.path(), id)).await;
    }
    srv.queued
        .lock()
        .unwrap()
        .push(held_job("g1", dir.path(), json!({})));
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("the GPU job to start", || started(dir.path(), "g1")).await;
    assert_eq!(
        worker.status_json()["slots"],
        json!({ "cpu": { "limit": 2, "running": 2 }, "gpu": { "limit": 1, "running": 1 } })
    );

    let before = srv.claims.load(Ordering::SeqCst);
    srv.queued
        .lock()
        .unwrap()
        .push(held_job("c3", dir.path(), cpu()));
    assert!(!worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    assert_eq!(
        srv.claims.load(Ordering::SeqCst),
        before,
        "a full worker claims nothing"
    );
    assert_eq!(
        srv.queued.lock().unwrap().len(),
        1,
        "the job waits on the server"
    );

    // A finished job gives its slot back.
    release(dir.path(), "c1");
    until("a slot to free", || {
        srv.completes.load(Ordering::SeqCst) == 1
    })
    .await;
    until("the slot to be given back", || {
        worker.slots.take(false).map(drop).is_some()
    })
    .await;
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("the third CPU job to start", || started(dir.path(), "c3")).await;
    for id in ["c2", "c3", "g1"] {
        release(dir.path(), id);
    }
    until("all jobs to complete", || {
        srv.completes.load(Ordering::SeqCst) == 4
    })
    .await;
}

#[tokio::test]
async fn the_running_loop_claims_a_short_job_behind_a_long_one() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    srv.queued
        .lock()
        .unwrap()
        .push(held_job("tick", dir.path(), json!({})));
    let handle = worker.spawn();
    until("the long job to start", || started(dir.path(), "tick")).await;

    srv.queued
        .lock()
        .unwrap()
        .push(held_job("short", dir.path(), cpu()));
    worker.wake();
    until("the short job to start", || started(dir.path(), "short")).await;
    release(dir.path(), "short");
    until("the short job to complete", || {
        srv.completes.load(Ordering::SeqCst) == 1
    })
    .await;
    assert!(
        !dir.path().join("release-tick").exists(),
        "the long job is still running"
    );

    release(dir.path(), "tick");
    until("the long job to complete", || {
        srv.completes.load(Ordering::SeqCst) == 2
    })
    .await;
    worker.shutdown();
    let _ = handle.await;
}

#[tokio::test]
async fn a_research_run_that_is_not_the_workers_still_stops_the_claim() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, research, _) = build_test_worker(dir.path(), &srv.addr);

    srv.queued
        .lock()
        .unwrap()
        .push(held_job("long", dir.path(), json!({})));
    assert!(worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    until("the job to start", || started(dir.path(), "long")).await;

    let someone_else = research.hold_active_guard();
    srv.queued
        .lock()
        .unwrap()
        .push(held_job("short", dir.path(), cpu()));
    assert!(!worker.poll_and_dispatch("test-jwt-token", 0).await.unwrap());
    assert_eq!(worker.status_json()["busy_reason"], "active_research_run");
    assert_eq!(srv.queued.lock().unwrap().len(), 1, "nothing was claimed");
    drop(someone_else);

    release(dir.path(), "long");
    until("the job to complete", || {
        srv.completes.load(Ordering::SeqCst) == 1
    })
    .await;
}

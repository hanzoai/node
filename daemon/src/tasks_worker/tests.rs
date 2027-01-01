// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;
use crate::ledger::Ledger;
use crate::pins::Pins;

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
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(srv.claims.load(Ordering::SeqCst), 0);
    assert_eq!(worker.metrics.busy_skips.load(Ordering::SeqCst), 1);
    assert_eq!(
        worker.status_json()["busy_reason"],
        "storage_admission: missing PSI"
    );
}

pub(super) use super::tests_mock::MockTasksServer;

macro_rules! device {
    () => {
        "dev_0123456789abcdef0123456789abcdef"
    };
}

/// The id the registry issued the host the tests stand on.
pub(super) const DEVICE: &str = device!();
pub(super) const GPU: &str = concat!("gpu:", device!());
/// The device's second queue spelling, which the test grants leave out.
pub(super) const HOST: &str = concat!("hanzod:", device!());
pub(super) const GPU_HIGH: &str = concat!("gpu:", device!(), ".high");
pub(super) const P1: &str = concat!("queue:", device!(), ".p1");
pub(super) const P_ALL: &str = concat!("queue:", device!(), ".*");
pub(super) const P2: &str = concat!("queue:", device!(), ".p2");
pub(super) const P3: &str = concat!("queue:", device!(), ".p3");
pub(super) const P4: &str = concat!("queue:", device!(), ".p4");
/// Another machine's id, which this host's worker must never take work from.
pub(super) const OTHER_DEVICE: &str = "dev_fedcba9876543210fedcba9876543210";

pub(super) fn build_test_worker(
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
        zap_pq_endpoint: None,
        worker_id: "dgx-hanzod".into(),
        when_idle_only: true,
        max_gpu_util_pct: 75.0,
        probe_gpu_util: false,
        max_job_memory_gb: None,
        min_free_memory_gb: 0,
        min_free_disk_gb: None,
        queue_only: false,
        targeted_only: false,
        p1_reserve_gb: 0,
        gpu_lock_path: None,
        tiers: vec![],
        force_busy_reason: None,
        owner_runs: true,
        cpu_slots: 2,
        max_shared_readers_per_model: gpu_lease::DEFAULT_MAX_SHARED_READERS_PER_MODEL,
        accept_org_members: true,
        // The fixture takes any job, so a test is about what it says; the tests of
        // whose jobs a machine runs turn this off.
        accept_others: true,
        worker_org: None,
        trusted_submitters: vec![],
        trusted_grants: vec![],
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

    worker
        .register_and_heartbeat("test-jwt-token")
        .await
        .unwrap();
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
    assert_eq!(srv.fleet_hbs.load(Ordering::SeqCst), 1);
    let paths = srv.seen_paths.lock().unwrap();
    assert!(
        paths
            .iter()
            .any(|p| p.contains(&format!("/v1/gpus/runs?gpu={DEVICE}&status=queued"))),
        "expected canonical /v1/gpus/runs reachability probe, got {paths:?}"
    );
    assert!(
        !paths.iter().any(|p| p.contains("/v1/workflow/namespaces")),
        "must never call retired /v1/workflow/namespaces/*: {paths:?}"
    );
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
        let command = format!(
            "if mkdir '{}' 2>/dev/null; then exit 7; fi; exit 0",
            marker.display()
        );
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
            assert!(worker
                .poll_and_execute_once("test-jwt-token", 0)
                .await
                .unwrap());
            assert_eq!(srv.fails.load(Ordering::SeqCst), 1);
            assert_eq!(srv.completes.load(Ordering::SeqCst), attempt - 1);
        }

        // Each attempt is its own local run; a `sync_cloud` the job names is not read, and
        // nothing reaches cloud's research routes.
        assert!(
            srv.research_runs.lock().unwrap().is_empty(),
            "a run was filed"
        );
        let runs = research.list_runs().unwrap(); // newest first
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[1].id, "task_retry-wf");
        assert!(
            runs[0].id.starts_with("attempt_") && runs[0].id.ends_with("_2"),
            "{}",
            runs[0].id
        );
        for (index, run) in [&runs[1], &runs[0]].into_iter().enumerate() {
            assert_eq!(run.benchmark, kind);
            assert_eq!(run.exit_code, Some(if index == 0 { 7 } else { 0 }));
            assert_eq!(run.status, if index == 0 { "faulted" } else { "complete" });
        }
        let failures = srv.failure_causes.lock().unwrap();
        assert_eq!(failures.len(), 1);
        assert!(failures[0].contains("task_retry-wf (attempt 1): command exited with status 7"));
        assert!(failures[0].contains("\nexit_code=7"), "{}", failures[0]);
    }
}

#[tokio::test]
async fn a_jobs_output_comes_back_and_its_bytes_are_uploaded() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    for (id, command) in [
        ("kept", "echo made > out.txt; echo said"),
        ("broke", "echo why-it-broke; exit 3"),
    ] {
        srv.queued.lock().unwrap().push((
            GPU.into(),
            json!({
                "execution": {"workflowId": id, "runId": id},
                "type": {"name": "hanzod.run"},
                "taskQueue": GPU,
                "input": {"command": command, "sandbox": "workspace",
                          "artifact_paths": ["out.txt"]}
            }),
        ));
        assert!(worker
            .poll_and_execute_once("test-jwt-token", 0)
            .await
            .unwrap());
    }

    let reports = srv.reports.lock().unwrap();
    let done = &reports
        .iter()
        .find(|(path, _)| path.ends_with("/complete"))
        .unwrap()
        .1["result"];
    assert_eq!(done["exit_code"], 0);
    assert!(done["output_tail"].as_str().unwrap().contains("said"));
    assert!(done.get("upload_errors").is_none(), "{done}");
    let cause = &srv.failure_causes.lock().unwrap()[0];
    assert!(
        cause.contains("exit_code=3") && cause.contains("why-it-broke"),
        "{cause}"
    );

    let uploads = srv.uploads.lock().unwrap();
    for art in done["artifacts"].as_array().unwrap() {
        assert!(
            uploads.iter().any(|u| u["sha256"] == art["sha256"]),
            "{art} was not uploaded"
        );
    }
    assert_eq!(uploads.len(), 3, "two logs and one file");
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
    let gpu = |tier: &str| format!("gpu:{DEVICE}{tier}");
    let host = |tier: &str| format!("hanzod:{DEVICE}{tier}");
    assert_eq!(
        worker.claim_queues(),
        vec![
            own("p1"),
            own("p2"),
            own("p3"),
            own("p4"),
            gpu(".high"),
            host(".high"),
            gpu(""),
            host(""),
            gpu(".low"),
            host(".low"),
        ]
    );
}

#[tokio::test]
async fn claim_queues_never_polls_forbidden_gpu_any_or_per_gpu_suffix_queues() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);

    let queues = worker.claim_queues_for(Some(DEVICE));
    assert!(
        !queues
            .iter()
            .any(|q| q == "gpu:any" || q.starts_with("gpu:any.")),
        "forbidden gpu:any* must never be polled: {queues:?}"
    );
    assert!(
        !queues
            .iter()
            .any(|q| q.contains("-gpu0") || q.contains("-gpu1")),
        "forbidden gpu:dev_*-gpuN* must never be polled: {queues:?}"
    );

    // Permanent suppression when Cloud returns HTTP 403 for an invalid queue/target name.
    srv.claim_status_overrides.lock().unwrap().push((
        DEVICE.to_string(),
        403,
        "that is not a queue name a worker polls: a machine is named in one by its device id, never by what it is called".to_string(),
    ));
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    let first_hits = srv
        .polled_queues
        .lock()
        .unwrap()
        .iter()
        .filter(|q| q.as_str() == DEVICE)
        .count();
    assert!(first_hits >= 1);

    srv.polled_queues.lock().unwrap().clear();
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    let second_hits = srv
        .polled_queues
        .lock()
        .unwrap()
        .iter()
        .filter(|q| q.as_str() == DEVICE)
        .count();
    assert_eq!(
        second_hits, 0,
        "target rejected with 403 invalid-queue-name must be permanently suppressed on subsequent polls"
    );
}

#[tokio::test]
async fn pure_pq_zap_transport_guard_enforces_strict_zap_and_rejects_downgrades() {
    use super::delivery::{validate_pq_zap_endpoint, validate_transport_endpoint};

    // Valid endpoints: canonical Pure-PQ strict `zap://` plus backward-compat aliases.
    for ep in [
        "zap://tasks.hanzo.ai:3691",
        "ZAP://tasks.hanzo.ai:3691",
        "zap+pq://tasks.hanzo.ai:3691",
        "zap+purepq://tasks.hanzo.ai:3691",
    ] {
        assert!(validate_transport_endpoint(ep, true).is_ok(), "{ep}");
        assert!(validate_transport_endpoint(ep, false).is_ok(), "{ep}");
        assert!(validate_pq_zap_endpoint(ep).is_ok(), "{ep}");
    }
    assert!(validate_transport_endpoint("https://api.hanzo.ai", false).is_ok());
    assert!(validate_transport_endpoint("http://127.0.0.1:3690", false).is_ok());
    assert!(validate_transport_endpoint("http://localhost:3690", true).is_ok());
    assert!(validate_transport_endpoint("http://[::1]:3690", true).is_ok());

    // Fail-closed on plaintext ZAP downgrades, .svc.cluster.local, and empty hosts.
    for bad in [
        "zap+plain://tasks.hanzo.ai:3691",
        "zap+insecure://127.0.0.1:3691",
        "zap://tasks.hanzo.svc.cluster.local:3691",
        "https://tasks.hanzo.svc.cluster.local",
        "zap://",
        "zap+pq://",
        "zap+purepq://",
    ] {
        assert!(validate_transport_endpoint(bad, false).is_err(), "{bad}");
        assert!(validate_transport_endpoint(bad, true).is_err(), "{bad}");
        assert!(validate_pq_zap_endpoint(bad).is_err(), "{bad}");
    }

    // Fail-closed on non-loopback plaintext http:// (always).
    for bad in [
        "http://api.hanzo.ai",
        "http://10.0.0.19:3690",
        "http://192.168.1.50:8080",
        "http://user@127.0.0.1:3690",
    ] {
        assert!(validate_transport_endpoint(bad, false).is_err(), "{bad}");
        assert!(validate_transport_endpoint(bad, true).is_err(), "{bad}");
    }

    // Fail-closed on non-PQ https:// downgrade when ZAP is configured.
    assert!(validate_transport_endpoint("https://api.hanzo.ai", true).is_err());
    assert!(validate_pq_zap_endpoint("https://api.hanzo.ai").is_err());

    // Worker patch & claim paths enforce the guard fail-closed.
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    assert!(worker
        .apply_patch(
            WorkerConfigPatch {
                zap_pq_endpoint: Some(Some("zap+plain://plain.hanzo.ai:3691".into())),
                ..Default::default()
            },
            false,
        )
        .is_err());
    assert!(worker
        .apply_patch(
            WorkerConfigPatch {
                cloud_api: Some("http://api.hanzo.ai".into()),
                ..Default::default()
            },
            false,
        )
        .is_err());
    worker
        .apply_patch(
            WorkerConfigPatch {
                zap_pq_endpoint: Some(Some("zap://tasks.hanzo.ai:3691".into())),
                ..Default::default()
            },
            false,
        )
        .unwrap();
    assert_eq!(worker.status_json()["pq_zap_enforced"], true);
    assert!(worker
        .apply_patch(
            WorkerConfigPatch {
                cloud_api: Some("https://api.hanzo.ai".into()),
                ..Default::default()
            },
            false,
        )
        .is_err());
    worker.cfg.lock().unwrap().cloud_api = "zap+plain://downgraded.hanzo.ai:3691".into();
    let err = worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap_err();
    assert!(err.contains("fail-closed"), "unexpected error: {err}");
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
async fn a_host_that_is_not_linked_claims_nothing() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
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
        assert!(
            worker.claim_queues_for(Some(bad)).is_empty(),
            "{bad:?} became a queue"
        );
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
        "queue:any.p1",
        "queue:any.p4",
    ] {
        for pattern in [
            "gpu*",
            "gpu:*",
            "gpu-*",
            "queue:*",
            "queue:a*",
            "queue:any.*",
            "g*",
        ] {
            assert!(
                !queue_matches_pattern(pattern, shared),
                "{pattern} reached {shared}"
            );
        }
    }
    // A grant on a shared lane names it.
    assert!(queue_matches_pattern("gpu", "gpu"));
    assert!(queue_matches_pattern("gpu:any", "gpu:any"));
    assert!(queue_matches_pattern("queue:any.p2", "queue:any.p2"));
    // The machine's own queues stay reachable by a wildcard that names its id.
    assert!(queue_matches_pattern(
        &format!("queue:{DEVICE}.*"),
        &format!("queue:{DEVICE}.p3")
    ));
    assert!(queue_matches_pattern("gpu:dev_*", &format!("gpu:{DEVICE}")));
    assert!(queue_matches_pattern(
        "queue:*",
        &format!("queue:{DEVICE}.p1")
    ));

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
    for lane in ["gpu", "gpu.high"] {
        assert_eq!(
            foreign_refusal(
                "hanzod.run",
                lane,
                &job,
                false,
                Some(sub),
                None,
                Some("sub-zach"),
                None,
                &[],
                &grant,
                true,
                false,
                0
            ),
            Some("grant_scope_mismatch"),
            "{lane}"
        );
    }
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            &format!("gpu:{DEVICE}"),
            &job,
            false,
            Some(sub),
            None,
            Some("sub-zach"),
            None,
            &[],
            &grant,
            true,
            false,
            0
        ),
        None
    );
}

async fn spawn_mock_zap_ws(ready_calls: usize) -> (String, tokio::task::JoinHandle<Vec<u32>>) {
    use crate::zap_ws::{METHOD_WF_READY, METHOD_ZAP_AUTH, METHOD_ZAP_TICKET, ZAP_WIRE_V1};
    use base64::Engine as _;
    use ring::digest;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use hanzo_zap::{router_request_parts, router_response};

    const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    async fn read_ws(sock: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).await.unwrap();
        let mut len = (h[1] & 0x7F) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            sock.read_exact(&mut ext).await.unwrap();
            len = u16::from_be_bytes(ext) as usize;
        }
        let mut mask = [0u8; 4];
        sock.read_exact(&mut mask).await.unwrap();
        let mut payload = vec![0u8; len];
        sock.read_exact(&mut payload).await.unwrap();
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        payload
    }

    async fn write_ws(sock: &mut tokio::net::TcpStream, payload: &[u8]) {
        let mut out = vec![0x82u8];
        if payload.len() < 126 {
            out.push(payload.len() as u8);
        } else {
            out.push(126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(payload);
        sock.write_all(&out).await.unwrap();
    }

    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ln.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut sock, _) = ln.accept().await.unwrap();
        let mut req = Vec::new();
        let mut b = [0u8; 1];
        while !req.ends_with(b"\r\n\r\n") {
            sock.read_exact(&mut b).await.unwrap();
            req.push(b[0]);
        }
        let key = String::from_utf8_lossy(&req)
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_string())
            })
            .unwrap();
        let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(key.as_bytes());
        ctx.update(WS_GUID.as_bytes());
        let accept = base64::engine::general_purpose::STANDARD.encode(ctx.finish().as_ref());
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await.unwrap();

        let mut seen = Vec::new();
        for _ in 0..(2 + ready_calls) {
            let raw = read_ws(&mut sock).await;
            let (m, p, _, body) = router_request_parts(&raw).unwrap();
            seen.push(m);
            match m {
                METHOD_ZAP_AUTH => {
                    write_ws(&mut sock, &router_response(200, p, &[ZAP_WIRE_V1])).await;
                }
                METHOD_ZAP_TICKET => {
                    write_ws(&mut sock, &router_response(501, p, b"no-ticket")).await;
                }
                METHOD_WF_READY => {
                    assert_eq!(body[0], ZAP_WIRE_V1);
                    write_ws(&mut sock, &router_response(200, p, &[ZAP_WIRE_V1, 1])).await;
                }
                other => panic!("unexpected method 0x{other:04x}"),
            }
        }
        seen
    });
    (format!("http://{ws_addr}"), handle)
}

#[tokio::test]
async fn when_idle_only_false_reports_gpu_busy_telemetry_while_allowing_claims() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, research, _) = build_test_worker(dir.path(), &srv.addr);
    worker.cfg.lock().unwrap().when_idle_only = false;

    // Even with when_idle_only=false and an active research run, claim status stays idle (`None`)
    // while live worker state reports `gpu_busy: true` and `gpu_busy_reason: "active_research_run"`.
    let _guard = research.hold_active_guard();
    worker
        .register_and_heartbeat("test-jwt-token")
        .await
        .unwrap();
    {
        let st = worker.state.lock().unwrap();
        assert!(!st.busy);
        assert!(st.gpu_busy);
        assert_eq!(st.gpu_busy_reason.as_deref(), Some("active_research_run"));
        assert!(st.linked);
    }
    assert_eq!(worker.status_json()["active_research_runs"], json!(1));
    assert!(worker.busy_status().await.0.is_none());
}

#[tokio::test]
async fn heartbeat_only_pushes_http_when_gpu_busy_transitions_on_zap() {
    let srv = MockTasksServer::start();
    let (ws_url, zap_srv) = spawn_mock_zap_ws(1).await;

    let dir = tempfile::tempdir().unwrap();
    let (worker, research, _) = build_test_worker(dir.path(), &srv.addr);
    worker.cfg.lock().unwrap().when_idle_only = false;
    let shared_zap = crate::zap_client::ZapClient::spawn(
        ws_url,
        Arc::new(|| Some("test-jwt-token".to_string())),
    );
    assert!(shared_zap.wait_connected().await.is_some());
    worker.set_shared_zap(shared_zap.clone());

    worker
        .register_and_heartbeat("test-jwt-token")
        .await
        .unwrap();
    assert_eq!(srv.fleet_hbs.load(Ordering::SeqCst), 1);

    // Transition GPU busy -> verifies reachability via /v1/gpus/runs and syncs METHOD_WF_READY over ZAP.
    let _guard = research.hold_active_guard();
    worker.heartbeat_only("test-jwt-token").await.unwrap();
    assert_eq!(srv.fleet_hbs.load(Ordering::SeqCst), 2);
    {
        let st = worker.state.lock().unwrap();
        assert!(st.gpu_busy);
        assert_eq!(st.gpu_busy_reason.as_deref(), Some("active_research_run"));
    }

    shared_zap.stop();
    let seen_methods = zap_srv.await.unwrap();
    assert!(
        seen_methods
            .iter()
            .filter(|&&m| m == crate::zap_ws::METHOD_WF_READY)
            .count()
            >= 1,
        "expected METHOD_WF_READY sync over ZAP, got {seen_methods:?}"
    );
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

#[allow(unused_imports)]
use super::tests::{
    build_test_worker, MockTasksServer, DEVICE, GPU, GPU_HIGH, OTHER_DEVICE, P1, P2, P3, P4, P_ALL,
};
use super::tests_authz_extra::{release, started, until};
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use crate::ledger::Ledger;
#[allow(unused_imports)]
use crate::pins::Pins;

#[test]
fn org_member_submitted_and_foreign_refusal_enforce_vouched_org_boundaries() {
    use super::claim::{foreign_refusal, org_member_submitted};

    // Exact cryptographically-vouched org match (ASCII case-insensitive) with non-empty sender.
    assert!(org_member_submitted(
        Some("sub-alice"),
        Some("hanzo"),
        Some("hanzo"),
        true
    ));
    assert!(org_member_submitted(
        Some(" sub-alice "),
        Some(" HANZO "),
        Some("hanzo"),
        true
    ));

    // Fail-closed on opt-out, missing sender, missing sender_org, unlinked worker_org, or cross-org.
    assert!(!org_member_submitted(
        Some("sub-alice"),
        Some("hanzo"),
        Some("hanzo"),
        false
    ));
    assert!(!org_member_submitted(
        None,
        Some("hanzo"),
        Some("hanzo"),
        true
    ));
    assert!(!org_member_submitted(
        Some(""),
        Some("hanzo"),
        Some("hanzo"),
        true
    ));
    assert!(!org_member_submitted(
        Some("   "),
        Some("hanzo"),
        Some("hanzo"),
        true
    ));
    assert!(!org_member_submitted(
        Some("sub-alice"),
        None,
        Some("hanzo"),
        true
    ));
    assert!(!org_member_submitted(
        Some("sub-alice"),
        Some(""),
        Some("hanzo"),
        true
    ));
    assert!(!org_member_submitted(
        Some("sub-alice"),
        Some("hanzo"),
        None,
        true
    ));
    assert!(!org_member_submitted(
        Some("sub-alice"),
        Some("hanzo"),
        Some(""),
        true
    ));
    assert!(!org_member_submitted(
        Some("sub-eve"),
        Some("other-org"),
        Some("hanzo"),
        true
    ));

    let gpu_job = json!({"command": "nvidia-smi", "gpu_count": 1, "memory_gb": 16});
    let owner = Some("sub-zach");
    let now = 1_800_000_000;

    // Same-org member is authorized for inference, training, bench, fn, and run on org queues
    // even when accept_others == false and even on headless fleet nodes (owner == None).
    for ty in [
        "research.bench",
        "hanzod.run",
        "fn.run",
        "engine.serve",
        "studio.render",
        "coding.run",
        "gen.run",
    ] {
        assert_eq!(
            foreign_refusal(
                ty,
                "gpu-jobs",
                &gpu_job,
                false,
                Some("sub-alice"),
                Some("hanzo"),
                owner,
                Some("hanzo"),
                &[],
                &[],
                true,
                false,
                now
            ),
            None,
            "same-org member should be accepted on gpu-jobs for {ty}"
        );
        assert_eq!(
            foreign_refusal(
                ty,
                "queue:any.p3",
                &gpu_job,
                true,
                Some("sub-alice"),
                Some("hanzo"),
                None,
                Some("hanzo"),
                &[],
                &[],
                true,
                false,
                now
            ),
            None,
            "same-org member should be accepted on headless fleet node for {ty}"
        );
    }

    // Cross-org, missing org, unvouched, unlinked worker, and opt-out MUST fail closed.
    assert_eq!(
        foreign_refusal(
            "research.bench",
            "gpu-jobs",
            &gpu_job,
            false,
            Some("sub-eve"),
            Some("other"),
            owner,
            Some("hanzo"),
            &[],
            &[],
            true,
            false,
            now
        ),
        Some("submitter_not_owner")
    );
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "queue:any.p3",
            &gpu_job,
            true,
            Some("sub-eve"),
            Some("other"),
            owner,
            Some("hanzo"),
            &[],
            &[],
            true,
            true,
            now
        ),
        Some("foreign_job_needs_vm")
    );
    assert_eq!(
        foreign_refusal(
            "research.bench",
            "gpu-jobs",
            &gpu_job,
            false,
            Some("sub-alice"),
            None,
            owner,
            Some("hanzo"),
            &[],
            &[],
            true,
            false,
            now
        ),
        Some("submitter_not_owner")
    );
    assert_eq!(
        foreign_refusal(
            "research.bench",
            "gpu-jobs",
            &json!({"command": "id", "_submitter": "sub-zach", "org": "hanzo"}),
            false,
            None,
            Some("hanzo"),
            owner,
            Some("hanzo"),
            &[],
            &[],
            true,
            false,
            now
        ),
        Some("submitter_not_owner")
    );
    assert_eq!(
        foreign_refusal(
            "research.bench",
            "gpu-jobs",
            &gpu_job,
            false,
            Some("sub-alice"),
            Some("hanzo"),
            owner,
            None,
            &[],
            &[],
            true,
            false,
            now
        ),
        Some("submitter_not_owner")
    );
    assert_eq!(
        foreign_refusal(
            "research.bench",
            "gpu-jobs",
            &gpu_job,
            false,
            Some("sub-alice"),
            Some("hanzo"),
            owner,
            Some("hanzo"),
            &[],
            &[],
            false,
            false,
            now
        ),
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
        foreign_refusal(
            "hanzod.run",
            "gpu-jobs",
            &gpu_job,
            false,
            Some("sub-alice"),
            Some("hanzo"),
            owner,
            Some("hanzo"),
            &[],
            &revoked,
            true,
            false,
            now
        ),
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
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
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
        assert!(!worker
            .poll_and_execute_once("test-jwt-token", 0)
            .await
            .unwrap());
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
            vec![
                "submitter_not_owner",
                "submitter_not_owner",
                "submitter_not_owner"
            ]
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
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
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
    cfg_val
        .as_object_mut()
        .unwrap()
        .remove("accept_org_members");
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
        cuda: if backend == "CUDA" {
            "12.8".into()
        } else {
            String::new()
        },
        driver: "570.124".into(),
        rocm: if backend == "ROCM" {
            "6.3".into()
        } else {
            String::new()
        },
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
        max_shared_readers_per_model: gpu_lease::DEFAULT_MAX_SHARED_READERS_PER_MODEL,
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

    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    {
        let reports = srv.reports.lock().unwrap();
        assert!(
            reports[0].0.contains(
                "/v1/workflow/namespaces/gpu/activities/canonical-job-1/r-can-1/complete"
            ),
            "canonical job must complete on canonical gpu namespace: {:?}",
            reports[0].0
        );
    }

    // 2. Next poll: canonical `gpu` is empty, so compat_legacy_gpu_jobs=true falls back to `gpu-jobs`
    //    and reports completion back to `/v1/workflow/namespaces/gpu-jobs/...`.
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 2);
    {
        let reports = srv.reports.lock().unwrap();
        assert!(
            reports[1].0.contains(
                "/v1/workflow/namespaces/gpu-jobs/activities/legacy-job-1/r-leg-1/complete"
            ),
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
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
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
    assert!(
        queues.contains(&"gpu:any".to_string()),
        "missing gpu:any in {queues:?}"
    );
    assert!(
        queues.contains(&"gpu".to_string()),
        "missing gpu in {queues:?}"
    );

    // Per-GPU queues drain ahead of device-level and shared `gpu:any`.
    let pos_g0 = queues.iter().position(|q| q == &g0_q).unwrap();
    let pos_g1 = queues.iter().position(|q| q == &g1_q).unwrap();
    let pos_dev = queues.iter().position(|q| q == &dev_q).unwrap();
    let pos_any = queues.iter().position(|q| q == "gpu:any").unwrap();
    assert!(pos_g0 < pos_g1 && pos_g1 < pos_dev && pos_dev < pos_any);

    // Target GPU resolution across per-GPU, device-level, shared, input, and error paths.
    assert_eq!(
        resolve_target_gpu_index(&g0_q, &json!({}), Some(DEVICE), 2),
        Ok(Some(0))
    );
    assert_eq!(
        resolve_target_gpu_index(&format!("{g1_q}.high"), &json!({}), Some(DEVICE), 2),
        Ok(Some(1))
    );
    assert_eq!(
        resolve_target_gpu_index(&dev_q, &json!({}), Some(DEVICE), 2),
        Ok(None)
    );
    assert_eq!(
        resolve_target_gpu_index("gpu:any", &json!({}), Some(DEVICE), 2),
        Ok(None)
    );
    assert_eq!(
        resolve_target_gpu_index(&dev_q, &json!({"gpu_index": 1}), Some(DEVICE), 2),
        Ok(Some(1))
    );
    assert_eq!(
        resolve_target_gpu_index(&dev_q, &json!({"gpu_index": 2}), Some(DEVICE), 2),
        Err("gpu_index_out_of_range")
    );
    assert_eq!(
        resolve_target_gpu_index(
            &format!("gpu:{OTHER_DEVICE}-gpu0"),
            &json!({}),
            Some(DEVICE),
            2
        ),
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
        foreign_refusal(
            "hanzod.run",
            &g0_q,
            &job,
            false,
            Some("sub-gpu0-user"),
            None,
            Some("sub-owner"),
            None,
            &[],
            &grant,
            true,
            false,
            0
        ),
        None
    );
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            &g1_q,
            &job,
            false,
            Some("sub-gpu0-user"),
            None,
            Some("sub-owner"),
            None,
            &[],
            &grant,
            true,
            false,
            0
        ),
        Some("grant_scope_mismatch")
    );
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "gpu:any",
            &job,
            false,
            Some("sub-gpu0-user"),
            None,
            Some("sub-owner"),
            None,
            &[],
            &grant,
            true,
            false,
            0
        ),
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
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1);
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);

    // Second poll claims on-gpu1 -> gpu-1.lock is free -> executes and completes!
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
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
    until("gpu1 job starts concurrently", || {
        started(dir.path(), "mg1")
    })
    .await;
    assert_eq!(worker.status_json()["slots"]["gpu"]["running"], 2);

    release(dir.path(), "mg0");
    release(dir.path(), "mg1");
    until("both concurrent GPU jobs finish", || {
        srv.completes.load(Ordering::SeqCst) == 3
    })
    .await;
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
    assert!(cuda_worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert_eq!(std::fs::read_to_string(&marker).unwrap(), "1");
}

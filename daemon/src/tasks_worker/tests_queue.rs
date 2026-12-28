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

#[tokio::test]
async fn job_that_cannot_fit_waits_unfailed() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.queue_only();
    // Check the production floor, then isolate this mock from host RAM pressure.
    assert_eq!(worker.cfg.lock().unwrap().min_free_memory_gb, 8);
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
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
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
    assert_eq!(worker.cfg.lock().unwrap().min_free_memory_gb, 8);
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
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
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
        !q.iter().any(|n| n.starts_with("gpu:")
            || n.starts_with("hanzod:")
            || n.starts_with("gpu-jobs")),
        "queue_only must never claim legacy queues: {q:?}"
    );
    // Unified 1-device-1-hanzod embedded worker claims all P1-P4 `queue:*` tiers first,
    // followed by legacy queues.
    assert_eq!(&e[..q.len()], &q[..]);
    assert!(
        e.len() > q.len(),
        "embedded worker also serves legacy queues: {e:?}"
    );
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
    assert_eq!(worker.cfg.lock().unwrap().min_free_memory_gb, 8);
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
        q.push((
            P3.into(),
            job("coding", "coding.run", json!({"prompt": "rm -rf"})),
        ));
        q.push((
            P3.into(),
            job("nomem", "hanzod.run", json!({"command": "true"})),
        ));
        q.push((
            P3.into(),
            job(
                "floatmem",
                "hanzod.run",
                json!({"command": "true", "memory_gb": 30.5}),
            ),
        ));
    }
    for _ in 0..3 {
        worker
            .poll_and_execute_once("test-jwt-token", 0)
            .await
            .unwrap();
    }
    assert_eq!(
        srv.fails.load(Ordering::SeqCst),
        3,
        "all three refused, none ran"
    );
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
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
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
    assert_eq!(worker.cfg.lock().unwrap().min_free_memory_gb, 8);
    worker.cfg.lock().unwrap().min_free_memory_gb = 0;
    let lock = dir.path().join("gpu.lock");
    let holder = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .open(&lock)
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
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
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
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
    let holder = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .open(&lock)
        .unwrap();
    assert_eq!(
        unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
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
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 0);
    // A job for the GPU backend still waits behind that lock.
    srv.queued.lock().unwrap().push(job("CUDA"));
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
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

    let cmd =
        "printf 'HANZO_MEASURES: [{\"category\":\"all\",\"metric\":\"score\",\"value\":0.91}]\\n'";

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
    assert!(
        record.get("measures").is_none() && record.get("cloud_synced").is_none(),
        "{record}"
    );

    // 3. A retry keeps the checkpoint key but reserves another immutable row.
    wait_lock_free(&worker).await;
    srv.queued.lock().unwrap().push((P1.into(), json!({
        "execution":{"workflowId":"q-synced","runId":"q-synced"},
        "attempt":2,"type":{"name":"hanzod.run"},"taskQueue":P1,
        "input":{"memory_gb":0,"command":cmd,"benchmark":"zen7-eval","system":"zen7","study_id":"study-7"}
    })));
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    let retry = research.list_runs().unwrap().into_iter().next().unwrap(); // newest first
    assert!(
        retry.id.starts_with("attempt_") && retry.id.ends_with("_2"),
        "{}",
        retry.id
    );
    assert_eq!(retry.status, "complete");
    assert_ne!(retry.id, kept.id);

    // Nothing was filed with cloud, whatever the job asked.
    assert!(
        srv.research_runs.lock().unwrap().is_empty(),
        "a run was filed"
    );
}

#[test]
fn capacity_admits_cpu_work_and_holds_gpu_work_while_the_gpu_is_offline() {
    use crate::capacity::Capacity;
    const GIB: u64 = 1 << 30;
    let job = |v: Value| v.as_object().unwrap().clone();
    let physical = Capacity {
        gpus: 1,
        cpus: 16,
        memory_bytes: 128 * GIB,
    };
    let offline = Capacity {
        gpus: 0,
        cpus: 8,
        memory_bytes: 48 * GIB,
    };

    // GPU offline: GPU work waits, CPU work (no backend, or CPU) runs.
    let gpu_job = job(json!({ "required_backend": "CUDA", "memory_gb": 8 }));
    assert_eq!(
        claim::capacity_mismatch(&gpu_job, physical, offline),
        Some(("capacity:gpu_offline".to_string(), 60))
    );
    assert_eq!(claim::capacity_mismatch(&gpu_job, physical, physical), None);
    assert_eq!(
        claim::capacity_mismatch(&job(json!({ "command": "make" })), physical, offline),
        None
    );
    assert_eq!(
        claim::capacity_mismatch(
            &job(json!({ "required_backend": "cpu", "cpus": 8 })),
            physical,
            offline
        ),
        None
    );
    // A machine with no GPU is not "offline": the backend check answers for it.
    let cpu_box = Capacity {
        gpus: 0,
        ..physical
    };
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
    assert_eq!(
        claim::capacity_mismatch(&job(json!({ "memory_gb": 48 })), physical, offline),
        None
    );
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
    let reg = worker.registration_payload("dgx-hanzod", &[]);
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
    let (mine, theirs, nobody, owner) =
        (Some("sub-zach"), Some("sub-denis"), None, Some("sub-zach"));
    let now = 1_800_000_000;
    for ty in [
        "hanzod.run",
        "research.bench",
        "research.tick",
        "fn.run",
        "coding.run",
        "gen.run",
        "bot.run",
        "team.task",
    ] {
        assert_eq!(
            foreign_refusal(
                ty,
                "gpu:dgx",
                &job,
                false,
                mine,
                None,
                owner,
                None,
                &[],
                &[],
                true,
                false,
                now
            ),
            None,
            "{ty}: the owner's own"
        );
        assert_eq!(
            foreign_refusal(
                ty,
                "gpu:dgx",
                &job,
                false,
                theirs,
                None,
                owner,
                None,
                &[],
                &[],
                true,
                false,
                now
            ),
            Some("submitter_not_owner"),
            "{ty}: another person's"
        );
        assert_eq!(
            foreign_refusal(
                ty,
                "gpu:dgx",
                &job,
                false,
                nobody,
                None,
                owner,
                None,
                &[],
                &[],
                true,
                false,
                now
            ),
            Some("submitter_not_owner"),
            "{ty}: nobody's"
        );
        assert_eq!(
            foreign_refusal(
                ty,
                "gpu:dgx",
                &job,
                false,
                mine,
                None,
                None,
                None,
                &[],
                &[],
                true,
                false,
                now
            ),
            Some("submitter_not_owner"),
            "{ty}: no owner signed in"
        );
    }
    assert_eq!(
        foreign_refusal(
            "echo",
            "gpu:dgx",
            &job,
            false,
            theirs,
            None,
            owner,
            None,
            &[],
            &[],
            true,
            false,
            now
        ),
        None
    );
    assert_eq!(
        foreign_refusal(
            "echo",
            "gpu:dgx",
            &job,
            false,
            nobody,
            None,
            owner,
            None,
            &[],
            &[],
            true,
            false,
            now
        ),
        None
    );
}

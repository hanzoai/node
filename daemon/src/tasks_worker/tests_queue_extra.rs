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
fn another_persons_job_runs_after_an_opt_in_only_inside_the_vm() {
    use super::claim::foreign_refusal;
    let job = json!({"command": "true", "sandbox": "workspace", "workspace": "/"});
    let (theirs, nobody, owner) = (Some("sub-denis"), None, Some("sub-zach"));
    let now = 1_800_000_000;
    // A command off a queue runs in the VM whatever it asked for; so does anyone's.
    for ty in ["hanzod.run", "research.bench", "research.tick", "fn.run"] {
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
                true,
                now
            ),
            None,
            "{ty}"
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
                true,
                now
            ),
            None,
            "{ty}: unvouched"
        );
    }
    // What runs on the host (a coding turn's tools, a bot's, a team's) is the owner's alone.
    for ty in [
        "coding.run",
        "gen.run",
        "bot.run",
        "team.task",
        "unheard.of",
    ] {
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
                true,
                now
            ),
            Some("foreign_job_needs_vm"),
            "{ty}"
        );
    }
    // A queue job runs where the operator put it: the host, unless a CPU job asked for the VM.
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "queue:dgx.p1",
            &job,
            true,
            theirs,
            None,
            owner,
            None,
            &[],
            &[],
            true,
            true,
            now
        ),
        Some("foreign_job_needs_vm")
    );
    let gpu = json!({"command": "true", "gpu_count": 1, "sandbox": "hanzo-vm"});
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "queue:dgx.p1",
            &gpu,
            true,
            theirs,
            None,
            owner,
            None,
            &[],
            &[],
            true,
            true,
            now
        ),
        Some("foreign_job_needs_vm")
    );
    let cpu = json!({"command": "true", "gpu_count": 0, "sandbox": "hanzo-vm"});
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "queue:dgx.p1",
            &cpu,
            true,
            theirs,
            None,
            owner,
            None,
            &[],
            &[],
            true,
            true,
            now
        ),
        None
    );
}

#[test]
fn nobody_but_the_owner_picks_a_folder_or_a_sandbox() {
    use super::claim::{chosen_workspace, job_sandbox};
    let asks = json!({"workspace": "/home/zach", "dir": "/etc", "sandbox": "workspace"});
    assert_eq!(chosen_workspace(&asks, true).as_deref(), Some("/home/zach"));
    assert_eq!(chosen_workspace(&asks, false), None);
    assert_eq!(
        chosen_workspace(&json!({"dir": "/srv"}), true).as_deref(),
        Some("/srv")
    );
    assert_eq!(chosen_workspace(&json!({"dir": "/srv"}), false), None);

    // Off a queue, another person's job runs in the VM whatever it asks for.
    for asked in [
        json!({}),
        asks.clone(),
        json!({"sandbox": "hanzo-vm"}),
        json!({"sandbox": "host"}),
    ] {
        assert_eq!(
            job_sandbox(&asked, false, false, false).as_deref(),
            Some("hanzo-vm")
        );
    }
    // The owner's own job keeps their choice, and runs on the host when theirs to run.
    assert_eq!(job_sandbox(&json!({}), false, true, false), None);
    assert_eq!(
        job_sandbox(&asks, false, true, true).as_deref(),
        Some("workspace")
    );
    assert_eq!(
        job_sandbox(&json!({"sandbox": "hanzo-vm"}), false, true, true).as_deref(),
        Some("hanzo-vm")
    );
    // A queue job's sandbox is the operator's: the host, or a CPU VM it asked for.
    assert_eq!(
        job_sandbox(&asks, true, false, false).as_deref(),
        Some("workspace")
    );
    assert_eq!(
        job_sandbox(
            &json!({"gpu_count": 0, "sandbox": "hanzo-vm"}),
            true,
            false,
            false
        )
        .as_deref(),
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
            GPU.to_string(),
            json!({
                "execution": { "workflowId": id, "runId": format!("r-{id}") },
                "type": { "name": ty },
                "taskQueue": GPU,
                "input": input,
                "vouched": vouched,
            }),
        )
    };
    let denis = json!({"submitter": "sub-denis"});
    {
        let mut q = srv.queued.lock().unwrap();
        q.push(job(
            "theirs",
            "hanzod.run",
            json!({"command": "true"}),
            denis.clone(),
        ));
        q.push(job(
            "nobody",
            "research.bench",
            json!({"command": "true"}),
            Value::Null,
        ));
        q.push(job(
            "agent",
            "coding.run",
            json!({"prompt": "list files", "workspace": "/"}),
            denis.clone(),
        ));
        // The job says the owner sent it. The input is the sender's to write, so it is not read.
        let owner = "sub-test-owner";
        q.push(job(
            "forged",
            "hanzod.run",
            json!({"command": "true", "_submitter": owner}),
            denis.clone(),
        ));
        q.push(job(
            "unvouched",
            "hanzod.run",
            json!({"command": "true", "_submitter": owner}),
            Value::Null,
        ));
        q.push(job(
            "blank",
            "hanzod.run",
            json!({"command": "true"}),
            json!({"submitter": ""}),
        ));
    }
    for _ in 0..6 {
        let ran = worker
            .poll_and_execute_once("test-jwt-token", 0)
            .await
            .unwrap();
        assert!(!ran);
    }
    assert_eq!(
        srv.releases.load(Ordering::SeqCst),
        6,
        "all six left for another machine"
    );
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0, "yielded, never failed");
    assert!(srv.research_runs.lock().unwrap().is_empty(), "nothing ran");

    // With the owner's opt-in the machine takes another person's echo, and a command in
    // the VM, but not what would run on the host.
    worker.cfg.lock().unwrap().accept_others = true;
    srv.queued
        .lock()
        .unwrap()
        .push(job("echoed", "echo", json!({}), denis.clone()));
    worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap();
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    srv.queued.lock().unwrap().push(job(
        "agent2",
        "coding.run",
        json!({"prompt": "list files"}),
        denis,
    ));
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(
        srv.releases.load(Ordering::SeqCst),
        7,
        "a coding turn is not run for another person"
    );
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_job_cloud_vouches_for_as_the_owners_runs_and_every_report_carries_its_lease() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.cfg.lock().unwrap().accept_others = false;
    let job = |id: &str, ty: &str, ft: u64, input: Value| {
        (
            GPU.to_string(),
            json!({
                "execution": { "workflowId": id, "runId": format!("r-{id}") },
                "type": { "name": ty },
                "taskQueue": GPU,
                "input": input,
                "fencing_token": ft,
                "leaseToken": format!("held-{id}"),
                "vouched": {"submitter": "sub-test-owner"},
            }),
        )
    };
    {
        let mut q = srv.queued.lock().unwrap();
        q.push(job("done", "echo", 101, json!({})));
        q.push(job("broken", "coding.run", 102, json!({})));
        q.push(job(
            "later",
            "hanzod.run",
            103,
            json!({"command": "true", "required_backend": "METAL"}),
        ));
    }
    for _ in 0..3 {
        let _ = worker
            .poll_and_execute_once("test-jwt-token", 0)
            .await
            .unwrap();
    }
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 1);
    assert_eq!(srv.releases.load(Ordering::SeqCst), 1);
    let reports = srv.reports.lock().unwrap();
    assert_eq!(reports.len(), 3);
    for ((path, body), expected_ft) in reports.iter().zip([101u64, 102, 103]) {
        assert!(path.starts_with("/v1/gpus/runs/"), "{path}");
        assert_eq!(
            body["fencing_token"], expected_ft,
            "{path}: the fencing token the claim holds"
        );
        assert_eq!(body["worker_id"], "dgx-hanzod", "{path}");
    }
}

#[test]
fn a_heartbeat_carries_the_claimant_and_the_lease() {
    let beat = claim::renew_body("dgx-hanzod", 42, 60, "so far");
    assert_eq!(beat["details"]["output_tail"], "so far");
    assert_eq!(beat["worker_id"], "dgx-hanzod");
    assert_eq!(beat["fencing_token"], 42);
    assert_eq!(beat["lease_seconds"], 60);
}

#[tokio::test]
async fn echo_runs_anywhere_with_no_opt_in() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.cfg.lock().unwrap().accept_others = false;
    srv.queued.lock().unwrap().push((
        GPU.into(),
        json!({
            "execution": { "workflowId": "ping", "runId": "r-ping" },
            "type": { "name": "echo" },
            "taskQueue": GPU,
            "input": {},
            "vouched": { "submitter": "sub-denis" }
        }),
    ));
    worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap();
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
        foreign_refusal(
            "hanzod.run",
            "queue:dgx.p1",
            &gpu_job,
            true,
            Some("sub-antje"),
            None,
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

    // Listed trusted submitter (trimmed exact match) is authorized for both queued and host jobs.
    assert!(owner_submitted(Some("sub-antje"), owner, &trusted));
    assert!(owner_submitted(Some(" sub-antje "), owner, &trusted));
    assert!(owner_submitted(Some("sub-antje"), None, &trusted));
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "queue:dgx.p1",
            &gpu_job,
            true,
            Some("sub-antje"),
            None,
            owner,
            None,
            &trusted,
            &[],
            true,
            false,
            now
        ),
        None
    );
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "gpu:dgx",
            &gpu_job,
            false,
            Some("sub-antje"),
            None,
            owner,
            None,
            &trusted,
            &[],
            true,
            false,
            now
        ),
        None
    );
    assert_eq!(
        foreign_refusal(
            "coding.run",
            "gpu:dgx",
            &json!({"prompt": "hi"}),
            false,
            Some("sub-antje"),
            None,
            owner,
            None,
            &trusted,
            &[],
            true,
            false,
            now
        ),
        None
    );

    // Signed-in owner remains authorized.
    assert!(owner_submitted(Some("sub-owner"), owner, &trusted));

    // Unvouched / empty sender is ALWAYS refused even when trusted_submitters has blank entries.
    assert!(!owner_submitted(None, owner, &trusted));
    assert!(!owner_submitted(Some(""), owner, &trusted));
    assert!(!owner_submitted(Some("   "), owner, &trusted));
    assert_eq!(
        foreign_refusal(
            "hanzod.run",
            "queue:dgx.p1",
            &gpu_job,
            true,
            None,
            None,
            owner,
            None,
            &trusted,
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
            "gpu:dgx",
            &gpu_job,
            false,
            Some(""),
            None,
            owner,
            None,
            &trusted,
            &[],
            true,
            false,
            now
        ),
        Some("submitter_not_owner")
    );

    // Other non-listed subs (including superstrings/prefixes) are still refused.
    for other in ["sub-denis", "sub-antje-2", "sub-antj"] {
        assert!(!owner_submitted(Some(other), owner, &trusted), "{other}");
        assert_eq!(
            foreign_refusal(
                "hanzod.run",
                "queue:dgx.p1",
                &gpu_job,
                true,
                Some(other),
                None,
                owner,
                None,
                &trusted,
                &[],
                true,
                false,
                now
            ),
            Some("submitter_not_owner"),
            "{other}"
        );
    }
}

#[tokio::test]
async fn trusted_submitters_end_to_end_admits_listed_gpu_host_jobs_and_refuses_unvouched_or_unlisted(
) {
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
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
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
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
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
        assert!(!worker
            .poll_and_execute_once("test-jwt-token", 0)
            .await
            .unwrap());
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
    cfg_val
        .as_object_mut()
        .unwrap()
        .remove("trusted_submitters");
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

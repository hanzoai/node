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
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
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
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    let left: Vec<String> = srv
        .queued
        .lock()
        .unwrap()
        .iter()
        .map(|(tq, _)| tq.clone())
        .collect();
    assert_eq!(left, vec![legacy], "the P1 job must drain before legacy");
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
    assert!(
        srv.research_runs.lock().unwrap().is_empty(),
        "a run was filed"
    );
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
    assert!(
        !claimants.is_empty() && claimants.iter().all(|c| c == DEVICE),
        "{claimants:?}"
    );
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
    assert!(!worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert!(
        srv.claimants.lock().unwrap().is_empty(),
        "{:?}",
        srv.claimants.lock().unwrap()
    );
    assert!(srv.polled_queues.lock().unwrap().is_empty());

    // Linked with a registry id: every claim, on the shared lane too, carries it.
    Arc::get_mut(&mut worker).unwrap().device = || Some(DEVICE.to_string());
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    {
        let claimants = srv.claimants.lock().unwrap();
        assert!(
            !claimants.is_empty() && claimants.iter().all(|c| c == DEVICE),
            "{claimants:?}"
        );
    }

    // Not linked: it has only its name, and the shared lanes.
    srv.claimants.lock().unwrap().clear();
    srv.queued.lock().unwrap().push(("gpu-jobs".into(), job()));
    Arc::get_mut(&mut worker).unwrap().device = || None;
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    let claimants = srv.claimants.lock().unwrap();
    assert!(
        !claimants.is_empty() && claimants.iter().all(|c| c == "lab"),
        "{claimants:?}"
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
        q.push((GPU.into(), job("older-normal", GPU)));
        q.push((GPU_HIGH.into(), job("newer-high", GPU_HIGH)));
    }
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    let left: Vec<String> = srv
        .queued
        .lock()
        .unwrap()
        .iter()
        .map(|(q, _)| q.clone())
        .collect();
    assert_eq!(left, vec![GPU.to_string()], "high ran first");
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A job's command runs on when hanzod restarts, and the next hanzod finishes the job.

use super::claim::attempt::receipt_id;
use super::tests::{build_test_worker, MockTasksServer, GPU};
use super::TasksWorker;
use crate::proc::{kill_group, process_alive, until};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const TOKEN: &str = "test-jwt-token";
const LONG: Duration = Duration::from_secs(15);

fn id() -> String {
    receipt_id("kept", "r-kept", 1)
}

/// A job that says `one`, waits for the file `go`, then says `two`.
fn queue(srv: &MockTasksServer, dir: &Path) {
    let command = format!(
        "echo one; while [ ! -e '{}' ]; do sleep 0.05; done; echo two",
        dir.join("go").display()
    );
    srv.queued.lock().unwrap().push((
        GPU.into(),
        json!({
            "execution": { "workflowId": "kept", "runId": "r-kept" },
            "type": { "name": "hanzod.run" },
            "taskQueue": GPU,
            "input": { "command": command }
        }),
    ));
}

/// Runs the queued job in a hanzod that leaves once its command has begun. The command's pid.
async fn left(srv: &MockTasksServer, dir: &Path) -> u32 {
    let begun = dir.join("running").join(id()).join("begun.json");
    let (worker, research, _) = build_test_worker(dir, &srv.addr);
    tokio::select! {
        ended = worker.poll_and_execute_once(TOKEN, 0) => panic!("it ended first: {ended:?}"),
        found = until(LONG, || std::future::ready(begun.exists())) => {
            assert!(found, "the command never began");
            worker.leave();
        }
    }
    drop(worker);
    // Its database is the next one's to open.
    assert!(
        until(LONG, || std::future::ready(
            Arc::strong_count(&research) == 1
        ))
        .await
    );
    let begun: Value = serde_json::from_slice(&std::fs::read(begun).unwrap()).unwrap();
    begun["name"]["pid"].as_u64().unwrap() as u32
}

fn nothing_kept(dir: &Path) -> bool {
    ["claims", "running"].iter().all(|kept| {
        std::fs::read_dir(dir.join(kept)).map_or(true, |mut found| found.next().is_none())
    })
}

async fn stopped(pid: u32) -> bool {
    until(LONG, || std::future::ready(!process_alive(pid))).await
}

fn next(srv: &MockTasksServer, dir: &Path) -> Arc<TasksWorker> {
    build_test_worker(dir, &srv.addr).0
}

#[tokio::test]
async fn the_next_hanzod_finishes_the_job() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    queue(&srv, dir.path());
    let pid = left(&srv, dir.path()).await;
    assert!(process_alive(pid), "the command died with hanzod");
    assert!(srv.reports.lock().unwrap().is_empty());

    let worker = next(&srv, dir.path());
    assert!(worker.resume().await);
    assert_eq!(worker.slots.gpu_running(), 1, "the GPU is still the job's");
    std::fs::write(dir.path().join("go"), b"").unwrap();

    let completes = || std::future::ready(srv.completes.load(Ordering::SeqCst) == 1);
    assert!(until(LONG, completes).await);
    let report = srv.reports.lock().unwrap()[0].1.to_string();
    assert!(report.contains(r"one\ntwo"), "{report}");
    assert!(report.contains(r#""exit_code":0"#), "{report}");
    assert!(until(LONG, || std::future::ready(nothing_kept(dir.path()))).await);
    assert!(until(LONG, || std::future::ready(worker.slots.gpu_running() == 0)).await);
}

#[tokio::test]
async fn a_job_that_is_another_workers_by_now_is_stopped() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    queue(&srv, dir.path());
    let pid = left(&srv, dir.path()).await;
    let refusal = json!({ "error": "that job is held by another worker", "code": 403 });
    *srv.heartbeat_script.lock().unwrap() = vec![(403, refusal.to_string())];

    let worker = next(&srv, dir.path());
    assert!(worker.resume().await);
    assert!(stopped(pid).await);
    assert!(until(LONG, || std::future::ready(nothing_kept(dir.path()))).await);
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_command_that_died_with_the_machine_is_left_to_the_queue() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    queue(&srv, dir.path());
    let pid = left(&srv, dir.path()).await;
    kill_group(pid);
    assert!(stopped(pid).await);

    let worker = next(&srv, dir.path());
    assert!(worker.resume().await);
    assert!(nothing_kept(dir.path()));
    assert_eq!(worker.slots.gpu_running(), 0);
    assert!(srv.reports.lock().unwrap().is_empty());
    let run = worker.research.get_run(&id()).unwrap().unwrap();
    assert_eq!(run.error.as_deref(), Some("interrupted"));
}

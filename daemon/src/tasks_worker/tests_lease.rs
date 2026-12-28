// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A worker whose lease may have run out does not go on working or commit a result.

use super::lease::{self, judge, Beat, Lease, Stop};
use super::tests::{build_test_worker, MockTasksServer, GPU};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::time::Instant;

const SECOND: Duration = Duration::from_secs(1);

/// Runs `keep` over scripted beats (the last repeats): how it ended, after how many
/// seconds, and after how many beats.
async fn kept(granted: u64, script: Vec<fn() -> Beat>) -> (Stop, u64, usize) {
    let start = Instant::now();
    let mut beats = 0;
    let stop = lease::keep(Lease::new(Duration::from_secs(granted)), || {
        let next = script[beats.min(script.len() - 1)]();
        beats += 1;
        std::future::ready(next)
    })
    .await;
    (stop, start.elapsed().as_secs(), beats)
}

fn lost(stop: &Stop, why: &str) -> bool {
    matches!(stop, Stop::Lost(cause)
        if cause.starts_with("lease lost: ") && cause.contains(why)
            && cause.contains("last heartbeat accepted at "))
}

fn failed() -> Beat {
    Beat::Failed("connection refused".into())
}

#[tokio::test(start_paused = true)]
async fn silence_ends_the_job_one_interval_before_the_lease_can() {
    // A claim's 180s is 60s once a heartbeat may have reached the control plane.
    let (stop, after, beats) = kept(180, vec![failed]).await;
    assert!(lost(&stop, "no heartbeat was accepted"), "{stop:?}");
    assert_eq!(
        (after, beats),
        (45, 2),
        "beats at 15s and 30s, stopped at 45s"
    );
}

#[tokio::test(start_paused = true)]
async fn the_limit_counts_from_the_last_accepted_heartbeat() {
    let ok = || Beat::Accepted(None);
    let (stop, after, _) = kept(60, vec![ok, ok, failed]).await;
    assert!(lost(&stop, "no heartbeat was accepted"), "{stop:?}");
    assert_eq!(after, 30 + 45);
}

#[tokio::test(start_paused = true)]
async fn one_failed_heartbeat_does_not_end_the_job() {
    let ok = || Beat::Accepted(Some(60 * SECOND));
    let end = || Beat::Terminal;
    let (stop, after, _) = kept(60, vec![ok, failed, ok, ok, ok, end]).await;
    assert_eq!((stop, after), (Stop::Canceled, 90));
}

#[tokio::test(start_paused = true)]
async fn a_hanging_heartbeat_does_not_hold_up_the_limit() {
    let start = Instant::now();
    let stop = lease::keep(Lease::new(60 * SECOND), std::future::pending::<Beat>).await;
    assert!(lost(&stop, "no heartbeat was accepted"), "{stop:?}");
    assert_eq!(start.elapsed().as_secs(), 45);
}

#[tokio::test(start_paused = true)]
async fn pause_terminal_and_refusal_end_at_the_first_beat() {
    assert_eq!(kept(60, vec![|| Beat::Paused]).await, (Stop::Paused, 15, 1));
    assert_eq!(
        kept(60, vec![|| Beat::Terminal]).await,
        (Stop::Canceled, 15, 1)
    );
    let (stop, after, _) = kept(60, vec![|| Beat::Refused("HTTP 409".into())]).await;
    assert!(lost(&stop, "heartbeat refused (HTTP 409)"), "{stop:?}");
    assert_eq!(after, 15);
}

#[test]
fn the_control_planes_answers() {
    let http = |status: u16, body: &str| judge(Err(format!("HTTP {status} on /v1/w: {body}")));
    for (status, error) in [
        (409, "activity conflict: stale lease: lease expired"),
        (409, "activity conflict: stale lease: token mismatch"),
        (409, "no worker holds that job"),
        (403, "that job is held by another worker"),
        (
            403,
            "a report on a job carries the lease it was taken under",
        ),
        (404, "activity not found"),
    ] {
        let body = json!({ "error": error, "code": status }).to_string();
        assert!(matches!(http(status, &body), Beat::Refused(_)), "{error}");
    }
    let paused = r#"{"error":"activity conflict: paused","code":409}"#;
    assert!(matches!(http(409, paused), Beat::Paused));
    let terminal = r#"{"error":"activity terminal: status=X","code":409}"#;
    assert!(matches!(http(409, terminal), Beat::Terminal));
    for (status, body) in [
        (404, "404 page not found"),
        (403, "<html>blocked</html>"),
        (400, r#"{"error":"database is locked","code":400}"#),
        (401, r#"{"error":"token expired","code":401}"#),
        (429, r#"{"error":"slow down","code":429}"#),
        (502, ""),
        (503, r#"{"error":"the engine cannot be read","code":503}"#),
        (504, ""),
    ] {
        assert!(
            matches!(http(status, body), Beat::Failed(_)),
            "{status} {body}"
        );
    }
    assert!(matches!(
        judge(Err("/v1/w: timed out".into())),
        Beat::Failed(_)
    ));
    assert!(matches!(judge(Ok(Value::Null)), Beat::Failed(_)));
    let accepted = json!({
        "leaseExpiry": "2026-01-01T00:01:00Z",
        "lastHeartbeatTime": "2026-01-01T00:00:00Z",
    });
    assert!(matches!(judge(Ok(accepted)), Beat::Accepted(Some(d)) if d == 60 * SECOND));
}

/// Queues a job under a 4s lease (a beat a second, stopped after 3s of silence) whose
/// command leaves a background child and one that ignores `SIGTERM`, and returns their
/// pid file.
#[cfg(unix)]
fn queue_stubborn_job(
    srv: &MockTasksServer,
    dir: &std::path::Path,
    then: &str,
) -> std::path::PathBuf {
    let pids = dir.join("pids");
    let command = format!(
        "sleep 60 & echo $! >> '{p}'; sh -c \"trap '' TERM; sleep 60\" & echo $! >> '{p}'; {then}",
        p = pids.display()
    );
    srv.queued.lock().unwrap().push((
        GPU.into(),
        json!({
            "execution": { "workflowId": "leased", "runId": "r-leased" },
            "type": { "name": "hanzod.run" },
            "taskQueue": GPU,
            "leaseExpiry": "2026-01-01T00:00:04Z",
            "lastHeartbeatTime": "2026-01-01T00:00:00Z",
            "input": { "command": command }
        }),
    ));
    pids
}

#[cfg(unix)]
fn assert_all_dead(pids: &std::path::Path) {
    let pids = std::fs::read_to_string(pids).expect("the command wrote its children");
    assert_eq!(pids.lines().count(), 2);
    for pid in pids.lines() {
        let pid: i32 = pid.trim().parse().unwrap();
        assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "{pid} survived the job");
    }
}

#[cfg(unix)]
async fn run_one(srv: &MockTasksServer, dir: &std::path::Path) -> Duration {
    let (worker, _, _) = build_test_worker(dir, &srv.addr);
    let start = Instant::now();
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    start.elapsed()
}

#[cfg(unix)]
#[tokio::test]
async fn a_refused_heartbeat_stops_the_command_and_fails_the_job() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let pids = queue_stubborn_job(&srv, dir.path(), "sleep 60");
    let refusal = r#"{"error":"no worker holds that job","code":409}"#;
    *srv.heartbeat_script.lock().unwrap() = vec![(409, refusal.into())];

    let took = run_one(&srv, dir.path()).await;

    // One beat, then the grace for the child that ignores SIGTERM.
    assert!(took < 12 * SECOND, "{took:?}");
    assert_all_dead(&pids);
    assert_eq!(srv.heartbeats.load(Ordering::SeqCst), 1);
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 1);
    let cause = srv.failure_causes.lock().unwrap()[0].clone();
    assert!(
        cause.starts_with("lease lost: heartbeat refused")
            && cause.contains("no worker holds that job")
            && cause.contains("last heartbeat accepted at "),
        "{cause}"
    );
    let reports = srv.reports.lock().unwrap();
    assert_eq!(reports[0].1["leaseToken"], "lease-leased");
}

#[cfg(unix)]
#[tokio::test]
async fn an_unreachable_control_plane_stops_the_command_at_the_limit() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let pids = queue_stubborn_job(&srv, dir.path(), "sleep 60");
    *srv.heartbeat_script.lock().unwrap() = vec![(503, String::new())];

    let took = run_one(&srv, dir.path()).await;

    assert!(took >= 3 * SECOND, "stopped before the limit: {took:?}");
    assert!(took < 14 * SECOND, "{took:?}");
    assert_all_dead(&pids);
    assert!(srv.heartbeats.load(Ordering::SeqCst) >= 2, "kept trying");
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
    let causes = srv.failure_causes.lock().unwrap();
    assert!(
        causes[0].contains("no heartbeat was accepted"),
        "{causes:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_command_outlives_one_failed_heartbeat() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let pids = queue_stubborn_job(&srv, dir.path(), "sleep 5");
    *srv.heartbeat_script.lock().unwrap() =
        vec![(503, String::new()), (200, r#"{"ok":true}"#.into())];

    let took = run_one(&srv, dir.path()).await;

    assert!(took >= 5 * SECOND, "{took:?}");
    assert_all_dead(&pids);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
}

#[test]
fn a_job_told_to_stop_has_no_result() {
    let exited_zero = || Ok(json!({ "answer": 42 }));
    let cause = "lease lost: x".to_string();
    let lost = Stop::Lost(cause.clone());
    assert_eq!(lease::verdict(Some(&lost), exited_zero()), Err(cause));
    let canceled = Some(&Stop::Canceled);
    assert_eq!(
        lease::verdict(canceled, exited_zero()),
        Err("canceled".into())
    );
    assert!(lease::verdict(Some(&Stop::Paused), exited_zero()).is_err());
    assert_eq!(lease::verdict(None, exited_zero()), exited_zero());
}

#[cfg(unix)]
#[tokio::test]
async fn a_command_that_exits_zero_after_the_lease_is_lost_has_not_succeeded() {
    for (status, refusal, expected) in [
        (
            409,
            r#"{"error":"no worker holds that job","code":409}"#,
            "lease lost: ",
        ),
        (
            409,
            r#"{"error":"activity terminal: status=X","code":409}"#,
            "canceled",
        ),
    ] {
        let srv = MockTasksServer::start();
        let dir = tempfile::tempdir().unwrap();
        let exited = dir.path().join("exited-zero");
        let then = format!(
            "trap 'echo HANZO_RESULT:{{}}; touch \"{}\"; exit 0' TERM; sleep 60 & wait",
            exited.display()
        );
        let pids = queue_stubborn_job(&srv, dir.path(), &then);
        *srv.heartbeat_script.lock().unwrap() = vec![(status, refusal.into())];

        run_one(&srv, dir.path()).await;

        assert!(exited.exists(), "the command did exit 0 in the grace");
        assert_all_dead(&pids);
        assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
        let reports = srv.reports.lock().unwrap();
        assert_eq!(reports.len(), 1, "{reports:?}");
        assert!(reports[0].0.ends_with("/fail"));
        assert!(reports[0].1.get("result").is_none());
        let cause = reports[0].1["cause"].as_str().unwrap();
        assert!(
            cause.starts_with(expected) && !cause.contains("HANZO_RESULT"),
            "{cause}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_paused_job_stops_without_a_report() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let pids = queue_stubborn_job(&srv, dir.path(), "sleep 60");
    let paused = r#"{"error":"activity conflict: paused","code":409}"#;
    *srv.heartbeat_script.lock().unwrap() = vec![(409, paused.into())];

    run_one(&srv, dir.path()).await;

    assert_all_dead(&pids);
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
}

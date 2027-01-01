// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! A worker whose lease may have run out does not go on working or commit a result.

use super::delivery::ClaimedActivity;
use super::lease::{self, judge, Beat, Lease, Stop};
use super::tests::{build_test_worker, MockTasksServer, GPU, P3};
use crate::proc::process_alive;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::time::Instant;

const SECOND: Duration = Duration::from_secs(1);

fn now() -> (Instant, SystemTime) {
    (Instant::now(), SystemTime::now())
}

/// A lease with the control plane's usual heartbeat grant.
fn leased(granted: u64) -> Lease {
    Lease::new(now(), Duration::from_secs(granted), 60 * SECOND)
}

/// Runs `keep` over scripted beats (the last repeats): how it ended, after how many
/// seconds, and after how many beats.
async fn kept(granted: u64, script: Vec<fn() -> Beat>) -> (Stop, u64, usize) {
    let start = Instant::now();
    let mut beats = 0;
    let stop = lease::keep(leased(granted), || {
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
    let stop = lease::keep(leased(60), std::future::pending::<Beat>).await;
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

/// Queues a job under a `lease` of seconds (four beats to it, stopped a beat early) whose
/// command leaves a background child and one that ignores `SIGTERM`, and returns their
/// pid file.
#[cfg(unix)]
fn queue_stubborn_job(
    srv: &MockTasksServer,
    dir: &std::path::Path,
    lease: u64,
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
            "leaseExpiry": format!("2026-01-01T00:00:{lease:02}Z"),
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
        assert!(!process_alive(pid as u32), "{pid} survived the job");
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
    let shell = dir.path().join("shell");
    let then = format!("echo $$ > '{}'; sleep 60", shell.display());
    let pids = queue_stubborn_job(&srv, dir.path(), 8, &then);
    let refusal = r#"{"error":"no worker holds that job","code":409}"#;
    *srv.heartbeat_script.lock().unwrap() = vec![(409, refusal.into())];

    let took = run_one(&srv, dir.path()).await;

    // One beat, then the grace for the child that ignores SIGTERM.
    assert!(took < 20 * SECOND, "{took:?}");
    assert_all_dead(&pids);
    // Hanzod's own child is waited for, not merely dead.
    let shell: i32 = std::fs::read_to_string(&shell)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    until(5 * SECOND, "the shell to be reaped", || {
        // SAFETY: signal 0 delivers nothing.
        unsafe { libc::kill(shell, 0) != 0 }
    })
    .await;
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
    assert_eq!(reports[0].0, "/v1/gpus/runs/leased/complete");
    assert_eq!(reports[0].1["status"], "failed");
    assert_eq!(reports[0].1["fencing_token"], 1);
}

#[cfg(unix)]
#[tokio::test]
async fn an_unreachable_control_plane_stops_the_command_at_the_limit() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let pids = queue_stubborn_job(&srv, dir.path(), 8, "sleep 60");
    *srv.heartbeat_script.lock().unwrap() = vec![(503, String::new())];

    let took = run_one(&srv, dir.path()).await;

    assert!(took >= 6 * SECOND, "stopped before the limit: {took:?}");
    assert!(took < 25 * SECOND, "{took:?}");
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
    // Beats at 4s (failed) and 8s (accepted) against a limit of 12s: 4s to spare, and the
    // command runs on past it.
    let pids = queue_stubborn_job(&srv, dir.path(), 16, "sleep 14");
    *srv.heartbeat_script.lock().unwrap() =
        vec![(503, String::new()), (200, r#"{"ok":true}"#.into())];

    let took = run_one(&srv, dir.path()).await;

    assert!(took >= 14 * SECOND, "{took:?}");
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
        let pids = queue_stubborn_job(&srv, dir.path(), 8, &then);
        *srv.heartbeat_script.lock().unwrap() = vec![(status, refusal.into())];

        run_one(&srv, dir.path()).await;

        assert!(exited.exists(), "the command did exit 0 in the grace");
        assert_all_dead(&pids);
        assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
        let reports = srv.reports.lock().unwrap();
        assert_eq!(reports.len(), 1, "{reports:?}");
        assert!(reports[0].0.ends_with("/complete"));
        assert_eq!(reports[0].1["status"], "failed");
        let cause = reports[0].1["error_message"].as_str().unwrap();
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
    let pids = queue_stubborn_job(&srv, dir.path(), 8, "sleep 60");
    let paused = r#"{"error":"activity conflict: paused","code":409}"#;
    *srv.heartbeat_script.lock().unwrap() = vec![(409, paused.into())];

    run_one(&srv, dir.path()).await;

    assert_all_dead(&pids);
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
}

fn claim(fields: Value) -> ClaimedActivity {
    let mut act = json!({
        "execution": { "workflowId": "w", "runId": "r" },
        "type": { "name": "hanzod.run" },
    });
    act.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    serde_json::from_value(act).unwrap()
}

#[tokio::test(start_paused = true)]
async fn the_lease_a_job_asked_for_is_the_silence_it_survives() {
    // Unanswered beats cut a claim down to what a heartbeat grants: this job's own 20m.
    let act = claim(json!({ "heartbeatTimeout": "20m" }));
    let start = Instant::now();
    let lease = Lease::claimed(&act, now());
    let stop = lease::keep(lease, || std::future::ready(failed())).await;
    assert!(lost(&stop, "no heartbeat was accepted"), "{stop:?}");
    assert_eq!(start.elapsed().as_secs(), 20 * 60 - 15);
}

#[test]
fn durations_are_read_as_the_engine_reads_them() {
    for (text, secs) in [("45s", 45), ("20m", 1200), ("1h30m", 5400), ("1.5h", 5400)] {
        assert_eq!(lease::parse_duration(text), Some(secs * SECOND), "{text}");
    }
    for text in ["", "0s", "20", "m", "-1m", "2d"] {
        assert_eq!(lease::parse_duration(text), None, "{text}");
    }
}

#[tokio::test]
async fn a_machine_that_slept_through_its_lease_has_lost_it() {
    // The monotonic clock stood still; the wall clock did not.
    let slept = (Instant::now(), SystemTime::now() - 100 * SECOND);
    let lease = Lease::new(slept, 60 * SECOND, 60 * SECOND);
    assert!(lease.expired());
    assert!(!leased(60).expired());
}

/// Waits until `done`, for at most `limit`.
async fn until(limit: Duration, what: &str, done: impl Fn() -> bool) {
    let end = Instant::now() + limit;
    while !done() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_claim_is_timed_from_when_it_was_asked_for() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let ran = dir.path().join("ran");
    queue_stubborn_job(&srv, dir.path(), 4, &format!("touch '{}'", ran.display()));
    // A 4s lease allows 3s; the answer takes longer than that to arrive.
    srv.claim_delay_ms.store(3_500, Ordering::SeqCst);
    *srv.heartbeat_script.lock().unwrap() = vec![(503, String::new())];

    run_one(&srv, dir.path()).await;

    assert!(!ran.exists(), "a job whose lease had run out was started");
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
    let causes = srv.failure_causes.lock().unwrap();
    assert!(causes[0].starts_with("lease lost: "), "{causes:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn a_dropped_run_leaves_no_heartbeat_behind() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    queue_stubborn_job(&srv, dir.path(), 4, "sleep 30");
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    let run = tokio::spawn(async move {
        let _ = worker.poll_and_execute_once("test-jwt-token", 0).await;
    });
    let beats = || srv.heartbeats.load(Ordering::SeqCst);
    until(10 * SECOND, "a heartbeat", || beats() > 0).await;

    run.abort();
    let _ = run.await;
    // Let a beat already on its way land.
    tokio::time::sleep(SECOND).await;
    let after = beats();
    tokio::time::sleep(3 * SECOND).await;
    assert_eq!(beats(), after);
}

#[cfg(unix)]
#[tokio::test]
async fn a_slow_admission_is_heartbeated() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    queue_stubborn_job(&srv, dir.path(), 4, "true");
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    // Admission waits for whoever holds the GPU.
    let writer = worker
        .gpu_lease
        .acquire_exclusive(SECOND)
        .await
        .expect("the GPU is free");
    let admitting = Arc::clone(&worker);
    let run = tokio::spawn(async move {
        admitting
            .poll_and_execute_once("test-jwt-token", 0)
            .await
            .unwrap()
    });
    until(4 * SECOND, "beats during admission", || {
        srv.heartbeats.load(Ordering::SeqCst) >= 2
    })
    .await;
    assert_eq!(srv.completes.load(Ordering::SeqCst), 0);
    drop(writer);
    assert!(run.await.unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn memory_stays_reserved_while_an_escaped_process_lives() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.queue_only();
    worker.cfg.lock().unwrap().min_free_memory_gb = 0;
    let pid_file = dir.path().join("escaped");
    // A session of its own, out of reach of the group's signals, with its output closed.
    let command = format!(
        "perl -MPOSIX -e 'POSIX::setsid(); sleep 60' >/dev/null 2>&1 & echo $! > '{}'; sleep 1",
        pid_file.display()
    );
    srv.queued.lock().unwrap().push((
        P3.into(),
        json!({
            "execution": { "workflowId": "escapes", "runId": "r-escapes" },
            "type": { "name": "hanzod.run" },
            "taskQueue": P3,
            "input": { "command": command, "memory_gb": 1 }
        }),
    ));
    let reserved = || {
        let ledger = std::fs::read_to_string(&worker.ledger_path).unwrap_or_default();
        serde_json::from_str::<Value>(&ledger)
            .ok()
            .and_then(|l| l["leases"].as_array().map(Vec::len))
            .unwrap_or(0)
    };

    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());

    let pid: i32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let held = reserved();
    let completes = srv.completes.load(Ordering::SeqCst);
    let causes = srv.failure_causes.lock().unwrap().clone();
    // End it before judging, so a failed assertion leaves nothing behind.
    let alive = process_alive(pid as u32);
    unsafe { libc::kill(pid, libc::SIGKILL) };

    assert!(alive, "the process did not escape the run");
    assert_eq!(held, 1, "released while the process lived");
    assert_eq!(completes, 0);
    assert!(causes[0].contains("still running"), "{causes:?}");
    until(20 * SECOND, "the release", || reserved() == 0).await;
}

#[cfg(unix)]
#[tokio::test]
async fn memory_is_released_once_only_zombies_remain() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.queue_only();
    worker.cfg.lock().unwrap().min_free_memory_gb = 0;
    let shell = dir.path().join("shell");
    let parent = dir.path().join("parent");
    // A child exits in the job's group under a parent that never waits, and the parent
    // leaves: no descriptor, environment or group of the job is left to it.
    let command = format!(
        "echo $$ > '{}'; env -i perl -MPOSIX -e 'POSIX::close($_) for 3..1023; \
         exit 0 unless fork; POSIX::setsid(); sleep 60' >/dev/null 2>&1 & echo $! > '{}'; sleep 1",
        shell.display(),
        parent.display()
    );
    srv.queued.lock().unwrap().push((
        P3.into(),
        json!({
            "execution": { "workflowId": "zombie", "runId": "r-zombie" },
            "type": { "name": "hanzod.run" },
            "taskQueue": P3,
            "input": { "command": command, "memory_gb": 1 }
        }),
    ));

    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());

    let read = |p: &std::path::Path| -> i32 {
        std::fs::read_to_string(p).unwrap().trim().parse().unwrap()
    };
    let (group, parent) = (read(&shell), read(&parent));
    // SAFETY: signal 0 delivers nothing.
    let zombie = unsafe { libc::kill(-group, 0) } == 0
        || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH);
    let ledger = std::fs::read_to_string(&worker.ledger_path).unwrap_or_default();
    // SAFETY: the process this test's job started.
    unsafe { libc::kill(parent, libc::SIGKILL) };

    assert!(zombie, "the job's group held no zombie to judge");
    let ledger: Value = serde_json::from_str(&ledger).unwrap();
    assert_eq!(ledger["leases"].as_array().map(Vec::len), Some(0), "held");
    assert_eq!(srv.fails.load(Ordering::SeqCst), 0);
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn a_job_is_told_its_lease_which_stays_on_hanzods_pid() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    worker.queue_only();
    worker.cfg.lock().unwrap().min_free_memory_gb = 0;
    let command = format!(
        "printf '%s ' \"$HANZO_ADMISSION_LEASE_ID\"; cat '{}'",
        worker.ledger_path.display()
    );
    srv.queued.lock().unwrap().push((
        P3.into(),
        json!({
            "execution": { "workflowId": "told", "runId": "r-told" },
            "type": { "name": "hanzod.run" },
            "taskQueue": P3,
            "input": { "command": command, "memory_gb": 1 }
        }),
    ));

    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());

    let reports = srv.reports.lock().unwrap();
    let (_, done) = reports
        .iter()
        .find(|(path, _)| path.ends_with("/complete"))
        .expect("the job completed");
    let said = done["result"]["output_tail"].as_str().unwrap();
    assert!(said.contains("job:told "), "{said}");
    let pid = format!("\"pid\":{},", std::process::id());
    assert!(said.contains(&pid), "{said}");
}

#[test]
fn heartbeat_403_identity_required_is_transient_not_lease_refusal() {
    let transient = Err(
        r#"HTTP 403 on /v1/gpus/runs/wf/renew: {"error":"identity required","code":403}"#
            .to_string(),
    );
    assert!(
        matches!(lease::judge(transient), Beat::Failed(_)),
        "HTTP 403 identity required must be treated as a transient Beat::Failed, not Beat::Refused"
    );

    let expired = Err(
        r#"HTTP 403 on /v1/gpus/runs/wf/renew: {"error":"token expired","code":403}"#.to_string(),
    );
    assert!(matches!(lease::judge(expired), Beat::Failed(_)));

    let genuine =
        Err(r#"HTTP 403 on /v1/gpus/runs/wf/renew: {"error":"forbidden","code":403}"#.to_string());
    assert!(
        matches!(lease::judge(genuine), Beat::Refused(_)),
        "genuine HTTP 403 forbidden envelope must remain Beat::Refused"
    );

    // Canonical /v1/gpus/runs/{id}/renew 409 conflict envelopes (with or without `code`).
    for err_body in [
        r#"{"error":"stale_fencing_token"}"#,
        r#"{"error":"lease_expired"}"#,
    ] {
        let res = Err(format!("HTTP 409 on /v1/gpus/runs/wf/renew: {err_body}"));
        assert!(
            matches!(lease::judge(res), Beat::Refused(_)),
            "409 {err_body} must fail-closed as Beat::Refused"
        );
    }
    let terminal = Err(r#"HTTP 409 on /v1/gpus/runs/wf/renew: {"error":"job_terminal"}"#.into());
    assert!(matches!(lease::judge(terminal), Beat::Terminal));
}

#[cfg(unix)]
#[tokio::test]
async fn renew_strictly_advances_fencing_token_through_complete() {
    let srv = MockTasksServer::start();
    let dir = tempfile::tempdir().unwrap();
    // 4s lease -> renew ticks every 1s; command sleeps 2.5s so >= 2 renewals fire before complete.
    srv.queued.lock().unwrap().push((
        GPU.into(),
        json!({
            "job_id": "fenced-1",
            "run_id": "r-fenced-1",
            "type": "hanzod.run",
            "task_queue": GPU,
            "fencing_token": 10,
            "expires_at": "2026-01-01T00:00:04Z",
            "claimed_at": "2026-01-01T00:00:00Z",
            "input": { "command": "sleep 2.5" }
        }),
    ));
    let (worker, _, _) = build_test_worker(dir.path(), &srv.addr);
    assert!(worker
        .poll_and_execute_once("test-jwt-token", 0)
        .await
        .unwrap());
    assert_eq!(srv.completes.load(Ordering::SeqCst), 1);

    let rtoks = srv.renew_tokens.lock().unwrap().clone();
    assert!(
        rtoks.len() >= 2,
        "expected >= 2 renewals advancing fencing_token, got {rtoks:?}"
    );
    assert_eq!(rtoks[0], 10);
    for w in rtoks.windows(2) {
        assert!(w[1] > w[0], "fencing_token must strictly advance: {rtoks:?}");
    }
    let reports = srv.reports.lock().unwrap();
    let (path, complete_body) = reports
        .iter()
        .find(|(p, _)| p == "/v1/gpus/runs/fenced-1/complete")
        .expect("complete report");
    assert_eq!(path, "/v1/gpus/runs/fenced-1/complete");
    assert_eq!(complete_body["status"], "succeeded");
    let final_ft = complete_body["fencing_token"].as_u64().unwrap();
    assert!(
        final_ft > *rtoks.last().unwrap(),
        "complete fencing_token {final_ft} must be strictly greater than last sent renew token {:?}",
        rtoks
    );
    assert_eq!(
        complete_body["idempotency_key"],
        format!("complete:dgx-hanzod:fenced-1:{final_ft}")
    );
}

#[tokio::test(start_paused = true)]
async fn event_driven_progress_streams_renew_immediately_while_silent_runs_use_60s_backstop() {
    use tokio::sync::Notify;

    // 1. Silent 180s lease uses the quiet 60s Quasar backstop (NOT noisy 15s polling).
    let notify_silent = Arc::new(Notify::new());
    let start_s = Instant::now();
    let mut beats_s = 0usize;
    let stop_s = lease::keep_with_progress(
        leased(180),
        Some(Arc::clone(&notify_silent)),
        || {
            beats_s += 1;
            std::future::ready(Beat::Terminal)
        },
    )
    .await;
    assert_eq!(stop_s, Stop::Canceled);
    assert_eq!(beats_s, 1);
    assert_eq!(
        start_s.elapsed().as_secs(),
        60,
        "silent 180s lease must wait for 60s Quasar backstop, not 15s polling"
    );

    // 2. Live output notification triggers a coalesced progress renew at ~2s even on a 180s lease.
    let notify_live = Arc::new(Notify::new());
    let trigger = Arc::clone(&notify_live);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        trigger.notify_one();
    });
    let start_l = Instant::now();
    let mut beats_l = 0usize;
    let stop_l = lease::keep_with_progress(leased(180), Some(notify_live), || {
        beats_l += 1;
        std::future::ready(Beat::Terminal)
    })
    .await;
    assert_eq!(stop_l, Stop::Canceled);
    assert_eq!(beats_l, 1);
    assert_eq!(
        start_l.elapsed().as_secs(),
        3,
        "output at 1s + 2s coalesce must stream progress renew at 3s instead of waiting 60s"
    );
}

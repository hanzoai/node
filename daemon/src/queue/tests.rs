// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;
fn a(s: &str) -> Vec<String> {
    s.split_whitespace().map(String::from).collect()
}

const DGX: &str = "dev_0123456789abcdef0123456789abcdef";

#[test]
fn nvfp4_job_targets_a_device_at_p1() {
    let s = build(&a(&format!("--name rel --target {DGX} --class p1 --backend nvfp4 --memory-gb 30 --timeout 900 -- ./check.sh")), 7).unwrap();
    assert_eq!(s.queue, format!("queue:{DGX}.p1"));
    assert!(s.input.get("target_machine").is_none());
    assert!(s.id.starts_with("rel-7-"));
    assert_eq!(s.input["required_backend"], "NVFP4");
    assert_eq!(s.input["memory_gb"], 30);
    assert_eq!(s.input["max_compute_seconds"], 900);
    assert_eq!(s.input["command"], "./check.sh");
    let q = build(
        &[
            "--target".into(),
            DGX.into(),
            "--".into(),
            "echo".into(),
            "a b".into(),
            "it's".into(),
        ],
        1,
    )
    .unwrap();
    assert_eq!(q.input["command"], "'echo' 'a b' 'it'\\''s'");
    let t = build(&a(&format!("--target {DGX} -- x")), 1).unwrap();
    assert_eq!(t.queue, format!("queue:{DGX}.p3"));
}

#[test]
fn a_machine_is_targeted_by_its_id_never_its_name() {
    for name in [
        "dgx",
        "dgx.local",
        "dev_short",
        "queue:any",
        "dev_0123456789ABCDEF0123456789abcdef",
    ] {
        assert!(
            build(
                &["--target".into(), name.into(), "--".into(), "x".into()],
                1
            )
            .is_err(),
            "{name} was taken for a machine"
        );
    }
    assert!(
        build(&a("--org acme -- x"), 1).is_err(),
        "an org no longer names a queue"
    );
}

#[test]
fn cpu_job_declares_its_cpus() {
    let s = build(
        &a(&format!(
            "--target {DGX} --backend cpu --cpus 8 --memory-gb 16 -- make -j8"
        )),
        1,
    )
    .unwrap();
    assert_eq!(s.input["required_backend"], "CPU");
    assert_eq!(s.input["cpus"], 8);
    assert!(build(&a("--cpus many -- x"), 1).is_err());
}

#[test]
fn a_job_names_its_computer() {
    let why = build(&a("--class p4 -- echo hi"), 1).err().unwrap();
    assert!(why.contains("--target"), "{why}");
}

#[test]
fn refuses_bad_input() {
    assert!(build(&a("--class urgent -- x"), 1).is_err());
    assert!(build(&a("--memory-gb lots -- x"), 1).is_err());
    assert!(build(&a(&format!("--target {DGX}")), 1).is_err());
    assert!(build(&a("--bogus -- x"), 1).is_err());
    assert!(build(
        &["--candidate".into(), " ".into(), "--".into(), "x".into()],
        1
    )
    .is_err());
    assert!(build(&["--study".into(), "".into(), "--".into(), "x".into()], 1).is_err());
    assert!(build(
        &["--benchmark".into(), "".into(), "--".into(), "x".into()],
        1
    )
    .is_err());
    assert!(build(
        &["--hypothesis".into(), "".into(), "--".into(), "x".into()],
        1
    )
    .is_err());
}

#[test]
fn submit_binds_optional_research_receipt_fields() {
    let s = build(
        &a(&format!("--name eval --target {DGX} --class p2 --memory-gb 16 --candidate cand-42 --study study-7 --benchmark arc-agi-2 --hypothesis hyp-9 -- ./eval.sh")),
        99,
    )
    .unwrap();
    assert_eq!(s.queue, format!("queue:{DGX}.p2"));
    assert_eq!(s.input["candidate_id"], "cand-42");
    assert_eq!(s.input["study_id"], "study-7");
    assert_eq!(s.input["benchmark"], "arc-agi-2");
    assert_eq!(s.input["hypothesis_id"], "hyp-9");

    let plain = build(
        &a(&format!("--target {DGX} --memory-gb 8 -- ./plain.sh")),
        100,
    )
    .unwrap();
    assert!(plain.input.get("candidate_id").is_none());
    assert!(plain.input.get("study_id").is_none());
    assert!(plain.input.get("benchmark").is_none());
    assert!(plain.input.get("hypothesis_id").is_none());
}

#[test]
fn get_and_cancel_resolve_distinct_run_id_and_reject_unsafe_ids() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base_url = format!(
        "http://{}/v1/workflow/namespaces/gpu",
        listener.local_addr().unwrap()
    );
    let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let reqs_c = Arc::clone(&requests);
    let stop_c = Arc::clone(&stop);

    let srv = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let raw = String::from_utf8_lossy(&buf[..n]);
            let first = raw.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");
            reqs_c.lock().unwrap().push(format!("{method} {path}"));

            let (status, body) = match (method, path) {
                ("GET", "/v1/workflow/namespaces/gpu/activities") => (
                    "200 OK",
                    json!({
                        "activities": [
                            {
                                "execution": { "workflowId": "job-1", "runId": "a1b2c3d4e5f6" },
                                "status": "ACTIVITY_TASK_STATE_COMPLETED"
                            },
                            {
                                "execution": { "workflowId": "job-1", "runId": "9f8e7d6c5b4a" },
                                "status": "ACTIVITY_TASK_STATE_STARTED"
                            },
                            {
                                "execution": { "workflowId": "bad-run-job", "runId": "../../etc/passwd" },
                                "status": "ACTIVITY_TASK_STATE_STARTED"
                            }
                        ]
                    })
                    .to_string(),
                ),
                ("GET", "/v1/workflow/namespaces/gpu/activities/job-1/9f8e7d6c5b4a") => (
                    "200 OK",
                    json!({
                        "execution": { "workflowId": "job-1", "runId": "9f8e7d6c5b4a" },
                        "status": "ACTIVITY_TASK_STATE_STARTED"
                    })
                    .to_string(),
                ),
                (
                    "POST",
                    "/v1/workflow/namespaces/gpu/activities/job-1/9f8e7d6c5b4a/cancel",
                ) => (
                    "200 OK",
                    json!({
                        "execution": { "workflowId": "job-1", "runId": "9f8e7d6c5b4a" },
                        "status": "ACTIVITY_TASK_STATE_CANCELED"
                    })
                    .to_string(),
                ),
                _ => ("404 Not Found", r#"{"error":"not found"}"#.to_string()),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let got = get_activity(&base_url, "test-tok", "job-1").unwrap();
    assert_eq!(got["execution"]["workflowId"], "job-1");
    assert_eq!(got["execution"]["runId"], "9f8e7d6c5b4a");

    let canceled = cancel_activity(&base_url, "test-tok", "job-1").unwrap();
    assert_eq!(canceled["status"], "ACTIVITY_TASK_STATE_CANCELED");
    assert_eq!(canceled["execution"]["runId"], "9f8e7d6c5b4a");

    assert!(get_activity(&base_url, "test-tok", "../evil").is_err());
    assert!(cancel_activity(&base_url, "test-tok", "a/b").is_err());
    assert!(get_activity(&base_url, "test-tok", "bad-run-job").is_err());
    assert!(cancel_activity(&base_url, "test-tok", "bad-run-job").is_err());

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();

    let seen = requests.lock().unwrap();
    assert!(
        !seen
            .iter()
            .any(|r| r.contains("evil") || r.contains("etc/passwd")),
        "unsafe ids must never reach request paths: {seen:?}"
    );
}

#[test]
fn resolve_execution_and_list_follow_next_cursor_across_pages() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base_url = format!(
        "http://{}/v1/workflow/namespaces/gpu",
        listener.local_addr().unwrap()
    );
    let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let reqs_c = Arc::clone(&requests);
    let stop_c = Arc::clone(&stop);

    let srv = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let raw = String::from_utf8_lossy(&buf[..n]);
            let first = raw.lines().next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");
            reqs_c.lock().unwrap().push(format!("{method} {path}"));

            let (status, body) = match (method, path) {
                ("GET", "/v1/workflow/namespaces/gpu/activities") => (
                    "200 OK",
                    json!({
                        "activities": [
                            {
                                "execution": { "workflowId": "job-p1-a", "runId": "run-p1-a" },
                                "taskQueue": "queue:dgx.p1",
                                "status": "ACTIVITY_TASK_STATE_COMPLETED",
                                "type": { "name": "hanzod.run" }
                            },
                            {
                                "execution": { "workflowId": "job-p1-b", "runId": "run-p1-b" },
                                "taskQueue": "queue:dgx.p2",
                                "status": "ACTIVITY_TASK_STATE_COMPLETED",
                                "type": { "name": "hanzod.run" }
                            }
                        ],
                        "nextCursor": "job-p1-b|run-p1-b"
                    })
                    .to_string(),
                ),
                ("GET", "/v1/workflow/namespaces/gpu/activities?cursor=job-p1-b%7Crun-p1-b") => (
                    "200 OK",
                    json!({
                        "activities": [
                            {
                                "execution": { "workflowId": "job-p2-a", "runId": "run-p2-a" },
                                "taskQueue": "queue:evo.p2",
                                "status": "ACTIVITY_TASK_STATE_COMPLETED",
                                "type": { "name": "hanzod.run" }
                            }
                        ],
                        "nextCursor": "job-p2-a|run-p2-a"
                    })
                    .to_string(),
                ),
                ("GET", "/v1/workflow/namespaces/gpu/activities?cursor=job-p2-a%7Crun-p2-a") => (
                    "200 OK",
                    json!({
                        "activities": [
                            {
                                "execution": { "workflowId": "job-p3-target", "runId": "run-p3-999" },
                                "taskQueue": "queue:dgx.p1",
                                "status": "ACTIVITY_TASK_STATE_COMPLETED",
                                "type": { "name": "hanzod.run" }
                            }
                        ],
                        "nextCursor": "job-p3-target|run-p3-999"
                    })
                    .to_string(),
                ),
                ("GET", "/v1/workflow/namespaces/gpu/activities?cursor=job-p3-target%7Crun-p3-999") => (
                    "200 OK",
                    json!({
                        "activities": [
                            {
                                "execution": { "workflowId": "job-p4-last", "runId": "run-p4-last" },
                                "taskQueue": "queue:any.p3",
                                "status": "ACTIVITY_TASK_STATE_STARTED",
                                "type": { "name": "hanzod.run" }
                            }
                        ],
                        "nextCursor": ""
                    })
                    .to_string(),
                ),
                ("GET", "/v1/workflow/namespaces/gpu/activities/job-p3-target/run-p3-999") => (
                    "200 OK",
                    json!({
                        "execution": { "workflowId": "job-p3-target", "runId": "run-p3-999" },
                        "status": "ACTIVITY_TASK_STATE_COMPLETED"
                    })
                    .to_string(),
                ),
                ("POST", "/v1/workflow/namespaces/gpu/activities/job-p3-target/run-p3-999/cancel") => (
                    "200 OK",
                    json!({
                        "execution": { "workflowId": "job-p3-target", "runId": "run-p3-999" },
                        "status": "ACTIVITY_TASK_STATE_CANCELED"
                    })
                    .to_string(),
                ),
                _ => ("404 Not Found", r#"{"error":"not found"}"#.to_string()),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    // 1. resolve_execution finds a workflow on page 3 via nextCursor and stops before page 4.
    requests.lock().unwrap().clear();
    let (wf, run) = resolve_execution(&base_url, "test-tok", "job-p3-target").unwrap();
    assert_eq!(wf, "job-p3-target");
    assert_eq!(run, "run-p3-999");
    {
        let seen = requests.lock().unwrap();
        assert_eq!(seen.len(), 3, "should stop immediately on page 3: {seen:?}");
        assert!(!seen
            .iter()
            .any(|r| r.contains("job-p3-target%7Crun-p3-999")));
    }

    // 2. get_activity and cancel_activity both resolve page-3 workflow cleanly.
    let got = get_activity(&base_url, "test-tok", "job-p3-target").unwrap();
    assert_eq!(got["execution"]["runId"], "run-p3-999");
    let canceled = cancel_activity(&base_url, "test-tok", "job-p3-target").unwrap();
    assert_eq!(canceled["status"], "ACTIVITY_TASK_STATE_CANCELED");

    // 3. Exhausted pagination returns clean not-found error.
    let err = resolve_execution(&base_url, "test-tok", "nonexistent-job").unwrap_err();
    assert_eq!(err, "activity nonexistent-job not found");

    // 4. list_activities follows all pages when limit is None and honors --limit early.
    let all = list_activities(&base_url, "test-tok", None).unwrap();
    assert_eq!(all.as_array().unwrap().len(), 5);
    assert_eq!(all[4]["id"], "job-p4-last");

    requests.lock().unwrap().clear();
    let limited = list_activities(&base_url, "test-tok", Some(3)).unwrap();
    assert_eq!(limited.as_array().unwrap().len(), 3);
    assert_eq!(limited[2]["id"], "job-p2-a");
    assert_eq!(
        requests.lock().unwrap().len(),
        2,
        "list_activities(--limit 3) should stop after page 2"
    );

    assert_eq!(parse_ls_limit(&[]).unwrap(), None);
    assert_eq!(parse_ls_limit(&a("--limit 25")).unwrap(), Some(25));
    assert!(parse_ls_limit(&a("--limit 0")).is_err());
    assert!(parse_ls_limit(&a("--limit nope")).is_err());
    assert!(parse_ls_limit(&a("--bogus")).is_err());

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

#[test]
fn default_namespace_is_canonical_gpu_and_supports_per_gpu_target() {
    assert_eq!(DEFAULT_NAMESPACE, "gpu");
    assert_eq!(
        api_for_host("https://api.hanzo.ai/"),
        "https://api.hanzo.ai/v1/workflow/namespaces/gpu"
    );

    let gpu_target = format!("{DGX}-gpu1");
    let s = build(
        &a(&format!(
            "--name train --target {gpu_target} --memory-gb 48 -- ./train.sh"
        )),
        42,
    )
    .unwrap();
    assert_eq!(s.queue, format!("gpu:{gpu_target}"));
    assert_eq!(s.input["gpu_id"], gpu_target);
    assert_eq!(s.input["gpu_index"], 1);
    assert_eq!(s.input["memory_gb"], 48);

    // Malformed GPU targets are still rejected.
    for bad in [
        format!("{DGX}-gpu"),
        format!("{DGX}-gpu-1"),
        format!("{DGX}-gpuabc"),
        "dgx-gpu0".to_string(),
    ] {
        assert!(
            build(
                &["--target".into(), bad.clone(), "--".into(), "x".into()],
                1
            )
            .is_err(),
            "expected invalid target {bad} to fail"
        );
    }
}

#[test]
fn a_job_is_leased_for_twenty_minutes_unless_told_otherwise() {
    let lease = |flags: &str| {
        build(&a(&format!("--target {DGX} {flags} -- x")), 1).map(|s| s.lease.as_secs())
    };
    assert_eq!(lease(""), Ok(1200));
    assert_eq!(lease("--lease 45s"), Ok(45));
    assert_eq!(lease("--lease 1h"), Ok(3600));
    assert_eq!(lease("--lease 1h0m0s"), Ok(3600));
    for bad in ["44s", "61m", "2h", "20", "soon", "-5m"] {
        let refused = lease(&format!("--lease {bad}")).unwrap_err();
        assert!(refused.contains("from 45s to 1h"), "{bad}: {refused}");
    }
}

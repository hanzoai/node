// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What a machine tells the queue it can run, and that the limits set for it last.

use super::config::{load_worker_config_at, persist_worker_config_at};
use super::delivery::{claim_next_gpu_run, ClaimOutcome};
use super::tests::build_test_worker;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};

#[test]
fn a_claim_lists_and_claims_from_canonical_gpus_runs() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let cloud = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for _ in 0..3 {
            let (mut conn, _) = listener.accept().unwrap();
            let mut request = BufReader::new(conn.try_clone().unwrap());
            let mut first = String::new();
            request.read_line(&mut first).unwrap();
            let mut length = 0;
            loop {
                let mut line = String::new();
                request.read_line(&mut line).unwrap();
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = n.trim().parse().unwrap();
                }
                if line.trim().is_empty() {
                    break;
                }
            }
            let mut body = vec![0; length];
            if length > 0 {
                request.read_exact(&mut body).unwrap();
            }
            let parsed = if body.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice::<Value>(&body).unwrap()
            };
            seen.push((first.trim().to_string(), parsed));
            let (status, resp_body) = if first.starts_with("GET /v1/gpus/runs?") {
                (
                    "200 OK",
                    json!({
                        "runs": [
                            { "id": "taken-1", "type": "hanzod.run", "attempt": 1 },
                            { "id": "unsupported-1", "type": "unsupported.op", "attempt": 1 },
                            { "id": "win-2", "type": "hanzod.run", "attempt": 2 }
                        ]
                    })
                    .to_string(),
                )
            } else if first.contains("/v1/gpus/runs/taken-1/claim") {
                (
                    "409 Conflict",
                    r#"{"error":"job_already_claimed"}"#.to_string(),
                )
            } else {
                (
                    "200 OK",
                    json!({
                        "job_id": "win-2",
                        "run_id": "r-win-2",
                        "org": "hanzo",
                        "device_id": "dev_0123456789abcdef0123456789abcdef",
                        "worker_id": "dgx-hanzod",
                        "attempt": 2,
                        "state": "running",
                        "fencing_token": 11,
                        "lease_key": "lk-win-2",
                        "claimed_at": "2026-01-01T00:00:00Z",
                        "expires_at": "2026-01-01T00:03:00Z",
                        "type": "hanzod.run",
                        "task_queue": "gpu:dev_0123456789abcdef0123456789abcdef",
                        "heartbeat_timeout": "60s",
                        "input": { "command": "true" },
                        "vouched": { "submitter": "sub-owner", "org": "hanzo" }
                    })
                    .to_string(),
                )
            };
            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            conn.write_all(reply.as_bytes()).unwrap();
        }
        seen
    });
    let dev = "dev_0123456789abcdef0123456789abcdef";
    let got = claim_next_gpu_run(&api, "test", dev, dev, "dgx-hanzod", 180, false, &[]).unwrap();
    let ClaimOutcome::Claimed(act) = got else {
        panic!("expected Claimed after skipping 409 Conflict and unsupported type");
    };
    assert_eq!(act.job_id, "win-2");
    assert_eq!(act.fencing_token, 11);
    assert_eq!(act.lease_token, "lk-win-2");
    let seen = cloud.join().unwrap();
    assert_eq!(seen.len(), 3);
    assert!(seen[0]
        .0
        .starts_with(&format!("GET /v1/gpus/runs?gpu={dev}&status=queued")));
    assert!(seen[1].0.starts_with("POST /v1/gpus/runs/taken-1/claim"));
    assert!(seen[2].0.starts_with("POST /v1/gpus/runs/win-2/claim"));
    assert_eq!(seen[2].1["worker_id"], "dgx-hanzod");
    assert_eq!(seen[2].1["device_id"], dev);
    assert_eq!(seen[2].1["lease_seconds"], 180);
    assert_eq!(seen[2].1["idempotency_key"], "dgx-hanzod:win-2:2");
}

#[test]
fn a_machine_names_its_backends_and_the_most_memory_a_job_may_ask_for() {
    let dir = tempfile::tempdir().unwrap();
    let (worker, _, _) = build_test_worker(dir.path(), "http://127.0.0.1:9");
    let mut cfg = worker.cfg.lock().unwrap().clone();
    let total = worker.effective().memory_bytes >> 30;

    let can = worker.ability(&cfg);
    assert_eq!(can.memory_gb, total);
    if !worker.gpu_withheld() {
        assert_eq!(can.backends, ["CPU", "CUDA", "VULKAN"]);
    }

    cfg.min_free_memory_gb = 8;
    assert_eq!(worker.ability(&cfg).memory_gb, total - 8);
    cfg.max_job_memory_gb = Some(4);
    assert_eq!(worker.ability(&cfg).memory_gb, 4);

    // 0 would tell Cloud that there is no bound.
    cfg.min_free_memory_gb = total + 1;
    assert_eq!(worker.ability(&cfg).memory_gb, 1);
}

#[test]
fn the_limits_of_a_machine_outlast_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hanzod.json");
    let (worker, _, _) = build_test_worker(dir.path(), "http://127.0.0.1:9");
    let mut cfg = worker.cfg.lock().unwrap().clone();
    cfg.max_job_memory_gb = Some(48);
    cfg.min_free_memory_gb = 12;
    cfg.min_free_disk_gb = Some(150);
    cfg.p1_reserve_gb = 6;
    persist_worker_config_at(&path, &cfg).unwrap();

    let back = load_worker_config_at(&path, &worker.hw);
    assert_eq!(back.max_job_memory_gb, Some(48));
    assert_eq!(back.min_free_memory_gb, 12);
    assert_eq!(back.min_free_disk_gb, Some(150));
    assert_eq!(back.p1_reserve_gb, 6);

    // A limit that was taken away stays away.
    cfg.max_job_memory_gb = None;
    persist_worker_config_at(&path, &cfg).unwrap();
    assert_eq!(
        load_worker_config_at(&path, &worker.hw).max_job_memory_gb,
        None
    );

    // The floor a queue-only worker fills in for itself is not the machine's setting.
    cfg.queue_only = true;
    cfg.min_free_memory_gb = 99;
    persist_worker_config_at(&path, &cfg).unwrap();
    assert_eq!(
        load_worker_config_at(&path, &worker.hw).min_free_memory_gb,
        12
    );
}

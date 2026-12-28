// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What a machine tells the queue it can run, and that the limits set for it last.

use super::config::{load_worker_config_at, persist_worker_config_at};
use super::delivery::{claim_one, Ability, ClaimOutcome};
use super::tests::build_test_worker;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};

#[test]
fn a_claim_says_what_the_machine_can_run() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let api = format!("http://{}", listener.local_addr().unwrap());
    let cloud = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        let mut request = BufReader::new(conn.try_clone().unwrap());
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
        request.read_exact(&mut body).unwrap();
        conn.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .unwrap();
        serde_json::from_slice::<Value>(&body).unwrap()
    });
    let can = Ability {
        backends: vec!["CPU".into(), "CUDA".into()],
        memory_gb: 96,
    };
    let got = claim_one(&api, "test", "gpu", "gpu:any", "dev", 60, 0, &can).unwrap();
    assert!(matches!(got, ClaimOutcome::Empty));
    let body = cloud.join().unwrap();
    assert_eq!(body["backends"], json!(["CPU", "CUDA"]));
    assert_eq!(body["memoryGb"], json!(96));
    assert_eq!(body["taskQueue"], json!("gpu:any"));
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

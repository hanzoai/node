// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::{claim_one, claim_transport, Duration};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;

// Keep the service hermetic. Synchronization is a single request and response
// on each step. The read deadline turns a lost keep-alive into a test failure.
#[test]
fn empty_queues_reuse_a_connection_and_preserve_order_and_deadlines() {
    const STEPS: usize = 12;
    for pooled in [false, true] {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", tcp.local_addr().unwrap());
        let listener = std::thread::spawn(move || {
            let mut sockets = 0;
            let mut count = 0;
            while count < STEPS {
                let (io, _) = tcp.accept().unwrap();
                sockets += 1;
                io.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut reader = BufReader::new(io);
                while count < STEPS {
                    let mut start = String::new();
                    if reader.read_line(&mut start).unwrap() == 0 {
                        break;
                    }
                    assert!(start.starts_with("POST ") && start.contains("/activities/claim "));
                    let mut len = None;
                    let mut authorized = false;
                    loop {
                        let mut line = String::new();
                        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                        if line.trim().is_empty() {
                            break;
                        }
                        let (key, value) = line.trim().split_once(':').unwrap();
                        if key.eq_ignore_ascii_case("content-length") {
                            len = Some(value.trim().parse::<usize>().unwrap());
                        }
                        if key.eq_ignore_ascii_case("authorization") {
                            authorized = value.trim() == "Bearer synthetic";
                        }
                    }
                    assert!(authorized);
                    let mut body = vec![0; len.unwrap()];
                    reader.read_exact(&mut body).unwrap();
                    let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(req["identity"], "sample");
                    assert_eq!(
                        req["taskQueue"],
                        format!("queue:node-{}.p{}", count % 3, 1 + count / 3)
                    );
                    assert_eq!(req["waitSeconds"], 0);
                    count += 1;
                    let response = if count == STEPS {
                        let json = r#"{"execution":{"workflowId":"wf","runId":"run"},"type":{"name":"hanzod.run"},"taskQueue":"queue:node-2.p4","attempt":1}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{json}",
                            json.len()
                        )
                    } else {
                        format!("HTTP/1.1 204 No Content\r\nX-Hanzo-Next-Ready-Ms: {count}\r\n\r\n")
                    };
                    reader.get_mut().write_all(response.as_bytes()).unwrap();
                    if !pooled {
                        break;
                    }
                }
            }
            sockets
        });
        let agent = claim_transport();
        for step in 0..STEPS {
            let queue = format!("queue:node-{}.p{}", step % 3, 1 + step / 3);
            let client = if pooled {
                agent.clone()
            } else {
                claim_transport()
            };
            let (act, due) =
                claim_one(&client, &base, "synthetic", &queue, "sample", 60, 0).unwrap();
            if step + 1 == STEPS {
                assert_eq!(act.unwrap().task_queue, queue);
                assert!(due.is_none());
            } else {
                assert!(act.is_none());
                assert_eq!(due, Some(Duration::from_millis((step + 1) as u64)));
            }
        }
        drop(agent);
        let sockets = listener.join().unwrap();
        eprintln!("mock dispatch, requests={STEPS} reuse={pooled} connections={sockets}");
        assert_eq!(sockets, if pooled { 1 } else { STEPS });
    }
}

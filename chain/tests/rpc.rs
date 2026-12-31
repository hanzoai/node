// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::json;

struct Validator(Child);

impl Drop for Validator {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn published_validator_serves_its_own_chain() {
    let bin = env!("CARGO_BIN_EXE_hanzo-chain");
    let dir = tempfile::tempdir().unwrap();
    let committee = dir.path().join("committee");
    let line = Command::new(bin)
        .arg("--data")
        .arg(dir.path())
        .arg("--publish")
        .output()
        .unwrap();
    assert!(line.status.success() && !line.stdout.is_empty());
    std::fs::write(&committee, line.stdout).unwrap();

    // Both ports belong to this process. Wait for the bound address, without
    // probing a fixed port or racing another test between bind and startup.
    let mut validator = Validator(
        Command::new(bin)
            .args(["--network", "hanzo", "--environment", "mainnet", "--data"])
            .arg(dir.path())
            .arg("--committee")
            .arg(&committee)
            .args([
                "--peers",
                "127.0.0.1:0",
                "--mesh",
                "127.0.0.1:0",
                "--rpc",
                "127.0.0.1:0",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let output = validator.0.stdout.take().unwrap();
    let (ready, addr) = mpsc::channel();
    let logs = std::thread::spawn(move || {
        let mut lines = BufReader::new(output);
        for line in lines.by_ref().lines().map_while(Result::ok) {
            let mut fields = line.split_whitespace();
            if fields.next() == Some("rpc") {
                let endpoint = fields.next().unwrap().strip_prefix("http://").unwrap();
                let (host, path) = endpoint.split_once('/').unwrap();
                assert_eq!(path, "v1/chain/hanzo");
                let _ = ready.send(host.parse::<SocketAddr>().unwrap());
                break;
            }
        }
        drop(ready);
        let _ = std::io::copy(&mut lines, &mut std::io::sink());
    });
    let rpc = addr
        .recv_timeout(Duration::from_secs(30))
        .expect("RPC listener");
    assert_eq!(rpc.ip(), Ipv4Addr::LOCALHOST);
    let timeout = Duration::from_secs(3);
    let mut conn = TcpStream::connect_timeout(&rpc, timeout).unwrap();
    conn.set_read_timeout(Some(timeout)).unwrap();
    conn.set_write_timeout(Some(timeout)).unwrap();
    let body = r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#;
    write!(conn, "POST /v1/chain/hanzo/rpc HTTP/1.1\r\nHost: {rpc}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    let mut response = String::new();
    conn.take(8192).read_to_string(&mut response).unwrap();
    let (headers, payload) = response.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 200 "));
    let reply: serde_json::Value = serde_json::from_str(payload).unwrap();
    assert_eq!(reply, json!({"jsonrpc":"2.0","id":1,"result":"0x9063"}));
    assert!(validator.0.try_wait().unwrap().is_none());
    drop(validator);
    logs.join().unwrap();
    assert!(TcpStream::connect_timeout(&rpc, timeout).is_err());
}

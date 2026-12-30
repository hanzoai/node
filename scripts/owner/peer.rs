// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Local request stream. A worker accepts a request, continues handling
//! heartbeats and completes only after the request's release frame.

use super::process::Group;
use std::io::{self, Read, Write};
use std::process::{self, Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

pub const START: u64 = 1;
pub const HEARTBEAT: u64 = 2;
pub const FIRST: u64 = 4;
pub const OLD: u64 = 11;
pub const NEW: u64 = 12;

fn receive(mut input: impl Read) -> Option<u64> {
    let mut frame = [0; 8];
    match input.read(&mut frame[..1]).unwrap() {
        0 => None,
        _ => {
            input.read_exact(&mut frame[1..]).unwrap();
            Some(u64::from_be_bytes(frame))
        }
    }
}

fn send(mut output: impl Write, frame: u64) {
    output.write_all(&frame.to_be_bytes()).unwrap();
    output.flush().unwrap();
}

pub struct Peer {
    child: Child,
    input: Option<ChildStdin>,
    replies: Receiver<u64>,
}

impl Peer {
    pub fn spawn(role: &str, forward: bool, group: Option<&Group>) -> Self {
        let path =
            std::env::current_exe()
                .unwrap()
                .with_file_name(if forward { "new" } else { "old" });
        let mut child = Command::new(path)
            .env_clear()
            .arg(role)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let mut pipe = child.stdout.take().unwrap();
        let (sender, replies) = mpsc::channel();
        let peer = Self {
            child,
            input,
            replies,
        };
        // Every new child waits for START. The worker inherits its
        // supervisor's group and is never moved.
        if let Some(g) = group {
            g.attach(&peer.child);
        }
        std::thread::spawn(move || {
            while let Some(value) = receive(&mut pipe) {
                if sender.send(value).is_err() {
                    break;
                }
            }
        });
        peer
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn request(&mut self, value: u64) -> u64 {
        send(self.input.as_mut().unwrap(), value);
        self.replies.recv_timeout(Duration::from_secs(3)).unwrap()
    }

    pub fn stop(mut self) {
        assert!(self.close());
    }

    // Release stdin first, including on a failed assertion. This gives
    // the supervisor a chance to reap its own worker before group cleanup.
    fn close(&mut self) -> bool {
        self.input.take();
        let closed = matches!(
            self.replies.recv_timeout(Duration::from_secs(3)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
        if !closed {
            let _ = self.child.kill();
        }
        self.child.wait().unwrap().success() && closed
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        if self.input.is_some() {
            self.close();
        }
    }
}

pub fn serve(role: &str) {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    assert_eq!(receive(&mut input), Some(START));
    match role {
        "observer" => {
            send(&mut output, if cfg!(forward) { NEW } else { OLD });
            assert!(receive(input).is_none());
        }
        "supervisor" => {
            let mut worker = Peer::spawn("worker", false, None);
            send(&mut output, worker.request(START));
            while let Some(request) = receive(&mut input) {
                send(&mut output, worker.request(request));
            }
            worker.stop();
        }
        "worker" => {
            send(&mut output, process::id() as u64);
            let mut expected = FIRST;
            let mut progress = 0;
            while let Some(request) = receive(&mut input) {
                if request == HEARTBEAT {
                    progress += 1;
                    send(&mut output, progress);
                } else {
                    // Even frames open work, the matching odd frame
                    // releases it. Gaps, retries and resets fail.
                    assert_eq!(request, expected);
                    send(&mut output, expected);
                    expected += 1;
                }
            }
            assert_eq!(expected % 2, 0);
        }
        _ => panic!("unknown fixture role"),
    }
}

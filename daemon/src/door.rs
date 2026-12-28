// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The way in to this computer's seat, on the loopback listener the daemon
//! already has. The network's service for this computer forwards here.
//!
//!   GET /v1/computer/seat   Upgrade: zapd   the seat holder dials in and waits
//!   GET /v1/computer/dial   Upgrade: zapd   a caller, `Caller: person|agent`
//!
//! A caller is joined to a waiting seat and the two streams are piped, so what
//! runs over them is the seat's own frames and nothing is read here. The seat is
//! answered only when its caller arrives, and that answer's `Caller` says who
//! dialled. It dials again to wait for the next.
//!
//! The network decides who reaches this; the daemon does not decide again.

use std::collections::VecDeque;
use std::io;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::Notify;

/// Seats kept waiting; an older one is closed for a newer.
const WAITING: usize = 4;
/// How long a caller waits for the seat to dial back in.
const PATIENCE: Duration = Duration::from_secs(5);

pub static DOOR: Door = Door::new();

/// Which side of the door a request is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Seat,
    Dial,
}

impl End {
    pub fn of(method: &str, target: &str, upgrade: Option<&str>) -> Option<End> {
        if !method.eq_ignore_ascii_case("GET") || !upgrade?.eq_ignore_ascii_case("zapd") {
            return None;
        }
        match target {
            "/v1/computer/seat" => Some(End::Seat),
            "/v1/computer/dial" => Some(End::Dial),
            _ => None,
        }
    }
}

pub struct Door {
    seats: Mutex<VecDeque<TcpStream>>,
    came: Notify,
}

impl Door {
    pub const fn new() -> Door {
        Door { seats: Mutex::new(VecDeque::new()), came: Notify::const_new() }
    }

    /// Serves one upgraded connection. `early` is what was read past its head.
    pub async fn take(&self, end: End, stream: TcpStream, caller: &str, early: &[u8]) -> io::Result<()> {
        stream.set_nodelay(true)?;
        match end {
            End::Seat => {
                let mut seats = self.seats.lock().unwrap_or_else(PoisonError::into_inner);
                seats.push_back(stream);
                if seats.len() > WAITING {
                    seats.pop_front();
                }
                drop(seats);
                self.came.notify_waiters();
                Ok(())
            }
            End::Dial => self.join(stream, caller, early).await,
        }
    }

    async fn join(&self, mut caller: TcpStream, who: &str, early: &[u8]) -> io::Result<()> {
        // Unsaid is an agent: only a person allows a held step.
        let who = if who.eq_ignore_ascii_case("person") { "person" } else { "agent" };
        let answer = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: zapd\r\nConnection: Upgrade\r\nCaller: {who}\r\n\r\n");
        let Ok(mut seat) = tokio::time::timeout(PATIENCE, self.seat(&answer)).await else {
            let body = "no seat is waiting on this computer";
            let refusal = format!("HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            return caller.write_all(refusal.as_bytes()).await;
        };
        caller.write_all(answer.as_bytes()).await?;
        seat.write_all(early).await?;
        tokio::io::copy_bidirectional(&mut caller, &mut seat).await.map(drop)
    }

    /// The newest seat still there, told who has come.
    async fn seat(&self, answer: &str) -> TcpStream {
        loop {
            let came = self.came.notified();
            tokio::pin!(came);
            // Registered before looking, so a seat arriving in between is not missed.
            came.as_mut().enable();
            loop {
                let next = self.seats.lock().unwrap_or_else(PoisonError::into_inner).pop_back();
                let Some(mut seat) = next else { break };
                // A waiting seat sends nothing: readable means it has gone.
                let gone = !matches!(seat.try_read(&mut [0]), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
                if !gone && seat.write_all(answer.as_bytes()).await.is_ok() {
                    return seat;
                }
            }
            came.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    async fn pair(l: &TcpListener) -> (TcpStream, TcpStream) {
        let dialled = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        (dialled, l.accept().await.unwrap().0)
    }

    async fn head(s: &mut TcpStream) -> String {
        let mut h = Vec::new();
        while !h.ends_with(b"\r\n\r\n") {
            h.push(s.read_u8().await.unwrap());
        }
        String::from_utf8(h).unwrap()
    }

    #[test]
    fn only_an_upgrade_on_the_two_paths_is_the_door() {
        assert_eq!(End::of("GET", "/v1/computer/seat", Some("zapd")), Some(End::Seat));
        assert_eq!(End::of("GET", "/v1/computer/dial", Some("ZAPD")), Some(End::Dial));
        assert_eq!(End::of("GET", "/v1/computer/dial", None), None);
        assert_eq!(End::of("POST", "/v1/computer/dial", Some("zapd")), None);
        assert_eq!(End::of("GET", "/v1/computer/info", Some("zapd")), None);
    }

    #[tokio::test]
    async fn a_caller_is_joined_to_the_seat_and_the_bytes_pass_both_ways() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let door = std::sync::Arc::new(Door::new());
        // One seat that has already gone, behind the one that waits.
        let (mut seat, theirs) = pair(&l).await;
        door.take(End::Seat, theirs, "", b"").await.unwrap();
        let (dead, theirs) = pair(&l).await;
        door.take(End::Seat, theirs, "", b"").await.unwrap();
        drop(dead);

        for (said, heard) in [("person", "person"), ("", "agent")] {
            if said.is_empty() {
                let (next, theirs) = pair(&l).await;
                door.take(End::Seat, theirs, "", b"").await.unwrap();
                seat = next;
            }
            let (mut caller, theirs) = pair(&l).await;
            let d = door.clone();
            let joined = tokio::spawn(async move { d.take(End::Dial, theirs, said, b"early").await });
            assert!(head(&mut seat).await.contains(&format!("Caller: {heard}\r\n")));
            assert!(head(&mut caller).await.starts_with("HTTP/1.1 101"));
            let mut got = [0; 5];
            seat.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"early");
            caller.write_all(b"ask").await.unwrap();
            seat.read_exact(&mut got[..3]).await.unwrap();
            seat.write_all(b"reply").await.unwrap();
            caller.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"reply");
            drop(caller);
            drop(seat);
            joined.await.unwrap().unwrap();
            seat = pair(&l).await.0;
        }
    }

    #[tokio::test]
    async fn a_caller_waits_for_a_seat_that_is_dialling_back() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let door = std::sync::Arc::new(Door::new());
        let (mut caller, theirs) = pair(&l).await;
        let d = door.clone();
        tokio::spawn(async move { d.take(End::Dial, theirs, "person", b"").await });
        let (mut seat, theirs) = pair(&l).await;
        door.take(End::Seat, theirs, "", b"").await.unwrap();
        assert!(head(&mut seat).await.contains("Caller: person"));
        assert!(head(&mut caller).await.starts_with("HTTP/1.1 101"));
    }
}

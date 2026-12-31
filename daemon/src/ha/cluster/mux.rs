// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! RPC multiplexing on the existing authenticated peer stream. No changes
//! to the ZAP frame, TLS handshake, member checks or snapshot ACK protocol.
use super::*;
use std::collections::hash_map::Entry;
use tokio::time::{timeout_at, Instant as Deadline};

// Per lane, admit at most 64 small requests or 16 MiB of concurrent payloads. Preserve
// the protocol limit for a single larger operation. Sync replies may contain
// a full snapshot even when their requests are tiny.
pub(super) fn cost(frame: &ZapFrame) -> u32 {
    if matches!(frame.msg_type, MSG_SYNC_REQ | MSG_BFT_SYNC_REQ) {
        return MAX_CONN_IN_FLIGHT as u32;
    }
    frame
        .payload
        .len()
        .div_ceil(256 * 1024)
        .clamp(1, MAX_CONN_IN_FLIGHT) as u32
}

// Exactly one extra slot per peer that needs repair. A large snapshot
// takes every permit, and even a tiny snapshot can block an older serial
// peer until it finishes installation. Keep both off the stream needed
// for read barriers and normal appends. The append following a snapshot
// still waits for the positive snapshot reply on the repair connection.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum LaneKind {
    Ordinary,
    ReadIndex,
    Heartbeat,
    Repair,
}

impl LaneKind {
    fn for_message(kind: u8) -> Self {
        match kind {
            // A serial peer can block on disk or quorum while processing an
            // append or forward. Share reads with other reads only.
            MSG_READ_INDEX_REQ => Self::ReadIndex,
            MSG_HEARTBEAT_REQ => Self::Heartbeat,
            MSG_SNAPSHOT | MSG_SYNC_REQ | MSG_BFT_SYNC_REQ => Self::Repair,
            _ => Self::Ordinary,
        }
    }
}

pub(super) type MuxPeerSlot = Arc<Lane>;

pub(super) struct Lane {
    // Bound outstanding work across generations, including draining streams.
    budget: Semaphore,
    pub(super) stream: AsyncMutex<Option<Arc<MuxPeerConn>>>,
}

impl Lane {
    pub(super) async fn close(&self) {
        self.budget.close();
        if let Some(conn) = self.stream.lock().await.take() {
            conn.mark_dead();
        }
    }
}

pub(super) struct MuxPeerConn {
    writer: AsyncMutex<(tokio::io::WriteHalf<PeerStream>, Vec<u8>)>,
    pub(super) pending: StdMutex<HashMap<u32, oneshot::Sender<ZapFrame>>>,
    dead: AtomicBool,
    pub(super) retiring: AtomicBool,
    reader_task: StdMutex<Option<JoinHandle<()>>>,
}

impl MuxPeerConn {
    fn from_stream(stream: PeerStream) -> Arc<Self> {
        let (rh, wh) = tokio::io::split(stream);
        let conn = Arc::new(Self {
            writer: AsyncMutex::new((wh, Vec::with_capacity(4096))),
            pending: StdMutex::new(HashMap::with_capacity(MAX_CONN_IN_FLIGHT)),
            dead: AtomicBool::new(false),
            retiring: AtomicBool::new(false),
            reader_task: StdMutex::new(None),
        });
        // A retired socket must close once its last caller leaves, even if
        // the peer never sends another byte. Do not keep the reader alive
        // through its own Arc.
        let weak = Arc::downgrade(&conn);
        let handle = tokio::spawn(async move {
            let mut br = BufReader::with_capacity(32 * 1024, rh);
            while let Ok(Some((resp, _))) = read_frame_async(&mut br).await {
                let Some(c) = weak.upgrade() else { return };
                let tx = c.pending.lock().unwrap().remove(&resp.req_id);
                if let Some(tx) = tx {
                    let _ = tx.send(resp);
                }
            }
            if let Some(c) = weak.upgrade() {
                c.dead.store(true, Ordering::Release);
                c.pending.lock().unwrap().clear();
            }
        });
        *conn.reader_task.lock().unwrap() = Some(handle);
        conn
    }

    fn available(&self) -> bool {
        !self.dead.load(Ordering::Acquire) && !self.retiring.load(Ordering::Acquire)
    }

    fn mark_dead(&self) {
        if !self.dead.swap(true, Ordering::AcqRel) {
            if let Some(h) = self.reader_task.lock().unwrap().take() {
                h.abort();
            }
            self.pending.lock().unwrap().clear();
        }
    }

    async fn send_request(&self, frame: &ZapFrame, fate: &mut Fate) -> io::Result<()> {
        let mut writer = self.writer.lock().await;
        if !self.available() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        // Drop must poison a partial frame BEFORE releasing the writer.
        // Cancellation while waiting for the lock has not touched the socket.
        let mut writing = Writing(Some(self));
        let (wh, buf) = &mut *writer;
        write_request(wh, frame, buf, fate).await?;
        writing.0 = None;
        Ok(())
    }

    #[cfg(test)]
    async fn send(&self, frame: &ZapFrame) -> io::Result<()> {
        let mut fate = Fate::NotSent;
        self.send_request(frame, &mut fate).await
    }
}

impl Drop for MuxPeerConn {
    fn drop(&mut self) {
        if let Some(h) = self.reader_task.lock().unwrap().take() {
            h.abort();
        }
    }
}

struct Writing<'a>(Option<&'a MuxPeerConn>);
impl Drop for Writing<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.0 {
            conn.mark_dead();
        }
    }
}

struct Pending<'a>(&'a MuxPeerConn, u32);
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.pending.lock().unwrap().remove(&self.1);
    }
}

impl ZapTransport {
    pub(super) fn mux_slot(&self, addr: &str, kind: LaneKind) -> MuxPeerSlot {
        let mut map = self.mux_peers.lock().unwrap();
        Arc::clone(map.entry((addr.to_string(), kind)).or_insert_with(|| {
            Arc::new(Lane {
                budget: Semaphore::new(MAX_CONN_IN_FLIGHT),
                stream: AsyncMutex::new(None),
            })
        }))
    }

    pub(super) async fn connection(
        &self,
        slot: &Lane,
        addr: &str,
        deadline: Deadline,
    ) -> io::Result<Arc<MuxPeerConn>> {
        let mut guard = slot.stream.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if let Some(c) = guard.as_ref().filter(|c| c.available()) {
            return Ok(Arc::clone(c));
        }
        // The slot lock coalesces retries. Only the specific timed-out stream
        // retires. Other users of it can still receive their original replies.
        drop(guard.take());
        let remaining = deadline
            .checked_duration_since(Deadline::now())
            .ok_or(io::ErrorKind::TimedOut)?;
        let peer = self.dial_peer_stream(addr, remaining).await?;
        if self.closed.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let c = MuxPeerConn::from_stream(peer);
        *guard = Some(Arc::clone(&c));
        Ok(c)
    }

    pub(super) async fn exchange_mux(
        &self,
        addr: &str,
        mut frame: ZapFrame,
        call_deadline: Deadline,
        per_attempt: Option<Duration>,
        attempts: usize,
    ) -> Result<Answer, CallFail> {
        // Older peers process one frame at a time. Keep heartbeat traffic
        // independent of an outstanding forward, repair or slow append.
        let kind = LaneKind::for_message(frame.msg_type);
        let lane = self.mux_slot(addr, kind);
        // One outbound repair per peer even for small snapshots. Do not
        // change inbound accounting on mixed-version connections.
        let permits = if kind == LaneKind::Repair {
            MAX_CONN_IN_FLIGHT as u32
        } else {
            cost(&frame)
        };
        let mut fate = Fate::NotSent;
        let mut err: io::Error = io::ErrorKind::TimedOut.into();
        let Ok(Ok(_admission)) = timeout_at(call_deadline, lane.budget.acquire_many(permits)).await else {
            return Err(CallFail { fate, err });
        };
        // A forwarded operation must not be replayed even if a future caller
        // inadvertently chooses the idempotent transport entry point. One redial
        // is safe for a single-attempt call only if the write never completed.
        let max_attempts = if frame.msg_type == MSG_FORWARD_WRITE_REQ {
            1
        } else {
            attempts
        };
        let shared_deadline = matches!(
            frame.msg_type,
            MSG_SYNC_REQ | MSG_BFT_SYNC_REQ | MSG_READ_INDEX_REQ | MSG_HEARTBEAT_REQ
        ) || per_attempt.is_none();
        let loop_limit = max_attempts.max(2);
        for attempt in 0..loop_limit {
            let deadline = if attempt == 0 {
                call_deadline
            } else {
                // Never let a late reply to the previous attempt satisfy a retry.
                frame.req_id = self.req_seq.fetch_add(1, Ordering::Relaxed);
                if shared_deadline {
                    if Deadline::now() >= call_deadline {
                        err = io::ErrorKind::TimedOut.into();
                        break;
                    }
                    call_deadline
                } else {
                    Deadline::now() + per_attempt.unwrap()
                }
            };
            let earlier = fate;
            let conn = match timeout_at(deadline, self.connection(&lane, addr, deadline)).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => return Err(CallFail { fate, err: e }),
                Err(_) => {
                    return Err(CallFail {
                        fate,
                        err: io::ErrorKind::TimedOut.into(),
                    })
                }
            };
            let (tx, rx) = oneshot::channel();
            {
                let mut pending = conn.pending.lock().unwrap();
                let Entry::Vacant(entry) = pending.entry(frame.req_id) else {
                    return Err(CallFail {
                        fate,
                        err: io::Error::other("peer request ID in use"),
                    });
                };
                entry.insert(tx);
            }
            let _request = Pending(&conn, frame.req_id);
            match timeout_at(deadline, conn.send_request(&frame, &mut fate)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    conn.mark_dead();
                    err = e;
                    if attempt + 1 < max_attempts || (attempt == 0 && fate == Fate::NotSent) {
                        continue;
                    }
                    break;
                }
                Err(_) => {
                    err = io::ErrorKind::TimedOut.into();
                    if shared_deadline || attempt + 1 >= max_attempts {
                        break;
                    }
                    continue;
                }
            }
            match timeout_at(deadline, rx).await {
                Ok(Ok(frame)) => return Ok(Answer { frame, earlier }),
                Ok(Err(_)) => {
                    conn.mark_dead();
                    err = io::ErrorKind::UnexpectedEof.into();
                    if attempt + 1 >= max_attempts {
                        break;
                    }
                }
                Err(_) => {
                    // Retire only this stream. Other readers may still
                    // complete, and a newer connection is never evicted.
                    conn.retiring.store(true, Ordering::Release);
                    err = io::ErrorKind::TimedOut.into();
                    if shared_deadline || attempt + 1 >= max_attempts {
                        break;
                    }
                }
            }
        }
        Err(CallFail { fate, err })
    }
}

#[cfg(test)]
mod tests;

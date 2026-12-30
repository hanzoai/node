// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;
use crate::ha::zap::write_frame_async;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(5);
async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    (l, addr)
}
async fn accept(l: &TcpListener) -> TcpStream {
    timeout(LIMIT, l.accept()).await.unwrap().unwrap().0
}
async fn next(s: &mut TcpStream) -> ZapFrame {
    timeout(LIMIT, read_frame_async(s))
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .0
}
fn start(
    t: &Arc<ZapTransport>,
    addr: &str,
    kind: u8,
    ms: Duration,
) -> JoinHandle<Result<ZapFrame, CallFail>> {
    let addr = addr.to_owned();
    let t = Arc::clone(t);
    tokio::spawn(async move { t.call_once(&addr, kind, vec![], ms).await })
}

#[tokio::test]
async fn cancelling_a_queued_or_sent_read_releases_only_its_registration() {
    let (l, addr) = listener().await;
    let t = ZapTransport::new(LIMIT);
    let lane = t.mux_slot(&addr, LaneKind::ReadIndex);
    let first = start(&t, &addr, MSG_READ_INDEX_REQ, LIMIT);
    let mut s = accept(&l).await;
    let mut late = next(&mut s).await;
    let c = lane.stream.lock().await.clone().unwrap();
    let writer = c.writer.lock().await;
    {
        let queued = t.call_once(&addr, MSG_READ_INDEX_REQ, vec![], LIMIT);
        tokio::pin!(queued);
        assert!(futures_util::poll!(&mut queued).is_pending());
        assert_eq!(c.pending.lock().unwrap().len(), 2);
    }
    drop(writer);
    assert_eq!(c.pending.lock().unwrap().len(), 1);
    first.abort();
    let _ = first.await;
    assert!(c.pending.lock().unwrap().is_empty());
    assert!(c.available());
    assert_eq!(lane.budget.available_permits(), MAX_CONN_IN_FLIGHT);
    let second = start(&t, &addr, MSG_READ_INDEX_REQ, LIMIT);
    let mut live = next(&mut s).await;
    assert_ne!(late.req_id, live.req_id);
    late.msg_type = MSG_READ_INDEX_RESP;
    live.msg_type = MSG_READ_INDEX_RESP;
    write_frame_async(&mut s, &late).await.unwrap();
    write_frame_async(&mut s, &live).await.unwrap();
    assert_eq!(second.await.unwrap().ok().unwrap().req_id, live.req_id);
    t.close().await;
}

#[tokio::test]
async fn cancelling_a_partial_frame_discards_the_stream() {
    use tokio::io::AsyncReadExt;
    let (l, addr) = listener().await;
    let sock = TcpSocket::new_v4().unwrap();
    sock.set_send_buffer_size(4096).unwrap();
    let conn = MuxPeerConn::from_stream(PeerStream::Plain(
        sock.connect(addr.parse().unwrap()).await.unwrap(),
    ));
    let mut peer = accept(&l).await;
    let req = ZapFrame {
        msg_type: MSG_APPEND_REQ,
        flags: 0,
        req_id: 1,
        payload: vec![1; 4 << 20],
    };
    let mut first = [0; 1];
    {
        let writing = conn.send(&req);
        tokio::pin!(writing);
        tokio::select! {
          _=&mut writing=>panic!("unexpected completed large write"),
          result=timeout(LIMIT,peer.read_exact(&mut first))=>{result.unwrap().unwrap();}
        }
    }
    assert!(conn.dead.load(Ordering::Acquire));
    assert!(conn.send(&req).await.is_err());
}

#[tokio::test]
async fn old_serial_peer_can_respond_to_heartbeats_while_a_forward_is_blocked() {
    let (l, addr) = listener().await;
    let t = ZapTransport::new(LIMIT);
    let write = start(&t, &addr, MSG_FORWARD_WRITE_REQ, LIMIT);
    let mut bulk = accept(&l).await;
    assert_eq!(next(&mut bulk).await.msg_type, MSG_FORWARD_WRITE_REQ);
    // The old serial reader cannot even read another frame until this returns.
    let hb = start(&t, &addr, MSG_HEARTBEAT_REQ, LIMIT);
    let mut control = accept(&l).await;
    let mut frame = next(&mut control).await;
    assert_eq!(frame.msg_type, MSG_HEARTBEAT_REQ);
    frame.msg_type = MSG_HEARTBEAT_RESP;
    write_frame_async(&mut control, &frame).await.unwrap();
    assert!(hb.await.unwrap().is_ok());
    drop(bulk);
    assert_eq!(write.await.unwrap().unwrap_err().fate, Fate::Unknown);
    assert!(timeout(Duration::from_millis(25), l.accept())
        .await
        .is_err());
    t.close().await;
}

#[tokio::test]
async fn timed_out_retry_preserves_unrelated_pending_write_and_ignores_late_reply() {
    let (l, addr) = listener().await;
    let t = ZapTransport::new(LIMIT);
    let pending = start(&t, &addr, MSG_FORWARD_WRITE_REQ, LIMIT);
    let mut old = accept(&l).await;
    let mut write = next(&mut old).await;
    let retry = tokio::spawn({
        let addr = addr.clone();
        let t = t.clone();
        async move {
            t.call(
                &addr,
                MSG_APPEND_REQ,
                vec![],
                Duration::from_millis(500),
            )
            .await
        }
    });
    let mut late = next(&mut old).await;
    let mut fresh = accept(&l).await;
    let mut new = next(&mut fresh).await;
    assert_ne!(late.req_id, new.req_id);
    assert_eq!(new.msg_type, MSG_APPEND_REQ);
    late.msg_type = MSG_APPEND_RESP;
    write_frame_async(&mut old, &late).await.unwrap();
    write.msg_type = MSG_FORWARD_WRITE_RESP;
    write_frame_async(&mut old, &write).await.unwrap();
    assert_eq!(pending.await.unwrap().ok().unwrap().req_id, write.req_id);
    new.msg_type = MSG_APPEND_RESP;
    write_frame_async(&mut fresh, &new).await.unwrap();
    assert_eq!(retry.await.unwrap().unwrap().req_id, new.req_id);
    t.close().await;
}

#[tokio::test]
async fn large_requests_take_exclusive_budget_and_waiters_cannot_dial() {
    let (l, addr) = listener().await;
    let t = ZapTransport::new(LIMIT);
    let lane = t.mux_slot(&addr, LaneKind::Ordinary);
    let mut req = ZapFrame {
        msg_type: MSG_SYNC_REQ,
        flags: 0,
        req_id: 0,
        payload: vec![],
    };
    assert_eq!(cost(&req), MAX_CONN_IN_FLIGHT as u32);
    req.msg_type = MSG_APPEND_REQ;
    assert_eq!(cost(&req), 1);
    req.payload = vec![0; 256 * 1024 + 1];
    assert_eq!(cost(&req), 2);
    req.payload = vec![0; 16 << 20];
    let held = lane.budget.acquire_many(cost(&req)).await.unwrap();
    assert_eq!(lane.budget.available_permits(), 0);
    let failure = t
        .call_once(
            &addr,
            MSG_FORWARD_WRITE_REQ,
            vec![],
            Duration::from_millis(15),
        )
        .await
        .unwrap_err();
    assert_eq!(failure.fate, Fate::NotSent);
    assert!(timeout(Duration::from_millis(25), l.accept())
        .await
        .is_err());
    drop(held);
    t.close().await;
}

#[tokio::test]
async fn snapshot_admission_is_single_flight_and_separate_from_ordinary_work() {
    let (l, addr) = listener().await;
    let t = ZapTransport::new(LIMIT);
    let pending = start(&t, &addr, MSG_SNAPSHOT, LIMIT);
    let mut repair = accept(&l).await;
    let mut snapshot = next(&mut repair).await;
    assert_eq!(snapshot.msg_type, MSG_SNAPSHOT);
    let lane = t.mux_slot(&addr, LaneKind::Repair);
    assert_eq!(lane.budget.available_permits(), 0);
    let other = t
        .call_once(&addr, MSG_SNAPSHOT, vec![], Duration::from_millis(20))
        .await
        .unwrap_err();
    assert_eq!(other.fate, Fate::NotSent);
    let append = start(&t, &addr, MSG_APPEND_REQ, LIMIT);
    let mut regular = accept(&l).await;
    let mut req = next(&mut regular).await;
    assert_eq!(req.msg_type, MSG_APPEND_REQ);
    req.msg_type = MSG_APPEND_RESP;
    write_frame_async(&mut regular, &req).await.unwrap();
    assert!(append.await.unwrap().is_ok());
    assert!(!pending.is_finished());
    snapshot.msg_type = MSG_APPEND_RESP;
    write_frame_async(&mut repair, &snapshot).await.unwrap();
    assert!(pending.await.unwrap().is_ok());
    assert_eq!(lane.budget.available_permits(), MAX_CONN_IN_FLIGHT);
    assert_eq!(t.mux_peers.lock().unwrap().len(), 2);
    t.close().await;
    assert!(t.mux_peers.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_read_barrier_does_not_queue_behind_a_serial_peers_disk() {
    let (l, addr) = listener().await;
    let t = ZapTransport::new(LIMIT);
    let pending = start(&t, &addr, MSG_APPEND_REQ, LIMIT);
    let mut disk = accept(&l).await;
    let mut append = next(&mut disk).await;
    assert_eq!(append.msg_type, MSG_APPEND_REQ);

    let read = start(&t, &addr, MSG_READ_INDEX_REQ, LIMIT);
    let mut reads = accept(&l).await;
    let mut barrier = next(&mut reads).await;
    assert_eq!(barrier.msg_type, MSG_READ_INDEX_REQ);
    barrier.msg_type = MSG_READ_INDEX_RESP;
    write_frame_async(&mut reads, &barrier).await.unwrap();
    assert_eq!(read.await.unwrap().ok().unwrap().req_id, barrier.req_id);
    assert!(!pending.is_finished());

    append.msg_type = MSG_APPEND_RESP;
    write_frame_async(&mut disk, &append).await.unwrap();
    assert_eq!(pending.await.unwrap().ok().unwrap().req_id, append.req_id);
    t.close().await;
}

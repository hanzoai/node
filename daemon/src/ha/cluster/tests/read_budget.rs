// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;
use crate::ha::zap::encode_read_index_resp;
use tokio::time::{advance, pause, resume, timeout};

pub(super) fn read_mode(b: &QuasarBackend) -> PullMode<'static> {
    PullMode::ReadIndex {
        deadline: tokio::time::Instant::now() + b.cfg.rpc_timeout.min(Duration::from_secs(2)),
        membership: b.membership_rev.load(Ordering::Acquire),
        term: b.state.read().unwrap().term,
    }
}

async fn receive(s: &mut TcpStream, kind: u8) -> ZapFrame {
    let (frame, _) = read_frame_async(s).await.unwrap().unwrap();
    assert_eq!(frame.msg_type, kind);
    frame
}

async fn reply(s: &mut TcpStream, mut frame: ZapFrame, kind: u8, payload: Vec<u8>) {
    frame.flags = 0;
    frame.msg_type = kind;
    frame.payload = payload;
    write_frame_async(s, &frame).await.unwrap();
}

// Model the observed fast quorum answer followed by an acknowledged but
// stalled sync. The original deadline must include the time spent collecting
// votes. A second barrier must be able to use a fresh transfer immediately.
#[tokio::test]
async fn read_index_ack_does_not_restart_the_round_budget_or_strand_the_next_lease_read() {
    let dir = tempfile::tempdir().unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = cfg(dir.path(), "n2");
    c.peers[0].addr = l.local_addr().unwrap().to_string();
    let b = QuasarBackend::open_with_overrides(c, HashMap::new())
        .await
        .unwrap();
    end_loops(&b);
    b.ingest_heartbeat(beat("n0", 1)).await;
    timeout(Duration::from_secs(8), async {
        let read =
            |b: Arc<QuasarBackend>| tokio::spawn(async move { b.get("/lease", 0, false).await });
        let vote = encode_read_index_resp(&ReadIndexResp {
            ok: true,
            term: 1,
            revision: 1,
            writer_id: "n0".into(),
        });
        let first = read(b.clone());
        let mut data = l.accept().await.unwrap().0;
        let req = receive(&mut data, MSG_READ_INDEX_REQ).await;
        pause();
        advance(Duration::from_millis(900)).await;
        resume();
        reply(&mut data, req, MSG_READ_INDEX_RESP, vote.clone()).await;
        let mut old = l.accept().await.unwrap().0;
        let mut ack = receive(&mut old, MSG_SYNC_REQ).await;
        assert_eq!(ack.flags, SYNC_WANT_ACK);
        ack.flags = SYNC_ACCEPTED;
        ack.payload.clear();
        write_frame_async(&mut old, &ack).await.unwrap();
        tokio::task::yield_now().await;
        assert!(b.pull_mu.try_lock().is_err());
        pause();
        advance(Duration::from_millis(1200)).await;
        resume();
        let answer = timeout(Duration::from_millis(500), first)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(answer, Err(BackendError::NoLeader)));
        assert_sync_socket_closed(&mut old).await;
        assert!(b.pull_mu.try_lock().is_ok());
        assert_eq!(b.store.current_revision(), 0);

        let second = read(b.clone());
        let req = receive(&mut data, MSG_READ_INDEX_REQ).await;
        reply(&mut data, req, MSG_READ_INDEX_RESP, vote).await;
        let mut fresh = l.accept().await.unwrap().0;
        let req = receive(&mut fresh, MSG_SYNC_REQ).await;
        reply(
            &mut fresh,
            req,
            MSG_SYNC_RESP,
            encode_sync_resp(&SyncResp {
                term: 1,
                current_revision: 1,
                entries: vec![tail(1, 1, "/lease", "fresh")],
                ..Default::default()
            }),
        )
        .await;
        let (rev, value) = second.await.unwrap().unwrap();
        assert_eq!(rev, 1);
        assert_eq!(value.unwrap().value, b"fresh");
    })
    .await
    .unwrap();
    b.stop().await;
}

#[tokio::test]
async fn read_index_queued_wait_times_out_and_rejects_changed_membership_or_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    end_loops(&b);
    for step in 0..3 {
        let held = b.pull_mu.lock().await;
        let read = b.catch_up_confirmed("unreached", 1, read_mode(&b));
        tokio::pin!(read);
        assert!(futures_util::poll!(&mut read).is_pending());
        match step {
            0 => {
                pause();
                advance(Duration::from_secs(3)).await;
                resume();
                assert!(matches!(read.await, Err(BackendError::NoLeader)));
                drop(held);
            }
            1 => {
                b.membership_rev.fetch_add(1, Ordering::AcqRel);
                drop(held);
                assert!(matches!(read.await, Err(BackendError::NoLeader)));
            }
            _ => {
                b.closed.store(true, Ordering::Release);
                b.stop_notify.notify_waiters();
                assert!(matches!(
                    futures_util::poll!(&mut read),
                    std::task::Poll::Ready(Err(BackendError::NoLeader))
                ));
                drop(held);
            }
        }
        assert!(b.pull_mu.try_lock().is_ok());
    }
    b.stop().await;
}

// Hold the journal after admission to durable apply. Time out the read's
// budget and prove we still own both gates until the commit has finished.
#[tokio::test]
async fn read_index_late_durable_commit_finishes_but_cannot_authorize_a_read() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    end_loops(&b);
    b.ingest_heartbeat(beat("n0", 1)).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let (locked, ready) = oneshot::channel();
    let (release, unblock) = oneshot::channel();
    let store = b.store.clone();
    let holder = tokio::task::spawn_blocking(move || {
        let _guard = store.hold_commits();
        locked.send(()).unwrap();
        let _ = unblock.blocking_recv();
    });
    ready.await.unwrap();
    let read = tokio::spawn({
        let b = b.clone();
        async move { b.catch_up_confirmed(&addr, 1, read_mode(&b)).await }
    });
    timeout(Duration::from_secs(4), async {
        let mut sync = listener.accept().await.unwrap().0;
        let req = receive(&mut sync, MSG_SYNC_REQ).await;
        reply(
            &mut sync,
            req,
            MSG_SYNC_RESP,
            encode_sync_resp(&SyncResp {
                term: 1,
                current_revision: 1,
                entries: vec![tail(1, 1, "/entry", "durable")],
                ..Default::default()
            }),
        )
        .await;
        while b.sync_mu.try_lock().is_ok() {
            assert!(!read.is_finished());
            tokio::task::yield_now().await;
        }
        pause();
        advance(Duration::from_secs(3)).await;
        resume();
        assert!(!read.is_finished());
        assert!(b.pull_mu.try_lock().is_err());
        assert!(b.sync_mu.try_lock().is_err());
        release.send(()).unwrap();
        holder.await.unwrap();
        assert!(matches!(read.await.unwrap(), Err(BackendError::NoLeader)));
        assert_eq!(value_of(&b, "/entry").as_deref(), Some(&b"durable"[..]));
        assert!(b.pull_mu.try_lock().is_ok());
        assert!(b.sync_mu.try_lock().is_ok());
    })
    .await
    .unwrap();
    b.stop().await;
}

#[tokio::test]
async fn read_index_snapshot_queued_for_apply_cannot_install_after_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    end_loops(&b);
    b.ingest_heartbeat(beat("n0", 1)).await;
    let snap = snapshot_of(1, vec![tail(1, 1, "/held", "late")]);
    let mode = read_mode(&b);
    let held = b.sync_mu.lock().await;
    let apply = b.install_pulled_snapshot(snap, (0, 0), mode, || Ok(()));
    tokio::pin!(apply);
    assert!(futures_util::poll!(&mut apply).is_pending());
    pause();
    advance(Duration::from_secs(3)).await;
    resume();
    assert!(matches!(apply.await, Err(BackendError::NoLeader)));
    drop(held);
    assert!(b.sync_mu.try_lock().is_ok());
    assert_eq!(b.store.current_revision(), 0);
    assert!(value_of(&b, "/held").is_none());
    b.stop().await;
}

#[tokio::test]
async fn a_read_waiting_for_its_own_write_uses_only_the_remaining_round() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n0").await;
    end_loops(&b);
    let claim = InflightClaim::new(&b.inflight, Some((1, 1)));
    let read = b.catch_up_confirmed("unreached", 1, read_mode(&b));
    tokio::pin!(read);
    assert!(futures_util::poll!(&mut read).is_pending());
    assert!(b.pull_mu.try_lock().is_ok());
    pause();
    advance(Duration::from_secs(3)).await;
    resume();
    assert!(matches!(read.await, Err(BackendError::NoLeader)));
    assert!(b.writing(1));
    drop(claim);
    assert!(!b.writing(1));
    b.stop().await;
}

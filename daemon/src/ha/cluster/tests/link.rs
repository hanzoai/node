// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The connections between members, and a writer's catch-up.

use super::*;
use std::sync::atomic::AtomicUsize;
use tokio::io::AsyncWriteExt;

fn peer_tls() -> QuasarPeerTlsConfig {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let pki = crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki("link");
    QuasarPeerTlsConfig {
        tls: crate::ha::quasar_zap::QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem),
            key_pem: Some(pki.server_key_pem),
            ca_pem: Some(pki.ca_cert_pem),
            ..Default::default()
        },
        server_name: Some("localhost".into()),
    }
}

/// Starts each handshake `delay` after accepting, then answers every request.
async fn slow_peer(tls: &QuasarPeerTlsConfig, delay: Duration) -> (String, Arc<AtomicUsize>) {
    let acceptor = build_pure_pq_server_acceptor(&tls.tls).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let accepts = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let Ok(s) = acceptor.accept(s).await else {
                    return;
                };
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    let out = ZapFrame {
                        msg_type: req.msg_type + 1,
                        ..req
                    };
                    if write_frame_async(br.get_mut(), &out).await.is_err()
                        || br.get_mut().flush().await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (addr, accepts)
}

#[tokio::test]
async fn a_dial_outlives_the_caller_that_gave_up_and_is_the_only_one() {
    let tls = peer_tls();
    // A multiplexed lane and the pool.
    for kind in [MSG_HEARTBEAT_REQ, MSG_SYNC_REQ] {
        let (addr, accepts) = slow_peer(&tls, Duration::from_millis(600)).await;
        let budget = Duration::from_secs(5);
        let t = ZapTransport::with_peer_tls(budget, Some(&tls)).unwrap();
        assert!(t
            .call(&addr, kind, Vec::new(), Duration::from_millis(100))
            .await
            .is_err());
        let calls: Vec<_> = (0..3)
            .map(|_| {
                let (t, addr) = (Arc::clone(&t), addr.clone());
                tokio::spawn(async move { t.call(&addr, kind, Vec::new(), budget).await })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "kind 0x{kind:02x}: a second dial while one was under way"
        );
        for call in calls {
            call.await.unwrap().unwrap();
        }
        t.close().await;
    }
}

#[tokio::test]
async fn a_new_connection_is_kept_when_the_pool_is_full_of_used_ones() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            open.push(s);
        }
    });
    let budget = Duration::from_secs(5);
    let t = ZapTransport::new(budget);
    for _ in 0..PEER_POOL_SIZE {
        let stream = t.dial_peer_stream(&addr, budget).await.unwrap();
        t.put_pooled(
            &addr,
            PooledConn {
                stream: BufReader::new(stream),
                write_buf: Vec::new(),
                last_used: Instant::now(),
                used: true,
            },
        );
    }
    t.dialed(None, &addr, tokio::time::Instant::now() + budget)
        .await
        .unwrap();
    assert!(t.take_pooled(&addr, true).is_some());
    t.close().await;
}

#[tokio::test]
async fn failed_dials_are_spaced_out() {
    let tls = peer_tls();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let accepts = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&accepts);
    tokio::spawn(async move {
        // Closed before the handshake.
        while l.accept().await.is_ok() {
            seen.fetch_add(1, Ordering::SeqCst);
        }
    });
    let t = ZapTransport::with_peer_tls(Duration::from_secs(1), Some(&tls)).unwrap();
    let end = tokio::time::Instant::now() + Duration::from_secs(1);
    while tokio::time::Instant::now() < end {
        let budget = Duration::from_millis(100);
        assert!(t
            .call(&addr, MSG_HEARTBEAT_REQ, Vec::new(), budget)
            .await
            .is_err());
    }
    let dials = accepts.load(Ordering::SeqCst);
    assert!((2..=8).contains(&dials), "{dials} dials in a second");
    t.close().await;
}

#[tokio::test]
async fn a_retry_leaves_the_replacement_of_its_connection_open() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let budget = Duration::from_secs(5);
    let t = ZapTransport::new(budget);
    let call = {
        let (t, addr) = (Arc::clone(&t), addr.clone());
        tokio::spawn(async move { t.call(&addr, MSG_HEARTBEAT_REQ, Vec::new(), budget).await })
    };
    let (mut first, _) = l.accept().await.unwrap();
    read_frame_async(&mut first).await.unwrap().unwrap();
    // Another caller gives the connection up and dials its replacement.
    t.mux_peers.lock().unwrap()[&addr]
        .retired
        .store(true, Ordering::Release);
    let replacement = t
        .get_or_dial_mux(
            MuxLane::Control,
            &addr,
            tokio::time::Instant::now() + budget,
        )
        .await
        .unwrap();
    let (mut second, _) = l.accept().await.unwrap();
    drop(first);
    let (req, _) = tokio::time::timeout(budget, read_frame_async(&mut second))
        .await
        .unwrap()
        .unwrap()
        .expect("the retry closed the replacement");
    let out = ZapFrame {
        msg_type: MSG_HEARTBEAT_RESP,
        ..req
    };
    write_frame_async(&mut second, &out).await.unwrap();
    call.await.unwrap().unwrap();
    assert!(replacement.is_live());
    t.close().await;
}

#[tokio::test]
async fn a_writer_catches_up_without_holding_the_write_lock() {
    // A member that is ahead and never finishes answering the pull.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let (asked, pulled) = oneshot::channel();
    let asked = Arc::new(StdMutex::new(Some(asked)));
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let asked = Arc::clone(&asked);
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    if req.msg_type == MSG_SYNC_REQ {
                        if let Some(asked) = asked.lock().unwrap().take() {
                            let _ = asked.send(());
                        }
                    }
                }
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let b = open_beside(dir.path(), "n0", &addr).await;
    end_loops(&b);
    b.ingest_heartbeat(beat("n1", 1)).await;
    let write = {
        let b = Arc::clone(&b);
        tokio::spawn(async move { b.create("/k", b"v".to_vec(), 0).await })
    };
    tokio::time::timeout(Duration::from_secs(5), pulled)
        .await
        .unwrap()
        .unwrap();
    assert!(
        b.write_mu.try_lock().is_ok(),
        "the pull holds the write lock"
    );
    write.abort();
    let _ = write.await;
    StorageBackend::stop(&b).await;
}

/// A write that fails while the writer catches up leaves it unsynced.
#[tokio::test]
async fn a_catch_up_that_a_failed_write_overlaps_does_not_count() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let asked = Arc::new(Notify::new());
    let answer = Arc::new(Notify::new());
    let (pulled, go) = (Arc::clone(&asked), Arc::clone(&answer));
    // A member that is ahead, answers the pull when told to and refuses appends.
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (pulled, go) = (Arc::clone(&pulled), Arc::clone(&go));
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    let (msg_type, payload) = match req.msg_type {
                        MSG_SYNC_REQ => {
                            pulled.notify_one();
                            go.notified().await;
                            let resp = SyncResp {
                                term: 1,
                                current_revision: 1,
                                entries: vec![tail(1, 1, "/a", "1")],
                                ..Default::default()
                            };
                            (MSG_SYNC_RESP, encode_sync_resp(&resp))
                        }
                        MSG_APPEND_REQ => {
                            (MSG_APPEND_RESP, encode_append_resp(&AppendResp::default()))
                        }
                        _ => continue,
                    };
                    let out = ZapFrame {
                        msg_type,
                        flags: 0,
                        req_id: req.req_id,
                        payload,
                    };
                    if write_frame_async(br.get_mut(), &out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let b = open_beside(dir.path(), "n0", &addr).await;
    end_loops(&b);
    b.ingest_heartbeat(beat("n1", 1)).await;
    let catch_up = {
        let b = Arc::clone(&b);
        tokio::spawn(async move { b.ensure_writer_synced().await })
    };
    tokio::time::timeout(Duration::from_secs(5), asked.notified())
        .await
        .unwrap();
    let lost = vec![tail(1, 1, "/b", "2")];
    assert!(b.replicate_batch_to_quorum(1, 0, 0, lost).await.is_err());
    answer.notify_one();
    let got = catch_up.await.unwrap();
    assert!(matches!(got, Err(BackendError::NoLeader)), "{got:?}");
    assert_eq!(b.synced_term(), None);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_term_is_not_claimed_while_a_batch_holds_the_write_lock() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_writer(dir.path()).await;
    end_loops(&b);
    b.state.write().unwrap().writer_synced_term = 0;
    let term = b.state.read().unwrap().term;
    let held = b.write_mu.lock().await;
    let catch_up = {
        let b = Arc::clone(&b);
        tokio::spawn(async move { b.ensure_writer_synced().await })
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!catch_up.is_finished());
    assert_eq!(b.state.read().unwrap().term, term);
    drop(held);
    assert!(catch_up.await.unwrap().unwrap() > term);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_failed_catch_up_answers_without_the_write_lock() {
    let dir = tempfile::tempdir().unwrap();
    // No member answers: this node cannot become the writer.
    let b = open_beside(dir.path(), "n0", "127.0.0.1:1").await;
    end_loops(&b);
    let _held = b.write_mu.lock().await;
    let write = b.grouped(GroupOp::Delete {
        key: "/k".into(),
        revision: 0,
    });
    let got = tokio::time::timeout(Duration::from_secs(20), write)
        .await
        .expect("a write that cannot proceed waited on the write lock");
    assert!(matches!(got, Err(BackendError::NoLeader)), "{got:?}");
    assert!(b.group.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_unused_connection_the_peer_closed_is_not_handed_out() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            // Bytes the client has not read, then the close.
            let _ = s.write_all(b"x").await;
        }
    });
    let budget = Duration::from_secs(5);
    let t = ZapTransport::new(budget);
    t.dialed(None, &addr, tokio::time::Instant::now() + budget)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(t.take_pooled(&addr, true).is_none());
    t.close().await;
}

#[tokio::test]
async fn a_stalled_dial_ends_with_the_rpc_timeout() {
    let tls = peer_tls();
    // Accepts and never starts the handshake in time.
    let (addr, accepts) = slow_peer(&tls, Duration::from_secs(60)).await;
    let t = ZapTransport::with_peer_tls(Duration::from_millis(500), Some(&tls)).unwrap();
    let end = tokio::time::Instant::now() + Duration::from_secs(6);
    while accepts.load(Ordering::SeqCst) < 2 {
        assert!(tokio::time::Instant::now() < end, "the dial never ended");
        let budget = Duration::from_millis(100);
        assert!(t
            .call(&addr, MSG_HEARTBEAT_REQ, Vec::new(), budget)
            .await
            .is_err());
    }
    t.close().await;
}

#[tokio::test]
async fn a_late_answer_leaves_the_multiplexed_connection_open() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let t = ZapTransport::new(Duration::from_millis(500));
    let mux_before = t
        .get_or_dial_mux(
            MuxLane::Control,
            &addr,
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    let (mut peer, _) = l.accept().await.unwrap();

    // Caller 1 times out waiting on a slow response on MuxLane::Control.
    let err = t
        .call(&addr, MSG_HEARTBEAT_REQ, Vec::new(), Duration::from_millis(50))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);

    let (late_req, _) = read_frame_async(&mut peer).await.unwrap().unwrap();
    assert!(mux_before.is_live());
    assert!(
        !mux_before.retired.load(Ordering::Acquire),
        "single late answer must not retire the shared MuxLane::Control socket"
    );

    // Caller 2 uses the same socket; the peer coalesces Caller 2's reply ahead of Caller 1's
    // late reply into one chunk so BufReader holds an unsolicited late frame after `pending` empties.
    let c2 = {
        let (t, addr) = (Arc::clone(&t), addr.clone());
        tokio::spawn(async move {
            t.call(&addr, MSG_HEARTBEAT_REQ, Vec::new(), Duration::from_secs(2))
                .await
        })
    };
    let (req2, _) = read_frame_async(&mut peer).await.unwrap().unwrap();
    let mut coalesced = Vec::new();
    write_frame_async(
        &mut coalesced,
        &ZapFrame {
            msg_type: MSG_HEARTBEAT_RESP,
            ..req2
        },
    )
    .await
    .unwrap();
    write_frame_async(
        &mut coalesced,
        &ZapFrame {
            msg_type: MSG_HEARTBEAT_RESP,
            ..late_req
        },
    )
    .await
    .unwrap();
    peer.write_all(&coalesced).await.unwrap();
    peer.flush().await.unwrap();
    c2.await.unwrap().unwrap();

    // Subsequent traffic continues over the exact same connection with zero redial.
    let c3 = {
        let (t, addr) = (Arc::clone(&t), addr.clone());
        tokio::spawn(async move {
            t.call(&addr, MSG_HEARTBEAT_REQ, Vec::new(), Duration::from_secs(2))
                .await
        })
    };
    let (req3, _) = read_frame_async(&mut peer).await.unwrap().unwrap();
    write_frame_async(
        &mut peer,
        &ZapFrame {
            msg_type: MSG_HEARTBEAT_RESP,
            ..req3
        },
    )
    .await
    .unwrap();
    peer.flush().await.unwrap();
    c3.await.unwrap().unwrap();

    let mux_after = Arc::clone(&t.mux_peers.lock().unwrap()[&addr]);
    assert!(Arc::ptr_eq(&mux_before, &mux_after));
    assert!(mux_after.is_live());
    assert!(!mux_after.retired.load(Ordering::Acquire));
    t.close().await;
}

#[tokio::test]
async fn a_silent_multiplexed_connection_retires_after_grace_and_redials() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let t = ZapTransport::new(Duration::from_millis(200));
    let first = t
        .get_or_dial_mux(
            MuxLane::Control,
            &addr,
            tokio::time::Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    let (_silent, _) = l.accept().await.unwrap();

    // Connection 1 accepts and drops all replies without closing TCP.
    assert!(t
        .call(&addr, MSG_HEARTBEAT_REQ, Vec::new(), Duration::from_millis(50))
        .await
        .is_err());
    assert!(!first.retired.load(Ordering::Acquire));

    // After the silent grace window (100ms for rpc_timeout=200ms) with zero frames,
    // another unanswered timeout retires connection 1 so the next call redials cleanly.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(t
        .call(&addr, MSG_HEARTBEAT_REQ, Vec::new(), Duration::from_millis(50))
        .await
        .is_err());
    assert!(first.retired.load(Ordering::Acquire));

    let recovery = {
        let (t, addr) = (Arc::clone(&t), addr.clone());
        tokio::spawn(async move {
            t.call(&addr, MSG_HEARTBEAT_REQ, Vec::new(), Duration::from_secs(2))
                .await
        })
    };
    let (mut healthy, _) = tokio::time::timeout(Duration::from_secs(2), l.accept())
        .await
        .unwrap()
        .unwrap();
    let (req, _) = read_frame_async(&mut healthy).await.unwrap().unwrap();
    write_frame_async(
        &mut healthy,
        &ZapFrame {
            msg_type: MSG_HEARTBEAT_RESP,
            ..req
        },
    )
    .await
    .unwrap();
    healthy.flush().await.unwrap();
    recovery.await.unwrap().unwrap();

    let second = Arc::clone(&t.mux_peers.lock().unwrap()[&addr]);
    assert!(!Arc::ptr_eq(&first, &second));
    t.close().await;
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The connections between members, and how a member that lags or has forked
//! is brought back.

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
async fn an_append_after_an_entry_of_another_term_is_refused_below_the_tip() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let held = [tail(3, 1, "/a", "1"), tail(3, 2, "/b", "2")];
    assert!(send(&b, frame_req("n0", 3, 0, 0, held.to_vec())).await.ok);
    // The writer's entry at revision 1 is of term 6, this member's of term 3.
    // The records agree with what the member holds and go past it.
    let records = vec![held[1].clone(), tail(6, 3, "/c", "3")];
    let r = send(&b, frame_req("n0", 6, 1, 6, records)).await;
    assert!(!r.ok, "{r:?}");
    assert_eq!(b.store.current_revision(), 2);
    StorageBackend::stop(&b).await;
}

/// `b` hears each of `ids` report the tail `(revision, last_entry_term)`.
async fn report(b: &Arc<QuasarBackend>, ids: &[&str], revision: i64, last_entry_term: u64) {
    for id in ids {
        b.ingest_heartbeat(HeartbeatMsg {
            revision,
            last_entry_term,
            ..hello(id, "127.0.0.1:1")
        })
        .await;
    }
}

#[tokio::test]
async fn a_push_replaces_a_fork_instead_of_extending_it() {
    let log = [
        tail(1, 1, "/a", "1"),
        tail(6, 2, "/k", "Y"),
        tail(6, 3, "/z", "Z"),
    ];
    // The member agrees and lags, forked and lags, or forked at the writer's
    // own revision.
    for held in [
        vec![log[0].clone(), log[1].clone()],
        vec![log[0].clone(), tail(3, 2, "/j", "J")],
        vec![log[0].clone(), tail(3, 2, "/k", "Y"), tail(3, 3, "/j", "J")],
    ] {
        let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let a = open_node(da.path(), "n0").await;
        a.store.commit_records(&log).unwrap();
        a.store.set_term(6);
        let b = open_node(db.path(), "n2").await;
        let term = held.last().unwrap().term;
        assert!(send(&b, frame_req("n0", term, 0, 0, held)).await.ok);
        // The other two members hold the writer's log.
        report(&b, &["n0", "n1"], 3, 6).await;
        let addr = b.bound_peer_addr().unwrap().to_string();

        let new = vec![tail(6, 4, "/n", "N")];
        let reply = a
            .replicate_one_peer_records(&peer("n2", &addr), 6, 3, 6, new, Duration::from_secs(2))
            .await;
        assert_eq!(reply, PeerReply::Accepted);
        assert_eq!(b.store.current_revision(), 4);
        for (key, value) in [("/a", "1"), ("/k", "Y"), ("/z", "Z"), ("/n", "N")] {
            assert_eq!(
                value_of(&b, key).as_deref(),
                Some(value.as_bytes()),
                "{key}"
            );
        }
        assert_eq!(value_of(&b, "/j"), None, "the push kept a fork");
        StorageBackend::stop(&a).await;
        StorageBackend::stop(&b).await;
    }
}

#[tokio::test]
async fn a_peer_that_answers_revision_0_to_a_repair_gets_the_snapshot() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    // It holds revision 2, and answers 0 for an entry of another term there.
    tokio::spawn(async move {
        let appends = Arc::new(AtomicUsize::new(0));
        while let Ok((s, _)) = l.accept().await {
            let appends = Arc::clone(&appends);
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    let lags = req.msg_type == MSG_APPEND_REQ
                        && appends.fetch_add(1, Ordering::SeqCst) < 2;
                    let resp = AppendResp {
                        ok: !lags,
                        need_sync: lags,
                        revision: match appends.load(Ordering::SeqCst) {
                            1 => 2,
                            _ => 0,
                        },
                        ..Default::default()
                    };
                    let out = ZapFrame {
                        msg_type: MSG_APPEND_RESP,
                        flags: 0,
                        req_id: req.req_id,
                        payload: encode_append_resp(&resp),
                    };
                    if write_frame_async(br.get_mut(), &out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let a = open_node(dir.path(), "n0").await;
    a.store
        .commit_records(&[
            tail(1, 1, "/a", "1"),
            tail(6, 2, "/k", "Y"),
            tail(6, 3, "/z", "Z"),
        ])
        .unwrap();
    a.store.set_term(6);
    let new = vec![tail(6, 4, "/n", "N")];
    let reply = a
        .replicate_one_peer_records(&peer("n1", &addr), 6, 3, 6, new, Duration::from_secs(2))
        .await;
    assert_eq!(reply, PeerReply::Accepted);
    StorageBackend::stop(&a).await;
}

#[tokio::test]
async fn a_pushed_snapshot_replaces_neither_a_newer_tail_nor_a_majority_one() {
    // A longer log ending in an older term, and a newer one against a tail that
    // another member holds too.
    for (held_by_majority, term) in [(false, 2), (true, 6)] {
        let dir = tempfile::tempdir().unwrap();
        let b = open_node(dir.path(), "n2").await;
        end_loops(&b);
        b.store.commit_records(&[tail(3, 1, "/k", "X")]).unwrap();
        if held_by_majority {
            b.ingest_heartbeat(HeartbeatMsg {
                revision: 1,
                last_entry_term: 3,
                ..hello("n1", "127.0.0.1:1")
            })
            .await;
        }
        let mut snap = snapshot_of(
            term,
            vec![tail(term, 1, "/k", "Y"), tail(term, 2, "/z", "Z")],
        );
        // The sender's own term is newer than anything either side holds.
        snap.term = 9;
        let frame = b
            .handle_install_snapshot(&encode_snapshot_payload(&snap))
            .await;
        let r = decode_append_resp(&frame.payload).unwrap();
        assert!(!r.ok, "term {term}: {r:?}");
        assert_eq!(value_of(&b, "/k").as_deref(), Some(&b"X"[..]));
        StorageBackend::stop(&b).await;
    }
}

/// Five members, and the writer that committed the entry held here is silent.
#[tokio::test]
async fn a_pushed_snapshot_replaces_a_tail_only_on_a_majority_of_reports() {
    // At the held revision, and past it.
    for len in [1, 2] {
        let dir = tempfile::tempdir().unwrap();
        let mut c = cfg(dir.path(), "n3");
        c.peers = ["n0", "n1", "n2", "n3", "n4"]
            .map(|id| peer(id, "127.0.0.1:1"))
            .to_vec();
        c.quorum = 3;
        let b = QuasarBackend::open(c).await.unwrap();
        end_loops(&b);
        b.store.commit_records(&[tail(5, 1, "/k", "X")]).unwrap();
        let log = [tail(7, 1, "/k", "Y"), tail(7, 2, "/z", "Z")];
        let snap = encode_snapshot_payload(&snapshot_of(7, log[..len].to_vec()));
        report(&b, &["n4"], 1, 5).await;
        report(&b, &["n1", "n2"], len as i64, 7).await;
        let r = decode_append_resp(&b.handle_install_snapshot(&snap).await.payload).unwrap();
        assert!(!r.ok, "{len}: {r:?}");
        assert_eq!(value_of(&b, "/k").as_deref(), Some(&b"X"[..]));

        report(&b, &["n4"], len as i64, 7).await;
        let r = decode_append_resp(&b.handle_install_snapshot(&snap).await.payload).unwrap();
        assert!(r.ok, "{len}: {r:?}");
        assert_eq!(value_of(&b, "/k").as_deref(), Some(&b"Y"[..]));
        StorageBackend::stop(&b).await;
    }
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

/// n2 behind a link: every snapshot on its way there is counted, and `first`
/// runs before it arrives.
async fn behind_a_counting_link(
    of: Arc<QuasarBackend>,
    first: impl Fn() + Send + Sync + 'static,
) -> (String, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let snapshots = Arc::new(AtomicUsize::new(0));
    let (seen, first) = (Arc::clone(&snapshots), Arc::new(first));
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (of, seen, first) = (Arc::clone(&of), Arc::clone(&seen), Arc::clone(&first));
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    let req_id = req.req_id;
                    if req.msg_type == MSG_SNAPSHOT {
                        seen.fetch_add(1, Ordering::SeqCst);
                        first();
                    }
                    let mut resp = of.handle_frame(req).await;
                    resp.req_id = req_id;
                    if write_frame_async(br.get_mut(), &resp).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, snapshots)
}

/// The writer n0 and the member n1, both listening, and n2, which holds a fork
/// at revision 2 and asks them at their addresses.
async fn writer_member_and_fork(
    dirs: [&std::path::Path; 3],
    log: &[WalRecord],
    member: &[WalRecord],
) -> [Arc<QuasarBackend>; 3] {
    let a = open_node(dirs[0], "n0").await;
    let c = open_node(dirs[1], "n1").await;
    let b = open_node(dirs[2], "n2").await;
    for m in [&a, &b, &c] {
        end_loops(m);
    }
    a.store.commit_records(log).unwrap();
    a.store.set_term(6);
    c.store.commit_records(member).unwrap();
    let held = vec![log[0].clone(), tail(3, 2, "/j", "J")];
    assert!(send(&b, frame_req("n0", 3, 0, 0, held)).await.ok);
    let at = |m: &Arc<QuasarBackend>| m.bound_peer_addr().unwrap().to_string();
    let peers = vec![
        peer("n0", &at(&a)),
        peer("n1", &at(&c)),
        peer("n2", "127.0.0.1:1"),
    ];
    b.apply_membership_local(peers, 0);
    [a, b, c]
}

#[tokio::test]
async fn writes_during_a_repair_leave_it_at_one_snapshot() {
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
    let log = [
        tail(1, 1, "/a", "1"),
        tail(6, 2, "/k", "Y"),
        tail(6, 3, "/z", "Z"),
    ];
    let paths = [dirs[0].path(), dirs[1].path(), dirs[2].path()];
    let [a, b, c] = writer_member_and_fork(paths, &log, &log).await;
    report(&b, &["n0", "n1"], 3, 6).await;

    // While the snapshot is on its way the other two write on, and say so.
    let later = [
        tail(6, 4, "/n", "N"),
        tail(6, 5, "/o", "O"),
        tail(6, 6, "/p", "P"),
    ];
    let (writer, member, written, fork) = (
        Arc::clone(&a),
        Arc::clone(&c),
        later.clone(),
        Arc::clone(&b),
    );
    let (addr, snapshots) = behind_a_counting_link(Arc::clone(&b), move || {
        writer.store.commit_records(&written).unwrap();
        member.store.commit_records(&written).unwrap();
        let mut st = fork.state.write().unwrap();
        for id in ["n0", "n1"] {
            let q = st.alive.get_mut(id).unwrap();
            q.revision = 6;
            q.last_entry_term = 6;
        }
    })
    .await;
    let n2 = peer("n2", &addr);
    let budget = Duration::from_secs(5);
    let new = vec![later[0].clone()];
    let reply = a
        .replicate_one_peer_records(&n2, 6, 3, 6, new, budget)
        .await;
    assert_eq!(reply, PeerReply::Accepted);
    let next = vec![tail(6, 7, "/q", "Q")];
    let reply = a
        .replicate_one_peer_records(&n2, 6, 6, 6, next, budget)
        .await;
    assert_eq!(reply, PeerReply::Accepted);

    assert_eq!(snapshots.load(Ordering::SeqCst), 1);
    assert_eq!(b.store.current_revision(), 7);
    assert_eq!(value_of(&b, "/k").as_deref(), Some(&b"Y"[..]));
    assert_eq!(value_of(&b, "/j"), None, "the repair kept the fork");
    for m in [a, b, c] {
        StorageBackend::stop(&m).await;
    }
}

/// A member can end in the snapshot's term above another entry than the
/// snapshot's last one.
#[tokio::test]
async fn a_later_report_counts_only_with_the_snapshots_last_entry() {
    let dirs = [(); 3].map(|_| tempfile::tempdir().unwrap());
    let log = [
        tail(1, 1, "/a", "1"),
        tail(6, 2, "/k", "Y"),
        tail(6, 3, "/z", "Z"),
    ];
    let other = [
        log[0].clone(),
        log[1].clone(),
        tail(4, 3, "/x", "X"),
        tail(6, 4, "/n", "N"),
    ];
    let paths = [dirs[0].path(), dirs[1].path(), dirs[2].path()];
    let [a, b, c] = writer_member_and_fork(paths, &log, &other).await;
    a.store.commit_records(&[tail(6, 4, "/n", "N")]).unwrap();
    report(&b, &["n0", "n1"], 4, 6).await;
    let snap = encode_snapshot_payload(&snapshot_of(6, log.to_vec()));
    let r = decode_append_resp(&b.handle_install_snapshot(&snap).await.payload).unwrap();
    assert!(!r.ok, "{r:?}");
    assert_eq!(value_of(&b, "/j").as_deref(), Some(&b"J"[..]));
    for m in [a, b, c] {
        StorageBackend::stop(&m).await;
    }
}

#[tokio::test]
async fn a_refused_snapshot_is_not_sent_again_at_once() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let snapshots = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&snapshots);
    // It asks for a snapshot after every append, and takes none.
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    let resp = if req.msg_type == MSG_SNAPSHOT {
                        seen.fetch_add(1, Ordering::SeqCst);
                        AppendResp {
                            err_msg: "snapshot would erase committed entries".into(),
                            ..Default::default()
                        }
                    } else {
                        AppendResp {
                            need_sync: true,
                            revision: NO_MATCH,
                            ..Default::default()
                        }
                    };
                    let out = ZapFrame {
                        msg_type: MSG_APPEND_RESP,
                        flags: 0,
                        req_id: req.req_id,
                        payload: encode_append_resp(&resp),
                    };
                    if write_frame_async(br.get_mut(), &out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let a = open_node(dir.path(), "n0").await;
    end_loops(&a);
    a.store.commit_records(&[tail(1, 1, "/a", "1")]).unwrap();
    let n1 = peer("n1", &addr);
    let replicate = || {
        let new = vec![tail(1, 2, "/n", "N")];
        a.replicate_one_peer_records(&n1, 1, 1, 1, new, Duration::from_secs(2))
    };
    // One now, none during the pause, one after it, and then a longer pause.
    for (wait, sent) in [(0, 1), (0, 1), (1100, 2), (1100, 2), (1100, 3)] {
        tokio::time::sleep(Duration::from_millis(wait)).await;
        assert_eq!(replicate().await, PeerReply::Refused);
        assert_eq!(snapshots.load(Ordering::SeqCst), sent, "after {wait} ms");
    }
    StorageBackend::stop(&a).await;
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

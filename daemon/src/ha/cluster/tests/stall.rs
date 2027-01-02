// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Members that lag, restart or hold entries nobody confirmed, and catching up
//! in pieces.

use super::*;
use std::sync::atomic::AtomicUsize;

/// Three members on fixed loopback ports, each of which can be stopped and
/// started again on the same data.
struct Group {
    dirs: Vec<tempfile::TempDir>,
    addrs: Vec<String>,
}

impl Group {
    fn new() -> Self {
        let dirs = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let held: Vec<_> = (0..3)
            .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let addrs = held
            .iter()
            .map(|l| l.local_addr().unwrap().to_string())
            .collect();
        Group { dirs, addrs }
    }

    async fn start(&self, i: usize) -> Arc<QuasarBackend> {
        let mut c = cfg(self.dirs[i].path(), &format!("n{i}"));
        c.listen_addr = self.addrs[i].clone();
        c.peers = (0..3)
            .map(|j| peer(&format!("n{j}"), &self.addrs[j]))
            .collect();
        c.heartbeat_interval = Duration::from_millis(80);
        c.lease_timeout = Duration::from_millis(600);
        c.rpc_timeout = Duration::from_millis(800);
        QuasarBackend::open(c).await.unwrap()
    }
}

/// Writes `key` through `via` until it is confirmed, for at most ten seconds.
async fn confirm(via: &Arc<QuasarBackend>, key: &str) {
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut attempt = 0;
    loop {
        // A new key each time: an unknown outcome may have created the last.
        let name = format!("{key}.{attempt}");
        let put = via.create(&name, b"v".to_vec(), 0);
        if matches!(
            tokio::time::timeout(Duration::from_secs(3), put).await,
            Ok(Ok(_))
        ) {
            return;
        }
        attempt += 1;
        assert!(
            tokio::time::Instant::now() < end,
            "no write was confirmed within ten seconds: {key}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Writes through `via` until told to stop; returns the keys that were
/// confirmed.
fn writer(
    via: Arc<QuasarBackend>,
) -> (Arc<AtomicBool>, tokio::task::JoinHandle<Vec<String>>) {
    let stop = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&stop);
    let task = tokio::spawn(async move {
        let mut confirmed = Vec::new();
        for i in 0.. {
            if seen.load(Ordering::SeqCst) {
                break;
            }
            let key = format!("/constant/{i}");
            let put = via.create(&key, b"v".to_vec(), 0);
            if matches!(
                tokio::time::timeout(Duration::from_secs(3), put).await,
                Ok(Ok(_))
            ) {
                confirmed.push(key);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        confirmed
    });
    (stop, task)
}

/// Waits until all members end with the same last entry and hold every key.
async fn equal(nodes: &[&Arc<QuasarBackend>], keys: &[String]) {
    let end = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let tips: Vec<_> = nodes
            .iter()
            .map(|n| {
                let (_, rev, last, _) = n.store.meta();
                (rev, last)
            })
            .collect();
        if tips.iter().all(|t| *t == tips[0]) {
            break;
        }
        assert!(tokio::time::Instant::now() < end, "unequal: {tips:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for n in nodes {
        for key in keys {
            assert!(
                value_of(n, key).is_some(),
                "{}: confirmed write {key} is gone",
                n.cfg.node_id
            );
        }
    }
}

#[tokio::test]
async fn a_writer_restarted_twice_while_a_member_is_far_behind() {
    let group = Group::new();
    let n0 = group.start(0).await;
    let n1 = group.start(1).await;
    let n2 = group.start(2).await;
    confirm(&n1, "/before").await;
    StorageBackend::stop(&n2).await;
    drop(n2);
    for batch in 0..20 {
        let ops: Vec<_> = (0..250)
            .map(|i| BatchOp::Create {
                key: format!("/behind/{batch}/{i}"),
                value: vec![b'x'; 300],
                lease: 0,
            })
            .collect();
        n0.commit_batch(ops).await.unwrap();
    }

    let (stop, writes) = writer(Arc::clone(&n1));
    let n2 = group.start(2).await;
    // n2 applies nothing until both restarts are over.
    let apply = n2.sync_mu.lock().await;
    let mut n0 = n0;
    for round in 0..2 {
        assert!(n2.store.current_revision() < 5_000, "n2 is not behind");
        StorageBackend::stop(&n0).await;
        drop(n0);
        n0 = group.start(0).await;
        confirm(&n1, &format!("/after-restart/{round}")).await;
    }
    drop(apply);
    stop.store(true, Ordering::SeqCst);
    let mut keys = writes.await.unwrap();
    assert!(!keys.is_empty());
    keys.push("/behind/19/249".into());
    equal(&[&n0, &n1, &n2], &keys).await;
    for n in [&n0, &n1, &n2] {
        StorageBackend::stop(n).await;
    }
}

/// Claims a term on `n` and gives it entries in that term that no other member
/// has, as a writer leaves them when nobody answers it. The caller holds
/// `n.sync_mu`, so that nothing is cut back meanwhile.
async fn lonely_tail(n: &Arc<QuasarBackend>) {
    let term = n.state.read().unwrap().term + 7;
    n.claim_term(term).await.unwrap();
    let rev = n.store.current_revision();
    let records: Vec<_> = (1..=334)
        .map(|i| tail(term, rev + i, &format!("/lonely/{i}"), "v"))
        .collect();
    n.store.commit_records(&records).unwrap();
}

#[tokio::test]
async fn a_member_alone_with_a_tail_nobody_confirmed_cuts_it_back() {
    for restarts in [false, true] {
        let group = Group::new();
        let n0 = group.start(0).await;
        let n1 = group.start(1).await;
        let mut n2 = group.start(2).await;
        confirm(&n1, "/before").await;
        equal(&[&n0, &n1, &n2], &[]).await;

        let (stop, writes) = writer(Arc::clone(&n1));
        let apply = n2.sync_mu.lock().await;
        lonely_tail(&n2).await;
        confirm(&n1, "/after").await;
        // While it holds the tail it serves no read.
        let read = n2.get("/lonely/1", 0, false).await;
        assert!(matches!(read, Err(BackendError::NoLeader)), "{read:?}");
        if restarts {
            StorageBackend::stop(&n2).await;
            drop(apply);
            drop(n2);
            n2 = group.start(2).await;
        } else {
            drop(apply);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        stop.store(true, Ordering::SeqCst);
        let keys = writes.await.unwrap();
        assert!(!keys.is_empty());
        equal(&[&n0, &n1, &n2], &keys).await;
        for n in [&n0, &n1, &n2] {
            assert_eq!(value_of(n, "/lonely/1"), None, "restarts: {restarts}");
            StorageBackend::stop(n).await;
        }
    }
}

/// `of`'s answers. Of sync requests it answers `left`; after that the
/// connection ends.
async fn cut_peer(of: Arc<QuasarBackend>, left: Arc<AtomicUsize>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (of, left) = (Arc::clone(&of), Arc::clone(&left));
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    let take = |n: usize| n.checked_sub(1);
                    if req.msg_type == MSG_SYNC_REQ
                        && left
                            .try_update(Ordering::SeqCst, Ordering::SeqCst, take)
                            .is_err()
                    {
                        return;
                    }
                    let req_id = req.req_id;
                    let out = ZapFrame {
                        req_id,
                        ..of.handle_frame(req).await
                    };
                    if write_frame_async(br.get_mut(), &out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn a_snapshot_cut_off_part_way_goes_on_where_it_stopped() {
    let (db, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let of = open_node(dc.path(), "n1").await;
    let value = "x".repeat(600 << 10);
    for i in 1..=6 {
        let rec = tail(1, i, &format!("/big/{i}"), &value);
        of.store.commit_records(&[rec]).unwrap();
    }
    let left = Arc::new(AtomicUsize::new(2));
    let addr = cut_peer(Arc::clone(&of), Arc::clone(&left)).await;
    let b = open_beside(db.path(), "n2", &addr).await;
    end_loops(&b);

    assert!(b.catch_up_from(&addr, 6, true).await.is_err());
    assert_eq!(b.store.current_revision(), 0);
    let held = b.partial.lock().unwrap().as_ref().map(|p| p.bytes.len());
    assert_eq!(held, Some(2 * SYNC_PIECE));

    // 3.6 MiB is four pieces; two more finish it.
    left.store(2, Ordering::SeqCst);
    b.catch_up_from(&addr, 6, true).await.unwrap();
    assert_eq!(b.store.current_revision(), 6);
    assert!(b.partial.lock().unwrap().is_none());
    StorageBackend::stop(&b).await;
    StorageBackend::stop(&of).await;
}

#[tokio::test]
async fn a_read_is_served_only_when_a_majority_holds_the_tail() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let of = open_node(dirs[0].path(), "n1").await;
    let addr = cut_peer(Arc::clone(&of), Arc::new(AtomicUsize::new(0))).await;
    let b = open_beside(dirs[1].path(), "n2", &addr).await;
    end_loops(&b);
    let held = tail(1, 1, "/x", "unconfirmed");
    b.store.commit_records(std::slice::from_ref(&held)).unwrap();

    // No other member holds the entry.
    let read = b.get("/x", 0, false).await;
    assert!(matches!(read, Err(BackendError::NoLeader)), "{read:?}");

    // A majority does.
    of.store.commit_records(&[held]).unwrap();
    assert!(b.get("/x", 0, false).await.unwrap().1.is_some());

    // A later term wrote something else at the same revision.
    let later = open_node(dirs[2].path(), "n1").await;
    let fork = tail(2, 1, "/x", "confirmed");
    later.store.commit_records(&[fork]).unwrap();
    let mut peers = b.peers();
    peers[1].addr = cut_peer(Arc::clone(&later), Arc::new(AtomicUsize::new(0))).await;
    b.apply_membership_local(peers, 1);
    let read = b.get("/x", 0, false).await;
    assert!(matches!(read, Err(BackendError::NoLeader)), "{read:?}");
    for n in [&b, &of, &later] {
        StorageBackend::stop(n).await;
    }
}

#[tokio::test]
async fn a_read_leaves_a_snapshot_to_the_pull_that_has_no_limit() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    end_loops(&b);
    // n1 no longer holds the entries this member lacks.
    let mut ahead = beat("n1", 5);
    ahead.compact_revision = 4;
    b.ingest_heartbeat(ahead).await;
    let read = b.catch_up_confirmed("127.0.0.1:1", 5, read_mode(&b));
    tokio::pin!(read);
    assert!(futures_util::poll!(&mut read).is_pending());
    assert!(b.pull_mu.try_lock().is_ok(), "the read took the pull");
    let records: Vec<_> = (1..=5)
        .map(|i| tail(1, i, &format!("/k/{i}"), "v"))
        .collect();
    b.store.commit_records(&records).unwrap();
    read.await.unwrap();
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_read_that_finds_a_fork_leaves_the_snapshot_to_the_pull_that_has_no_limit() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let forced = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&forced);
    // n1 wrote something else at revision 1, in a later term, and went on.
    tokio::spawn(async move {
        let theirs = vec![tail(2, 1, "/k", "theirs"), tail(2, 2, "/n", "v")];
        while let Ok((s, _)) = l.accept().await {
            let (seen, theirs) = (Arc::clone(&seen), theirs.clone());
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    let mut resp = SyncResp {
                        term: 2,
                        current_revision: 2,
                        ..Default::default()
                    };
                    if decode_sync_req(&req.payload).unwrap().force_snapshot {
                        seen.fetch_add(1, Ordering::SeqCst);
                        resp.is_snapshot = true;
                        resp.snapshot = Some(snapshot_of(2, theirs.clone()));
                    } else {
                        resp.entries = theirs.clone();
                    }
                    let out = ZapFrame {
                        msg_type: MSG_SYNC_RESP,
                        flags: 0,
                        req_id: req.req_id,
                        payload: encode_sync_resp(&resp),
                    };
                    if write_frame_async(br.get_mut(), &out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let b = open_beside(dir.path(), "n2", &addr).await;
    end_loops(&b);
    b.store.commit_records(&[tail(1, 1, "/k", "mine")]).unwrap();
    majority_holds(&b, &addr, 2, 2).await;

    let read = b.catch_up_confirmed(&addr, 2, read_mode(&b)).await;
    assert!(matches!(read, Err(BackendError::NoLeader)), "{read:?}");
    // The next read waits, and leaves the pull free.
    let read = b.catch_up_confirmed(&addr, 2, read_mode(&b));
    tokio::pin!(read);
    assert!(futures_util::poll!(&mut read).is_pending());
    assert!(b.pull_mu.try_lock().is_ok(), "the read took the pull");
    assert_eq!(forced.load(Ordering::SeqCst), 0);

    b.catch_up_from(&addr, 2, false).await.unwrap();
    read.await.unwrap();
    assert_eq!(value_of(&b, "/k").as_deref(), Some(&b"theirs"[..]));
    StorageBackend::stop(&b).await;
}

/// A writer claims a new term after each batch that did not commit, and a
/// snapshot takes longer than that. The other member installs it all the same
/// and then confirms a write.
#[tokio::test]
async fn a_snapshot_pull_outlives_the_terms_its_writer_claims() {
    let (dw, df) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let of = open_node(dw.path(), "n1").await;
    end_loops(&of);
    let value = "x".repeat(600 << 10);
    for i in 1..=6 {
        let rec = tail(1, i, &format!("/big/{i}"), &value);
        of.store.commit_records(&[rec]).unwrap();
    }
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let b = open_beside(df.path(), "n2", &addr).await;
    end_loops(&b);
    let mut writer = beat("n1", 6);
    writer.writer_id = "n1".into();
    b.ingest_heartbeat(writer.clone()).await;

    // A new term before each piece, heard of by an append or, as before the
    // last piece, by a heartbeat only.
    let asked = Arc::new(AtomicUsize::new(0));
    let (seen, follower, source) = (Arc::clone(&asked), Arc::clone(&b), Arc::clone(&of));
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let mut br = BufReader::new(s);
            while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                let n = seen.fetch_add(1, Ordering::SeqCst) + 1;
                let term = 1 + n as u64;
                if n % 2 == 1 {
                    assert!(append(&follower, "n1", term, vec![]).await.ok);
                } else {
                    writer.term = term;
                    follower.ingest_heartbeat(writer.clone()).await;
                }
                let req_id = req.req_id;
                let out = ZapFrame {
                    req_id,
                    ..source.handle_frame(req).await
                };
                if write_frame_async(br.get_mut(), &out).await.is_err() {
                    break;
                }
            }
        }
    });
    let peer = b.state.read().unwrap().alive["n1"].clone();
    let pull = AdvisoryPull {
        guard: b.pull_mu.lock().await,
        peer,
        membership: 0,
        term: 1,
        force: true,
    };
    b.advisory_pull(pull, false).await;
    // 3.6 MiB is four pieces.
    assert_eq!(asked.load(Ordering::SeqCst), 4);
    assert_eq!(b.store.current_revision(), 6);
    let next = vec![tail(5, 7, "/after", "v")];
    assert!(append(&b, "n1", 5, next).await.ok);
    StorageBackend::stop(&b).await;
    StorageBackend::stop(&of).await;
}

#[tokio::test]
async fn a_writer_that_sends_no_pieces_is_asked_for_a_repair() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    end_loops(&b);
    let held: Vec<_> = (1..=3)
        .map(|i| tail(1, i, &format!("/k/{i}"), "v"))
        .collect();
    b.store.commit_records(&held).unwrap();
    let mut writer = beat("n1", 9);
    writer.compact_revision = 8;
    let next = || vec![tail(1, 9, "/n", "v")];

    // Its heartbeat has no trailing field: it will push its snapshot.
    b.handle_heartbeat(&encode_heartbeat(&writer)).await;
    let r = send(&b, frame_req("n1", 1, 8, 1, next())).await;
    // One back from the last entry held, which the repair then repeats.
    assert!(r.need_sync && r.revision == 2, "{r:?}");

    // A repair from there that disagrees at the last entry is refused.
    let forked = vec![tail(1, 3, "/other", "v"), tail(1, 4, "/n", "v")];
    let r = send(&b, frame_req("n1", 1, 2, 0, forked)).await;
    assert!(!r.ok && !r.need_sync, "{r:?}");
    assert_eq!(b.store.current_revision(), 3);

    // One that sends pieces is pulled from instead.
    b.handle_heartbeat(&encode_heartbeat_confirmed(&writer, 1)).await;
    let r = send(&b, frame_req("n1", 1, 8, 1, next())).await;
    assert!(!r.ok && !r.need_sync, "{r:?}");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_repair_without_the_term_it_follows_is_a_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n0").await;
    end_loops(&b);
    // More entries than the tail keeps behind a compaction.
    let records: Vec<_> = (1..=8_200)
        .map(|i| tail(1, i, &format!("/k/{i}"), "v"))
        .collect();
    b.store.commit_records(&records).unwrap();
    let (compaction, ..) = b.store.prepare_compact(1, 8_200).unwrap();
    b.store.commit_records(&[compaction]).unwrap();
    let from = b.store.serves_from();
    assert!(from > 1, "nothing left the tail");
    let req = || AppendReq {
        writer_id: "n0".into(),
        term: 1,
        prev_rev: 8_200,
        ..Default::default()
    };
    // The entry before the oldest one held: its term is gone.
    let repair = b.prepare_peer_repair(from - 1, req()).await.unwrap();
    assert!(repair.snapshot.is_some());
    let repair = b.prepare_peer_repair(from, req()).await.unwrap();
    assert!(repair.snapshot.is_none());
    assert_eq!(decode_append_req(&repair.append).unwrap().prev_term, 1);
    StorageBackend::stop(&b).await;
}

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
        let put = via.create(&format!("{key}.{attempt}"), b"v".to_vec(), 0);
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
    let mut n0 = n0;
    for round in 0..2 {
        StorageBackend::stop(&n0).await;
        drop(n0);
        n0 = group.start(0).await;
        confirm(&n1, &format!("/after-restart/{round}")).await;
    }
    stop.store(true, Ordering::SeqCst);
    let mut keys = writes.await.unwrap();
    assert!(!keys.is_empty());
    keys.push("/behind/19/249".into());
    equal(&[&n0, &n1, &n2], &keys).await;
    for n in [&n0, &n1, &n2] {
        StorageBackend::stop(n).await;
    }
}

/// Entries in `store` that no other member has, in a term above all of theirs,
/// as a writer leaves them when nobody answers it.
fn lonely_tail(store: &Arc<MvccStore>) {
    let (term, rev, _, _) = store.meta();
    let records: Vec<_> = (1..=334)
        .map(|i| tail(term + 7, rev + i, &format!("/lonely/{i}"), "v"))
        .collect();
    store.commit_records(&records).unwrap();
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
        if restarts {
            StorageBackend::stop(&n2).await;
            drop(n2);
            let store = MvccStore::open(group.dirs[2].path(), true).unwrap();
            lonely_tail(&store);
            store.close().unwrap();
            drop(store);
            n2 = group.start(2).await;
        } else {
            let _apply = n2.sync_mu.lock().await;
            lonely_tail(&n2.store);
        }
        confirm(&n1, "/after").await;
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

/// `of`'s sync answers, up to `left` of them; after that the connection ends.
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
                    if req.msg_type != MSG_SYNC_REQ
                        || left
                            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, take)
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

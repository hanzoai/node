// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What a quorum member promises and how it behaves when a peer goes quiet:
//! the term and vote survive a restart, a member answers appends while a pull
//! waits on a silent peer, a snapshot never takes it below its own height, and
//! a request that may have been applied is never sent twice.

use super::*;
use crate::ha::backend::StorageBackend;
use crate::ha::zap::SnapshotData;
use std::path::Path;

fn peer(id: &str, addr: &str) -> PeerInfo {
    PeerInfo {
        id: id.to_string(),
        addr: addr.to_string(),
    }
}

fn cfg(dir: &Path, id: &str) -> QuasarConfig {
    QuasarConfig {
        data_dir: dir.to_path_buf(),
        node_id: id.to_string(),
        listen_addr: "127.0.0.1:0".to_string(),
        advertise_addr: String::new(),
        peers: vec![
            peer("n0", "127.0.0.1:1"),
            peer("n1", "127.0.0.1:1"),
            peer("n2", "127.0.0.1:1"),
        ],
        quorum: 2,
        heartbeat_interval: Duration::from_millis(100),
        lease_timeout: Duration::from_secs(60),
        rpc_timeout: Duration::from_secs(2),
        sync_writes: true,
        bft: None,
    }
}

async fn open_node(dir: &Path, id: &str) -> Arc<QuasarBackend> {
    QuasarBackend::open(cfg(dir, id)).await.unwrap()
}

async fn restart(b: Arc<QuasarBackend>, dir: &Path, id: &str) -> Arc<QuasarBackend> {
    StorageBackend::stop(&b).await;
    drop(b);
    open_node(dir, id).await
}

async fn append(
    b: &Arc<QuasarBackend>,
    writer: &str,
    term: u64,
    records: Vec<WalRecord>,
) -> AppendResp {
    let req = AppendReq {
        writer_id: writer.to_string(),
        term,
        prev_rev: b.store.current_revision(),
        prev_term: 0,
        records,
    };
    let frame = b.handle_append(&encode_append_req(&req)).await;
    decode_append_resp(&frame.payload).unwrap()
}

fn entry(b: &QuasarBackend, term: u64, key: &str, value: &str) -> WalRecord {
    b.store
        .prepare_create(term, key, value.as_bytes().to_vec(), 0)
        .unwrap()
        .0
}

fn promised(dir: &Path) -> (u64, String) {
    let hs = hardstate::load(dir).unwrap().expect("state file");
    (hs.term, hs.voted_for)
}

/// Accepts connections and never answers.
async fn silent_peer() -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            held.push(s);
        }
    });
    addr
}

/// Answers every sync request with `resp`.
async fn sync_peer(resp: SyncResp) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let resp = resp.clone();
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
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
    addr
}

// ── The term and the vote ────────────────────────────────────────────────────

#[tokio::test]
async fn a_term_joined_by_an_append_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let r = append(&b, "n1", 50, vec![]).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(b.status().term, 50);

    let b = restart(b, dir.path(), "n2").await;
    assert_eq!(b.status().term, 50, "the member forgot the term it joined");
    let late = append(&b, "n0", 49, vec![]).await;
    assert!(late.stale_term, "a writer below the joined term was followed: {late:?}");
    assert_eq!(late.term, 50);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn the_vote_is_on_disk_before_the_ack_and_moves_at_the_same_term() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;

    assert!(append(&b, "n1", 7, vec![]).await.ok);
    assert_eq!(promised(dir.path()), (7, "n1".to_string()));

    // The writer that won the term takes the vote from the one that lost it.
    assert!(append(&b, "n0", 7, vec![]).await.ok);
    assert_eq!(promised(dir.path()), (7, "n0".to_string()));

    assert!(append(&b, "n0", 9, vec![]).await.ok);
    assert_eq!(promised(dir.path()), (9, "n0".to_string()));

    let stale = append(&b, "n1", 8, vec![]).await;
    assert!(stale.stale_term && !stale.ok, "{stale:?}");
    assert_eq!(promised(dir.path()), (9, "n0".to_string()), "a refusal changed the promise");

    let b = restart(b, dir.path(), "n2").await;
    assert_eq!(promised(dir.path()), (9, "n0".to_string()));
    assert_eq!(b.state.read().unwrap().voted_for, "n0");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_claim_is_on_disk_before_any_append_carries_it() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let t = b.next_term(10);
    assert_eq!(b.claim_term(t).await.unwrap(), t);
    assert_eq!(promised(dir.path()), (t, "n2".to_string()));
    assert!(
        matches!(b.claim_term(t).await, Err(BackendError::NoLeader)),
        "a term already held cannot be claimed again"
    );

    let b = restart(b, dir.path(), "n2").await;
    assert_eq!(b.status().term, t);
    assert!(b.next_term(t) > t, "the next claim must clear the one made before the restart");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_data_dir_without_a_state_file_starts_at_the_highest_term_in_its_log() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    // A log written before terms were persisted: entries at term 5, no state file.
    let rec = entry(&b, 5, "/a", "1");
    b.store.commit_records_async(vec![rec]).await.unwrap();
    StorageBackend::stop(&b).await;
    drop(b);
    std::fs::remove_file(dir.path().join(hardstate::STATE_FILE)).unwrap();

    let b = open_node(dir.path(), "n2").await;
    assert_eq!(b.status().term, 5);
    assert_eq!(promised(dir.path()), (5, String::new()));
    let stale = append(&b, "n0", 4, vec![]).await;
    assert!(stale.stale_term, "{stale:?}");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_state_file_behind_the_log_yields_to_the_log_and_drops_the_vote() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    assert!(append(&b, "n1", 3, vec![]).await.ok);
    let rec = entry(&b, 5, "/a", "1");
    b.store.commit_records_async(vec![rec]).await.unwrap();
    let b = restart(b, dir.path(), "n2").await;
    assert_eq!(b.status().term, 5);
    assert_eq!(promised(dir.path()), (5, String::new()));
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_damaged_state_file_stops_the_member_from_opening() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    assert!(append(&b, "n1", 4, vec![]).await.ok);
    StorageBackend::stop(&b).await;
    drop(b);
    let path = dir.path().join(hardstate::STATE_FILE);
    let mut raw = std::fs::read(&path).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0xff;
    std::fs::write(&path, raw).unwrap();

    match QuasarBackend::open(cfg(dir.path(), "n2")).await {
        Err(e) => assert!(e.to_string().contains(hardstate::STATE_FILE), "{e}"),
        Ok(_) => panic!("a member opened with a state file it could not verify"),
    }
}

#[tokio::test]
async fn an_append_is_not_acknowledged_when_the_promise_cannot_be_written() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let rec = entry(&b, 12, "/a", "1");
    // The temporary file cannot be created: the promise cannot be made.
    std::fs::create_dir(dir.path().join(hardstate::TMP_FILE)).unwrap();
    let r = append(&b, "n1", 12, vec![rec.clone()]).await;
    assert!(!r.ok && !r.stale_term, "{r:?}");
    assert_eq!(b.status().term, 0, "the term moved without being written");
    assert_eq!(b.store.current_revision(), 0, "records were applied without a promise");

    std::fs::remove_dir(dir.path().join(hardstate::TMP_FILE)).unwrap();
    let r = append(&b, "n1", 12, vec![rec]).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(promised(dir.path()), (12, "n1".to_string()));
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_term_out_of_reach_is_neither_followed_nor_learned() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let far = 1u64 << 40;

    let r = append(&b, "n1", far, vec![]).await;
    assert!(!r.ok && !r.stale_term, "{r:?}");
    assert_eq!(promised(dir.path()), (0, String::new()));

    b.ingest_heartbeat(HeartbeatMsg {
        node_id: "n1".into(),
        addr: "127.0.0.1:1".into(),
        term: far,
        revision: 0,
        last_entry_term: 0,
        compact_revision: 0,
        writer_id: String::new(),
        alive_count: 2,
    })
    .await;
    assert_eq!(b.status().term, 0);
    assert_eq!(
        b.state.read().unwrap().alive.get("n1").map(|p| p.term),
        Some(0),
        "an implausible term was counted toward the next claim"
    );
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_clustered_member_syncs_every_write_whatever_the_config_says() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n2");
    c.sync_writes = false;
    let b = QuasarBackend::open(c).await.unwrap();
    assert!(b.store.durable(), "a write was acknowledged before it reached stable storage");
    StorageBackend::stop(&b).await;
}

// ── Locks and claims ─────────────────────────────────────────────────────────

#[tokio::test]
async fn an_abandoned_write_releases_its_claim_on_the_revisions() {
    let dir = tempfile::tempdir().unwrap();
    let (s1, s2) = (silent_peer().await, silent_peer().await);
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &s1), peer("n2", &s2)];
    let b = QuasarBackend::open(c).await.unwrap();
    b.ingest_heartbeat(HeartbeatMsg {
        node_id: "n1".into(),
        addr: s1.clone(),
        term: 0,
        revision: 0,
        last_entry_term: 0,
        compact_revision: 0,
        writer_id: String::new(),
        alive_count: 2,
    })
    .await;

    let write = {
        let b = Arc::clone(&b);
        tokio::spawn(async move { b.create("/k", b"v".to_vec(), 0).await })
    };
    let mut claimed = false;
    for _ in 0..250 {
        if b.inflight.lock().unwrap().is_some() {
            claimed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(claimed, "the write never reached replication");

    write.abort();
    let _ = write.await;
    assert!(
        b.inflight.lock().unwrap().is_none(),
        "a dropped write left its revisions marked: every later append would be refused as a rival"
    );
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn an_append_is_answered_while_a_pull_waits_on_a_silent_peer() {
    let dir = tempfile::tempdir().unwrap();
    let silent = silent_peer().await;
    let b = open_node(dir.path(), "n2").await;

    let pull = {
        let b = Arc::clone(&b);
        tokio::spawn(async move { b.catch_up_from(&silent, 5, false).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;

    let started = Instant::now();
    let r = append(&b, "n0", 3, vec![]).await;
    assert!(r.ok, "{r:?}");
    assert!(
        started.elapsed() < Duration::from_millis(800),
        "an append waited {:?} behind a pull to a peer that does not answer",
        started.elapsed()
    );
    pull.abort();
    StorageBackend::stop(&b).await;
}

// ── Snapshots ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_pull_never_installs_a_snapshot_below_the_members_own_height() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    for k in ["/a", "/b", "/c"] {
        let rec = entry(&b, 1, k, "mine");
        b.store.commit_records_async(vec![rec]).await.unwrap();
    }
    assert_eq!(b.store.current_revision(), 3);

    let behind = SnapshotData {
        term: 1,
        compact_revision: 0,
        current_revision: 1,
        last_entry_term: 1,
        floor_entries: vec![],
        log_entries: vec![WalRecord {
            rec_type: crate::ha::zap::MSG_LOG_ENTRY,
            term: 1,
            revision: 1,
            create_revision: 1,
            version: 1,
            created: true,
            key: "/a".into(),
            value: Some(b"theirs".to_vec()),
            ..Default::default()
        }],
    };
    let addr = sync_peer(SyncResp {
        term: 1,
        compact_revision: 0,
        current_revision: 1,
        is_snapshot: true,
        snapshot: Some(behind.clone()),
        entries: vec![],
    })
    .await;

    b.catch_up_from(&addr, 5, true).await.unwrap();
    assert_eq!(b.store.current_revision(), 3, "committed entries were erased");
    let (_, kv) = b.store.get("/c", 0, false).unwrap();
    assert!(kv.is_some(), "a key committed here was lost to a lower snapshot");

    assert!(
        !b.store.install_snapshot(&behind).unwrap(),
        "the store installed a snapshot below its own height"
    );
    assert_eq!(b.store.current_revision(), 3);
    StorageBackend::stop(&b).await;
}

// ── Transport ────────────────────────────────────────────────────────────────

fn heartbeat_payload() -> Vec<u8> {
    encode_heartbeat(&HeartbeatMsg {
        node_id: "n1".into(),
        ..Default::default()
    })
}

#[tokio::test]
async fn a_request_that_never_left_is_marked_not_sent() {
    let t = ZapTransport::new(Duration::from_millis(500));
    let addr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    match t
        .call_once(&addr, MSG_HEARTBEAT_REQ, heartbeat_payload(), Duration::from_millis(500))
        .await
    {
        Err(f) => assert_eq!(f.fate, Fate::NotSent),
        Ok(_) => panic!("answered by nobody"),
    }
}

#[tokio::test]
async fn a_request_that_was_written_is_marked_unknown_when_the_reply_is_lost() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let mut br = BufReader::new(s);
            let _ = read_frame_async(&mut br).await;
            // Closed without a reply.
        }
    });
    let t = ZapTransport::new(Duration::from_millis(500));
    match t
        .call_once(&addr, MSG_HEARTBEAT_REQ, heartbeat_payload(), Duration::from_millis(500))
        .await
    {
        Err(f) => assert_eq!(f.fate, Fate::Unknown),
        Ok(_) => panic!("answered by a peer that closes"),
    }
}

#[tokio::test]
async fn a_connection_the_peer_closed_is_not_reused() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let mut br = BufReader::new(s);
            if let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                let out = ZapFrame {
                    msg_type: MSG_HEARTBEAT_RESP,
                    flags: 0,
                    req_id: req.req_id,
                    payload: heartbeat_payload(),
                };
                let _ = write_frame_async(br.get_mut(), &out).await;
            }
            // One request per connection, then closed.
        }
    });
    let t = ZapTransport::new(Duration::from_millis(500));
    let timeout = Duration::from_millis(500);
    assert!(t.call_once(&addr, MSG_HEARTBEAT_REQ, heartbeat_payload(), timeout).await.is_ok());
    tokio::time::sleep(Duration::from_millis(150)).await;
    // Writing into the closed connection would succeed and the read would fail
    // after the request had left: not a fate a non-idempotent caller can use.
    assert!(
        t.call_once(&addr, MSG_HEARTBEAT_REQ, heartbeat_payload(), timeout).await.is_ok(),
        "a request was written into a connection the peer had already closed"
    );
}

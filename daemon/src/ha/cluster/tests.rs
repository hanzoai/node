// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What a quorum member promises and how it behaves when a peer goes quiet:
//! the term and vote survive a restart, a member answers appends while a pull
//! waits on a silent peer, a snapshot never takes it below its own height, and
//! a request that may have been applied is never sent twice.

use super::*;
use crate::ha::backend::StorageBackend;
use crate::ha::zap::SnapshotData;
use crate::ha::zapdb_store::ZapdbWal;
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
    assert_eq!(b.claim_term(t, crate::ha::latency::Claim::Elected).await.unwrap(), t);
    assert_eq!(promised(dir.path()), (t, "n2".to_string()));
    assert!(
        matches!(b.claim_term(t, crate::ha::latency::Claim::Elected).await, Err(BackendError::NoLeader)),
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

    // The member that could not write its promise does not carry on as if it
    // had: only a restart brings it back.
    std::fs::remove_dir(dir.path().join(hardstate::TMP_FILE)).unwrap();
    let r = append(&b, "n1", 12, vec![rec.clone()]).await;
    assert!(!r.ok, "a halted member acknowledged an append: {r:?}");
    let b = restart(b, dir.path(), "n2").await;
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
        ..Default::default()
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
        ..Default::default()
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

// ── What a frame may claim ───────────────────────────────────────────────────

fn frame_req(
    writer: &str,
    term: u64,
    prev_rev: i64,
    prev_term: u64,
    records: Vec<WalRecord>,
) -> Vec<u8> {
    encode_append_req(&AppendReq {
        writer_id: writer.to_string(),
        term,
        prev_rev,
        prev_term,
        records,
    })
}

async fn send(b: &Arc<QuasarBackend>, payload: Vec<u8>) -> AppendResp {
    decode_append_resp(&b.handle_append(&payload).await.payload).unwrap()
}

fn value_of(b: &QuasarBackend, key: &str) -> Option<Vec<u8>> {
    b.store.get(key, 0, false).unwrap().1.map(|kv| kv.value)
}

fn hello(id: &str, addr: &str) -> HeartbeatMsg {
    HeartbeatMsg {
        node_id: id.into(),
        addr: addr.into(),
        term: 1,
        revision: 0,
        last_entry_term: 0,
        compact_revision: 0,
        writer_id: id.into(),
        alive_count: 3,
        ..Default::default()
    }
}

/// A member `id` whose configured peer n1 is at `n1_addr`.
async fn open_beside(dir: &Path, id: &str, n1_addr: &str) -> Arc<QuasarBackend> {
    let mut c = cfg(dir, id);
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", n1_addr), peer("n2", "127.0.0.1:1")];
    QuasarBackend::open(c).await.unwrap()
}

/// n0 and n1 report one tail (revision, last entry term): a majority holds it.
async fn majority_holds(b: &Arc<QuasarBackend>, n1_addr: &str, revision: i64, last_entry_term: u64) {
    for (id, addr) in [("n0", "127.0.0.1:1"), ("n1", n1_addr)] {
        b.ingest_heartbeat(HeartbeatMsg {
            node_id: id.into(),
            addr: addr.into(),
            term: last_entry_term,
            revision,
            last_entry_term,
            compact_revision: 0,
            writer_id: "n0".into(),
            alive_count: 3,
            ..Default::default()
        })
        .await;
    }
}

#[tokio::test]
async fn a_record_from_a_later_term_than_its_frame_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    for poison in [MAX_TERM + 7, u64::MAX] {
        let evil = entry(&b, poison, "/poison", "p");
        let r = send(&b, frame_req("n1", 1, 0, 0, vec![evil])).await;
        assert!(!r.ok && !r.stale_term, "{r:?}");
        assert_eq!(b.store.current_revision(), 0, "the record was applied");
        assert_eq!(b.store.meta().0, 0, "the store took the record's term");
    }
    // One record at the frame's own term, one from before it: both are fine.
    let ok = entry(&b, 1, "/a", "1");
    assert!(send(&b, frame_req("n1", 3, 0, 0, vec![ok])).await.ok);
    let b = restart(b, dir.path(), "n2").await;
    assert_eq!(b.status().term, 3);
    let claim = b.claim_term(b.next_term(3), crate::ha::latency::Claim::Elected).await;
    assert!(claim.is_ok(), "{claim:?}");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_record_term_past_the_ceiling_never_reaches_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n0").await;
    let evil = entry(&b, MAX_TERM + 1, "/poison", "p");
    assert!(b.store.commit_records_async(vec![evil.clone()]).await.is_err());
    let snap = SnapshotData {
        term: 1,
        current_revision: 1,
        last_entry_term: MAX_TERM + 1,
        log_entries: vec![evil],
        ..Default::default()
    };
    assert!(b.store.install_snapshot(&snap).is_err());
    assert_eq!((b.store.current_revision(), b.store.meta().0), (0, 0));
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_term_past_the_ceiling_in_an_old_log_is_not_carried_into_the_member() {
    let dir = tempfile::tempdir().unwrap();
    {
        let b = open_node(dir.path(), "n0").await;
        let ok = entry(&b, 4, "/a", "1");
        b.store.commit_records_async(vec![ok]).await.unwrap();
        StorageBackend::stop(&b).await;
    }
    std::fs::remove_file(dir.path().join(hardstate::STATE_FILE)).unwrap();
    // A log written by a version that did not bound record terms.
    let wal = ZapdbWal::open(dir.path(), true).unwrap();
    let evil = WalRecord {
        rec_type: crate::ha::zap::MSG_LOG_ENTRY,
        term: MAX_TERM + 7,
        revision: 2,
        create_revision: 2,
        version: 1,
        created: true,
        key: "/poison".into(),
        value: Some(b"p".to_vec()),
        ..Default::default()
    };
    wal.append_records(std::slice::from_ref(&evil), MAX_TERM + 7, 2, MAX_TERM + 7)
        .unwrap();
    wal.close().unwrap();
    drop(wal);

    let b = open_node(dir.path(), "n0").await;
    assert_eq!(b.status().term, 4, "the member started at a term nobody held");
    let t = b.next_term(b.status().term);
    assert_eq!(b.claim_term(t, crate::ha::latency::Claim::Elected).await.unwrap(), t);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn the_next_term_never_overflows() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n1").await;
    for seen in [MAX_TERM, u64::MAX - 1, u64::MAX] {
        let t = b.next_term(seen);
        assert!(t > MAX_TERM, "{seen} -> {t}");
        assert!(
            b.claim_term(t, crate::ha::latency::Claim::Elected).await.is_err(),
            "a term past the ceiling was claimed"
        );
    }
    let t = b.next_term(10);
    assert!(t > 10 && t <= 10 + 3);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_frame_from_a_stranger_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n1").await;
    let before = promised(dir.path());
    let rec = entry(&b, 2, "/k", "v");
    for who in ["mallory", "n1", ""] {
        let r = send(&b, frame_req(who, 2, 0, 0, vec![rec.clone()])).await;
        assert!(!r.ok && !r.stale_term && !r.need_sync, "{who:?}: {r:?}");
    }
    assert_eq!(b.store.current_revision(), 0);
    assert_eq!(promised(dir.path()), before);
    assert!(
        b.state.read().unwrap().alive.keys().all(|id| id == "n1"),
        "a stranger was counted alive"
    );
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_forged_heartbeat_cannot_take_the_writer_or_forge_a_quorum() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n1").await;
    let (quorum_before, ..) = b.cluster_role();
    for id in ["!evil", "!evil2", ""] {
        b.handle_heartbeat(&encode_heartbeat(&hello(id, "198.51.100.9:2380")))
            .await;
    }
    let (quorum, writer, _, _, alive) = b.cluster_role();
    assert_eq!(quorum, quorum_before, "fake members counted toward a quorum");
    assert_eq!(writer, "n1");
    assert_eq!(alive, vec!["n1".to_string()]);
}

#[tokio::test]
async fn a_configured_member_is_found_at_its_configured_address() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n1").await;
    b.handle_heartbeat(&encode_heartbeat(&hello("n0", "198.51.100.9:2380")))
        .await;
    let st = b.state.read().unwrap();
    let addr = st.alive.get("n0").map(|p| p.addr.clone());
    assert_eq!(addr.as_deref(), Some("127.0.0.1:1"), "a frame moved a member");
}

#[tokio::test]
async fn an_answer_from_another_member_than_the_one_dialed_is_not_counted() {
    // A peer that answers every heartbeat as n2.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let liar = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    let out = ZapFrame {
                        msg_type: MSG_HEARTBEAT_RESP,
                        flags: 0,
                        req_id: req.req_id,
                        payload: encode_heartbeat(&hello("n2", "127.0.0.1:1")),
                    };
                    if write_frame_async(br.get_mut(), &out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &liar), peer("n2", "127.0.0.1:1")];
    let b = QuasarBackend::open(c).await.unwrap();
    b.probe_peers().await;
    let (_, _, _, _, alive) = b.cluster_role();
    assert_eq!(alive, vec!["n0".to_string()], "n1 answered as n2 and was believed");
    StorageBackend::stop(&b).await;
}

// ── A write that failed is not written again under the same term ─────────────

#[tokio::test]
async fn a_failed_write_makes_the_next_one_claim_a_new_term() {
    let dir = tempfile::tempdir().unwrap();
    let (s1, s2) = (silent_peer().await, silent_peer().await);
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &s1), peer("n2", &s2)];
    c.rpc_timeout = Duration::from_millis(300);
    let b = QuasarBackend::open(c).await.unwrap();
    b.ingest_heartbeat(hello("n1", &s1)).await;

    // Both replicas take the records and never answer: the write is unknown.
    let first = b.create_inner("/k", b"x".to_vec(), 0, false).await;
    assert!(matches!(first, Err(BackendError::OutcomeUnknown(_))), "{first:?}");
    let t1 = b.status().term;
    assert!(t1 > 0);
    assert_eq!(
        b.state.read().unwrap().writer_synced_term,
        0,
        "the writer kept a term in which a revision may already hold a different entry"
    );

    // The retry is a new write: it claims a term above the first and names it.
    let second = b.create_inner("/k", b"y".to_vec(), 0, false).await;
    assert!(matches!(second, Err(BackendError::OutcomeUnknown(_))), "{second:?}");
    assert!(b.status().term > t1, "the retry reused term {t1}");
    assert_eq!(promised(dir.path()).0, b.status().term);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_term_claimed_after_a_failed_write_is_counted_with_that_reason() {
    let dir = tempfile::tempdir().unwrap();
    let (s1, s2) = (silent_peer().await, silent_peer().await);
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &s1), peer("n2", &s2)];
    c.rpc_timeout = Duration::from_millis(300);
    let b = QuasarBackend::open(c).await.unwrap();
    b.ingest_heartbeat(hello("n1", &s1)).await;

    for v in [b"x", b"y"] {
        let w = b.create_inner("/k", v.to_vec(), 0, false).await;
        assert!(matches!(w, Err(BackendError::OutcomeUnknown(_))), "{w:?}");
    }
    let l = b.status().latency.expect("a clustered member keeps its latencies");
    let summary = l.summary();
    // The claims before the first write had no failure behind them; the one
    // after it followed the failed write, and only that one.
    assert!(summary["claims"]["elected"].as_u64() >= Some(1), "{summary}");
    assert_eq!(summary["claims"]["write"], serde_json::json!(1), "{summary}");
    // Both silent members were asked, and each ask was timed up to the timeout.
    for id in ["n1", "n2"] {
        assert!(l.replicate(id).quantile(0.5).is_some(), "{id}: {summary}");
    }
    assert!(l.exposition().contains("hanzo_ha_term_claims_total{reason=\"write\"} 1\n"));
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_fork_is_not_extended_once_the_writer_moves_to_a_new_term() {
    let (db, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let b = open_node(db.path(), "n2").await;
    let c = open_node(dc.path(), "n1").await;

    // n0 at term 3 wrote r1=X to b and never heard back.
    let x = entry(&b, 3, "/k", "X");
    assert!(send(&b, frame_req("n0", 3, 0, 0, vec![x])).await.ok);
    // Its next write claims term 6 and writes r1=Y, then r2, to c.
    let y = entry(&c, 6, "/k", "Y");
    assert!(send(&c, frame_req("n0", 6, 0, 0, vec![y.clone()])).await.ok);
    let z = entry(&c, 6, "/z", "Z");
    assert!(send(&c, frame_req("n0", 6, 1, 6, vec![z.clone()])).await.ok);

    // b refuses r1=Y, and the tail it holds does not match r2's predecessor.
    assert!(!send(&b, frame_req("n0", 6, 0, 0, vec![y])).await.ok);
    let r = send(&b, frame_req("n0", 6, 1, 6, vec![z])).await;
    assert!(!r.ok && r.need_sync, "{r:?}");
    assert_eq!(b.store.current_revision(), 1);
    assert_eq!(value_of(&b, "/k").as_deref(), Some(&b"X"[..]));
    StorageBackend::stop(&b).await;
    StorageBackend::stop(&c).await;
}

// ── Pulls ────────────────────────────────────────────────────────────────────

/// Answers sync requests from `of`'s own log, as a member does. Nothing else
/// is answered: the member that dials it learns nothing of its term.
async fn log_peer(of: Arc<QuasarBackend>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let of = Arc::clone(&of);
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    if req.msg_type != MSG_SYNC_REQ {
                        continue;
                    }
                    let out = of.handle_frame(req.clone()).await;
                    let out = ZapFrame { req_id: req.req_id, ..out };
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
async fn a_pull_does_not_extend_a_fork() {
    let (db, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let c = open_node(dc.path(), "n1").await;
    let y = entry(&c, 6, "/k", "Y");
    assert!(send(&c, frame_req("n0", 6, 0, 0, vec![y])).await.ok);
    let z = entry(&c, 6, "/z", "Z");
    assert!(send(&c, frame_req("n0", 6, 1, 6, vec![z])).await.ok);
    let addr = log_peer(Arc::clone(&c)).await;
    let b = open_beside(db.path(), "n2", &addr).await;
    let x = entry(&b, 3, "/k", "X");
    assert!(send(&b, frame_req("n0", 3, 0, 0, vec![x])).await.ok);

    // c is ahead, its first entry is not the one b holds, and a majority holds
    // c's tail.
    majority_holds(&b, &addr, 2, 6).await;
    b.catch_up_from(&addr, 2, false).await.unwrap();
    assert_eq!(b.store.current_revision(), 2);
    assert_eq!(
        value_of(&b, "/k").as_deref(),
        Some(&b"Y"[..]),
        "the pull stacked c's entries on a fork of its own"
    );
    assert_eq!(value_of(&b, "/z").as_deref(), Some(&b"Z"[..]));
    StorageBackend::stop(&b).await;
    StorageBackend::stop(&c).await;
}

#[tokio::test]
async fn a_pull_that_agrees_with_the_log_extends_it() {
    let (db, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let b = open_node(db.path(), "n2").await;
    let c = open_node(dc.path(), "n1").await;
    for (k, v) in [("/a", "1"), ("/b", "2"), ("/c", "3")] {
        let rec = entry(&c, 4, k, v);
        c.store.commit_records_async(vec![rec.clone()]).await.unwrap();
        if k != "/c" {
            b.store.commit_records_async(vec![rec]).await.unwrap();
        }
    }
    let addr = log_peer(Arc::clone(&c)).await;
    b.catch_up_from(&addr, 3, false).await.unwrap();
    assert_eq!(b.store.current_revision(), 3);
    assert_eq!(value_of(&b, "/c").as_deref(), Some(&b"3"[..]));
    StorageBackend::stop(&b).await;
    StorageBackend::stop(&c).await;
}

#[tokio::test]
async fn a_peer_log_with_a_term_out_of_range_is_not_applied() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let evil = WalRecord {
        rec_type: crate::ha::zap::MSG_LOG_ENTRY,
        term: MAX_TERM,
        revision: 1,
        create_revision: 1,
        version: 1,
        created: true,
        key: "/poison".into(),
        value: Some(b"p".to_vec()),
        ..Default::default()
    };
    let addr = sync_peer(SyncResp {
        term: MAX_TERM,
        current_revision: 1,
        entries: vec![evil],
        ..Default::default()
    })
    .await;
    assert!(b.catch_up_from(&addr, 1, false).await.is_err());
    assert_eq!((b.store.current_revision(), b.status().term), (0, 0));
    StorageBackend::stop(&b).await;
}

/// A peer that, before it answers, lets `land` reach `b`: an append that `b`
/// acknowledges while the pull is in flight.
async fn racing_peer(b: Arc<QuasarBackend>, land: Vec<u8>, resp: SyncResp) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (b, land, resp) = (Arc::clone(&b), land.clone(), resp.clone());
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    let landed = send(&b, land.clone()).await;
                    assert!(landed.ok, "the racing append was refused: {landed:?}");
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

fn tail(term: u64, revision: i64, key: &str, value: &str) -> WalRecord {
    WalRecord {
        rec_type: crate::ha::zap::MSG_LOG_ENTRY,
        term,
        revision,
        create_revision: revision,
        version: 1,
        created: true,
        key: key.into(),
        value: Some(value.as_bytes().to_vec()),
        ..Default::default()
    }
}

fn snapshot_of(term: u64, log: Vec<WalRecord>) -> SnapshotData {
    SnapshotData {
        term,
        compact_revision: 0,
        current_revision: log.len() as i64,
        last_entry_term: log.last().map_or(0, |r| r.term),
        floor_entries: vec![],
        log_entries: log,
    }
}

#[tokio::test]
async fn a_forced_snapshot_never_erases_an_append_acknowledged_during_the_pull() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let x = entry(&b, 3, "/k", "X");
    assert!(send(&b, frame_req("n0", 3, 0, 0, vec![x])).await.ok);

    // The peer is at revision 2 with a different tail; while the pull waits on
    // it, n0 appends revision 2 here and b acknowledges it.
    let acked = tail(3, 2, "/z", "mine");
    let theirs = snapshot_of(6, vec![tail(6, 1, "/k", "Y"), tail(6, 2, "/z", "theirs")]);
    let addr = racing_peer(
        Arc::clone(&b),
        frame_req("n0", 3, 1, 3, vec![acked]),
        SyncResp {
            term: 6,
            current_revision: 2,
            is_snapshot: true,
            snapshot: Some(theirs),
            ..Default::default()
        },
    )
    .await;

    assert!(b.catch_up_from(&addr, 2, true).await.is_err());
    assert_eq!(b.store.current_revision(), 2);
    assert_eq!(
        value_of(&b, "/z").as_deref(),
        Some(&b"mine"[..]),
        "an acknowledged append was erased by a snapshot decided before it"
    );
    assert_eq!(value_of(&b, "/k").as_deref(), Some(&b"X"[..]));
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_forced_snapshot_at_the_same_revision_replaces_a_tail_that_has_not_moved() {
    let dir = tempfile::tempdir().unwrap();
    let theirs = snapshot_of(6, vec![tail(6, 1, "/k", "Y")]);
    let addr = sync_peer(SyncResp {
        term: 6,
        current_revision: 1,
        is_snapshot: true,
        snapshot: Some(theirs),
        ..Default::default()
    })
    .await;
    let b = open_beside(dir.path(), "n2", &addr).await;
    let x = entry(&b, 3, "/k", "X");
    assert!(send(&b, frame_req("n0", 3, 0, 0, vec![x])).await.ok);

    majority_holds(&b, &addr, 1, 6).await;
    b.catch_up_from(&addr, 1, true).await.unwrap();
    assert_eq!(value_of(&b, "/k").as_deref(), Some(&b"Y"[..]));
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_tail_that_no_majority_holds_never_replaces_this_members() {
    let dir = tempfile::tempdir().unwrap();
    let theirs = snapshot_of(6, vec![tail(6, 1, "/k", "Y")]);
    let addr = sync_peer(SyncResp {
        term: 6,
        current_revision: 1,
        is_snapshot: true,
        snapshot: Some(theirs),
        ..Default::default()
    })
    .await;
    let b = open_beside(dir.path(), "n2", &addr).await;
    let x = entry(&b, 3, "/k", "X");
    assert!(send(&b, frame_req("n0", 3, 0, 0, vec![x])).await.ok);

    // Only the peer itself reports that tail: a rival writer's entry that no
    // majority accepted carries a higher term too.
    b.ingest_heartbeat(HeartbeatMsg {
        node_id: "n1".into(),
        addr: addr.clone(),
        term: 6,
        revision: 1,
        last_entry_term: 6,
        compact_revision: 0,
        writer_id: "n1".into(),
        alive_count: 3,
        ..Default::default()
    })
    .await;
    assert!(b.catch_up_from(&addr, 1, true).await.is_err());
    assert_eq!(value_of(&b, "/k").as_deref(), Some(&b"X"[..]), "a minority's tail replaced an entry");
    // And the same peer's heartbeat does not make it the one to follow.
    let st = b.state.read().unwrap();
    let ps = st.alive.get("n1").unwrap();
    assert!(!b.tail_supported(&st, ps, Instant::now()));
    drop(st);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_fork_in_the_pull_is_not_replaced_by_a_tail_only_the_peer_holds() {
    let (db, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let c = open_node(dc.path(), "n1").await;
    let y = entry(&c, 6, "/k", "Y");
    assert!(send(&c, frame_req("n0", 6, 0, 0, vec![y])).await.ok);
    let z = entry(&c, 6, "/z", "Z");
    assert!(send(&c, frame_req("n0", 6, 1, 6, vec![z])).await.ok);
    let addr = log_peer(Arc::clone(&c)).await;
    let b = open_beside(db.path(), "n2", &addr).await;
    let x = entry(&b, 3, "/k", "X");
    assert!(send(&b, frame_req("n0", 3, 0, 0, vec![x])).await.ok);

    // Only c reports revision 2: no majority holds its tail.
    b.ingest_heartbeat(HeartbeatMsg {
        node_id: "n1".into(),
        addr: addr.clone(),
        term: 6,
        revision: 2,
        last_entry_term: 6,
        compact_revision: 0,
        writer_id: "n1".into(),
        alive_count: 3,
        ..Default::default()
    })
    .await;
    assert!(b.catch_up_from(&addr, 2, false).await.is_err());
    assert_eq!(b.store.current_revision(), 1);
    assert_eq!(value_of(&b, "/k").as_deref(), Some(&b"X"[..]));
    StorageBackend::stop(&b).await;
    StorageBackend::stop(&c).await;
}

// ── A member whose storage failed ────────────────────────────────────────────

async fn counting_peer() -> (String, Arc<AtomicU32>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let seen = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            held.push(s);
        }
    });
    (addr, seen)
}

#[tokio::test]
async fn a_member_whose_storage_failed_stops_heartbeating_and_steps_down() {
    let dir = tempfile::tempdir().unwrap();
    let (watcher, dials) = counting_peer().await;
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &watcher), peer("n2", "127.0.0.1:1")];
    c.rpc_timeout = Duration::from_millis(200);
    let b = QuasarBackend::open(c).await.unwrap();
    b.probe_peers().await;
    assert!(dials.load(Ordering::SeqCst) > 0, "a healthy member probes its peers");

    // Its term cannot be written.
    std::fs::create_dir(dir.path().join(hardstate::TMP_FILE)).unwrap();
    let r = append(&b, "n1", 5, vec![]).await;
    assert!(!r.ok, "{r:?}");
    assert!(b.halted());

    // Probes already on their way finish; none starts after.
    tokio::time::sleep(Duration::from_millis(900)).await;
    let before = dials.load(Ordering::SeqCst);
    b.probe_peers().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(dials.load(Ordering::SeqCst), before, "a halted member kept heartbeating");

    let (quorum, writer, _, _, _) = b.cluster_role();
    assert!(!quorum && writer.is_empty(), "a halted member kept its role: {writer:?}");
    assert!(!b.status().has_quorum);
    assert!(matches!(
        b.create("/k", b"v".to_vec(), 0).await,
        Err(BackendError::NoLeader)
    ));
    assert!(matches!(b.get("/k", 0, false).await, Err(BackendError::NoLeader)));

    // It answers no peer as a member: not a heartbeat, not an acknowledgement.
    let hb = ZapFrame {
        msg_type: MSG_HEARTBEAT_REQ,
        flags: 0,
        req_id: 1,
        payload: encode_heartbeat(&hello("n1", "127.0.0.1:1")),
    };
    assert_ne!(b.handle_frame(hb).await.msg_type, MSG_HEARTBEAT_RESP);
    // A write forwarded to it is handed back unapplied.
    let fw = ZapFrame {
        msg_type: MSG_FORWARD_WRITE_REQ,
        flags: 0,
        req_id: 2,
        payload: encode_forward_write_req(&ForwardWriteReq {
            op: WRITE_OP_CREATE,
            key: "/k".into(),
            value: Some(b"v".to_vec()),
            revision: 0,
            lease: 0,
        }),
    };
    let reply = b.handle_frame(fw).await;
    assert_eq!(reply.msg_type, MSG_FORWARD_WRITE_RESP);
    assert_eq!(decode_forward_write_resp(&reply.payload).unwrap().err_code, ERR_CODE_NO_LEADER);
    assert_eq!(b.store.current_revision(), 0);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_member_whose_log_cannot_be_written_halts() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    assert!(!b.halted());
    // A write the disk refuses.
    b.store.log_failed(&std::io::Error::from_raw_os_error(libc::EIO));
    assert!(b.store.failed());
    assert!(b.halted(), "a member that cannot write its log kept serving");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_write_refused_for_want_of_descriptors_or_a_closed_store_does_not_halt() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    b.store.log_failed(&std::io::Error::from_raw_os_error(libc::EMFILE));
    assert!(!b.halted(), "running out of descriptors halted the member");
    // The store was closed under the member: its writes fail, and that says
    // nothing about the disk.
    b.store.close().unwrap();
    let rec = entry(&b, 1, "/a", "1");
    assert!(b.store.commit_records_async(vec![rec]).await.is_err());
    assert!(!b.store.failed());
    assert!(!b.halted());
    StorageBackend::stop(&b).await;
}

// ── A batch another writer's entries got in front of ─────────────────────────

#[tokio::test]
async fn a_batch_whose_revisions_another_writer_took_is_not_committed() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n0").await;
    let mine = entry(&b, 3, "/mine", "a");
    let theirs = entry(&b, 5, "/theirs", "b");
    // The rival's append lands first, under the sync lock, as an append does.
    b.store.commit_records(&[theirs]).unwrap();
    let r = b.commit_own(0, vec![mine]).await;
    assert_eq!(r, Err(BackendError::NoLeader), "a batch at a taken revision was committed");
    assert_eq!(value_of(&b, "/mine"), None);
    assert_eq!(value_of(&b, "/theirs").as_deref(), Some(&b"b"[..]));
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_batch_at_the_revision_it_was_prepared_on_is_committed() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n0").await;
    let mine = entry(&b, 3, "/mine", "a");
    b.commit_own(0, vec![mine]).await.unwrap();
    assert_eq!(b.store.current_revision(), 1);
    StorageBackend::stop(&b).await;
}

/// A peer that acknowledges every append, and on the first lets `rival` into
/// the writer's store first: an append from another writer that passed its
/// claim check before this writer's claim was set.
async fn racing_ack_peer(
    target: Arc<StdMutex<Option<Arc<QuasarBackend>>>>,
    rival: WalRecord,
) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let landed = Arc::new(AtomicBool::new(false));
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (target, rival, landed) = (Arc::clone(&target), rival.clone(), Arc::clone(&landed));
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    if req.msg_type != MSG_APPEND_REQ {
                        continue;
                    }
                    let Ok(areq) = decode_append_req(&req.payload) else { continue };
                    if !landed.swap(true, Ordering::SeqCst) {
                        let b = target.lock().unwrap().clone().unwrap();
                        b.store.commit_records(&[rival.clone()]).unwrap();
                    }
                    let out = ZapFrame {
                        msg_type: MSG_APPEND_RESP,
                        flags: 0,
                        req_id: req.req_id,
                        payload: encode_append_resp(&AppendResp {
                            ok: true,
                            term: areq.term,
                            revision: areq.records.last().map_or(areq.prev_rev, |r| r.revision),
                            ..Default::default()
                        }),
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
async fn a_write_is_never_acknowledged_at_a_revision_another_writer_took() {
    let dir = tempfile::tempdir().unwrap();
    let target = Arc::new(StdMutex::new(None));
    let (rival, s2) = (tail(5, 1, "/theirs", "b"), silent_peer().await);
    let n1 = racing_ack_peer(Arc::clone(&target), rival).await;
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &n1), peer("n2", &s2)];
    c.rpc_timeout = Duration::from_millis(300);
    let b = QuasarBackend::open(c).await.unwrap();
    *target.lock().unwrap() = Some(Arc::clone(&b));
    b.ingest_heartbeat(hello("n1", &n1)).await;

    // The first attempt finds revision 1 taken and is not acknowledged; the
    // retry is a new write at revision 2.
    let rev = b.create("/mine", b"a".to_vec(), 0).await.unwrap();
    let held = b.store.get("/mine", 0, false).unwrap().1.expect("the acknowledged write is not stored");
    assert_eq!(held.mod_revision, rev, "the acknowledged revision holds another entry");
    assert_eq!(rev, 2);
    assert_eq!(value_of(&b, "/theirs").as_deref(), Some(&b"b"[..]));
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_write_whose_caller_goes_away_before_its_batch_is_never_applied() {
    let dir = tempfile::tempdir().unwrap();
    let (s1, s2) = (silent_peer().await, silent_peer().await);
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &s1), peer("n2", &s2)];
    c.rpc_timeout = Duration::from_millis(300);
    let b = QuasarBackend::open(c).await.unwrap();
    b.ingest_heartbeat(hello("n1", &s1)).await;

    let held = b.write_mu.lock().await;
    let write = {
        let b = Arc::clone(&b);
        tokio::spawn(async move { b.create("/gone", b"v".to_vec(), 0).await })
    };
    for _ in 0..100 {
        if !b.group.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(b.group.lock().unwrap().len(), 1, "the write never queued");
    write.abort();
    let _ = write.await;
    assert!(b.group.lock().unwrap().is_empty(), "a write nobody waits for stayed queued");
    drop(held);
    assert_eq!(b.store.current_revision(), 0);
    StorageBackend::stop(&b).await;
}

// ── Who the group elects ─────────────────────────────────────────────────────

fn beat(id: &str, revision: i64) -> HeartbeatMsg {
    HeartbeatMsg {
        node_id: id.into(),
        addr: "127.0.0.1:1".into(),
        term: 1,
        revision,
        last_entry_term: 1,
        compact_revision: 0,
        writer_id: String::new(),
        alive_count: 3,
        ..Default::default()
    }
}

#[tokio::test]
async fn a_member_that_stays_behind_is_passed_over_for_the_writer_role() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n1");
    c.lease_timeout = Duration::from_millis(400);
    let b = QuasarBackend::open(c).await.unwrap();
    for (i, k) in ["/a", "/b", "/c"].iter().enumerate() {
        let rec = tail(1, i as i64 + 1, k, "v");
        b.store.commit_records(&[rec]).unwrap();
    }
    b.ingest_heartbeat(beat("n0", 1)).await;
    b.ingest_heartbeat(beat("n2", 3)).await;
    assert_eq!(b.cluster_role().1, "n0", "the lowest id leads while it is fresh");

    // n0 stays alive and stays at revision 1 while the others hold 3.
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        b.ingest_heartbeat(beat("n0", 1)).await;
        b.ingest_heartbeat(beat("n2", 3)).await;
    }
    assert_eq!(b.cluster_role().1, "n1", "a member that cannot serve what it has not applied held the role");

    b.ingest_heartbeat(beat("n0", 3)).await;
    assert_eq!(b.cluster_role().1, "n0", "it did not get the role back once it caught up");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_member_whose_heartbeat_has_not_yet_reported_a_commit_keeps_the_role() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n1");
    c.lease_timeout = Duration::from_millis(300);
    let b = QuasarBackend::open(c).await.unwrap();
    b.ingest_heartbeat(beat("n0", 0)).await;
    assert_eq!(b.cluster_role().1, "n0");
    // The group is quiet for longer than a lease timeout, then n0 commits and
    // this member applies it before n0's next heartbeat arrives.
    tokio::time::sleep(Duration::from_millis(400)).await;
    b.ingest_heartbeat(beat("n0", 0)).await;
    b.store.commit_records(&[tail(1, 1, "/a", "v")]).unwrap();
    assert_eq!(
        b.cluster_role().1,
        "n0",
        "a member whose last heartbeat predates its own commit was passed over"
    );
    b.ingest_heartbeat(beat("n0", 1)).await;
    assert_eq!(b.cluster_role().1, "n0");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_writer_whose_writes_keep_failing_is_passed_over() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n1");
    c.lease_timeout = Duration::from_millis(300);
    let b = QuasarBackend::open(c).await.unwrap();
    b.ingest_heartbeat(beat("n0", 0)).await;
    assert_eq!(b.cluster_role().1, "n0");
    // A run of failures shorter than a lease timeout is a change of writer.
    b.depose("n0");
    b.depose("n0");
    assert_eq!(b.cluster_role().1, "n0", "a short run of failed writes passed the writer over");
    tokio::time::sleep(Duration::from_millis(350)).await;
    b.ingest_heartbeat(beat("n0", 0)).await;
    b.depose("n0");
    assert_eq!(b.cluster_role().1, "n1", "failures for a lease timeout did not");
    b.served("n0");
    assert_eq!(b.cluster_role().1, "n0", "a write that committed did not restore the member");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_write_the_writer_does_not_take_counts_against_it() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n1");
    c.lease_timeout = Duration::from_millis(300);
    let b = QuasarBackend::open(c).await.unwrap();
    b.ingest_heartbeat(beat("n0", 0)).await;
    for pause in [0u64, 350] {
        tokio::time::sleep(Duration::from_millis(pause)).await;
        b.ingest_heartbeat(beat("n0", 0)).await;
        let req = ForwardWriteReq {
            op: WRITE_OP_CREATE,
            key: "/k".into(),
            value: Some(b"v".to_vec()),
            revision: 0,
            lease: 0,
        };
        // n0's configured address refuses connections.
        assert!(matches!(b.forward_write("127.0.0.1:1", req).await, Ok(None)));
    }
    assert_eq!(b.cluster_role().1, "n1", "a writer that takes no write kept the role");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_tail_is_supported_only_when_a_majority_holds_it() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let mut lone = beat("n1", 4);
    lone.last_entry_term = 9;
    b.ingest_heartbeat(lone).await;
    {
        let st = b.state.read().unwrap();
        let ps = st.alive.get("n1").unwrap();
        assert!(!b.tail_supported(&st, ps, Instant::now()), "one member is not a majority");
    }
    let mut also = beat("n0", 4);
    also.last_entry_term = 9;
    b.ingest_heartbeat(also).await;
    let st = b.state.read().unwrap();
    let ps = st.alive.get("n1").unwrap();
    assert!(b.tail_supported(&st, ps, Instant::now()));
    drop(st);
    StorageBackend::stop(&b).await;
}

// ── A batch that did not commit answers nobody ───────────────────────────────

#[tokio::test]
async fn a_batch_that_did_not_commit_answers_no_caller_from_its_own_state() {
    let dir = tempfile::tempdir().unwrap();
    let (s1, s2) = (silent_peer().await, silent_peer().await);
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &s1), peer("n2", &s2)];
    c.rpc_timeout = Duration::from_millis(300);
    let b = QuasarBackend::open(c).await.unwrap();
    b.ingest_heartbeat(hello("n1", &s1)).await;
    b.store.commit_records(&[tail(1, 1, "/k", "old")]).unwrap();

    let (k, fresh) = ("/k".to_string(), "/fresh".to_string());
    let ops = vec![
        GroupOp::Update { key: k.clone(), value: b"new".to_vec(), revision: 1, lease: 0 },
        GroupOp::Create { key: fresh.clone(), value: b"a".to_vec(), lease: 0 },
        // Answered from the batch's own state: the key exists only in it.
        GroupOp::Create { key: fresh.clone(), value: b"b".to_vec(), lease: 0 },
        // Answered from the batch's own state: the key's revision moved in it.
        GroupOp::Update { key: k.clone(), value: b"late".to_vec(), revision: 1, lease: 0 },
        // Changes nothing, so it needs no quorum of its own.
        GroupOp::Delete { key: "/absent".into(), revision: 0 },
    ];
    let mut slots = Vec::new();
    let mut answers = Vec::new();
    for (id, op) in ops.into_iter().enumerate() {
        let (tx, rx) = oneshot::channel();
        slots.push(GroupSlot { id: id as u64, op, tx });
        answers.push(rx);
    }
    b.commit_group(slots).await;
    for (i, rx) in answers.into_iter().enumerate() {
        let got = rx.await.unwrap();
        assert!(got.is_err(), "write {i} was answered {got:?} by a batch that never committed");
    }
    assert_eq!(value_of(&b, "/k").as_deref(), Some(&b"old"[..]));
    assert_eq!(value_of(&b, "/fresh"), None);
    assert_eq!(b.store.current_revision(), 1);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_batch_that_had_nothing_to_commit_still_answers_each_write_on_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let (s1, s2) = (silent_peer().await, silent_peer().await);
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &s1), peer("n2", &s2)];
    c.rpc_timeout = Duration::from_millis(300);
    let b = QuasarBackend::open(c).await.unwrap();
    b.ingest_heartbeat(hello("n1", &s1)).await;
    b.store.commit_records(&[tail(1, 1, "/k", "old")]).unwrap();

    let ops = vec![
        GroupOp::Create { key: "/k".into(), value: b"x".to_vec(), lease: 0 },
        GroupOp::Delete { key: "/absent".into(), revision: 0 },
    ];
    let mut slots = Vec::new();
    let mut answers = Vec::new();
    for (id, op) in ops.into_iter().enumerate() {
        let (tx, rx) = oneshot::channel();
        slots.push(GroupSlot { id: id as u64, op, tx });
        answers.push(rx);
    }
    b.commit_group(slots).await;
    let mut got = Vec::new();
    for rx in answers {
        got.push(rx.await.unwrap());
    }
    assert!(matches!(got[0], Err(BackendError::KeyExists)), "{:?}", got[0]);
    assert!(matches!(got[1], Ok(GroupOut::Changed(1, None, false))), "{:?}", got[1]);
    StorageBackend::stop(&b).await;
}

// ── A key the log cannot hold ────────────────────────────────────────────────

fn keyed(key: &str) -> WalRecord {
    tail(5, 1, key, "v")
}

#[tokio::test]
async fn an_append_with_a_key_the_log_cannot_hold_is_refused_before_the_term_moves() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let long = "k".repeat(crate::ha::store::MAX_KEY_LEN + 1);
    for bad in ["", long.as_str()] {
        let r = append(&b, "n1", 5, vec![keyed(bad)]).await;
        assert!(!r.ok && !r.need_sync && !r.stale_term, "{r:?}");
        assert!(r.err_msg.contains("key"), "{r:?}");
    }
    assert_eq!(b.state.read().unwrap().term, 0, "a refused frame moved the term");
    assert_eq!(promised(dir.path()).0, 0, "a refused frame promised a term");
    assert!(!b.halted());
    // The longest key the database holds is taken, and the member goes on.
    let longest = "k".repeat(crate::ha::store::MAX_KEY_LEN);
    let r = append(&b, "n1", 5, vec![keyed(&longest)]).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(b.store.current_revision(), 1);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_pushed_snapshot_with_a_key_the_log_cannot_hold_is_refused_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    b.store.commit_records(&[tail(1, 1, "/a", "1")]).unwrap();
    let mut floor = snapshot_of(5, vec![tail(5, 2, "/b", "2")]);
    floor.compact_revision = 2;
    floor.floor_entries = vec![tail(5, 1, "", "x")];
    let frame = b.handle_install_snapshot(&encode_snapshot_payload(&floor)).await;
    let r = decode_append_resp(&frame.payload).unwrap();
    assert!(!r.ok && r.err_msg.contains("key"), "{r:?}");
    assert_eq!(b.state.read().unwrap().term, 0);
    assert!(!b.halted() && !b.store.failed());
    assert_eq!(b.store.current_revision(), 1);
    // The commit lock was never taken: the next append commits.
    let r = append(&b, "n1", 5, vec![tail(5, 2, "/c", "3")]).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(b.store.current_revision(), 2);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_client_write_with_a_key_the_log_cannot_hold_is_refused_at_the_writer() {
    let dir = tempfile::tempdir().unwrap();
    let (s1, s2) = (silent_peer().await, silent_peer().await);
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &s1), peer("n2", &s2)];
    c.rpc_timeout = Duration::from_millis(300);
    let b = QuasarBackend::open(c).await.unwrap();
    b.ingest_heartbeat(hello("n1", &s1)).await;
    let long = "k".repeat(crate::ha::store::MAX_KEY_LEN + 1);
    for bad in ["", long.as_str()] {
        let r = b.create(bad, b"v".to_vec(), 0).await;
        assert!(matches!(r, Err(BackendError::Unsupported(_))), "{r:?}");
    }
    assert_eq!(b.store.current_revision(), 0);
    assert!(!b.halted());
    StorageBackend::stop(&b).await;
}

// ── A disk that runs out of room ─────────────────────────────────────────────

fn enospc() -> io::Error {
    io::Error::from_raw_os_error(libc::ENOSPC)
}

async fn stood_down_until_released(b: &Arc<QuasarBackend>) {
    for _ in 0..100 {
        if !b.halted() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the member never rejoined");
}

#[tokio::test]
async fn a_member_that_ran_out_of_room_stands_down_and_rejoins_without_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let r = append(&b, "n1", 5, vec![tail(5, 1, "/a", "1")]).await;
    assert!(r.ok, "{r:?}");

    // The recovery waits behind the promise lock, so the stood-down member can
    // be looked at while it is down.
    let held = b.promise_mu.lock().await;
    b.store.log_failed(&enospc());
    assert!(b.halted());
    let (quorum, writer, _, _, _) = b.cluster_role();
    assert!(!quorum && writer.is_empty(), "a member out of room kept its role");
    let hb = ZapFrame {
        msg_type: MSG_HEARTBEAT_REQ,
        flags: 0,
        req_id: 1,
        payload: encode_heartbeat(&hello("n1", "127.0.0.1:1")),
    };
    assert_ne!(b.handle_frame(hb).await.msg_type, MSG_HEARTBEAT_RESP);
    drop(held);

    stood_down_until_released(&b).await;
    assert!(!b.store.failed());
    assert_eq!(value_of(&b, "/a").as_deref(), Some(&b"1"[..]), "recovery lost an entry");
    let r = append(&b, "n1", 5, vec![tail(5, 2, "/b", "2")]).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(b.store.current_revision(), 2);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_promise_the_disk_had_no_room_for_stands_the_member_down_and_clears() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let held = b.promise_mu.lock().await;
    b.storage_failed(&enospc(), "persist term 7");
    assert!(b.halted());
    assert!(!b.halted.load(Ordering::Acquire), "running out of room is not a halt");
    drop(held);
    stood_down_until_released(&b).await;
    assert!(b.state.read().unwrap().writer_synced_term == 0, "a rejoined member kept a stale claim");
    let r = append(&b, "n1", 7, vec![]).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(promised(dir.path()).0, 7);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_member_whose_disk_is_broken_does_not_come_back() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    b.store.log_failed(&io::Error::from_raw_os_error(libc::EIO));
    assert!(b.halted());
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(b.halted(), "a member whose disk failed rejoined on its own");
    assert!(b.halted.load(Ordering::Acquire));
    StorageBackend::stop(&b).await;
}

/// Three members on real sockets, a majority of them out of room at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_majority_out_of_room_rejoins_and_takes_writes_again_without_a_restart() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let listen: Vec<String> = (0..3)
        .map(|_| {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().to_string()
        })
        .collect();
    let mut nodes = Vec::new();
    for i in 0..3 {
        let mut c = cfg(dirs[i].path(), &format!("n{i}"));
        c.listen_addr = listen[i].clone();
        c.peers = (0..3).map(|j| peer(&format!("n{j}"), &listen[j])).collect();
        c.heartbeat_interval = Duration::from_millis(80);
        c.lease_timeout = Duration::from_millis(600);
        c.rpc_timeout = Duration::from_millis(800);
        nodes.push(QuasarBackend::open(c).await.unwrap());
    }
    let write = |nodes: &Vec<Arc<QuasarBackend>>, key: String| {
        let nodes = nodes.clone();
        async move {
            for _ in 0..150 {
                for n in &nodes {
                    let put = n.create(&key, b"v".to_vec(), 0);
                    if matches!(tokio::time::timeout(Duration::from_secs(3), put).await, Ok(Ok(_))) {
                        return true;
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }
    };
    assert!(write(&nodes, "/before".into()).await, "the cluster never took a first write");

    let held: Vec<_> = futures_join(nodes.iter().map(|n| n.promise_mu.lock())).await;
    for n in &nodes {
        n.store.log_failed(&enospc());
    }
    tokio::time::sleep(Duration::from_millis(800)).await;
    for n in &nodes {
        assert!(n.halted() && !n.status().has_quorum);
        let r = tokio::time::timeout(Duration::from_secs(2), n.create("/while-full", b"v".to_vec(), 0)).await;
        assert!(!matches!(r, Ok(Ok(_))), "a member out of room acknowledged a write: {r:?}");
    }
    drop(held);

    assert!(write(&nodes, "/after".into()).await, "the cluster never took a write after room returned");
    for n in &nodes {
        stood_down_until_released(n).await;
        let mut seen = false;
        for _ in 0..100 {
            if value_of(n, "/after").is_some() {
                seen = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(seen, "a rejoined member never caught up");
        assert_eq!(value_of(n, "/before").as_deref(), Some(&b"v"[..]), "a write acknowledged before the stall is gone");
        assert_eq!(value_of(n, "/while-full"), None);
    }
    for n in &nodes {
        StorageBackend::stop(n).await;
    }
}

async fn futures_join<I, F>(it: I) -> Vec<F::Output>
where
    I: Iterator<Item = F>,
    F: std::future::Future,
{
    let mut out = Vec::new();
    for f in it {
        out.push(f.await);
    }
    out
}

#[tokio::test]
async fn a_bft_term_the_disk_had_no_room_for_stands_the_member_down_and_a_broken_journal_halts_it() {
    use crate::ha::quasar_bft::BftError;
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    assert!(b.judge_bft_persist(5, Ok(())).is_ok());
    assert!(!b.halted());

    // Out of room: the member stands down, and does not halt for good.
    assert!(b.judge_bft_persist(5, Err(BftError::NotDurable(enospc()))).is_err());
    assert!(b.halted() && !b.halted.load(std::sync::atomic::Ordering::Acquire));
    b.recover().await;
    assert!(!b.halted(), "a member that found room again stayed down");

    // Any other failure to write it, and a journal a vote already broke, are for good.
    for e in [
        BftError::NotDurable(io::Error::from_raw_os_error(libc::EIO)),
        BftError::BrokenJournal,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let b = open_node(dir.path(), "n2").await;
        assert!(b.judge_bft_persist(5, Err(e)).is_err());
        assert!(b.halted.load(std::sync::atomic::Ordering::Acquire));
        b.recover().await;
        assert!(b.halted(), "a halted member came back");
        StorageBackend::stop(&b).await;
    }
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_log_holding_a_key_the_database_cannot_store_is_not_opened_and_names_the_revision() {
    let dir = tempfile::tempdir().unwrap();
    {
        let wal = ZapdbWal::open(dir.path(), true).unwrap();
        let long = "k".repeat(crate::ha::store::MAX_KEY_LEN + 1);
        for (rev, key) in [(1, "/fine"), (2, ""), (3, long.as_str())] {
            wal.append_records(&[tail(1, rev, key, "v")], 1, rev, 1).unwrap();
        }
        wal.close().unwrap();
    }
    let err = QuasarBackend::open(cfg(dir.path(), "n2")).await.err().expect("a log with a bad key was opened");
    let said = err.to_string();
    assert!(said.contains("revision 2"), "{said}");
    assert!(said.contains("0 bytes"), "{said}");
    // The first bad entry is named; a log without one opens.
    let clean = tempfile::tempdir().unwrap();
    {
        let wal = ZapdbWal::open(clean.path(), true).unwrap();
        wal.append_records(&[tail(1, 1, "/fine", "v")], 1, 1, 1).unwrap();
        wal.close().unwrap();
    }
    let b = open_node(clean.path(), "n2").await;
    assert_eq!(b.store.current_revision(), 1);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_single_member_write_whose_append_failed_reports_an_unknown_outcome() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1")];
    c.quorum = 1;
    c.listen_addr = String::new();
    let b = QuasarBackend::open(c).await.unwrap();
    assert!(!b.cfg.is_clustered());
    // The log refuses the append for a reason that says nothing about whether
    // the entry reached it: here it was closed under the store.
    b.store.close().unwrap();
    let r = b.create("/k", b"v".to_vec(), 0).await;
    assert!(matches!(r, Err(BackendError::OutcomeUnknown(_))), "{r:?}");
}

// ── A member that stalls, or is drained, is not made the writer ──────────────

/// A free loopback address.
fn free_addr() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

async fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..200 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never happened: {what}");
}

/// `n` members on loopback, each hearing the others, started.
async fn group(n: usize) -> (Vec<tempfile::TempDir>, Vec<Arc<QuasarBackend>>) {
    let ids: Vec<String> = (0..n).map(|i| format!("n{i}")).collect();
    let addrs: Vec<String> = ids.iter().map(|_| free_addr()).collect();
    let peers: Vec<PeerInfo> = ids.iter().zip(&addrs).map(|(i, a)| peer(i, a)).collect();
    let dirs: Vec<_> = ids.iter().map(|_| tempfile::tempdir().unwrap()).collect();
    let mut nodes = Vec::new();
    for i in 0..n {
        nodes.push(
            QuasarBackend::open(QuasarConfig {
                data_dir: dirs[i].path().to_path_buf(),
                node_id: ids[i].clone(),
                listen_addr: addrs[i].clone(),
                advertise_addr: addrs[i].clone(),
                peers: peers.clone(),
                quorum: n / 2 + 1,
                heartbeat_interval: Duration::from_millis(80),
                lease_timeout: Duration::from_millis(600),
                rpc_timeout: Duration::from_secs(2),
                sync_writes: true,
                bft: None,
            })
            .await
            .unwrap(),
        );
    }
    let started: Vec<_> = nodes
        .iter()
        .map(|n| {
            let n = Arc::clone(n);
            tokio::spawn(async move { StorageBackend::start(&n).await })
        })
        .collect();
    for s in started {
        s.await.unwrap().unwrap();
    }
    eventually("every member hears every other", || {
        nodes.iter().all(|m| m.cluster_role().4.len() == n)
    })
    .await;
    (dirs, nodes)
}

async fn holds(nodes: &[Arc<QuasarBackend>], keys: &[&str]) {
    for n in nodes {
        eventually("every member holds what was written", || {
            keys.iter().all(|k| n.store.get(k, 0, false).is_ok_and(|(_, kv)| kv.is_some()))
        })
        .await;
    }
}

async fn asking(b: &Arc<QuasarBackend>, slow: bool) {
    b.leaving.store(slow, Ordering::Relaxed);
    b.refresh_slow().await;
    let mut st = b.state.write().unwrap();
    b.update_self_alive_locked(&mut st);
}

#[tokio::test]
async fn a_member_that_asks_not_to_be_the_writer_is_passed_over_while_another_can_be() {
    let dir = tempfile::tempdir().unwrap();
    let (s1, s2) = (silent_peer().await, silent_peer().await);
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &s1), peer("n2", &s2)];
    let b = QuasarBackend::open(c).await.unwrap();
    b.ingest_heartbeat(hello("n1", &s1)).await;
    b.ingest_heartbeat(hello("n2", &s2)).await;
    let writer = |b: &Arc<QuasarBackend>| b.cluster_role().1;
    assert_eq!(writer(&b), "n0");

    // The lowest member asks: the next one is the writer.
    asking(&b, true).await;
    assert_eq!(writer(&b), "n1");

    // Heard from the next one too: the third.
    b.ingest_heartbeat(HeartbeatMsg { slow: true, ..hello("n1", &s1) }).await;
    assert_eq!(writer(&b), "n2");

    // Every member asking leaves the group a writer, the lowest.
    b.ingest_heartbeat(HeartbeatMsg { slow: true, ..hello("n2", &s2) }).await;
    assert_eq!(writer(&b), "n0");

    // The lowest stops asking and the others still do: it is the writer again.
    asking(&b, false).await;
    assert_eq!(writer(&b), "n0");
    b.ingest_heartbeat(hello("n1", &s1)).await;
    assert_eq!(writer(&b), "n0");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn the_writer_that_the_group_settles_on_is_the_one_a_probe_records() {
    let dir = tempfile::tempdir().unwrap();
    let (s1, s2) = (silent_peer().await, silent_peer().await);
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &s1), peer("n2", &s2)];
    c.rpc_timeout = Duration::from_millis(200);
    let b = QuasarBackend::open(c).await.unwrap();
    b.ingest_heartbeat(hello("n1", &s1)).await;
    b.ingest_heartbeat(hello("n2", &s2)).await;
    asking(&b, true).await;
    b.probe_peers().await;
    assert_eq!(b.state.read().unwrap().current_writer, "n1");
    StorageBackend::stop(&b).await;
}

/// What a heartbeat was before a member could ask: the same fields, nothing after.
fn heartbeat_before_the_ask(m: &HeartbeatMsg) -> Vec<u8> {
    let mut w = crate::ha::zap::BinWriter::with_capacity(64);
    w.str(&m.node_id);
    w.str(&m.addr);
    w.u64(m.term);
    w.i64(m.revision);
    w.u64(m.last_entry_term);
    w.i64(m.compact_revision);
    w.str(&m.writer_id);
    w.u32(m.alive_count);
    w.buf
}

#[test]
fn a_heartbeat_is_what_it_was_with_one_byte_after_it_and_one_without_the_byte_asks_nothing() {
    let m = HeartbeatMsg { slow: true, ..beat("n1", 5) };
    let before = heartbeat_before_the_ask(&m);
    // A member that asks sends the old heartbeat and a 1; one that does not, the old heartbeat and a 0.
    let mut asks = before.clone();
    asks.push(1);
    assert_eq!(encode_heartbeat(&m), asks);
    let mut quiet = before.clone();
    quiet.push(0);
    assert_eq!(encode_heartbeat(&HeartbeatMsg { slow: false, ..m.clone() }), quiet);
    // The old heartbeat is read as it was, and asks nothing.
    let d = decode_heartbeat(&before).unwrap();
    assert!(!d.slow);
    assert_eq!((d.node_id.as_str(), d.revision, d.term), ("n1", 5, m.term));
    assert!(decode_heartbeat(&asks).unwrap().slow);
    // A reply to an old member carries the byte too: what comes after the fields is not read by it.
    assert_eq!(decode_heartbeat(&quiet).unwrap().revision, 5);
}

#[tokio::test]
async fn a_member_far_behind_the_group_asks_not_to_be_the_writer_until_it_has_caught_up() {
    let dir = tempfile::tempdir().unwrap();
    let (s1, s2) = (silent_peer().await, silent_peer().await);
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &s1), peer("n2", &s2)];
    let b = QuasarBackend::open(c).await.unwrap();
    let at = |revision| {
        let (s1, s2) = (s1.clone(), s2.clone());
        move |id: &str| HeartbeatMsg {
            revision,
            ..hello(id, if id == "n1" { &s1 } else { &s2 })
        }
    };
    let ahead = at(3 * BEHIND);
    b.ingest_heartbeat(ahead("n1")).await;
    b.ingest_heartbeat(ahead("n2")).await;
    assert_eq!(b.group_revision(), 3 * BEHIND);
    asking(&b, false).await;
    assert_eq!(b.cluster_role().1, "n1", "n0 is far behind and was made the writer");

    // Within a batch of the group it is the lowest member again.
    let near = at(BEHIND - 1);
    b.ingest_heartbeat(near("n1")).await;
    b.ingest_heartbeat(near("n2")).await;
    asking(&b, false).await;
    assert_eq!(b.cluster_role().1, "n0");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_look_for_the_drain_file_that_does_not_return_does_not_hold_the_heartbeat() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n0").await;
    // A look that is under way and has not finished: the last answer stands, at once.
    b.draining.store(true, Ordering::Release);
    std::fs::write(dir.path().join("drain"), b"").unwrap();
    let began = Instant::now();
    b.refresh_slow().await;
    assert!(began.elapsed() < Duration::from_millis(50), "{:?}", began.elapsed());
    assert!(!b.slow.load(Ordering::Relaxed));
    // Once it has finished, the next look finds the file.
    b.draining.store(false, Ordering::Release);
    b.refresh_slow().await;
    assert!(b.slow.load(Ordering::Relaxed));
    StorageBackend::stop(&b).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drain_file_hands_the_writer_role_to_the_next_member_and_removing_it_takes_it_back() {
    let (_dirs, nodes) = group(3).await;
    assert!(nodes.iter().all(|n| n.cluster_role().1 == "n0"));
    nodes[2].create("/before", b"1".to_vec(), 0).await.unwrap();

    let drain = nodes[0].cfg.data_dir.join("drain");
    std::fs::write(&drain, b"").unwrap();
    eventually("every member routes to n1", || nodes.iter().all(|n| n.cluster_role().1 == "n1")).await;
    // Writes go on through any member; n1 takes them and n0 follows.
    nodes[2].create("/during", b"2".to_vec(), 0).await.unwrap();
    nodes[0].create("/from-the-drained", b"3".to_vec(), 0).await.unwrap();
    holds(&nodes, &["/before", "/during", "/from-the-drained"]).await;

    std::fs::remove_file(&drain).unwrap();
    eventually("every member routes back to n0", || nodes.iter().all(|n| n.cluster_role().1 == "n0")).await;
    nodes[1].create("/after", b"4".to_vec(), 0).await.unwrap();
    holds(&nodes, &["/after"]).await;
    for n in &nodes {
        StorageBackend::stop(n).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_hands_over_is_not_the_writer_to_the_others_before_it_stops() {
    let (_dirs, nodes) = group(3).await;
    assert!(nodes.iter().all(|n| n.cluster_role().1 == "n0"));
    nodes[2].create("/a", b"1".to_vec(), 0).await.unwrap();

    StorageBackend::hand_over(&nodes[0]).await;
    // The others have heard while n0 is still up and answering: this is a
    // handover, not the lease timeout.
    assert_eq!(nodes[1].cluster_role().4.len(), 3);
    for n in &nodes {
        assert_eq!(n.cluster_role().1, "n1", "{} still routes to n0", n.cfg.node_id);
    }
    nodes[2].create("/b", b"2".to_vec(), 0).await.unwrap();
    nodes[0].create("/c", b"3".to_vec(), 0).await.unwrap();

    StorageBackend::stop(&nodes[0]).await;
    nodes[2].create("/d", b"4".to_vec(), 0).await.unwrap();
    holds(&nodes[1..], &["/a", "/b", "/c", "/d"]).await;
    StorageBackend::stop(&nodes[1]).await;
    StorageBackend::stop(&nodes[2]).await;
}

/// One member passes another over for the role while the rest do not, and the
/// third then stops: the two that are left must still commit through either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_members_that_disagree_on_the_writer_commit_through_either_when_the_third_stops() {
    let (_dirs, nodes) = group(3).await;
    nodes[2].create("/before", b"1".to_vec(), 0).await.unwrap();

    // n1 has had n0's writes fail for longer than a lease: n1 holds n0 passed over, n0 and n2 do not.
    nodes[1].serving.lock().unwrap().insert(
        "n0".to_string(),
        Serving { failures: 2, since: Instant::now(), until: Some(Instant::now() + Duration::from_secs(60)) },
    );
    eventually("n1 takes the role for itself", || nodes[1].cluster_role().1 == "n1").await;
    assert_eq!(nodes[0].cluster_role().1, "n0");
    assert_eq!(nodes[2].cluster_role().1, "n0");
    StorageBackend::stop(&nodes[2]).await;

    for (i, key) in [(0, "/through-n0"), (1, "/through-n1"), (0, "/again-n0"), (1, "/again-n1")] {
        let began = Instant::now();
        loop {
            let r = tokio::time::timeout(Duration::from_secs(3), nodes[i].create(key, b"x".to_vec(), 0)).await;
            if r.is_ok_and(|r| r.is_ok() || matches!(r, Err(BackendError::KeyExists))) {
                break;
            }
            assert!(began.elapsed() < Duration::from_secs(15), "n{i} could not commit {key} in 15s");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    holds(&nodes[..2], &["/before", "/through-n0", "/through-n1", "/again-n0", "/again-n1"]).await;
    StorageBackend::stop(&nodes[0]).await;
    StorageBackend::stop(&nodes[1]).await;
}

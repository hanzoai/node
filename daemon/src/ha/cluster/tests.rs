// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What a quorum member promises and how it behaves when a peer goes quiet:
//! the term and vote survive a restart, a member answers appends while a pull
//! waits on a silent peer, a snapshot never takes it below its own height, and
//! a request that may have been applied is never sent twice.

use super::*;
use crate::ha::backend::StorageBackend;
use crate::ha::cluster::parse_quasar_dsn_with_compat;
use crate::ha::zap::{write_frame_async, SnapshotData};
use crate::ha::zapdb_store::ZapdbWal;
use std::path::Path;

mod link;
mod lost_answer;
mod read_budget;
use read_budget::read_mode;

#[tokio::test(start_paused = true)]
async fn a_partial_reply_stops_the_writer_and_wakes_the_reader() {
    use tokio::io::AsyncReadExt;

    let (stream, mut peer) = tokio::io::duplex(1);
    let (mut replies, mut failed) = Replies::new(tokio::io::BufWriter::new(stream));
    let frame = ZapFrame {
        msg_type: MSG_FORWARD_WRITE_RESP,
        flags: 0,
        req_id: 1,
        payload: vec![42],
    };
    let budget = Duration::from_secs(1);
    assert!(!replies.send(&frame, budget, "test").await);
    failed.try_recv().expect("reader woken on timeout");

    // Make room for another byte. A queued writer must leave it unused.
    peer.read_u8().await.unwrap();
    let now = tokio::time::Instant::now();
    assert!(!replies.send(&frame, budget, "test").await);
    assert_eq!(tokio::time::Instant::now(), now);
    drop(replies);
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
}

#[tokio::test]
async fn healthy_replies_share_the_connection_until_the_peer_leaves() {
    let (stream, mut peer) = tokio::io::duplex(512);
    let (mut replies, mut failed) = Replies::new(tokio::io::BufWriter::new(stream));
    let mut frame = ZapFrame {
        msg_type: MSG_SYNC_REQ,
        flags: SYNC_ACCEPTED,
        req_id: 1,
        payload: Vec::new(),
    };
    let budget = Duration::from_secs(1);
    assert!(replies.send(&frame, budget, "test").await);
    frame.msg_type = MSG_SYNC_RESP;
    frame.flags = 0;
    assert!(replies.send(&frame, budget, "test").await);
    assert!(replies.stream.buffer().is_empty());
    let (ack, _) = read_frame_async(&mut peer).await.unwrap().unwrap();
    let (answer, _) = read_frame_async(&mut peer).await.unwrap().unwrap();
    assert_eq!(ack.flags, SYNC_ACCEPTED);
    assert_eq!(answer.msg_type, MSG_SYNC_RESP);
    drop(peer);
    assert!(!replies.send(&frame, budget, "test").await);
    failed.try_recv().expect("reader woken on broken pipe");
}

#[tokio::test]
async fn failed_flush_leaves_a_complete_request_uncertain() {
    let (stream, peer) = tokio::io::duplex(512);
    drop(peer);
    let mut stream = tokio::io::BufWriter::new(stream);
    let mut fate = Fate::NotSent;
    let request = ZapFrame {
        msg_type: MSG_FORWARD_WRITE_REQ,
        flags: 0,
        req_id: 1,
        payload: vec![42],
    };
    assert!(
        write_request(&mut stream, &request, &mut Vec::new(), &mut fate)
            .await
            .is_err()
    );
    assert_eq!(fate, Fate::Unknown);
}

#[tokio::test(start_paused = true)]
async fn a_partial_ack_does_not_earn_the_snapshot_deadline() {
    let (mut peer, mut stream) = tokio::io::duplex(512);
    let request = ZapFrame {
        msg_type: MSG_SYNC_REQ,
        flags: SYNC_WANT_ACK,
        req_id: 7,
        payload: Vec::new(),
    };
    let mut ack = ZapFrame {
        flags: SYNC_ACCEPTED,
        payload: Vec::new(),
        ..request
    };
    let header = crate::ha::zap::encode_frame_header(&ack).unwrap();
    peer.write_all(&header[..header.len() - 1]).await.unwrap();
    let start = tokio::time::Instant::now() + Duration::from_secs(1);
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        read_reply(&mut stream, &request, start),
    )
    .await
    .expect("sync header stalled")
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);

    let (mut peer, mut stream) = tokio::io::duplex(512);
    ack.req_id += 1;
    write_frame_async(&mut peer, &ack).await.unwrap();
    let start = tokio::time::Instant::now() + Duration::from_secs(1);
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        read_reply(&mut stream, &request, start),
    )
    .await
    .expect("sync header stalled")
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn overlap_at_the_compaction_boundary_gets_the_snapshot_budget() {
    let dir = tempfile::tempdir().unwrap();
    let addr = "127.0.0.1:2";
    let writer = open_beside(dir.path(), "n0", addr).await;
    end_loops(&writer);
    writer
        .ingest_heartbeat(HeartbeatMsg {
            revision: 12,
            compact_revision: 7,
            ..hello("n1", addr)
        })
        .await;
    assert_eq!(
        writer.sync_timeout_for(addr, 6, false),
        SNAPSHOT_TRANSFER_TIMEOUT
    );
    assert_eq!(
        writer.sync_timeout_for(addr, 7, false),
        writer.cfg.rpc_timeout
    );
    StorageBackend::stop(&writer).await;
}

#[tokio::test]
async fn acknowledged_snapshot_can_take_longer_than_the_first_response_budget() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let peer = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let (mut frame, _) = read_frame_async(&mut socket).await.unwrap().unwrap();
        assert_eq!(frame.flags, SYNC_WANT_ACK);
        frame.flags = SYNC_ACCEPTED;
        frame.payload.clear();
        write_frame_async(&mut socket, &frame).await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        frame.flags = 0;
        frame.msg_type = MSG_SYNC_RESP;
        frame.payload = vec![42];
        write_frame_async(&mut socket, &frame).await.unwrap();
    });
    let transport = ZapTransport::new(Duration::from_millis(200));
    let result = transport
        .call(&addr, MSG_SYNC_REQ, vec![], Duration::from_secs(3))
        .await
        .unwrap();
    assert_eq!(result.payload, vec![42]);
    peer.await.unwrap();
    transport.close().await;
}

#[tokio::test]
async fn committed_changes_reschedule_expiry_without_deleting_a_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let dsn = format!("quasar://{}?node-id=ttl&sync=false", dir.path().display());
    let b = QuasarBackend::open(parse_quasar_dsn(&dsn).unwrap())
        .await
        .unwrap();
    b.start().await.unwrap();
    let rev = b.create("/keep", vec![1], 1).await.unwrap();
    assert!(b.update("/keep", vec![2], rev, 0).await.unwrap().2);
    b.create("/later", vec![3], 60).await.unwrap();
    let mut events = b.watch_with_range(0, "/soon", "").await.events;
    b.create("/soon", vec![4], 1).await.unwrap();
    tokio::time::timeout(Duration::from_secs(4), async {
        while let Some(batch) = events.recv().await {
            if batch.events.iter().any(|e| e.delete && e.kv.key == "/soon") {
                return;
            }
        }
        panic!("event stream ended before expiry");
    })
    .await
    .unwrap();
    assert_eq!(
        b.get("/keep", 0, false).await.unwrap().1.unwrap().value,
        vec![2]
    );
    assert!(b.get("/later", 0, true).await.unwrap().1.is_some());
    b.stop().await;
}

/// A watcher too slow for its stream must see every change or the end of the
/// stream, never a stream that goes on after a gap.
#[tokio::test]
async fn a_watcher_overtaken_by_compaction_ends_without_a_gap() {
    let dir = tempfile::tempdir().unwrap();
    let dsn = format!("quasar://{}?node-id=slow&sync=false", dir.path().display());
    let b = QuasarBackend::open(parse_quasar_dsn(&dsn).unwrap())
        .await
        .unwrap();
    b.start().await.unwrap();
    let mut events = b.watch_with_range(0, "/w/", "/w0").await.events;
    let first = b.create("/w/a", vec![0], 0).await.unwrap();
    let mut rev = first;
    for i in 0..400u32 {
        rev = b
            .update("/w/a", i.to_be_bytes().to_vec(), rev, 0)
            .await
            .unwrap()
            .0;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    b.compact(rev).await.unwrap();
    rev = b.update("/w/a", vec![9], rev, 0).await.unwrap().0;

    let mut seen = first - 1;
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(batch) = events.recv().await {
            for e in batch.events {
                assert_eq!(e.kv.mod_revision, seen + 1, "a change is missing");
                seen = e.kv.mod_revision;
            }
        }
    })
    .await
    .expect("the stream must end");
    assert!(seen < rev, "the watcher was not overtaken");
    b.stop().await;
}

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
        peer_tls: None,
    }
}

async fn open_node(dir: &Path, id: &str) -> Arc<QuasarBackend> {
    QuasarBackend::open(cfg(dir, id)).await.unwrap()
}

/// n0 as the caught up writer: n1 has reported once and neither peer answers.
async fn open_writer(dir: &Path) -> Arc<QuasarBackend> {
    let (s1, s2) = (silent_peer().await, silent_peer().await);
    let mut c = cfg(dir, "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &s1), peer("n2", &s2)];
    c.rpc_timeout = Duration::from_millis(300);
    let b = QuasarBackend::open(c).await.unwrap();
    b.ingest_heartbeat(hello("n1", &s1)).await;
    b.ensure_writer_synced().await.unwrap();
    b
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
    assert!(
        late.stale_term,
        "a writer below the joined term was followed: {late:?}"
    );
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
    assert_eq!(
        promised(dir.path()),
        (9, "n0".to_string()),
        "a refusal changed the promise"
    );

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
    assert!(
        b.next_term(t) > t,
        "the next claim must clear the one made before the restart"
    );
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
    assert_eq!(
        b.store.current_revision(),
        0,
        "records were applied without a promise"
    );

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
    assert!(
        b.store.durable(),
        "a write was acknowledged before it reached stable storage"
    );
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
        if b.inflight.borrow().is_some() {
            claimed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(claimed, "the write never reached replication");

    write.abort();
    let _ = write.await;
    assert!(
        b.inflight.borrow().is_none(),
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

/// Answers every heartbeat as `id` at `revision`, and counts sync requests
/// without answering them.
async fn ahead_peer(id: &'static str, revision: i64) -> (String, Arc<AtomicU32>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let pulls = Arc::new(AtomicU32::new(0));
    let (me, count) = (addr.clone(), Arc::clone(&pulls));
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (me, count) = (me.clone(), Arc::clone(&count));
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    if req.msg_type != MSG_HEARTBEAT_REQ {
                        count.fetch_add(1, Ordering::SeqCst);
                        continue;
                    }
                    let out = ZapFrame {
                        msg_type: MSG_HEARTBEAT_RESP,
                        flags: 0,
                        req_id: req.req_id,
                        payload: encode_heartbeat(&HeartbeatMsg {
                            revision,
                            ..hello(id, &me)
                        }),
                    };
                    if write_frame_async(br.get_mut(), &out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, pulls)
}

#[tokio::test]
async fn a_read_waits_for_this_members_own_write_instead_of_pulling_it() {
    let dir = tempfile::tempdir().unwrap();
    let silent = silent_peer().await;
    let b = open_node(dir.path(), "n0").await;
    end_loops(&b);

    let claim = InflightClaim::new(&b.inflight, Some((1, 1)));
    let read = {
        let b = Arc::clone(&b);
        tokio::spawn(async move {
            b.catch_up_confirmed(&silent, 1, read_mode(&b)).await
        })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        b.pull_mu.try_lock().is_ok(),
        "the read asked a peer for a revision this member was writing"
    );
    assert!(!read.is_finished(), "the read did not wait for the write");

    let rec = entry(&b, 1, "/k", "v");
    b.store.commit_records_async(vec![rec]).await.unwrap();
    drop(claim);
    tokio::time::timeout(Duration::from_secs(1), read)
        .await
        .expect("the read outlived the write it waited for")
        .unwrap()
        .unwrap();
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_read_pulls_the_revision_of_a_write_that_was_given_up() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n0").await;
    end_loops(&b);
    // A real writer has already claimed its term before it reserves revisions.
    // Pull this batch back in the same term as the original read barrier.
    let term = b.claim_term(b.next_term(0)).await.unwrap();
    let addr = sync_peer(SyncResp {
        term,
        current_revision: 1,
        entries: vec![entry(&b, term, "/k", "v")],
        ..Default::default()
    })
    .await;

    let claim = InflightClaim::new(&b.inflight, Some((1, 1)));
    let read = b.catch_up_confirmed(&addr, 1, read_mode(&b));
    tokio::pin!(read);
    assert!(futures_util::poll!(&mut read).is_pending());
    assert!(b.pull_mu.try_lock().is_ok());
    drop(claim);
    tokio::time::timeout(Duration::from_secs(2), read)
        .await
        .expect("the read waited for a write that had ended")
        .unwrap();
    assert_eq!(value_of(&b, "/k").as_deref(), Some(&b"v"[..]));
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_new_term_during_an_abandoned_write_pull_invalidates_the_read_barrier() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n0").await;
    end_loops(&b);
    let term = b.claim_term(b.next_term(0)).await.unwrap();
    let addr = sync_peer(SyncResp {
        term: term + 1,
        current_revision: 1,
        entries: vec![entry(&b, term, "/k", "v")],
        ..Default::default()
    })
    .await;

    let claim = InflightClaim::new(&b.inflight, Some((1, 1)));
    let read = b.catch_up_confirmed(&addr, 1, read_mode(&b));
    tokio::pin!(read);
    assert!(futures_util::poll!(&mut read).is_pending());
    drop(claim);
    assert!(matches!(read.await, Err(BackendError::NoLeader)));
    assert_eq!(b.state.read().unwrap().term, term + 1);
    assert_eq!(b.store.current_revision(), 0);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_heartbeat_pulls_what_this_member_lacks_and_not_what_it_is_writing() {
    let dir = tempfile::tempdir().unwrap();
    let (addr, pulls) = ahead_peer("n1", 1).await;
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![
        peer("n0", "127.0.0.1:1"),
        peer("n1", &addr),
        peer("n2", "127.0.0.1:1"),
    ];
    // Every probe of this member is the test's own.
    c.heartbeat_interval = Duration::from_secs(3600);
    let b = QuasarBackend::open(c).await.unwrap();
    end_loops(&b);
    let before = pulls.load(Ordering::SeqCst);

    let claim = InflightClaim::new(&b.inflight, Some((1, 1)));
    tokio::time::timeout(Duration::from_secs(5), b.probe_peers())
        .await
        .expect("a heartbeat waited for a peer to send back this member's own write");
    assert_eq!(pulls.load(Ordering::SeqCst), before);

    drop(claim);
    let _ = tokio::time::timeout(Duration::from_secs(5), b.probe_peers()).await;
    assert!(
        pulls.load(Ordering::SeqCst) > before,
        "a member that lacks a revision did not ask for it"
    );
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
    assert_eq!(
        b.store.current_revision(),
        3,
        "committed entries were erased"
    );
    let (_, kv) = b.store.get("/c", 0, false).unwrap();
    assert!(
        kv.is_some(),
        "a key committed here was lost to a lower snapshot"
    );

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
        .call_once(
            &addr,
            MSG_HEARTBEAT_REQ,
            heartbeat_payload(),
            Duration::from_millis(500),
        )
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
        .call_once(
            &addr,
            MSG_HEARTBEAT_REQ,
            heartbeat_payload(),
            Duration::from_millis(500),
        )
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
    assert!(t
        .call_once(&addr, MSG_HEARTBEAT_REQ, heartbeat_payload(), timeout)
        .await
        .is_ok());
    tokio::time::sleep(Duration::from_millis(150)).await;
    // Writing into the closed connection would succeed and the read would fail
    // after the request had left: not a fate a non-idempotent caller can use.
    assert!(
        t.call_once(&addr, MSG_HEARTBEAT_REQ, heartbeat_payload(), timeout)
            .await
            .is_ok(),
        "a request was written into a connection the peer had already closed"
    );
}

#[tokio::test]
async fn cancelling_a_read_removes_only_its_reply_slot() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let budget = Duration::from_secs(5);
    let transport = ZapTransport::new(budget);
    let caller = Arc::clone(&transport);
    let target = addr.clone();
    let task = tokio::spawn(async move {
        caller
            .call(&target, MSG_HEARTBEAT_REQ, heartbeat_payload(), budget)
            .await
    });
    let (mut peer, _) = listener.accept().await.unwrap();
    let (req, _) = read_frame_async(&mut peer).await.unwrap().unwrap();
    let mux = Arc::clone(&transport.mux_peers.lock().unwrap()[&addr]);
    assert!(mux.pending.lock().unwrap().contains_key(&req.req_id));
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(mux.pending.lock().unwrap().is_empty());
    let deadline = tokio::time::Instant::now() + budget;
    let current = transport
        .get_or_dial_mux(MuxLane::Control, &addr, deadline)
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&mux, &current));
    transport.close().await;
}

#[tokio::test]
async fn concurrent_redials_share_one_replacement_and_preserve_inflight_replies() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let budget = Duration::from_secs(5);
    let transport = ZapTransport::new(budget);
    let deadline = tokio::time::Instant::now() + budget;
    let old = transport
        .get_or_dial_mux(MuxLane::Control, &addr, deadline)
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let (tx, rx) = oneshot::channel();
    old.pending.lock().unwrap().insert(7, tx);
    old.retired.store(true, Ordering::Release);
    let (first, second) = tokio::join!(
        transport.get_or_dial_mux(MuxLane::Control, &addr, deadline),
        transport.get_or_dial_mux(MuxLane::Control, &addr, deadline)
    );
    let first = first.unwrap();
    assert!(!Arc::ptr_eq(&first, &old));
    assert!(Arc::ptr_eq(&first, &second.unwrap()));
    let reply = ZapFrame {
        msg_type: MSG_HEARTBEAT_RESP,
        flags: 0,
        req_id: 7,
        payload: Vec::new(),
    };
    write_frame_async(&mut peer, &reply).await.unwrap();
    let received = tokio::time::timeout_at(deadline, rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.req_id, 7);
    let weak = Arc::downgrade(&old);
    drop(old);
    assert!(weak.upgrade().is_none());
    transport.close().await;
}

#[tokio::test]
async fn multiplexes_64_concurrent_peer_rpcs_over_one_tcp_connection() {
    use std::sync::atomic::AtomicUsize;

    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);

    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let (rh, wh) = s.into_split();
            let writer = Arc::new(AsyncMutex::new(wh));
            tokio::spawn(async move {
                let mut br = BufReader::new(rh);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    let writer = Arc::clone(&writer);
                    tokio::spawn(async move {
                        let out = ZapFrame {
                            msg_type: MSG_HEARTBEAT_RESP,
                            flags: 0,
                            req_id: req.req_id,
                            payload: req.payload,
                        };
                        let mut wg = writer.lock().await;
                        let _ = write_frame_async(&mut *wg, &out).await;
                    });
                }
            });
        }
    });

    let t = ZapTransport::new(Duration::from_secs(2));
    let mut handles = Vec::with_capacity(64);
    for i in 0..64u32 {
        let t = Arc::clone(&t);
        let addr = addr.clone();
        handles.push(tokio::spawn(async move {
            let mut p = heartbeat_payload();
            p.extend_from_slice(&i.to_le_bytes());
            let resp = t
                .call(&addr, MSG_HEARTBEAT_REQ, p.clone(), Duration::from_secs(2))
                .await
                .expect("multiplexed peer call");
            assert_eq!(resp.msg_type, MSG_HEARTBEAT_RESP);
            assert_eq!(resp.payload, p);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "all 64 concurrent peer RPCs must share 1 persistent multiplexed TCP connection"
    );
    t.close().await;
}

#[tokio::test]
async fn a_heartbeat_is_answered_while_the_peer_writes_an_append() {
    // A member that answers each connection's requests in order.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    let msg_type = if req.msg_type == MSG_HEARTBEAT_REQ {
                        MSG_HEARTBEAT_RESP
                    } else {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        MSG_APPEND_RESP
                    };
                    let out = ZapFrame { msg_type, ..req };
                    if write_frame_async(br.get_mut(), &out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let t = ZapTransport::new(Duration::from_secs(5));
    let beat = |t: Arc<ZapTransport>, addr: String| async move {
        t.call(
            &addr,
            MSG_HEARTBEAT_REQ,
            heartbeat_payload(),
            Duration::from_millis(700),
        )
        .await
        .map(|f| f.msg_type)
    };
    beat(Arc::clone(&t), addr.clone()).await.unwrap();
    let append = {
        let (t, addr) = (Arc::clone(&t), addr.clone());
        tokio::spawn(async move {
            t.call(&addr, MSG_APPEND_REQ, vec![0], Duration::from_secs(5))
                .await
                .map(|f| f.msg_type)
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        beat(Arc::clone(&t), addr).await.unwrap(),
        MSG_HEARTBEAT_RESP,
        "a heartbeat waited behind the peer's disk"
    );
    assert_eq!(append.await.unwrap().unwrap(), MSG_APPEND_RESP);
    t.close().await;
}

#[tokio::test]
async fn a_frame_cut_short_ends_the_connection_it_was_written_to() {
    // The first connection is never read; the next ones are answered.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let _unread = l.accept().await;
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    let out = ZapFrame {
                        msg_type: MSG_HEARTBEAT_RESP,
                        ..req
                    };
                    if write_frame_async(br.get_mut(), &out).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    let t = ZapTransport::new(Duration::from_secs(5));
    let long = t.call(
        &addr,
        MSG_HEARTBEAT_REQ,
        vec![0; 32 << 20],
        Duration::from_secs(5),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(500), long)
            .await
            .is_err(),
        "the frame was to outgrow what the sockets hold"
    );
    let answer = t
        .call(
            &addr,
            MSG_HEARTBEAT_REQ,
            heartbeat_payload(),
            Duration::from_secs(1),
        )
        .await
        .expect("a request followed a part of a frame");
    assert_eq!(answer.msg_type, MSG_HEARTBEAT_RESP);
    t.close().await;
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
    }
}

/// A member `id` whose configured peer n1 is at `n1_addr`.
async fn open_beside(dir: &Path, id: &str, n1_addr: &str) -> Arc<QuasarBackend> {
    let mut c = cfg(dir, id);
    c.peers = vec![
        peer("n0", "127.0.0.1:1"),
        peer("n1", n1_addr),
        peer("n2", "127.0.0.1:1"),
    ];
    QuasarBackend::open(c).await.unwrap()
}

/// n0 and n1 report one tail (revision, last entry term): a majority holds it.
async fn majority_holds(
    b: &Arc<QuasarBackend>,
    n1_addr: &str,
    revision: i64,
    last_entry_term: u64,
) {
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
    let claim = b.claim_term(b.next_term(3)).await;
    assert!(claim.is_ok(), "{claim:?}");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_record_term_past_the_ceiling_never_reaches_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n0").await;
    let evil = entry(&b, MAX_TERM + 1, "/poison", "p");
    assert!(b
        .store
        .commit_records_async(vec![evil.clone()])
        .await
        .is_err());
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
    assert_eq!(
        b.status().term,
        4,
        "the member started at a term nobody held"
    );
    let t = b.next_term(b.status().term);
    assert_eq!(b.claim_term(t).await.unwrap(), t);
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
            b.claim_term(t).await.is_err(),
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
        b.handle_heartbeat(&encode_heartbeat(&hello(id, "198.51.100.9:9999")))
            .await;
    }
    let (quorum, writer, _, _, alive) = b.cluster_role();
    assert_eq!(
        quorum, quorum_before,
        "fake members counted toward a quorum"
    );
    assert_eq!(writer, "n1");
    assert_eq!(alive, vec!["n1".to_string()]);
}

#[tokio::test]
async fn a_configured_member_is_found_at_its_configured_address() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n1").await;
    b.handle_heartbeat(&encode_heartbeat(&hello("n0", "198.51.100.9:9999")))
        .await;
    let st = b.state.read().unwrap();
    let addr = st.alive.get("n0").map(|p| p.addr.clone());
    assert_eq!(
        addr.as_deref(),
        Some("127.0.0.1:1"),
        "a frame moved a member"
    );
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
    c.peers = vec![
        peer("n0", "127.0.0.1:1"),
        peer("n1", &liar),
        peer("n2", "127.0.0.1:1"),
    ];
    let b = QuasarBackend::open(c).await.unwrap();
    b.probe_peers().await;
    let (_, _, _, _, alive) = b.cluster_role();
    assert_eq!(
        alive,
        vec!["n0".to_string()],
        "n1 answered as n2 and was believed"
    );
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
    assert!(
        matches!(first, Err(BackendError::OutcomeUnknown(_))),
        "{first:?}"
    );
    let status = b.role_status();
    assert!(status.has_quorum, "peer heartbeat must still be current");
    assert_eq!(status.writer_id, "n0");
    assert!(!status.ready());
    assert!(!status.last_sync_error.is_empty());
    let t1 = status.term;
    assert!(t1 > 0);
    assert_eq!(
        b.state.read().unwrap().writer_synced_term,
        0,
        "the writer kept a term in which a revision may already hold a different entry"
    );

    // The retry is a new write: it claims a term above the first and names it.
    let second = b.create_inner("/k", b"y".to_vec(), 0, false).await;
    assert!(
        matches!(second, Err(BackendError::OutcomeUnknown(_))),
        "{second:?}"
    );
    assert!(b.status().term > t1, "the retry reused term {t1}");
    assert_eq!(promised(dir.path()).0, b.status().term);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_writer_recovers_readiness_only_after_a_confirmed_batch() {
    let d0 = tempfile::tempdir().unwrap();
    let d1 = tempfile::tempdir().unwrap();
    let peer = open_node(d1.path(), "n1").await;
    let addr = peer.state.read().unwrap().alive["n1"].addr.clone();
    let writer = open_beside(d0.path(), "n0", &addr).await;
    writer.ingest_heartbeat(hello("n1", &addr)).await;
    writer.note_sync(Some("unconfirmed write".into()));
    writer.ensure_writer_synced().await.unwrap();
    assert!(!writer.role_status().ready(), "a term is not a commit");
    writer.create("/next", b"value".to_vec(), 0).await.unwrap();
    assert_eq!(value_of(&peer, "/next").as_deref(), Some(&b"value"[..]));
    let status = writer.role_status();
    assert!(status.ready());
    assert!(status.last_sync_error.is_empty());
    assert!(status.sync_failures > 0);
    StorageBackend::stop(&writer).await;
    StorageBackend::stop(&peer).await;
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
                    let out = ZapFrame {
                        req_id: req.req_id,
                        ..out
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
        c.store
            .commit_records_async(vec![rec.clone()])
            .await
            .unwrap();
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
    })
    .await;
    assert!(b.catch_up_from(&addr, 1, true).await.is_err());
    assert_eq!(
        value_of(&b, "/k").as_deref(),
        Some(&b"X"[..]),
        "a minority's tail replaced an entry"
    );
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
    c.peers = vec![
        peer("n0", "127.0.0.1:1"),
        peer("n1", &watcher),
        peer("n2", "127.0.0.1:1"),
    ];
    c.rpc_timeout = Duration::from_millis(200);
    let b = QuasarBackend::open(c).await.unwrap();
    b.probe_peers().await;
    assert!(
        dials.load(Ordering::SeqCst) > 0,
        "a healthy member probes its peers"
    );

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
    assert_eq!(
        dials.load(Ordering::SeqCst),
        before,
        "a halted member kept heartbeating"
    );

    let (quorum, writer, _, _, _) = b.cluster_role();
    assert!(
        !quorum && writer.is_empty(),
        "a halted member kept its role: {writer:?}"
    );
    assert!(!b.status().has_quorum);
    assert!(matches!(
        b.create("/k", b"v".to_vec(), 0).await,
        Err(BackendError::NoLeader)
    ));
    assert!(matches!(
        b.get("/k", 0, false).await,
        Err(BackendError::NoLeader)
    ));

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
    assert_eq!(
        decode_forward_write_resp(&reply.payload).unwrap().err_code,
        ERR_CODE_NO_LEADER
    );
    assert_eq!(b.store.current_revision(), 0);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_member_whose_log_cannot_be_written_halts() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    assert!(!b.halted());
    // A write the disk refuses.
    b.store
        .log_failed(&std::io::Error::from_raw_os_error(libc::EIO));
    assert!(b.store.failed());
    assert!(
        b.halted(),
        "a member that cannot write its log kept serving"
    );
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_write_refused_for_want_of_descriptors_or_a_closed_store_does_not_halt() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    b.store
        .log_failed(&std::io::Error::from_raw_os_error(libc::EMFILE));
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
    assert_eq!(
        r,
        Err(BackendError::NoLeader),
        "a batch at a taken revision was committed"
    );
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

/// A replica may hand a batch back before the writer has committed it. The same entries count as
/// committed and what is missing of them is added; anything else is another writer's.
#[tokio::test]
async fn a_batch_that_came_back_from_a_replica_is_committed_and_nothing_else_is() {
    for (what, change) in [
        ("the same batch", None),
        ("only its first entry", Some(4)),
        ("another term", Some(0)),
        ("another value", Some(1)),
        ("another key", Some(2)),
        ("a deletion", Some(3)),
        ("another first entry alone", Some(5)),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let b = open_node(dir.path(), "n1").await;
        let first = entry(&b, 4, "/a", "1");
        let mut second = entry(&b, 4, "/b", "2");
        second.revision = first.revision + 1;
        second.create_revision = second.revision;
        let batch = vec![first, second];

        let mut pulled = batch.clone();
        match change {
            Some(0) => pulled[1].term = 5,
            Some(1) => pulled[1].value = Some(b"3".to_vec()),
            Some(2) => pulled[1].key = "/c".into(),
            Some(3) => pulled[1].deleted = true,
            Some(4) => pulled.truncate(1),
            Some(5) => {
                pulled.truncate(1);
                pulled[0].value = Some(b"3".to_vec());
            }
            _ => {}
        }
        b.store.commit_records_async(pulled.clone()).await.unwrap();
        let held = b.store.current_revision();
        assert_eq!(held, pulled.last().unwrap().revision, "{what}");

        let answer = b.commit_own(0, batch.clone()).await;
        if matches!(change, None | Some(4)) {
            assert!(answer.is_ok(), "{what} was refused: {answer:?}");
            assert_eq!(b.store.current_revision(), batch[1].revision, "{what}");
            assert!(
                !b.store.conflicts_with_log(&batch),
                "{what}: the store does not hold the batch"
            );
            assert_eq!(value_of(&b, "/a").as_deref(), Some(&b"1"[..]), "{what}");
            assert_eq!(value_of(&b, "/b").as_deref(), Some(&b"2"[..]), "{what}");
        } else {
            assert!(
                matches!(answer, Err(BackendError::NoLeader)),
                "{what} was taken for this batch: {answer:?}"
            );
            assert_eq!(b.store.current_revision(), held, "{what} was written over");
        }
        StorageBackend::stop(&b).await;
    }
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
                    let Ok(areq) = decode_append_req(&req.payload) else {
                        continue;
                    };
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

    // The write finds revision 1 taken here, but n1 has taken it there: it is
    // neither acknowledged nor sent again.
    let first = b.create("/mine", b"a".to_vec(), 0).await;
    assert!(
        matches!(first, Err(BackendError::OutcomeUnknown(_))),
        "{first:?}"
    );
    assert_eq!(value_of(&b, "/mine"), None);
    // The next one is a new write at revision 2.
    let rev = b.create("/mine", b"a".to_vec(), 0).await.unwrap();
    let held = b
        .store
        .get("/mine", 0, false)
        .unwrap()
        .1
        .expect("the acknowledged write is not stored");
    assert_eq!(
        held.mod_revision, rev,
        "the acknowledged revision holds another entry"
    );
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
    assert!(
        b.group.lock().unwrap().is_empty(),
        "a write nobody waits for stayed queued"
    );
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
    assert_eq!(
        b.cluster_role().1,
        "n0",
        "the lowest id leads while it is fresh"
    );

    // n0 stays alive and stays at revision 1 while the others hold 3.
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        b.ingest_heartbeat(beat("n0", 1)).await;
        b.ingest_heartbeat(beat("n2", 3)).await;
    }
    assert_eq!(
        b.cluster_role().1,
        "n1",
        "a member that cannot serve what it has not applied held the role"
    );

    b.ingest_heartbeat(beat("n0", 3)).await;
    assert_eq!(
        b.cluster_role().1,
        "n0",
        "it did not get the role back once it caught up"
    );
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
    assert_eq!(
        b.cluster_role().1,
        "n0",
        "a short run of failed writes passed the writer over"
    );
    tokio::time::sleep(Duration::from_millis(350)).await;
    b.ingest_heartbeat(beat("n0", 0)).await;
    b.depose("n0");
    assert_eq!(
        b.cluster_role().1,
        "n1",
        "failures for a lease timeout did not"
    );
    b.served("n0");
    assert_eq!(
        b.cluster_role().1,
        "n0",
        "a write that committed did not restore the member"
    );
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_member_the_others_passed_over_does_not_name_itself() {
    let dir = tempfile::tempdir().unwrap();
    let b = QuasarBackend::open(cfg(dir.path(), "n0")).await.unwrap();
    let follows = |id: &str, writer: &str| HeartbeatMsg {
        writer_id: writer.into(),
        ..beat(id, 0)
    };
    b.ingest_heartbeat(follows("n1", "n0")).await;
    b.ingest_heartbeat(follows("n2", "n0")).await;
    assert_eq!(b.cluster_role().1, "n0", "the lowest id leads");

    b.ingest_heartbeat(follows("n1", "n1")).await;
    assert_eq!(
        b.cluster_role().1,
        "n0",
        "one member alone took the role from a writer"
    );

    b.ingest_heartbeat(follows("n2", "n1")).await;
    assert_eq!(
        b.cluster_role().1,
        "n1",
        "a member named itself while a majority followed another"
    );

    // Once they follow it again it leads again.
    b.ingest_heartbeat(follows("n1", "n0")).await;
    b.ingest_heartbeat(follows("n2", "n0")).await;
    assert_eq!(b.cluster_role().1, "n0");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_member_does_not_defer_to_a_writer_it_passed_over() {
    let dir = tempfile::tempdir().unwrap();
    let b = QuasarBackend::open(cfg(dir.path(), "n1")).await.unwrap();
    let follows = |id: &str, writer: &str| HeartbeatMsg {
        writer_id: writer.into(),
        ..beat(id, 0)
    };
    b.ingest_heartbeat(follows("n0", "n0")).await;
    b.ingest_heartbeat(follows("n2", "n0")).await;
    assert_eq!(b.cluster_role().1, "n0");

    pass_over_for_test(&b, "n0");
    assert_eq!(
        b.cluster_role().1,
        "n1",
        "must not follow a locally passed-over writer even while it and one peer still name it"
    );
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
        assert!(matches!(
            b.forward_write("127.0.0.1:1", req).await,
            Ok(None)
        ));
    }
    assert_eq!(
        b.cluster_role().1,
        "n1",
        "a writer that takes no write kept the role"
    );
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
        assert!(
            !b.tail_supported(&st, ps, Instant::now()),
            "one member is not a majority"
        );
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
        GroupOp::Update {
            key: k.clone(),
            value: b"new".to_vec(),
            revision: 1,
            lease: 0,
        },
        GroupOp::Create {
            key: fresh.clone(),
            value: b"a".to_vec(),
            lease: 0,
        },
        // Answered from the batch's own state: the key exists only in it.
        GroupOp::Create {
            key: fresh.clone(),
            value: b"b".to_vec(),
            lease: 0,
        },
        // Answered from the batch's own state: the key's revision moved in it.
        GroupOp::Update {
            key: k.clone(),
            value: b"late".to_vec(),
            revision: 1,
            lease: 0,
        },
        // Changes nothing, so it needs no quorum of its own.
        GroupOp::Delete {
            key: "/absent".into(),
            revision: 0,
        },
    ];
    let mut slots = Vec::new();
    let mut answers = Vec::new();
    for (id, op) in ops.into_iter().enumerate() {
        let (tx, rx) = oneshot::channel();
        slots.push(GroupSlot {
            id: id as u64,
            op,
            tx,
        });
        answers.push(rx);
    }
    let term = b.ensure_writer_synced().await.unwrap();
    b.commit_group(slots, term).await;
    for (i, rx) in answers.into_iter().enumerate() {
        let got = rx.await.unwrap();
        assert!(
            got.is_err(),
            "write {i} was answered {got:?} by a batch that never committed"
        );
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
        GroupOp::Create {
            key: "/k".into(),
            value: b"x".to_vec(),
            lease: 0,
        },
        GroupOp::Delete {
            key: "/absent".into(),
            revision: 0,
        },
    ];
    let mut slots = Vec::new();
    let mut answers = Vec::new();
    for (id, op) in ops.into_iter().enumerate() {
        let (tx, rx) = oneshot::channel();
        slots.push(GroupSlot {
            id: id as u64,
            op,
            tx,
        });
        answers.push(rx);
    }
    let term = b.ensure_writer_synced().await.unwrap();
    b.commit_group(slots, term).await;
    let mut got = Vec::new();
    for rx in answers {
        got.push(rx.await.unwrap());
    }
    assert!(
        matches!(got[0], Err(BackendError::KeyExists)),
        "{:?}",
        got[0]
    );
    assert!(
        matches!(got[1], Ok(GroupOut::Changed(1, None, false))),
        "{:?}",
        got[1]
    );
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
    assert_eq!(
        b.state.read().unwrap().term,
        0,
        "a refused frame moved the term"
    );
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
    let frame = b
        .handle_install_snapshot(&encode_snapshot_payload(&floor))
        .await;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_promise_whose_caller_went_away_does_not_trip_the_next_one() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let mut term = 10;
    for _ in 0..200 {
        term += 1;
        let _ = tokio::time::timeout(Duration::ZERO, b.follow(term, Some("n1"))).await;
        term += 1;
        assert!(matches!(b.follow(term, Some("n1")).await, Ok(Grant::Granted(t)) if t == term));
        let kept = hardstate::load(dir.path()).unwrap().expect("state file");
        assert_eq!(
            kept.term, term,
            "an older promise was written over a newer one"
        );
    }
    assert!(!b.halted());
    StorageBackend::stop(&b).await;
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
    assert!(
        !quorum && writer.is_empty(),
        "a member out of room kept its role"
    );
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
    assert_eq!(
        value_of(&b, "/a").as_deref(),
        Some(&b"1"[..]),
        "recovery lost an entry"
    );
    let r = append(&b, "n1", 5, vec![tail(5, 2, "/b", "2")]).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(b.store.current_revision(), 2);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn an_entry_sent_again_does_not_bring_a_member_out_of_room_back() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let r = append(&b, "n1", 5, vec![tail(5, 1, "/a", "1")]).await;
    assert!(r.ok, "{r:?}");
    let held = b.promise_mu.lock().await;
    b.store.log_failed(&enospc());
    // Past the member's own check already when the disk filled up.
    assert!(b.store.commit_records(&[tail(5, 1, "/a", "1")]).is_err());
    assert!(b.halted(), "the member is back without its recovery");
    drop(held);
    stood_down_until_released(&b).await;
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_member_alone_comes_back_when_there_is_room_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n0");
    c.listen_addr = String::new();
    c.peers.truncate(1);
    c.quorum = 1;
    let b = QuasarBackend::open(c).await.unwrap();
    assert!(!b.is_clustered());
    b.create("/a", b"1".to_vec(), 0).await.unwrap();
    let held = b.promise_mu.lock().await;
    b.store.log_failed(&enospc());
    assert!(b.create("/b", b"2".to_vec(), 0).await.is_err());
    drop(held);
    stood_down_until_released(&b).await;
    b.create("/b", b"2".to_vec(), 0).await.unwrap();
    assert_eq!(value_of(&b, "/a").as_deref(), Some(&b"1"[..]));
    StorageBackend::stop(&b).await;
}

/// Ends the member's own loops, so that only the test calls `recover`.
fn end_loops(b: &QuasarBackend) {
    for task in std::mem::take(&mut *b.bg_tasks.lock().unwrap()) {
        task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_whose_caller_went_away_keeps_the_promise_lock_to_its_end() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    end_loops(&b);
    b.store.log_failed(&enospc());
    {
        let _disk_is_slow = b.store.hold_commits();
        let left = tokio::time::timeout(Duration::from_millis(200), b.recover()).await;
        assert!(left.is_err(), "the recovery was to wait for the disk");
        assert!(
            b.promise_mu.try_lock().is_err(),
            "a promise could run beside the recovery"
        );
    }
    drop(b.promise_mu.lock().await);
    assert!(
        !b.store.failed(),
        "the recovery did not end before it gave up the lock"
    );
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_stopped_member_does_not_open_its_store_again() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    end_loops(&b);
    b.store.log_failed(&enospc());
    StorageBackend::stop(&b).await;
    b.recover().await;
    assert!(
        b.store.failed(),
        "a recovery ran after the member had stopped"
    );
}

#[tokio::test]
async fn a_promise_the_disk_had_no_room_for_stands_the_member_down_and_clears() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let held = b.promise_mu.lock().await;
    b.storage_failed(&enospc(), "persist term 7");
    assert!(b.halted());
    assert!(
        !b.halted.load(Ordering::Acquire),
        "running out of room is not a halt"
    );
    drop(held);
    stood_down_until_released(&b).await;
    assert!(
        b.state.read().unwrap().writer_synced_term == 0,
        "a rejoined member kept a stale claim"
    );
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
                    if matches!(
                        tokio::time::timeout(Duration::from_secs(3), put).await,
                        Ok(Ok(_))
                    ) {
                        return true;
                    }
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }
    };
    assert!(
        write(&nodes, "/before".into()).await,
        "the cluster never took a first write"
    );

    let held: Vec<_> = futures_join(nodes.iter().map(|n| n.promise_mu.lock())).await;
    for n in &nodes {
        n.store.log_failed(&enospc());
    }
    tokio::time::sleep(Duration::from_millis(800)).await;
    for n in &nodes {
        assert!(n.halted() && !n.status().has_quorum);
        let r = tokio::time::timeout(
            Duration::from_secs(2),
            n.create("/while-full", b"v".to_vec(), 0),
        )
        .await;
        assert!(
            !matches!(r, Ok(Ok(_))),
            "a member out of room acknowledged a write: {r:?}"
        );
    }
    drop(held);

    assert!(
        write(&nodes, "/after".into()).await,
        "the cluster never took a write after room returned"
    );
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
        assert_eq!(
            value_of(n, "/before").as_deref(),
            Some(&b"v"[..]),
            "a write acknowledged before the stall is gone"
        );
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
async fn a_bft_term_the_disk_had_no_room_for_stands_the_member_down_and_a_broken_journal_halts_it()
{
    use crate::ha::quasar_bft::BftError;
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    assert!(b.judge_bft_persist(5, Ok(())).is_ok());
    assert!(!b.halted());

    // Out of room: the member stands down, and does not halt for good.
    assert!(b
        .judge_bft_persist(5, Err(BftError::NotDurable(enospc())))
        .is_err());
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
            wal.append_records(&[tail(1, rev, key, "v")], 1, rev, 1)
                .unwrap();
        }
        wal.close().unwrap();
    }
    let err = QuasarBackend::open(cfg(dir.path(), "n2"))
        .await
        .err()
        .expect("a log with a bad key was opened");
    let said = err.to_string();
    assert!(said.contains("revision 2"), "{said}");
    assert!(said.contains("0 bytes"), "{said}");
    // The first bad entry is named; a log without one opens.
    let clean = tempfile::tempdir().unwrap();
    {
        let wal = ZapdbWal::open(clean.path(), true).unwrap();
        wal.append_records(&[tail(1, 1, "/fine", "v")], 1, 1, 1)
            .unwrap();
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

#[test]
fn dsn_enforces_strict_majority_quorum_and_supports_auto_keyword() {
    let five = "quasar:///tmp/q?node-id=dgx&advertise=10.0.0.19:9999&peers=dgx@10.0.0.19:9999,evo@10.0.0.57:9999,van@10.0.0.235:9999,ra@10.0.0.42:9999,isis@10.0.0.31:9999";
    let parsed = parse_quasar_dsn(five).unwrap();
    assert_eq!(parsed.peers.len(), 5);
    assert_eq!(parsed.quorum, 3); // 3/5 = 60% > 51%
    assert!(parsed.listen_addr.is_empty(), "default listen_addr must be empty (no :2380)");

    let auto = parse_quasar_dsn(&format!("{five}&quorum=majority")).unwrap();
    assert_eq!(auto.quorum, 3);

    // Unsafe minority quorum=2 on a 5-node cluster must be rejected.
    let err = parse_quasar_dsn(&format!("{five}&quorum=2")).unwrap_err();
    assert!(err.contains("below strict >50% majority"), "{err}");

    let three = "quasar:///tmp/q?node-id=dgx&advertise=dgx.zt&peers=dgx@dgx.zt,evo@evo.zt,van@van.zt&quorum=auto";
    let parsed3 = parse_quasar_dsn(three).unwrap();
    assert_eq!(parsed3.quorum, 2); // 2/3 = 67% > 51%
    assert_eq!(parsed3.advertise_addr, "dgx.zt:9999");
    assert_eq!(parsed3.peer_addr("dgx").as_deref(), Some("dgx.zt:9999"));
    assert_eq!(parsed3.peer_addr("evo").as_deref(), Some("evo.zt:9999"));
    assert_eq!(parsed3.peer_addr("van").as_deref(), Some("van.zt:9999"));

    // Retired plaintext :2380 listen port must fail closed in DSN parsing.
    let retired = "quasar:///tmp/q?node-id=dgx&listen=0.0.0.0:2380&peers=dgx@10.0.0.19:9999";
    let rerr = parse_quasar_dsn(retired).unwrap_err();
    assert!(rerr.contains(":2380") && rerr.contains(":9999"), "{rerr}");

    let rerr_off = parse_quasar_dsn_with_compat(retired, false).unwrap_err();
    assert!(rerr_off.contains(":2380") && rerr_off.contains(":9999"), "{rerr_off}");

    // Opt-in compat_2380 permits transitional :2380 listen & peer ports during Phase A rolling upgrade.
    let legacy_unit_dsn = "quasar:///tmp/q?node-id=evo&listen=0.0.0.0:2380&advertise=10.0.0.57:2380&peers=dgx@10.0.0.19:2380,evo@10.0.0.57:2380,van@10.0.0.235:2380&quorum=2";
    assert!(parse_quasar_dsn(legacy_unit_dsn).is_err());
    let compat_parsed = parse_quasar_dsn_with_compat(legacy_unit_dsn, true)
        .expect("compat_2380=true must parse legacy :2380 DSN");
    assert_eq!(compat_parsed.listen_addr, "0.0.0.0:2380");
    assert_eq!(compat_parsed.advertise_addr, "10.0.0.57:2380");
    assert_eq!(compat_parsed.peer_addr("dgx").as_deref(), Some("10.0.0.19:2380"));
    assert_eq!(compat_parsed.peer_addr("van").as_deref(), Some("10.0.0.235:2380"));
}

#[tokio::test]
async fn dynamic_membership_scales_smoothly_3_to_5_and_back_to_3_with_majority_quorum() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "dgx");
    c.peers = vec![peer("dgx", "127.0.0.1:1")];
    c.quorum = 1;
    c.listen_addr = String::new();
    let b = QuasarBackend::open(c).await.unwrap();

    // Scale 1 -> 3 (quorum = 2/3); bare host defaults cleanly to :9999.
    let (m3, q3) = b
        .reconfigure_members(vec![
            ("dgx".into(), "10.0.0.19:9999".into()),
            ("evo".into(), "10.0.0.57".into()),
            ("van".into(), "van.zt".into()),
        ])
        .await
        .unwrap();
    assert_eq!(m3, vec!["dgx", "evo", "van"]);
    assert_eq!(q3, 2);
    assert_eq!(b.status().quorum, 2);
    assert_eq!(b.members(), vec!["dgx", "evo", "van"]);
    assert_eq!(b.peer_addr("evo").as_deref(), Some("10.0.0.57:9999"));
    assert_eq!(b.peer_addr("van").as_deref(), Some("van.zt:9999"));

    // Verify apply_membership_local smoothly scales 3 -> 5 (quorum = 3/5) and 5 -> 3 (quorum = 2/3)
    let (m5, q5) = b.apply_membership_local(
        vec![
            peer("dgx", "10.0.0.19:9999"),
            peer("evo", "10.0.0.57:9999"),
            peer("isis", "10.0.0.31:9999"),
            peer("ra", "10.0.0.42:9999"),
            peer("van", "10.0.0.235:9999"),
        ],
        10,
    );
    assert_eq!(m5.len(), 5);
    assert_eq!(q5, 3);
    assert_eq!(b.status().quorum, 3);

    let (m3_down, q3_down) = b.apply_membership_local(
        vec![
            peer("dgx", "10.0.0.19:9999"),
            peer("evo", "10.0.0.57:9999"),
            peer("van", "10.0.0.235:9999"),
        ],
        11,
    );
    assert_eq!(m3_down.len(), 3);
    assert_eq!(q3_down, 2);
    assert_eq!(b.status().quorum, 2);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn zt_peer_overrides_route_remote_dials_over_loopback_across_reconfig() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "isis");
    c.peers = vec![
        peer("dgx", "10.0.0.19:9999"),
        peer("evo", "10.0.0.57:9999"),
        peer("isis", "127.0.0.1:9999"),
        peer("ra", "10.0.0.42:9999"),
        peer("van", "10.0.0.235:9999"),
    ];
    c.quorum = 3;
    c.listen_addr = String::new();
    let overrides = parse_peer_addr_overrides(
        "evo@127.0.0.1:29180,dgx@127.0.0.1:29181,van@127.0.0.1:29182,ra@127.0.0.1:29184",
    );
    let b = QuasarBackend::open_with_overrides(c, overrides)
        .await
        .unwrap();

    assert_eq!(b.peer_addr("evo").as_deref(), Some("127.0.0.1:29180"));
    assert_eq!(b.peer_addr("dgx").as_deref(), Some("127.0.0.1:29181"));
    assert_eq!(b.peer_addr("van").as_deref(), Some("127.0.0.1:29182"));
    assert_eq!(b.peer_addr("ra").as_deref(), Some("127.0.0.1:29184"));
    // Self keeps its own configured address.
    assert_eq!(b.peer_addr("isis").as_deref(), Some("127.0.0.1:9999"));

    // Replicated membership update carrying LAN IPs still resolves through local ZT loopback proxies.
    b.apply_membership_local(
        vec![
            peer("dgx", "10.0.0.19:9999"),
            peer("evo", "10.0.0.57:9999"),
            peer("isis", "127.0.0.1:9999"),
            peer("ra", "10.0.0.42:9999"),
            peer("van", "10.0.0.235:9999"),
        ],
        42,
    );
    let remotes: std::collections::HashMap<String, String> = b
        .remote_peers()
        .into_iter()
        .map(|p| (p.id, p.addr))
        .collect();
    assert_eq!(
        remotes.get("evo").map(String::as_str),
        Some("127.0.0.1:29180")
    );
    assert_eq!(
        remotes.get("dgx").map(String::as_str),
        Some("127.0.0.1:29181")
    );
    assert_eq!(
        remotes.get("van").map(String::as_str),
        Some("127.0.0.1:29182")
    );
    assert_eq!(
        remotes.get("ra").map(String::as_str),
        Some("127.0.0.1:29184")
    );
    StorageBackend::stop(&b).await;
}

#[test]
fn peer_addr_host_parses_socket_scheme_and_bare_forms() {
    let cases = [
        ("10.0.0.19:9999", Some("10.0.0.19")),
        ("10.0.0.19", Some("10.0.0.19")),
        ("zap+pq://10.0.0.19:9999", Some("10.0.0.19")),
        ("zap://node1.zt:9999/path", Some("node1.zt")),
        ("[fd00::19]:9999", Some("fd00::19")),
        ("fd00::19", Some("fd00::19")),
        ("0.0.0.0:9999", None),
        ("[::]:9999", None),
        ("", None),
        ("   ", None),
    ];
    for (input, want) in cases {
        assert_eq!(peer_addr_host(input).as_deref(), want, "input {input:?}");
    }
    assert_eq!(normalize_quasar_peer_addr("dgx.zt"), "dgx.zt:9999");
    assert_eq!(normalize_quasar_peer_addr("10.0.0.19"), "10.0.0.19:9999");
    assert_eq!(
        normalize_quasar_peer_addr("zap+pq://evo.zt"),
        "evo.zt:9999"
    );
    assert_eq!(normalize_quasar_peer_addr("[fd00::19]"), "[fd00::19]:9999");
    assert_eq!(
        normalize_quasar_peer_addr("127.0.0.1:45678"),
        "127.0.0.1:45678"
    );
}

#[test]
fn peer_source_allowlist_admits_only_loopback_and_configured_peers() {
    let allowed: HashSet<IpAddr> = [
        "10.0.0.19".parse().unwrap(),
        "10.0.0.57".parse().unwrap(),
        "10.0.0.235".parse().unwrap(),
    ]
    .into_iter()
    .collect();

    // Loopback always admitted even if cache is empty.
    assert!(is_allowed_peer_source(
        &"127.0.0.1".parse().unwrap(),
        &HashSet::new()
    ));
    assert!(is_allowed_peer_source(
        &"::1".parse().unwrap(),
        &HashSet::new()
    ));

    for ip in ["10.0.0.19", "10.0.0.57", "10.0.0.235"] {
        assert!(is_allowed_peer_source(&ip.parse().unwrap(), &allowed));
    }

    // Non-member LAN host (ra 10.0.0.42), K8s pod subnet and public IPs refused.
    for ip in [
        "10.0.0.42",
        "10.0.0.99",
        "10.42.1.50",
        "192.168.1.10",
        "8.8.8.8",
    ] {
        assert!(
            !is_allowed_peer_source(&ip.parse().unwrap(), &allowed),
            "non-member {ip} must be refused"
        );
    }
}

#[tokio::test]
async fn resolve_peer_sources_resolves_members_without_opening_peer_sockets() {
    let peers = vec![
        peer("n0", "10.0.0.19:9999"),
        peer("n1", "10.0.0.57:9999"),
        peer("n2", "10.0.0.235:9999"),
    ];
    let ips = resolve_peer_source_ips("0.0.0.0:9999", "", &peers).await;
    for ip in ["10.0.0.19", "10.0.0.57", "10.0.0.235"] {
        assert!(
            is_allowed_peer_source(&ip.parse().unwrap(), &ips),
            "member {ip} must be in resolved allowlist"
        );
    }
    assert!(!is_allowed_peer_source(&"10.0.0.42".parse().unwrap(), &ips));
}

#[tokio::test]
async fn loopback_peer_listener_serves_read_index_over_tcp() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n0");
    c.listen_addr = "127.0.0.1:0".to_string();
    c.advertise_addr = "127.0.0.1:0".to_string();
    c.peers = vec![peer("n0", "127.0.0.1:1")];
    c.quorum = 1;
    let b = QuasarBackend::open(c).await.unwrap();
    let local = b.bound_peer_addr().expect("peer listener bound in open");

    // Loopback connection from local host must be admitted and served by serve_conn.
    let mut sock = TcpStream::connect(local).await.unwrap();
    write_frame_async(
        &mut sock,
        &ZapFrame {
            msg_type: MSG_READ_INDEX_REQ,
            flags: 0,
            req_id: 4242,
            payload: Vec::new(),
        },
    )
    .await
    .unwrap();
    let (resp, _) = tokio::time::timeout(Duration::from_secs(5), read_frame_async(&mut sock))
        .await
        .expect("loopback response timeout")
        .unwrap()
        .expect("stream closed before response");
    assert_eq!(resp.msg_type, MSG_READ_INDEX_RESP);
    assert_eq!(resp.req_id, 4242);

    b.stop().await;
    // A stopped voter must close the existing socket without waiting for
    // another request. A final affirmative read-index reply can accidentally
    // complete a minority's read barrier.
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), read_frame_async(&mut sock)).await,
        Ok(Ok(None) | Err(_))
    ));
    assert!(b.transport.inbound.lock().unwrap().is_empty());
    assert!(!b.has_quorum());
    assert!(b.get(HEALTH_KEY, 0, false).await.is_err());
    assert!(b.get(HEALTH_KEY, 1, false).await.is_err());
    let denied = b
        .handle_frame(ZapFrame {
            msg_type: MSG_READ_INDEX_REQ,
            flags: 0,
            req_id: 4243,
            payload: Vec::new(),
        })
        .await;
    assert_ne!(denied.msg_type, MSG_READ_INDEX_RESP);
}

#[tokio::test]
async fn quasar_peer_mesh_9999_pure_pq_mtls_1_3_replicates_and_rejects_plaintext_and_classical() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let pki = crate::ha::quasar_zap::tests::generate_ephemeral_pure_pq_pki("peer9999");

    // 0. Plaintext outbound dial to non-loopback peer MUST fail closed without Pure-PQ mTLS.
    let plain_tr = ZapTransport::new(Duration::from_secs(1));
    let dial_err = plain_tr
        .dial_peer_stream("192.0.2.19:9999", Duration::from_secs(1))
        .await
        .err()
        .expect("non-loopback plaintext peer dial must fail closed");
    assert_eq!(dial_err.kind(), io::ErrorKind::PermissionDenied);

    // 1. Classical P-256 cert/key is rejected fail-closed at QuasarBackend::open.
    let p256 = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let bad_dir = tempfile::tempdir().unwrap();
    let mut bad_cfg = cfg(bad_dir.path(), "n0");
    bad_cfg.peers = vec![peer("n0", "127.0.0.1:1")];
    bad_cfg.quorum = 1;
    bad_cfg.peer_tls = Some(QuasarPeerTlsConfig {
        tls: crate::ha::quasar_zap::QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(p256.cert.pem()),
            key_pem: Some(p256.key_pair.serialize_pem()),
            ca_pem: Some(p256.cert.pem()),
            ..Default::default()
        },
        server_name: Some("localhost".into()),
    });
    let err = QuasarBackend::open(bad_cfg)
        .await
        .err()
        .expect("classical P-256 key must be rejected fail-closed");
    assert!(
        err.to_string().contains("ML-DSA"),
        "expected ML-DSA rejection, got: {err}"
    );

    // 2. 3-node Quasar cluster communicating strictly over Pure-PQ mTLS 1.3 (`MLKEM1024` + `ML-DSA-65`).
    let listeners: Vec<std::net::TcpListener> = (0..3)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: Vec<String> = listeners
        .iter()
        .map(|l| l.local_addr().unwrap().to_string())
        .collect();
    drop(listeners);

    let peers = vec![
        peer("n0", &addrs[0]),
        peer("n1", &addrs[1]),
        peer("n2", &addrs[2]),
    ];
    let peer_tls = QuasarPeerTlsConfig {
        tls: crate::ha::quasar_zap::QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: true,
            cert_pem: Some(pki.server_cert_pem.clone()),
            key_pem: Some(pki.server_key_pem.clone()),
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        },
        server_name: Some("localhost".into()),
    };

    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut nodes = Vec::new();
    for i in 0..3 {
        let mut c = cfg(dirs[i].path(), &peers[i].id);
        c.listen_addr = addrs[i].clone();
        c.advertise_addr = addrs[i].clone();
        c.peers = peers.clone();
        c.quorum = 2;
        c.heartbeat_interval = Duration::from_millis(80);
        c.lease_timeout = Duration::from_millis(600);
        c.rpc_timeout = Duration::from_secs(3);
        c.peer_tls = Some(peer_tls.clone());
        let b = QuasarBackend::open(c)
            .await
            .expect("open Pure-PQ mTLS node");
        assert!(b.peer_tls_enabled());
        nodes.push(b);
    }

    // Wait for writer election over encrypted Pure-PQ mTLS peer heartbeats.
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut writer_idx = None;
    while Instant::now() < deadline {
        for (i, n) in nodes.iter().enumerate() {
            let st = n.status();
            if st.has_quorum && st.writer_id == peers[i].id {
                writer_idx = Some(i);
                break;
            }
        }
        if writer_idx.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let widx = writer_idx.expect("Pure-PQ mTLS 3-node cluster must elect a writer");

    // Replicate a write through encrypted Pure-PQ mTLS `:9999` peer RPCs.
    let rev = nodes[widx]
        .create("/pq/peer/key", b"quantum-safe-9999".to_vec(), 0)
        .await
        .expect("replicated create over Pure-PQ mTLS");
    assert!(rev > 0);
    for n in &nodes {
        let (_, kv) = n.get("/pq/peer/key", 0, false).await.unwrap();
        assert_eq!(kv.expect("replicated kv").value, b"quantum-safe-9999");
    }

    let target_addr = nodes[0].bound_peer_addr().unwrap();

    // 3. Plaintext TCP client MUST be rejected fail-closed.
    let mut plain = TcpStream::connect(target_addr).await.unwrap();
    let _ = write_frame_async(
        &mut plain,
        &ZapFrame {
            msg_type: MSG_READ_INDEX_REQ,
            flags: 0,
            req_id: 99,
            payload: Vec::new(),
        },
    )
    .await;
    let plain_resp =
        tokio::time::timeout(Duration::from_secs(3), read_frame_async(&mut plain)).await;
    assert!(
        !matches!(plain_resp, Ok(Ok(Some(_)))),
        "plaintext TCP frame must NEVER receive a ZAP response when peer Pure-PQ mTLS is enabled"
    );

    // 4. Classical P-256/X25519 TLS client MUST be rejected fail-closed.
    use rustls_pki_types::pem::PemObject;
    let mut classical_roots = rustls::RootCertStore::empty();
    for c in rustls_pki_types::CertificateDer::pem_slice_iter(pki.ca_cert_pem.as_bytes()) {
        classical_roots.add(c.unwrap()).unwrap();
    }
    let classical_provider = Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1],
        ..rustls::crypto::aws_lc_rs::default_provider()
    });
    let classical_cfg = rustls::ClientConfig::builder_with_provider(classical_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(classical_roots)
        .with_no_client_auth();
    let tcp_classical = TcpStream::connect(target_addr).await.unwrap();
    let sni = rustls_pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    assert!(
        tokio_rustls::TlsConnector::from(Arc::new(classical_cfg))
            .connect(sni.clone(), tcp_classical)
            .await
            .is_err(),
        "classical SECP256R1 TLS client must fail handshake against Pure-PQ mTLS :9999"
    );

    // 5. Unauthenticated Pure-PQ TLS client (no client cert) MUST be rejected fail-closed.
    let unauth_connector = crate::ha::quasar_zap::build_pure_pq_client_connector(
        &crate::ha::quasar_zap::QuasarZapTlsConfig {
            enabled: true,
            require_client_cert: false,
            ca_pem: Some(pki.ca_cert_pem.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let tcp_unauth = TcpStream::connect(target_addr).await.unwrap();
    let unauth_res = unauth_connector.connect(sni, tcp_unauth).await;
    if let Ok(mut tls_unauth) = unauth_res {
        // TLS 1.3 delivers client-cert alert post-handshake on first read/write.
        let _ = write_frame_async(
            &mut tls_unauth,
            &ZapFrame {
                msg_type: MSG_READ_INDEX_REQ,
                flags: 0,
                req_id: 100,
                payload: Vec::new(),
            },
        )
        .await;
        let resp =
            tokio::time::timeout(Duration::from_secs(3), read_frame_async(&mut tls_unauth)).await;
        assert!(
            !matches!(resp, Ok(Ok(Some(_)))),
            "unauthenticated Pure-PQ client without client cert must be rejected"
        );
    }

    for n in nodes {
        n.stop().await;
    }
}

#[test]
fn parse_quasar_dsn_supports_peer_tls_params() {
    let dsn = "quasar:///tmp/q?node-id=dgx&advertise=10.0.0.19:9999&peers=dgx@10.0.0.19:9999,evo@10.0.0.57:9999,van@10.0.0.235:9999&tls=true&tls-cert=/etc/ha/cert.pem&tls-key=/etc/ha/key.pem&tls-ca=/etc/ha/ca.pem&tls-server-name=quasar.hanzo.internal";
    let c = parse_quasar_dsn(dsn).expect("parse dsn with peer tls");
    let pt = c.peer_tls.expect("peer_tls present");
    assert!(pt.is_enabled());
    assert!(pt.tls.require_client_cert);
    assert_eq!(pt.tls.cert_path, Some(PathBuf::from("/etc/ha/cert.pem")));
    assert_eq!(pt.tls.key_path, Some(PathBuf::from("/etc/ha/key.pem")));
    assert_eq!(pt.tls.ca_path, Some(PathBuf::from("/etc/ha/ca.pem")));
    assert_eq!(pt.server_name.as_deref(), Some("quasar.hanzo.internal"));
}

/// A busy disk worker must yield the async worker, and repair must preserve
/// the original append exactly on snapshot and incremental paths.
#[test]
fn peer_repair_yields_and_preserves_wire_bytes() {
    use std::future::{poll_fn, Future};

    let rt = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let b = open_node(dir.path(), "n0").await;
        let log = [
            tail(1, 1, "/a", "1"),
            tail(1, 2, "/b", "2"),
            tail(1, 3, "/c", "3"),
        ];
        b.store.commit_records(&log).unwrap();
        let (rec, _, _) = b.store.prepare_compact(1, 2).unwrap();
        b.store.commit_records(&[rec]).unwrap();

        for revision in [0, 2] {
            let mut req = AppendReq {
                writer_id: "n0".into(),
                term: 3,
                prev_rev: 3,
                prev_term: 1,
                records: vec![tail(3, 4, "/d", "4")],
            };
            let (started, waiting) = oneshot::channel();
            let (resume, blocked) = oneshot::channel();
            let worker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                let _ = blocked.blocking_recv();
            });
            waiting.await.unwrap();
            let mut repair = std::pin::pin!(b.prepare_peer_repair(revision, req.clone()));
            poll_fn(|cx| {
                assert!(repair.as_mut().poll(cx).is_pending(), "repair ran inline");
                Poll::Ready(())
            })
            .await;
            resume.send(()).unwrap();
            worker.await.unwrap();
            let repair = repair.await.unwrap();
            if revision == 0 {
                let snap = b.store.sync_payload(0, false).snapshot.unwrap();
                assert_eq!(repair.snapshot.unwrap(), encode_snapshot_payload(&snap));
            } else {
                assert!(repair.snapshot.is_none());
                req.prev_rev = 2;
                req.prev_term = 0;
                req.records.insert(0, log[2].clone());
            }
            assert_eq!(repair.append, encode_append_req(&req));
        }
        b.stop().await;
    });
}

#[tokio::test]
async fn a_grouped_lease_cas_returns_its_answer_while_the_writer_is_busy() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_writer(dir.path()).await;
    let held = b.write_mu.lock().await;
    for applied in [Some(true), Some(false), None] {
        let cas = b.grouped(GroupOp::Update {
            key: "/hanzo/ha/kv/master".into(),
            value: b"renewal".to_vec(),
            revision: 7,
            lease: 0,
        });
        tokio::pin!(cas);
        // Poll until queued without dropping the caller or releasing the lock.
        tokio::select! {
            biased;
            result = &mut cas => panic!("answered before batch: {result:?}"),
            _ = std::future::ready(()) => {}
        }
        let slot = b.group.lock().unwrap().pop().expect("renewal not queued");
        // Another batch has answered this operation (or lost its response).
        // Further work by the writer must not hold up this lease decision.
        if let Some(ok) = applied {
            slot.tx.send(Ok(GroupOut::Changed(8, None, ok))).unwrap();
        } else {
            drop(slot);
        }
        let result = tokio::time::timeout(Duration::from_secs(1), cas)
            .await
            .expect("already answered CAS waited on the writer");
        match applied {
            Some(ok) => {
                assert!(matches!(result, Ok(GroupOut::Changed(8, None, value)) if value == ok))
            }
            None => assert!(matches!(result, Err(BackendError::OutcomeUnknown(_)))),
        }
        assert!(b.group.lock().unwrap().is_empty());
    }
    drop(held);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn read_index_wakes_on_push_while_another_pull_still_holds_the_gate() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    assert!(append(&b, "n0", 3, vec![]).await.ok);
    let held = b.pull_mu.lock().await;
    let read = b.catch_up_confirmed("other-responder", 1, read_mode(&b));
    tokio::pin!(read);
    assert!(futures_util::poll!(&mut read).is_pending());
    let rec = entry(&b, 3, "/pushed", "one");
    assert!(append(&b, "n0", 3, vec![rec]).await.ok);
    tokio::time::timeout(Duration::from_secs(1), &mut read)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(b.store.current_revision(), 1);
    assert!(b.pull_mu.try_lock().is_err());
    drop(held);
    StorageBackend::stop(&b).await;
}

/// Model a 60-second unrelated transfer, not a transport timeout. The old
/// ReadIndex path went straight through catch_up_from; exercise that same
/// serialized path beside today's confirmed reads on the very same follower.
#[tokio::test(start_paused = true)]
async fn a_busy_pull_cannot_strand_two_confirmed_lease_reads_after_their_pushes() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    assert!(append(&b, "n0", 3, vec![]).await.ok);
    let held = b.pull_mu.lock().await;
    let old_pg = b.catch_up_from("other-responder", 1, false);
    let old_kv = b.catch_up_from("other-responder", 2, false);
    let pg = b.catch_up_confirmed("other-responder", 1, read_mode(&b));
    let kv = b.catch_up_confirmed("other-responder", 2, read_mode(&b));
    tokio::pin!(old_pg, old_kv, pg, kv);
    assert!(futures_util::poll!(&mut old_pg).is_pending());
    assert!(futures_util::poll!(&mut old_kv).is_pending());
    assert!(futures_util::poll!(&mut pg).is_pending());
    assert!(futures_util::poll!(&mut kv).is_pending());

    let rec = entry(&b, 3, "/hanzo/ha/pg/writer", "one");
    assert!(append(&b, "n0", 3, vec![rec]).await.ok);
    tokio::time::timeout(Duration::from_secs(1), &mut pg)
        .await
        .unwrap()
        .unwrap();
    assert!(futures_util::poll!(&mut kv).is_pending());
    let rec = entry(&b, 3, "/hanzo/ha/kv/master", "two");
    assert!(append(&b, "n0", 3, vec![rec]).await.ok);
    tokio::time::timeout(Duration::from_secs(1), &mut kv)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(b.store.current_revision(), 2);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(futures_util::poll!(&mut old_pg).is_pending());
    assert!(futures_util::poll!(&mut old_kv).is_pending());
    drop(held);
    old_pg.await.unwrap();
    old_kv.await.unwrap();
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn read_index_rejects_a_push_after_a_vote_or_term_change() {
    for (writer, term) in [("n1", 3), ("n0", 4)] {
        let dir = tempfile::tempdir().unwrap();
        let b = open_node(dir.path(), "n2").await;
        assert!(append(&b, "n0", 3, vec![]).await.ok);
        let held = b.pull_mu.lock().await;
        let read = b.catch_up_confirmed("other-responder", 1, read_mode(&b));
        tokio::pin!(read);
        assert!(futures_util::poll!(&mut read).is_pending());
        let rec = entry(&b, term, "/pushed", "one");
        assert!(append(&b, writer, term, vec![rec]).await.ok);
        let result = tokio::time::timeout(Duration::from_secs(1), &mut read)
            .await
            .unwrap();
        assert!(matches!(result, Err(BackendError::NoLeader)));
        drop(held);
        StorageBackend::stop(&b).await;
    }
}

#[tokio::test]
async fn read_index_rejects_a_partial_push_followed_by_a_short_pull() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    assert!(append(&b, "n0", 3, vec![]).await.ok);
    let addr = sync_peer(SyncResp {
        term: 3,
        compact_revision: 0,
        current_revision: 1,
        is_snapshot: false,
        snapshot: None,
        entries: vec![],
    })
    .await;
    let held = b.pull_mu.lock().await;
    let read = b.catch_up_confirmed(&addr, 2, read_mode(&b));
    tokio::pin!(read);
    assert!(futures_util::poll!(&mut read).is_pending());
    let rec = entry(&b, 3, "/pushed", "one");
    assert!(append(&b, "n0", 3, vec![rec]).await.ok);
    assert!(futures_util::poll!(&mut read).is_pending());
    drop(held);
    assert!(matches!(read.await, Err(BackendError::NoLeader)));
    assert_eq!(b.store.current_revision(), 1);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn read_index_burst_is_bounded_per_peer_and_slow_answers_drain() {
    let dir = tempfile::tempdir().unwrap();
    let fast_dir = tempfile::tempdir().unwrap();
    let fast = QuasarBackend::open_with_overrides(cfg(fast_dir.path(), "n2"), HashMap::new())
        .await
        .unwrap();
    end_loops(&fast);
    let slow = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = cfg(dir.path(), "n0");
    c.peers[1].addr = slow.local_addr().unwrap().to_string();
    c.peers[2].addr = fast.bound_peer_addr().unwrap().to_string();
    let b = QuasarBackend::open_with_overrides(c, HashMap::new())
        .await
        .unwrap();
    end_loops(&b);
    let term = b.state.read().unwrap().term + 1;
    fast.state.write().unwrap().term = term;
    let (slow_slots, fast_slots) = {
        let limits = b.peer_limits.read().unwrap();
        (limits["n1"].reads.clone(), limits["n2"].reads.clone())
    };

    // Fill the fast peer's slots too. A transient queue must not fail a read
    // immediately or consume the separate permit used to send an append.
    let held = fast_slots
        .clone()
        .acquire_many_owned(READ_INDEX_PER_PEER as u32)
        .await
        .unwrap();
    let mut reads = tokio::task::JoinSet::new();
    for _ in 0..256 {
        let reader = b.clone();
        reads.spawn(async move { reader.ensure_linearizable_read().await });
    }
    let mut pending = Vec::new();
    let (mut sock, _) = tokio::time::timeout(Duration::from_secs(1), slow.accept())
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        for _ in 0..READ_INDEX_PER_PEER {
            let (req, _) = read_frame_async(&mut sock).await.unwrap().unwrap();
            assert_eq!(req.msg_type, MSG_READ_INDEX_REQ);
            assert!(!pending.contains(&req.req_id));
            pending.push(req.req_id);
        }
        assert!(reads.try_join_next().is_none());
        assert_eq!(slow_slots.available_permits(), 0);
        assert_eq!(
            b.peer_limits.read().unwrap()["n1"]
                .append
                .available_permits(),
            1
        );
        drop(held);
        while let Some(done) = reads.join_next().await {
            done.unwrap().unwrap();
        }
    })
    .await
    .expect("reads waited for the stalled minority");
    assert_eq!(b.state.read().unwrap().term, term);
    assert_eq!(slow_slots.available_permits(), 0);
    // These reads have already returned. Drain the admitted loser RPCs, and
    // verify no queued losers can open a socket or retain a permit.
    for req_id in pending {
        let mut answer = fast.handle_read_index();
        answer.req_id = req_id;
        write_frame_async(&mut sock, &answer).await.unwrap();
    }
    let all = tokio::time::timeout(
        Duration::from_secs(1),
        slow_slots.acquire_many(READ_INDEX_PER_PEER as u32),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(20), slow.accept())
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(20), read_frame_async(&mut sock))
            .await
            .is_err()
    );
    drop(all);
    b.stop().await;
    fast.stop().await;
}

#[tokio::test]
async fn read_index_saturated_quorum_times_out_without_dial_or_probe_queue() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n0");
    c.rpc_timeout = Duration::from_millis(40);
    let b = QuasarBackend::open_with_overrides(c, HashMap::new())
        .await
        .unwrap();
    end_loops(&b);
    let mut held = Vec::new();
    for limits in b.peer_limits.read().unwrap().values() {
        held.push(
            limits
                .reads
                .clone()
                .try_acquire_many_owned(READ_INDEX_PER_PEER as u32)
                .unwrap(),
        );
    }
    let probe = b.probe_mu.lock().await;
    let seq = b.transport.req_seq.load(Ordering::Relaxed);
    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(1), b.ensure_linearizable_read())
        .await
        .expect("saturated read enqueued another probe");
    assert!(matches!(result, Err(BackendError::NoLeader)));
    assert!(started.elapsed() >= b.cfg.rpc_timeout);
    assert_eq!(seq, b.transport.req_seq.load(Ordering::Relaxed));
    drop(probe);
    drop(held);
    for limits in b.peer_limits.read().unwrap().values() {
        assert_eq!(limits.reads.available_permits(), READ_INDEX_PER_PEER);
    }
    b.stop().await;
}

#[tokio::test]
async fn forward_admission_timeout_sends_nothing_and_does_not_depose() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n1");
    c.rpc_timeout = Duration::from_millis(100);
    let b = QuasarBackend::open_with_overrides(c, HashMap::new())
        .await
        .unwrap();
    end_loops(&b);
    b.ingest_heartbeat(beat("n0", 0)).await;
    assert_eq!(b.cluster_role().1, "n0");
    let _held = b
        .forward_slots
        .try_acquire_many(MAX_FORWARD_WRITES as u32)
        .unwrap();
    let seq = b.transport.req_seq.load(Ordering::Relaxed);
    let result = tokio::time::timeout(Duration::from_secs(1), b.create("/busy", vec![1], 0))
        .await
        .expect("local contention triggered retries");
    assert!(matches!(result, Err(BackendError::NoLeader)));
    assert_eq!(seq, b.transport.req_seq.load(Ordering::Relaxed));
    assert!(b.serving.lock().unwrap().is_empty());
    assert_eq!(b.cluster_role().1, "n0");
    b.stop().await;
}

#[tokio::test]
async fn forward_admission_rechecks_writer_before_sending() {
    let dir = tempfile::tempdir().unwrap();
    let b = QuasarBackend::open_with_overrides(cfg(dir.path(), "n1"), HashMap::new())
        .await
        .unwrap();
    end_loops(&b);
    b.ingest_heartbeat(beat("n0", 0)).await;
    b.ingest_heartbeat(beat("n2", 0)).await;
    assert_eq!(b.cluster_role().1, "n0");
    let held = b
        .forward_slots
        .try_acquire_many(MAX_FORWARD_WRITES as u32)
        .unwrap();
    let seq = b.transport.req_seq.load(Ordering::Relaxed);
    let mut pending = std::pin::pin!(b.create("/changed", vec![1], 0));
    assert!(futures_util::poll!(&mut pending).is_pending());
    b.state.write().unwrap().alive.remove("n0");
    assert_eq!(b.cluster_role().1, "n1");
    drop(held);
    assert!(matches!(pending.await, Err(BackendError::NoLeader)));
    assert_eq!(seq, b.transport.req_seq.load(Ordering::Relaxed));
    assert!(b.serving.lock().unwrap().is_empty());
    assert_eq!(b.forward_slots.available_permits(), MAX_FORWARD_WRITES);
    b.stop().await;
}

#[tokio::test]
async fn forward_admission_releases_after_a_lost_reply_without_retrying() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n1");
    c.peers[0].addr = listener.local_addr().unwrap().to_string();
    let b = QuasarBackend::open_with_overrides(c, HashMap::new())
        .await
        .unwrap();
    end_loops(&b);
    b.ingest_heartbeat(beat("n0", 0)).await;
    let held = b
        .forward_slots
        .try_acquire_many(MAX_FORWARD_WRITES as u32)
        .unwrap();
    let seq = b.transport.req_seq.load(Ordering::Relaxed);
    let mut pending = std::pin::pin!(b.create("/once", vec![1], 0));
    assert!(futures_util::poll!(&mut pending).is_pending());
    drop(held);
    let receive = async {
        let (mut sock, _) = listener.accept().await.unwrap();
        let (frame, _) = read_frame_async(&mut sock).await.unwrap().unwrap();
        assert_eq!(frame.msg_type, MSG_FORWARD_WRITE_REQ);
        assert_eq!(
            decode_forward_write_req(&frame.payload).unwrap().key,
            "/once"
        );
        drop(sock);
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(pending, receive)
    })
    .await
    .expect("handoff waited for a second reply");
    assert!(matches!(result, Err(BackendError::OutcomeUnknown(_))));
    assert_eq!(
        b.transport.req_seq.load(Ordering::Relaxed),
        seq.wrapping_add(1)
    );
    assert_eq!(b.forward_slots.available_permits(), MAX_FORWARD_WRITES);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
    b.stop().await;
}

#[tokio::test]
async fn forwarded_cas_keeps_the_writers_answer_on_push_or_catch_up_timeout() {
    for (ok, pushed) in [(true, true), (false, true), (true, false), (false, false)] {
        let dir = tempfile::tempdir().unwrap();
        let b = open_node(dir.path(), "n2").await;
        end_loops(&b);
        assert!(append(&b, "n0", 3, vec![]).await.ok);
        let held = b.pull_mu.lock().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let peer = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (mut frame, _) = read_frame_async(&mut socket).await.unwrap().unwrap();
            assert_eq!(frame.msg_type, MSG_FORWARD_WRITE_REQ);
            assert_eq!(
                decode_forward_write_req(&frame.payload).unwrap().revision,
                1
            );
            frame.msg_type = MSG_FORWARD_WRITE_RESP;
            frame.payload = encode_forward_write_resp(&ForwardWriteResp {
                rev: 2,
                ok,
                ..Default::default()
            });
            write_frame_async(&mut socket, &frame).await.unwrap();
        });
        let req = ForwardWriteReq {
            op: WRITE_OP_UPDATE,
            key: "/lease".into(),
            value: Some(b"new".to_vec()),
            revision: 1,
            lease: 0,
        };
        let seq = b.transport.req_seq.load(Ordering::Relaxed);
        let permit = b.forward_slots.try_acquire().unwrap();
        let pending = b.hand_to_writer(&addr, req, permit, Duration::from_secs(1));
        tokio::pin!(pending);
        // The permit returns only once call_once has its answer. Keep the pull
        // gate occupied across both pushes, including the incomplete prefix.
        tokio::time::timeout(Duration::from_secs(2), async {
            while b.forward_slots.available_permits() != MAX_FORWARD_WRITES {
                assert!(futures_util::poll!(&mut pending).is_pending());
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        peer.await.unwrap();
        let first = entry(&b, 3, "/a", "one");
        assert!(append(&b, "n0", 3, vec![first]).await.ok);
        assert!(futures_util::poll!(&mut pending).is_pending());
        if pushed {
            let second = entry(&b, 3, "/b", "two");
            assert!(append(&b, "n0", 3, vec![second]).await.ok);
        } else {
            // The remote CAS has a definitive outcome even if the local
            // replica is stuck one revision behind for the entire budget.
            tokio::time::pause();
            tokio::time::advance(b.cfg.rpc_timeout + Duration::from_millis(1)).await;
            tokio::time::resume();
            assert_eq!(b.store.current_revision(), 1);
        }
        let reply = tokio::time::timeout(Duration::from_secs(1), pending)
            .await
            .expect("settled CAS waited behind an unrelated pull")
            .unwrap()
            .unwrap();
        assert_eq!((reply.rev, reply.ok), (2, ok));
        assert_eq!(
            b.transport.req_seq.load(Ordering::Relaxed),
            seq.wrapping_add(1)
        );
        assert!(b.pull_mu.try_lock().is_err());
        drop(held);
        b.stop().await;
    }
}

#[test]
fn stale_handoffs_cannot_depose_a_writer_after_a_long_quiet_period() {
    let lease = Duration::from_secs(30);
    let start = Instant::now();
    let mut writer = Serving::default();
    // A burst then two widely spaced observations once counted as thirteen
    // consecutive failures and immediately imposed two eight-lease pauses.
    for _ in 0..11 {
        assert!(writer.failed(start, lease, 0).is_none());
    }
    for elapsed in [53_864, 54_125] {
        assert!(writer.failed(start + Duration::from_secs(elapsed), lease, 0).is_none());
        assert!(writer.until().is_none());
    }
    let fresh = start + Duration::from_secs(54_125);
    assert_eq!(writer.failed(fresh + lease, lease, 0), Some((lease, 2, lease)));
}

#[test]
fn backoff_counts_fresh_failure_windows_and_never_concurrent_callers() {
    let lease = Duration::from_millis(300);
    let mut now = Instant::now();
    let mut writer = Serving::default();
    for factor in [1, 2, 4, 8, 8] {
        for _ in 0..128 {
            assert!(writer.failed(now, lease, 0).is_none());
        }
        assert!(writer.failed(now + lease - Duration::from_millis(1), lease, 0).is_none());
        assert!(writer.until().is_none());
        now += lease;
        let pause = lease * factor;
        assert_eq!(writer.failed(now, lease, 0), Some((pause, 130, lease)));
        let end = now + pause;
        for _ in 0..128 {
            assert!(writer.failed(end - Duration::from_millis(1), lease, 0).is_none());
            assert_eq!(writer.until(), Some(end));
        }
        now = end;
    }
    // A quiet interval following a long pause also clears the backoff level.
    now += lease * 2 + Duration::from_millis(1);
    assert!(writer.failed(now, lease, 0).is_none());
    let elapsed = Duration::from_millis(350);
    assert_eq!(writer.failed(now + elapsed, lease, 0), Some((lease, 2, elapsed)));
}

#[tokio::test]
async fn late_handoffs_and_commits_respect_explicit_step_down() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n1").await;
    let now = Instant::now();
    let end = now + Duration::from_secs(240);
    {
        let mut serving = b.serving.lock().unwrap();
        let writer = serving.entry("n1".into()).or_default();
        *writer = Serving::PassedOver { since: now, until: end, level: 3, revision: 0 };
        writer.step_down_until(now + Duration::from_secs(15));
    }
    b.depose("n1");
    b.served("n1");
    {
        let mut serving = b.serving.lock().unwrap();
        let writer = serving.get_mut("n1").unwrap();
        assert_eq!(writer.until(), Some(end));
        let lease = Duration::from_secs(30);
        assert!(writer.failed(end, lease, 0).is_none());
        assert_eq!(writer.failed(end + lease, lease, 0), Some((lease, 2, lease)));
    }
    // An ordinary failure-based pause still clears on success.
    b.served("n1");
    assert!(b.serving.lock().unwrap().is_empty());
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn an_acknowledged_advisory_pull_cannot_block_heartbeats_or_a_fully_caught_up_writer() {
    advisory_pull_fixture(false).await;
}

#[tokio::test]
async fn periodic_heartbeats_continue_during_advisory_pull_and_stop_releases_it() {
    advisory_pull_fixture(true).await;
}

// Keep the old server socket open without answering. It must be the
// requester that releases the obsolete transfer, not a peer-side timeout.
async fn assert_sync_socket_closed(socket: &mut TcpStream) {
    use tokio::io::AsyncReadExt;

    let mut byte = [0u8; 1];
    match socket.read(&mut byte).await {
        Ok(0) => {}
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
        result => panic!("obsolete transfer socket was reused: {result:?}"),
    }
}

#[tokio::test]
async fn matching_pushed_tip_retires_an_acknowledged_periodic_read() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n2");
    c.peers[1].addr = listener.local_addr().unwrap().to_string();
    let b = QuasarBackend::open(c).await.unwrap();
    end_loops(&b);
    b.ingest_heartbeat(beat("n1", 2)).await;
    let peer = b.state.read().unwrap().alive["n1"].clone();
    let pull = tokio::spawn({
        let b = b.clone();
        async move {
            let guard = b.pull_mu.lock().await;
            let view = AdvisoryView {
                peer: &peer,
                membership: 0,
                term: 1,
                periodic: true,
            };
            b.pull_checked(guard, &peer.addr, peer.revision, false, PullMode::Advisory(view))
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut old, _) = listener.accept().await.unwrap();
        let (mut ack, _) = read_frame_async(&mut old).await.unwrap().unwrap();
        assert_eq!(ack.msg_type, MSG_SYNC_REQ);
        assert_eq!(ack.flags, SYNC_WANT_ACK);
        assert!(!decode_sync_req(&ack.payload).unwrap().force_snapshot);
        ack.flags = SYNC_ACCEPTED;
        ack.payload.clear();
        write_frame_async(&mut old, &ack).await.unwrap();

        // Hold the response open. No term, membership or heartbeat change
        // can free the socket. Only the matching append can finish the pull.
        assert!(b.pull_mu.try_lock().is_err());
        let pushed = vec![tail(1, 1, "/first", "one"), tail(1, 2, "/tip", "two")];
        assert!(append(&b, "n1", 1, pushed).await.ok);
        assert_sync_socket_closed(&mut old).await;
        pull.await.unwrap().unwrap();
        assert!(b.pull_mu.try_lock().is_ok());
        assert_eq!(value_of(&b, "/tip").as_deref(), Some(&b"two"[..]));
        assert_eq!(promised(dir.path()), (1, "n1".to_string()));
        assert_eq!(b.state.read().unwrap().writer_synced_term, 0);
    })
    .await
    .expect("a redundant ACK wait blocked the next pull");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn periodic_retirement_needs_an_exact_idle_durable_writer_tip() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    end_loops(&b);
    b.ingest_heartbeat(beat("n1", 2)).await;
    let peer = b.state.read().unwrap().alive["n1"].clone();
    let view = AdvisoryView {
        peer: &peer,
        membership: 0,
        term: 1,
        periodic: true,
    };
    let ready = || b.check_advisory(view, true).unwrap();
    let first = tail(1, 1, "/first", "one");
    assert!(append(&b, "n1", 1, vec![first]).await.ok);
    assert!(!ready(), "partial push");
    let second = tail(1, 2, "/second", "two");
    assert!(append(&b, "n1", 1, vec![second]).await.ok);
    assert!(ready());
    assert!(!b.check_advisory(view, false).unwrap(), "conflict repair");
    let manual = AdvisoryView {
        periodic: false,
        ..view
    };
    assert!(!b.check_advisory(manual, true).unwrap());
    {
        let _busy = b.store.hold_commits();
        assert!(!ready(), "busy commit");
    }
    let mut compact = beat("n1", 2);
    compact.compact_revision = 1;
    b.ingest_heartbeat(compact).await;
    assert!(!ready(), "missing compaction");
    b.ingest_heartbeat(beat("n1", 3)).await;
    assert!(!ready(), "peer moved ahead");
    b.ingest_heartbeat(beat("n1", 2)).await;
    assert!(ready());
    assert!(append(&b, "n0", 1, vec![]).await.ok);
    assert!(!ready(), "promise moved to another member");
    let mut fork = beat("n1", 2);
    fork.last_entry_term = 0;
    b.ingest_heartbeat(fork).await;
    assert!(matches!(
        b.check_advisory(view, true),
        Err(BackendError::NoLeader)
    ));

    // At the same height and with a fresh promise, a different local
    // last-entry term still needs the original read to resolve the fork.
    let mut higher = beat("n1", 2);
    higher.term = 2;
    higher.last_entry_term = 2;
    b.ingest_heartbeat(higher).await;
    assert!(append(&b, "n1", 2, vec![]).await.ok);
    let new_peer = b.state.read().unwrap().alive["n1"].clone();
    let new_view = AdvisoryView {
        peer: &new_peer,
        term: 2,
        ..view
    };
    assert_eq!(b.store.meta(), (2, 2, 1, 0));
    assert!(!b.check_advisory(new_view, true).unwrap());
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn obsolete_periodic_sync_releases_its_socket_and_fresh_round_applies() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n0");
    c.peers.truncate(2);
    c.peers[1].addr = listener.local_addr().unwrap().to_string();
    let b = QuasarBackend::open(c).await.unwrap();
    let mut revisions = b.store.subscribe_rev();
    tokio::time::timeout(Duration::from_secs(5), async {
        // Only the periodic ticker is running. Its initial heartbeat must
        // precede the first advisory request.
        let (mut heartbeat, _) = listener.accept().await.unwrap();
        let responder = tokio::spawn(async move {
            while let Ok(Some((mut frame, _))) = read_frame_async(&mut heartbeat).await {
                assert_eq!(frame.msg_type, MSG_HEARTBEAT_REQ);
                frame.msg_type = MSG_HEARTBEAT_RESP;
                frame.payload = encode_heartbeat(&beat("n1", 1));
                if write_frame_async(&mut heartbeat, &frame).await.is_err() {
                    break;
                }
            }
        });
        let (mut old, _) = listener.accept().await.unwrap();
        let (mut ack, _) = read_frame_async(&mut old).await.unwrap().unwrap();
        assert_eq!(ack.msg_type, MSG_SYNC_REQ);
        assert_eq!(ack.flags, SYNC_WANT_ACK);
        ack.flags = SYNC_ACCEPTED;
        ack.payload.clear();
        write_frame_async(&mut old, &ack).await.unwrap();
        let term = {
            let mut st = b.state.write().unwrap();
            let higher = st.term + 1;
            assert!(b.learn_locked(&mut st, higher));
            higher
        };
        assert_sync_socket_closed(&mut old).await;
        assert_eq!(b.store.current_revision(), 0);
        let (mut fresh, _) = listener.accept().await.unwrap();
        let (mut reply, _) = read_frame_async(&mut fresh).await.unwrap().unwrap();
        assert_eq!(reply.msg_type, MSG_SYNC_REQ);
        assert_ne!(reply.req_id, ack.req_id);
        reply.flags = 0;
        reply.msg_type = MSG_SYNC_RESP;
        reply.payload = encode_sync_resp(&SyncResp {
            term: 1,
            current_revision: 1,
            entries: vec![tail(1, 1, "/periodic", "fresh")],
            ..Default::default()
        });
        write_frame_async(&mut fresh, &reply).await.unwrap();
        revisions.changed().await.unwrap();
        assert_eq!(value_of(&b, "/periodic").as_deref(), Some(&b"fresh"[..]));
        {
            let st = b.state.read().unwrap();
            assert_eq!(st.term, term);
            assert!(st.voted_for.is_empty());
            assert_eq!(st.writer_synced_term, 0);
        }
        responder.abort();
        let _ = responder.await;
    })
    .await
    .expect("an obsolete acknowledged read held the next periodic pull");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn obsolete_periodic_snapshot_yields_to_a_new_writer_tail_without_mux_reuse() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_addr = listener.local_addr().unwrap().to_string();
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n2");
    c.peers[1].addr = old_addr.clone();
    c.rpc_timeout = SNAPSHOT_TRANSFER_TIMEOUT; // no opt-in ACK
    let b = QuasarBackend::open(c).await.unwrap();
    end_loops(&b);
    let held = tail(1, 1, "/stable", "held");
    b.store
        .commit_records_async(vec![held.clone()])
        .await
        .unwrap();
    majority_holds(&b, &old_addr, 2, 2).await;
    let old_peer = b.state.read().unwrap().alive["n1"].clone();
    let pull = tokio::spawn({
        let b = b.clone();
        async move {
            let guard = b.pull_mu.lock().await;
            let pull = AdvisoryPull {
                guard,
                peer: old_peer,
                membership: 0,
                term: 2,
            };
            b.advisory_pull(pull, true).await;
        }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut old, _) = listener.accept().await.unwrap();
        let (mut reply, _) = read_frame_async(&mut old).await.unwrap().unwrap();
        assert_eq!(reply.msg_type, MSG_SYNC_REQ);
        assert_eq!(reply.flags, 0);
        assert!(!decode_sync_req(&reply.payload).unwrap().force_snapshot);
        // Force the second, snapshot-only RPC through a conflicting tail.
        reply.msg_type = MSG_SYNC_RESP;
        reply.payload = encode_sync_resp(&SyncResp {
            term: 2,
            current_revision: 2,
            entries: vec![tail(2, 1, "/stable", "fork"), tail(2, 2, "/old", "fork")],
            ..Default::default()
        });
        write_frame_async(&mut old, &reply).await.unwrap();
        let (fallback, _) = read_frame_async(&mut old).await.unwrap().unwrap();
        assert_eq!(fallback.msg_type, MSG_SYNC_REQ);
        assert!(decode_sync_req(&fallback.payload).unwrap().force_snapshot);
        assert!(b.pull_mu.try_lock().is_err());
        assert!(!b.transport.mux_peers.lock().unwrap().contains_key(&old_addr));
        assert!(!b.transport.write_mux_peers.lock().unwrap().contains_key(&old_addr));

        let new_addr = sync_peer(SyncResp {
            term: 2,
            current_revision: 2,
            entries: vec![held, tail(2, 2, "/new", "fresh")],
            ..Default::default()
        })
        .await;
        let mut peers = b.peers();
        peers[1].addr = new_addr.clone();
        b.apply_membership_local(peers, 7);
        majority_holds(&b, &new_addr, 2, 2).await;
        let current = b.state.read().unwrap().alive["n1"].clone();
        b.sync_writer_tail(&current, false).await.unwrap();
        pull.await.unwrap();
        assert_sync_socket_closed(&mut old).await;
        assert_eq!(value_of(&b, "/stable").as_deref(), Some(&b"held"[..]));
        assert_eq!(value_of(&b, "/new").as_deref(), Some(&b"fresh"[..]));
        assert!(value_of(&b, "/old").is_none());
        assert!(b.pull_mu.try_lock().is_ok());
        assert_eq!(b.state.read().unwrap().writer_synced_term, 0);
    })
    .await
    .expect("stale fallback snapshot prevented fresh writer admission");
    StorageBackend::stop(&b).await;
}

async fn advisory_pull_fixture(periodic: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n0");
    c.peers.truncate(2);
    c.peers[1].addr = listener.local_addr().unwrap().to_string();
    c.rpc_timeout = Duration::from_millis(500);
    let b = QuasarBackend::open(c).await.unwrap();
    if !periodic {
        end_loops(&b);
    }
    let beats = Arc::new(Semaphore::new(0));
    let record = entry(&b, 1, "/pulled", "old");
    let ready = Arc::new(Notify::new());
    let finish = Arc::new(Notify::new());
    let pulls = Arc::new(AtomicU32::new(0));
    let server = tokio::spawn({
        let beats = beats.clone();
        let (ready, finish, pulls) = (ready.clone(), finish.clone(), pulls.clone());
        async move {
            let mut tasks = tokio::task::JoinSet::new();
            while let Ok((mut socket, _)) = listener.accept().await {
                let (ready, finish, pulls) = (ready.clone(), finish.clone(), pulls.clone());
                let beats = beats.clone();
                let record = record.clone();
                tasks.spawn(async move {
                    while let Ok(Some((mut frame, _))) = read_frame_async(&mut socket).await {
                        match frame.msg_type {
                            MSG_HEARTBEAT_REQ => {
                                if pulls.load(Ordering::SeqCst) > 0 {
                                    beats.add_permits(1);
                                }
                                frame.msg_type = MSG_HEARTBEAT_RESP;
                                frame.payload = encode_heartbeat(&beat("n1", 1));
                            }
                            MSG_SYNC_REQ => {
                                let number = pulls.fetch_add(1, Ordering::SeqCst) + 1;
                                frame.flags = SYNC_ACCEPTED;
                                frame.payload.clear();
                                write_frame_async(&mut socket, &frame).await.unwrap();
                                ready.notify_one();
                                if periodic && number > 1 {
                                    // The first transfer can already have been
                                    // revoked when its release signal arrives.
                                    std::future::pending::<()>().await;
                                }
                                finish.notified().await;
                                frame.flags = 0;
                                frame.msg_type = MSG_SYNC_RESP;
                                frame.payload = encode_sync_resp(&SyncResp {
                                    term: 1,
                                    compact_revision: 0,
                                    current_revision: 1,
                                    is_snapshot: false,
                                    snapshot: None,
                                    entries: if periodic { vec![record.clone()] } else { vec![] },
                                });
                            }
                            _ => return,
                        }
                        if write_frame_async(&mut socket, &frame).await.is_err() {
                            break;
                        }
                    }
                });
            }
        }
    });
    let limit = Duration::from_secs(3);
    if periodic {
        // No manual probe, read or writer calls. Only the actual periodic
        // ticker can send these heartbeats after the peer accepted a sync.
        tokio::time::timeout(limit, ready.notified()).await.unwrap();
        tokio::time::timeout(limit, beats.acquire_many(3))
            .await
            .expect("periodic heartbeats stalled behind an acknowledged pull")
            .unwrap()
            .forget();
        assert_eq!(pulls.load(Ordering::SeqCst), 1);
        assert!(b.pull_mu.try_lock().is_err());

        // A response to the old round must not apply in the new term.
        {
            let mut st = b.state.write().unwrap();
            let higher = st.term + 1;
            assert!(b.learn_locked(&mut st, higher));
        }
        finish.notify_one();
        tokio::time::timeout(limit, ready.notified())
            .await
            .expect("the next round must request a fresh pull");
        assert_eq!(pulls.load(Ordering::SeqCst), 2);
        assert_eq!(b.store.current_revision(), 0);
        assert!(b.pull_mu.try_lock().is_err());

        // Never release the second response. Shutdown owns the whole pull.
        tokio::time::timeout(limit, StorageBackend::stop(&b))
            .await
            .expect("shutdown waited for the peer");
        assert!(b.pull_mu.try_lock().is_ok());
        assert_eq!(b.store.current_revision(), 0);
        server.abort();
        let _ = server.await;
        return;
    }
    let slow = tokio::spawn({
        let b = b.clone();
        async move { b.probe_peers().await }
    });
    tokio::time::timeout(limit, ready.notified()).await.unwrap();
    assert!(b.pull_mu.try_lock().is_err());
    assert!(b.probe_mu.try_lock().is_ok(), "probe gate held across sync");
    tokio::time::timeout(limit, b.probe_peers()).await.unwrap();
    let before = b.store.meta().0;
    let result = tokio::time::timeout(limit, b.ensure_writer_synced()).await.unwrap();
    assert!(matches!(result, Err(BackendError::NoLeader)), "{result:?}");
    assert_eq!(b.store.meta().0, before, "writer claimed a term while behind");
    assert_eq!(b.state.read().unwrap().writer_synced_term, 0);
    let rec = entry(&b, 1, "/pushed", "fresh");
    assert!(append(&b, "n1", before + 1, vec![rec]).await.ok);
    let term = tokio::time::timeout(limit, b.ensure_writer_synced()).await.unwrap().unwrap();
    assert!(term > before);
    assert_eq!(b.store.current_revision(), 1);
    assert_eq!(pulls.load(Ordering::SeqCst), 1);
    assert!(!slow.is_finished());
    finish.notify_one();
    tokio::time::timeout(limit, slow).await.unwrap().unwrap();
    assert!(b.pull_mu.try_lock().is_ok());
    server.abort();
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_writer_rejects_a_sync_reply_short_of_the_advertised_tail() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n0");
    c.peers.truncate(2);
    c.peers[1].addr = sync_peer(SyncResp {
        term: 1,
        compact_revision: 0,
        current_revision: 0,
        is_snapshot: false,
        snapshot: None,
        entries: vec![],
    }).await;
    let b = QuasarBackend::open(c).await.unwrap();
    end_loops(&b);
    b.ingest_heartbeat(beat("n1", 1)).await;
    let result = b.ensure_writer_synced().await;
    assert!(matches!(result, Err(BackendError::NoLeader)), "{result:?}");
    assert_eq!(b.state.read().unwrap().writer_synced_term, 0);
    assert_eq!(b.store.current_revision(), 0);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_changed_membership_invalidates_both_cached_and_queued_writer_sync() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n0").await;
    end_loops(&b);
    b.ingest_heartbeat(beat("n1", 0)).await;
    let term = b.next_term(1);
    b.claim_selected_term(term, 0).await.unwrap();
    b.state.write().unwrap().writer_synced_term = term;
    let gate = b.promise_mu.lock().await;
    let pending = b.claim_selected_term(b.next_term(term), 0);
    tokio::pin!(pending);
    assert!(futures_util::poll!(&mut pending).is_pending());
    let mut peers = b.peers();
    peers.push(peer("n3", "127.0.0.1:1"));
    peers.push(peer("n4", "127.0.0.1:1"));
    b.apply_membership_local(peers, 7);
    assert_eq!(b.state.read().unwrap().writer_synced_term, 0);
    assert!(!b.cluster_role().0);
    drop(gate);
    assert!(matches!(pending.await, Err(BackendError::NoLeader)));
    assert_eq!(b.state.read().unwrap().term, term);
    assert!(matches!(b.ensure_writer_synced().await, Err(BackendError::NoLeader)));
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_queued_writer_yields_after_probe_and_the_selected_writer_can_commit() {
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = open_node(a_dir.path(), "n0").await;
    end_loops(&a);
    let mut config = cfg(b_dir.path(), "n1");
    config.peers[0].addr = a.bound_peer_addr().unwrap().to_string();
    let b = QuasarBackend::open(config).await.unwrap();
    end_loops(&b);
    let mut peers = a.peers();
    peers[1].addr = b.bound_peer_addr().unwrap().to_string();
    a.apply_membership_local(peers, 1);
    b.ingest_heartbeat(beat("n2", 0)).await;
    assert_eq!(b.cluster_role().1, "n1");
    let before = b.state.read().unwrap().term;
    let result = b.create_inner("/stale", vec![1], 0, false).await;
    assert!(matches!(result, Err(BackendError::NoLeader)), "{result:?}");
    assert_eq!(b.cluster_role().1, "n0");
    assert_eq!(b.state.read().unwrap().term, before);
    assert_eq!(b.store.current_revision(), 0);
    let rev = a.create_inner("/fresh", vec![2], 0, false).await.unwrap();
    assert_eq!(rev, 1);
    assert_eq!(b.store.current_revision(), 1);
    StorageBackend::stop(&a).await;
    StorageBackend::stop(&b).await;
}

// Reproduce independently timed forward failures without sleeping through
// the pause. All subsequent operations use the actual peer protocol.
fn pass_over_for_test(b: &QuasarBackend, writer: &str) {
    let since = Instant::now() - b.cfg.lease_timeout;
    b.serving.lock().unwrap().insert(
        writer.to_string(),
        Serving::Failing { since, last: since, count: 1, level: 0 },
    );
    b.depose(writer);
    assert!(b.serving.lock().unwrap()[writer].until().is_some());
}

#[tokio::test]
async fn healthy_writes_converge_after_independent_forward_failures() {
    let dir = tempfile::tempdir().unwrap();
    let mut nodes = Vec::new();
    let mut members = Vec::new();
    for id in ["n0", "n1", "n2"] {
        let b = open_node(&dir.path().join(id), id).await;
        end_loops(&b);
        members.push(peer(id, &b.bound_peer_addr().unwrap().to_string()));
        nodes.push(b);
    }
    for b in &nodes {
        b.apply_membership_local(members.clone(), 1);
    }
    for b in &nodes {
        b.probe_peers().await;
    }
    pass_over_for_test(&nodes[1], "n0");
    pass_over_for_test(&nodes[2], "n0");
    pass_over_for_test(&nodes[2], "n1");
    for b in &nodes {
        assert_eq!(b.cluster_role().1, b.cfg.node_id);
    }

    let mut terms = Vec::new();
    for i in 0..12 {
        let caller = &nodes[i % nodes.len()];
        let revision = caller.create_inner(&format!("/turn-{i}"), vec![1], 0, true).await.unwrap();
        assert_eq!(revision, i as i64 + 1);
        // A client need only wait for the majority. Complete the pending
        // minority push as well, so no stale replica explains a new term.
        tokio::time::timeout(Duration::from_secs(3), async {
            while nodes.iter().any(|b| b.store.current_revision() != revision) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }).await.unwrap();
        terms.push(caller.store.meta().2);
    }
    let writers: Vec<_> = nodes.iter().map(|b| b.cluster_role().1).collect();
    for b in &nodes {
        StorageBackend::stop(b).await;
    }
    assert!(terms.iter().all(|t| *t == terms[0]), "committed terms: {terms:?}, writers: {writers:?}");
    assert!(writers.iter().all(|id| id == "n0"));
}

#[tokio::test]
async fn passover_recovery_requires_a_fresh_direct_writer_and_a_new_majority_tail() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    end_loops(&b);
    let mut peers = b.peers();
    peers.push(peer("n3", "127.0.0.1:1"));
    peers.push(peer("n4", "127.0.0.1:1"));
    b.apply_membership_local(peers, 7);
    let before = Instant::now();
    pass_over_for_test(&b, "n0");
    let term = 5;
    let first = entry(&b, term, "/one", "a");
    assert!(append(&b, "n0", term, vec![first]).await.ok);
    let report = |id: &str, revision| HeartbeatMsg {
        term,
        last_entry_term: term,
        writer_id: "n0".into(),
        ..beat(id, revision)
    };
    let writer = report("n0", 1);
    let other = report("n1", 1);
    let still_held = || assert!(b.serving.lock().unwrap().contains_key("n0"));
    let matching = [writer.clone(), other.clone()];
    b.reconsider_writer(7, before, &matching);
    still_held();
    let now = Instant::now();
    b.reconsider_writer(6, now, &matching);
    still_held();
    for replies in [
        vec![writer.clone(), writer.clone()],
        vec![writer.clone(), report("outsider", 1)],
        vec![other.clone(), report("n4", 1)],
        vec![writer.clone(), report("n1", 2)],
        vec![writer.clone(), HeartbeatMsg { last_entry_term: 4, ..other.clone() }],
        vec![HeartbeatMsg { writer_id: "n1".into(), ..writer.clone() }, other.clone()],
        vec![HeartbeatMsg { alive_count: 2, ..writer.clone() }, other.clone()],
        vec![HeartbeatMsg { term: 6, ..writer.clone() }, other.clone()],
    ] {
        b.reconsider_writer(7, now, &replies);
        still_held();
    }
    let busy = b.sync_mu.lock().await;
    b.reconsider_writer(7, now, &matching);
    still_held();
    drop(busy);
    b.reconsider_writer(7, now, &matching);
    assert!(!b.serving.lock().unwrap().contains_key("n0"));
    // A known old commit cannot rehabilitate the writer on a later pause.
    pass_over_for_test(&b, "n0");
    b.reconsider_writer(7, Instant::now(), &matching);
    still_held();
    let until = Instant::now() + Duration::from_secs(240);
    b.serving.lock().unwrap().get_mut("n0").unwrap().step_down_until(until);
    let second = entry(&b, term, "/two", "b");
    assert!(append(&b, "n0", term, vec![second]).await.ok);
    b.reconsider_writer(7, Instant::now(), &[report("n0", 2), report("n1", 2)]);
    assert_eq!(b.serving.lock().unwrap()["n0"].until(), Some(until));
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_dead_writer_gets_a_full_lease_before_takeover_and_a_minority_cannot_continue() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(&dir.path().join("n1"), "n1").await;
    let c = open_node(&dir.path().join("n2"), "n2").await;
    end_loops(&b);
    end_loops(&c);
    let mut peers = b.peers();
    peers[1].addr = b.bound_peer_addr().unwrap().to_string();
    peers[2].addr = c.bound_peer_addr().unwrap().to_string();
    b.apply_membership_local(peers.clone(), 1);
    c.apply_membership_local(peers, 1);
    b.ingest_heartbeat(beat("n0", 0)).await;
    b.ingest_heartbeat(beat("n2", 0)).await;
    let original = b.state.read().unwrap().term;
    let lease = b.cfg.lease_timeout;
    let end = Instant::now();
    let start = end - lease;
    {
        let mut serving = b.serving.lock().unwrap();
        let w = serving.entry("n0".to_owned()).or_default();
        assert!(w.failed(start, lease, 0).is_none());
        assert!(w.failed(end - Duration::from_nanos(1), lease, 0).is_none());
    }
    assert_eq!(b.cluster_role().1, "n0");
    assert!(matches!(b.create_inner("/too-early", vec![0], 0, false).await, Err(BackendError::NoLeader)));
    assert_eq!(b.state.read().unwrap().term, original);
    assert_eq!(b.serving.lock().unwrap().get_mut("n0").unwrap().failed(end, lease, 0), Some((lease, 3, lease)));
    assert_eq!(b.cluster_role().1, "n1");
    assert_eq!(b.create_inner("/after", vec![1], 0, false).await.unwrap(), 1);
    assert_eq!(c.store.current_revision(), 1);
    // No response from the former writer may be inferred from our own
    // successful write to the remaining voter.
    assert_eq!(b.cluster_role().1, "n1");
    StorageBackend::stop(&c).await;
    b.state.write().unwrap().alive.retain(|id, _| id == "n1");
    assert!(!b.cluster_role().0);
    assert!(matches!(b.ensure_writer_synced().await, Err(BackendError::NoLeader)));
    assert_eq!(b.store.current_revision(), 1);
    StorageBackend::stop(&b).await;
}

#[test]
fn idle_heartbeat_floor_raises_production_ticks_without_starving_short_test_leases() {
    // Production leases (>= 1s): raise <=100ms/200ms up to 250ms floor; preserve >=250ms.
    assert_eq!(
        effective_heartbeat_interval(Duration::from_millis(100), Duration::from_secs(15)),
        Duration::from_millis(250)
    );
    assert_eq!(
        effective_heartbeat_interval(Duration::from_millis(200), Duration::from_secs(2)),
        Duration::from_millis(250)
    );
    assert_eq!(
        effective_heartbeat_interval(Duration::from_millis(500), Duration::from_secs(15)),
        Duration::from_millis(500)
    );
    // Short election-test leases (< 1s): preserve at least 4 heartbeats per lease.
    assert_eq!(
        effective_heartbeat_interval(Duration::from_millis(50), Duration::from_millis(300)),
        Duration::from_millis(75)
    );
    assert_eq!(
        effective_heartbeat_interval(Duration::from_millis(80), Duration::from_millis(600)),
        Duration::from_millis(150)
    );
    // DSN parsing raises 100ms/200ms to 250ms under normal leases.
    let cfg = parse_quasar_dsn(
        "quasar:///tmp/hb-floor?node-id=a&heartbeat-interval=100ms&lease-timeout=15s",
    )
    .unwrap();
    assert_eq!(cfg.heartbeat_interval, Duration::from_millis(250));
}

#[tokio::test]
async fn catch_up_confirmed_times_out_within_budget_when_pull_mu_held_and_succeeds_on_push() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n2");
    c.rpc_timeout = Duration::from_millis(150);
    let b = QuasarBackend::open(c).await.unwrap();
    end_loops(&b);
    assert!(append(&b, "n0", 3, vec![]).await.ok);
    assert!(b.read_follower().is_some());

    // 1. Follower branch: pull_mu is held and applied revision never reaches target.
    // The read's remaining RPC budget bounds the wait on either branch.
    let held = b.pull_mu.lock().await;
    let started = Instant::now();
    let err = tokio::time::timeout(
        Duration::from_secs(1),
        b.catch_up_confirmed("other-responder", 5, read_mode(&b)),
    )
    .await
    .expect("catch_up_confirmed hung instead of timing out within budget");
    let elapsed = started.elapsed();
    assert!(matches!(err, Err(BackendError::NoLeader)), "{err:?}");
    assert!(
        elapsed >= Duration::from_millis(130) && elapsed < Duration::from_millis(600),
        "expected timeout near 150ms budget, got {elapsed:?}"
    );
    assert!(b.pull_mu.try_lock().is_err());

    // 2. Follower branch: applied >= target arrives via push within budget.
    // Must succeed immediately without waiting for pull_mu or the deadline.
    let b_push = Arc::clone(&b);
    let waiter = tokio::spawn(async move {
        b_push
            .catch_up_confirmed("other-responder", 1, read_mode(&b_push))
            .await
    });
    tokio::time::sleep(Duration::from_millis(25)).await;
    let rec = entry(&b, 3, "/pushed-fast", "ok");
    let push_started = Instant::now();
    assert!(append(&b, "n0", 3, vec![rec]).await.ok);
    tokio::time::timeout(Duration::from_millis(200), waiter)
        .await
        .expect("catch_up_confirmed did not wake immediately on push")
        .unwrap()
        .unwrap();
    assert!(push_started.elapsed() < Duration::from_millis(100));
    assert!(b.pull_mu.try_lock().is_err());

    // 3. Non-follower branch (e.g. writer rotated / self has no matching read_follower):
    // waiting on pull_mu still spends the original round budget.
    b.state.write().unwrap().current_writer = "n2".to_string();
    assert!(b.read_follower().is_none());
    let started = Instant::now();
    let err = tokio::time::timeout(
        Duration::from_secs(1),
        b.catch_up_confirmed("other-responder", 5, read_mode(&b)),
    )
    .await
    .expect("non-follower catch_up_confirmed hung behind pull_mu");
    let elapsed = started.elapsed();
    assert!(matches!(err, Err(BackendError::NoLeader)), "{err:?}");
    assert!(
        elapsed >= Duration::from_millis(130) && elapsed < Duration::from_millis(600),
        "expected non-follower timeout near 150ms budget, got {elapsed:?}"
    );

    drop(held);
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn sync_rpc_against_silent_peer_releases_pull_mu_within_rpc_timeout() {
    let silent = silent_peer().await;

    // Test both cold (local_rev == 0, want_ack == true) and steady-state
    // (local_rev > 0, incremental sync) pulls against a silent peer.
    for seed_rev in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut c = cfg(dir.path(), "n2");
        c.rpc_timeout = Duration::from_millis(200);
        let b = QuasarBackend::open(c).await.unwrap();
        end_loops(&b);
        if seed_rev {
            let rec = entry(&b, 3, "/seed", "v1");
            b.store.commit_records_async(vec![rec]).await.unwrap();
        }

        let started = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            b.catch_up_from(&silent, 5, false),
        )
        .await
        .expect("sync_rpc hung past timeout bound");
        let elapsed = started.elapsed();
        assert!(matches!(res, Err(BackendError::NoLeader)), "{res:?}");
        assert!(
            elapsed < Duration::from_millis(550),
            "sync_rpc (seed_rev={seed_rev}) held pull_mu for {elapsed:?} (> 1x rpc_timeout=200ms)"
        );
        assert!(
            b.pull_mu.try_lock().is_ok(),
            "pull_mu remained locked after sync_rpc timed out"
        );
        StorageBackend::stop(&b).await;
    }
}

#[tokio::test]
async fn catch_up_confirmed_bounds_own_sync_rpc_even_if_peer_acks_and_stalls() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let peer = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut socket, _)) = listener.accept().await {
            if let Ok(Some((mut frame, _))) = read_frame_async(&mut socket).await {
                if frame.flags == SYNC_WANT_ACK {
                    frame.flags = SYNC_ACCEPTED;
                    frame.payload.clear();
                    let _ = write_frame_async(&mut socket, &frame).await;
                }
            }
            held.push(socket);
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n2");
    c.rpc_timeout = Duration::from_millis(200);
    let b = QuasarBackend::open(c).await.unwrap();
    end_loops(&b);

    let started = Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        b.catch_up_confirmed(&addr, 5, read_mode(&b)),
    )
    .await
    .expect("catch_up_confirmed waited for SNAPSHOT_TRANSFER_TIMEOUT instead of rpc_timeout");
    let elapsed = started.elapsed();
    assert!(matches!(res, Err(BackendError::NoLeader)), "{res:?}");
    assert!(
        elapsed < Duration::from_millis(600),
        "catch_up_confirmed sync_rpc took {elapsed:?} (rpc_timeout=200ms)"
    );
    assert!(b.pull_mu.try_lock().is_ok());

    peer.abort();
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn peer_pool_caps_idle_sockets_and_evicts_closed_peers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let close_all = Arc::new(Notify::new());
    let close_srv = Arc::clone(&close_all);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                return;
            };
            let close_conn = Arc::clone(&close_srv);
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                loop {
                    tokio::select! {
                        _ = close_conn.notified() => return,
                        res = read_frame_async(&mut br) => {
                            let Ok(Some((req, _))) = res else {
                                return;
                            };
                            // Brief delay so all 16 burst callers overlap concurrently.
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            let out = ZapFrame {
                                msg_type: MSG_SYNC_RESP,
                                flags: 0,
                                req_id: req.req_id,
                                payload: Vec::new(),
                            };
                            if write_frame_async(br.get_mut(), &out).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });

    let t = ZapTransport::new(Duration::from_secs(2));
    let mut handles = Vec::with_capacity(16);
    for _ in 0..16 {
        let t = Arc::clone(&t);
        let addr = addr.clone();
        handles.push(tokio::spawn(async move {
            let resp = t
                .call(&addr, MSG_SYNC_REQ, vec![1], Duration::from_secs(2))
                .await
                .expect("sync call");
            assert_eq!(resp.msg_type, MSG_SYNC_RESP);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let retained = t
        .pools
        .lock()
        .unwrap()
        .get(&addr)
        .map_or(0, |v| v.len());
    assert!(
        retained <= PEER_POOL_SIZE && retained <= 4,
        "burst of 16 concurrent RPCs must retain at most PEER_POOL_SIZE ({PEER_POOL_SIZE}) idle sockets, got {retained}"
    );
    assert!(retained >= 1, "at least one live socket should remain pooled");

    // Once the peer closes its side, `evict_idle_pools` must immediately drop all stale FDs.
    close_all.notify_waiters();
    tokio::time::sleep(Duration::from_millis(50)).await;
    t.evict_idle_pools();
    assert!(
        t.pools.lock().unwrap().is_empty(),
        "evict_idle_pools must reap all peer-closed sockets"
    );

    srv.abort();
    t.close().await;
}

#[test]
fn quasar_mux_lane_routing_and_pool_constants() {
    assert_eq!(PEER_POOL_SIZE, 4);
    assert!(MAX_POOL_IDLE >= Duration::from_secs(300));
    assert_eq!(mux_lane_for(MSG_HEARTBEAT_REQ), Some(MuxLane::Control));
    assert_eq!(mux_lane_for(MSG_READ_INDEX_REQ), Some(MuxLane::Control));
    assert_eq!(mux_lane_for(MSG_APPEND_REQ), Some(MuxLane::Write));
    assert_eq!(mux_lane_for(MSG_FORWARD_WRITE_REQ), Some(MuxLane::Write));
    assert_eq!(mux_lane_for(MSG_BFT_VOTE_REQ), Some(MuxLane::Write));
    assert_eq!(mux_lane_for(MSG_BFT_COMMIT_REQ), Some(MuxLane::Write));
    assert_eq!(mux_lane_for(MSG_SYNC_REQ), None);
    assert_eq!(mux_lane_for(MSG_BFT_SYNC_REQ), None);
    assert_eq!(mux_lane_for(MSG_SNAPSHOT), None);
}

#[tokio::test]
async fn write_and_bft_rpcs_multiplex_on_dedicated_lane_without_blocking_heartbeats() {
    use std::sync::atomic::AtomicUsize;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);

    let srv = tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let (rh, wh) = s.into_split();
            let writer = Arc::new(AsyncMutex::new(wh));
            tokio::spawn(async move {
                let mut br = BufReader::new(rh);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    let writer = Arc::clone(&writer);
                    tokio::spawn(async move {
                        let resp_type = match req.msg_type {
                            MSG_HEARTBEAT_REQ => MSG_HEARTBEAT_RESP,
                            MSG_READ_INDEX_REQ => MSG_READ_INDEX_RESP,
                            MSG_APPEND_REQ => MSG_APPEND_RESP,
                            MSG_FORWARD_WRITE_REQ => MSG_FORWARD_WRITE_RESP,
                            MSG_BFT_VOTE_REQ => MSG_BFT_VOTE_RESP,
                            MSG_BFT_COMMIT_REQ => MSG_BFT_COMMIT_RESP,
                            other => other,
                        };
                        let out = ZapFrame {
                            msg_type: resp_type,
                            flags: 0,
                            req_id: req.req_id,
                            payload: req.payload,
                        };
                        let mut wg = writer.lock().await;
                        let _ = write_frame_async(&mut *wg, &out).await;
                    });
                }
            });
        }
    });

    let t = ZapTransport::new(Duration::from_secs(2));
    let write_types = [
        (MSG_APPEND_REQ, MSG_APPEND_RESP),
        (MSG_FORWARD_WRITE_REQ, MSG_FORWARD_WRITE_RESP),
        (MSG_BFT_VOTE_REQ, MSG_BFT_VOTE_RESP),
        (MSG_BFT_COMMIT_REQ, MSG_BFT_COMMIT_RESP),
    ];
    let mut handles = Vec::with_capacity(48);
    for i in 0..32u32 {
        let t = Arc::clone(&t);
        let addr = addr.clone();
        let (req_type, want_resp) = write_types[(i as usize) % write_types.len()];
        handles.push(tokio::spawn(async move {
            let payload = i.to_le_bytes().to_vec();
            let resp = t
                .call(&addr, req_type, payload.clone(), Duration::from_secs(2))
                .await
                .expect("write/bft mux call");
            assert_eq!(resp.msg_type, want_resp);
            assert_eq!(resp.payload, payload);
        }));
    }
    for i in 0..16u32 {
        let t = Arc::clone(&t);
        let addr = addr.clone();
        let (req_type, want_resp) = if i % 2 == 0 {
            (MSG_HEARTBEAT_REQ, MSG_HEARTBEAT_RESP)
        } else {
            (MSG_READ_INDEX_REQ, MSG_READ_INDEX_RESP)
        };
        handles.push(tokio::spawn(async move {
            let payload = i.to_be_bytes().to_vec();
            let resp = t
                .call(&addr, req_type, payload.clone(), Duration::from_secs(2))
                .await
                .expect("control mux call");
            assert_eq!(resp.msg_type, want_resp);
            assert_eq!(resp.payload, payload);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    assert_eq!(
        accepts.load(Ordering::SeqCst),
        2,
        "control and write/BFT RPCs must share exactly 2 persistent multiplexed TCP connections"
    );
    assert!(
        t.pools.lock().unwrap().is_empty(),
        "multiplexed write/BFT RPCs must not touch the dedicated sync socket pool"
    );

    srv.abort();
    t.close().await;
}

#[tokio::test]
async fn default_open_rejects_retired_2380_listener_while_compat_enforces_mtls_on_non_loopback() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "evo");
    c.listen_addr = "127.0.0.1:2380".into();
    c.advertise_addr = "127.0.0.1:2380".into();
    c.peers = vec![peer("evo", "127.0.0.1:2380"), peer("dgx", "127.0.0.1:1")];
    c.quorum = 2;

    let err = match QuasarBackend::open(c.clone()).await {
        Ok(_) => panic!("QuasarBackend::open must reject :2380 when compat_2380=false"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains(":2380") && err.contains(":9999"), "{err}");

    // Even with compat_2380=true, non-loopback plaintext :2380 MUST remain refused.
    let mut non_lo = c;
    non_lo.listen_addr = "0.0.0.0:2380".into();
    let tls_err = match QuasarBackend::open_with_compat(non_lo, true).await {
        Ok(_) => panic!("non-loopback :2380 must reject plaintext even with compat_2380=true"),
        Err(e) => e.to_string(),
    };
    assert!(tls_err.contains("Pure-PQ mTLS 1.3"), "{tls_err}");
}

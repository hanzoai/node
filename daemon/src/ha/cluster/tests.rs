// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What a quorum member promises and how it behaves when a peer goes quiet:
//! the term and vote survive a restart, a member answers appends while a pull
//! waits on a silent peer, a snapshot never takes it below its own height, and
//! a request that may have been applied is never sent twice.

use super::*;
use crate::ha::backend::StorageBackend;
use crate::ha::mtls::fixture;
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
        tls: crate::ha::mtls::fixture::tls(id),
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

/// The member `id`, on a listener of its own, behind PQ mTLS: each connection is
/// handed to `serve` once the handshake is done.
async fn tls_peer<F, Fut>(id: &'static str, serve: F) -> String
where
    F: Fn(tokio_rustls::server::TlsStream<TcpStream>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let acceptor = fixture::acceptor(id);
    let serve = Arc::new(serve);
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (acceptor, serve) = (acceptor.clone(), Arc::clone(&serve));
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(s).await {
                    serve(tls).await;
                }
            });
        }
    });
    addr
}

/// A transport for `n0` that can dial `n1`.
fn transport() -> Arc<ZapTransport> {
    let tls = MeshTls::open("n0", &[peer("n1", "127.0.0.1:1")], &fixture::tls("n0")).unwrap();
    ZapTransport::new(Duration::from_millis(500), Some(Arc::new(tls)))
}

/// Answers every sync request with `resp`, as the member `n1`.
async fn sync_peer(resp: SyncResp) -> String {
    tls_peer("n1", move |s| {
        let resp = resp.clone();
        async move {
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
        }
    })
    .await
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
        tokio::spawn(async move { b.catch_up_from(&peer("n1", &silent), 5, false).await })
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

    b.catch_up_from(&peer("n1", &addr), 5, true).await.unwrap();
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
    let t = transport();
    let addr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    match t
        .call_once(&peer("n1", &addr), MSG_HEARTBEAT_REQ, heartbeat_payload(), Duration::from_millis(500))
        .await
    {
        Err(f) => assert_eq!(f.fate, Fate::NotSent),
        Ok(_) => panic!("answered by nobody"),
    }
}

#[tokio::test]
async fn a_request_that_was_written_is_marked_unknown_when_the_reply_is_lost() {
    let addr = tls_peer("n1", |s| async move {
        let mut br = BufReader::new(s);
        let _ = read_frame_async(&mut br).await;
        // Closed without a reply.
    })
    .await;
    let t = transport();
    match t
        .call_once(&peer("n1", &addr), MSG_HEARTBEAT_REQ, heartbeat_payload(), Duration::from_millis(500))
        .await
    {
        Err(f) => assert_eq!(f.fate, Fate::Unknown),
        Ok(_) => panic!("answered by a peer that closes"),
    }
}

#[tokio::test]
async fn a_connection_the_peer_closed_is_not_reused() {
    let addr = tls_peer("n1", |s| async move {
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
    })
    .await;
    let t = transport();
    let n1 = peer("n1", &addr);
    let timeout = Duration::from_millis(500);
    assert!(t.call_once(&n1, MSG_HEARTBEAT_REQ, heartbeat_payload(), timeout).await.is_ok());
    tokio::time::sleep(Duration::from_millis(150)).await;
    // Writing into the closed connection would succeed and the read would fail
    // after the request had left: not a fate a non-idempotent caller can use.
    assert!(
        t.call_once(&n1, MSG_HEARTBEAT_REQ, heartbeat_payload(), timeout).await.is_ok(),
        "a request was written into a connection the peer had already closed"
    );
}

// ── The mesh is authenticated ────────────────────────────────────────────────

use crate::ha::quasar_zap::{build_pure_pq_client_connector, build_pure_pq_crypto_provider};
use crate::ha::zap::BinWriter;
use rustls::RootCertStore;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

/// Waits for `what` to hold, up to ten seconds.
async fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..200 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never happened: {what}");
}

/// A free loopback address.
fn free_addr() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

/// `n` members on loopback, each with its own certificate from the test cluster CA.
async fn mesh(n: usize) -> (Vec<tempfile::TempDir>, Vec<Arc<QuasarBackend>>) {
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
                tls: fixture::tls(&ids[i]),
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
    (dirs, nodes)
}

fn append_frame(b: &QuasarBackend, writer: &str, term: u64, key: &str) -> ZapFrame {
    ZapFrame {
        msg_type: MSG_APPEND_REQ,
        flags: 0,
        req_id: 7,
        payload: encode_append_req(&AppendReq {
            writer_id: writer.to_string(),
            term,
            prev_rev: b.store.current_revision(),
            prev_term: 0,
            records: vec![entry(b, term, key, "1")],
        }),
    }
}

/// Sends `frame` to a mesh listener over `stream` and returns what came back.
async fn exchange_over<S>(stream: S, frame: &ZapFrame) -> io::Result<Option<(ZapFrame, usize)>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut br = BufReader::new(stream);
    write_frame_async(br.get_mut(), frame).await?;
    tokio::time::timeout(Duration::from_secs(3), read_frame_async(&mut br))
        .await
        .expect("the mesh left the peer hanging")
}

/// `frame` is not answered over a connection made with `bundle`.
async fn is_refused(addr: &str, server_id: &str, bundle: &QuasarZapTlsConfig, frame: &ZapFrame) {
    let Ok(stream) = fixture::dial_with(addr, server_id, bundle).await else {
        return; // Refused in the handshake.
    };
    let reply = exchange_over(stream, frame).await;
    assert!(!matches!(reply, Ok(Some(_))), "answered: {reply:?}");
}

/// Nothing from the refused peer reached the member: no term joined, no vote
/// cast, no record applied.
fn untouched(b: &Arc<QuasarBackend>, dir: &Path) {
    assert_eq!(b.status().term, 0, "a refused peer moved the term");
    assert_eq!(promised(dir), (0, String::new()), "a refused peer made the member promise");
    assert_eq!(b.store.current_revision(), 0, "a refused peer's records were applied");
}

#[tokio::test]
async fn members_replicate_an_append_and_a_heartbeat_over_mtls() {
    let (_dirs, nodes) = mesh(3).await;

    // Heartbeats: each member hears the other two, and learns their addresses.
    eventually("every member hears every other", || {
        nodes.iter().all(|n| n.cluster_role().4.len() == 3)
    })
    .await;
    for n in &nodes {
        let st = n.state.read().unwrap();
        for id in ["n0", "n1", "n2"] {
            assert!(!st.alive[id].addr.is_empty(), "{id} was heard without an address");
        }
    }

    // An append: a write made on the last member is applied on all of them.
    nodes[2].create("/mesh/k", b"v".to_vec(), 0).await.unwrap();
    for (i, n) in nodes.iter().enumerate() {
        eventually(&format!("n{i} holds the write"), || {
            n.store.get("/mesh/k", 0, false).is_ok_and(|(_, kv)| kv.is_some())
        })
        .await;
    }

    // What the members spoke over is TLS 1.3 with ML-KEM-1024: a dial that
    // negotiates anything else is refused by `MeshTls::connect`, and a member
    // answers a handshake of exactly that kind.
    let addr = nodes[0].bound_peer_addr().unwrap().to_string();
    let tls = fixture::dial(&addr, "n0", "n1").await;
    let conn = tls.get_ref().1;
    assert_eq!(conn.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    assert_eq!(
        conn.negotiated_key_exchange_group().unwrap().name(),
        rustls::NamedGroup::MLKEM1024
    );
    for n in &nodes {
        StorageBackend::stop(n).await;
    }
}

#[tokio::test]
async fn a_plaintext_client_is_refused_and_its_bytes_never_reach_the_frame_decoder() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let addr = b.bound_peer_addr().unwrap().to_string();
    // An append no member would refuse: from a configured member, a higher term.
    let frame = append_frame(&b, "n1", 50, "/plain");

    let plain = TcpStream::connect(&addr).await.unwrap();
    let reply = exchange_over(plain, &frame).await;
    assert!(!matches!(reply, Ok(Some(_))), "a plaintext client was answered: {reply:?}");
    untouched(&b, dir.path());

    // The same frame over a member's authenticated connection is applied.
    let tls = fixture::dial(&addr, "n2", "n1").await;
    let (resp, _) = exchange_over(tls, &frame).await.unwrap().unwrap();
    assert!(decode_append_resp(&resp.payload).unwrap().ok);
    assert_eq!(promised(dir.path()), (50, "n1".to_string()));
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_client_with_a_certificate_from_another_ca_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let addr = b.bound_peer_addr().unwrap().to_string();
    let frame = append_frame(&b, "n1", 50, "/foreign");

    // A certificate that names n1 and is signed by someone else's CA, from a client
    // that does trust this cluster's CA (so it gets as far as presenting it).
    let foreign = QuasarZapTlsConfig {
        ca_pem: Some(fixture::cluster().ca_pem().to_string()),
        ..fixture::Authority::new("another-cluster").bundle("n1")
    };
    is_refused(&addr, "n2", &foreign, &frame).await;
    untouched(&b, dir.path());
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_client_with_a_classical_certificate_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let addr = b.bound_peer_addr().unwrap().to_string();
    let frame = append_frame(&b, "n1", 50, "/classical");
    let p256 = rcgen::generate_simple_self_signed(vec!["n1".into()]).unwrap();

    // The daemon's own client refuses to hold a classical key.
    let classical = QuasarZapTlsConfig {
        cert_pem: Some(p256.cert.pem()),
        key_pem: Some(p256.key_pair.serialize_pem()),
        ..fixture::tls("n1")
    };
    let err = build_pure_pq_client_connector(&classical).err().expect("a classical key was accepted");
    assert!(err.contains("ML-DSA"), "{err}");

    // A client that would present one anyway is refused by the member: it asks for an
    // ML-DSA certificate, and the client has none to give.
    let mut roots = RootCertStore::empty();
    for c in crate::ha::quasar_zap::parse_certs_from_pem(fixture::cluster().ca_pem().as_bytes(), "ca").unwrap() {
        roots.add(c).unwrap();
    }
    let cfg = rustls::ClientConfig::builder_with_provider(build_pure_pq_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![p256.cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(p256.key_pair.serialize_der())),
        )
        .unwrap();
    let tcp = TcpStream::connect(&addr).await.unwrap();
    let name = ServerName::try_from("n2".to_string()).unwrap();
    if let Ok(stream) = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await {
        let reply = exchange_over(stream, &frame).await;
        assert!(!matches!(reply, Ok(Some(_))), "a classical client was answered: {reply:?}");
    }
    untouched(&b, dir.path());
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_valid_certificate_that_names_no_member_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let addr = b.bound_peer_addr().unwrap().to_string();
    let frame = append_frame(&b, "n1", 50, "/stranger");

    // Signed by the cluster CA, for a node that is not a member.
    is_refused(&addr, "n2", &fixture::tls("stranger"), &frame).await;
    // A member's own certificate does not let it speak as another member either:
    // its frames are checked against it (below), and a certificate naming this
    // node itself is not a peer.
    is_refused(&addr, "n2", &fixture::tls("n2"), &frame).await;
    untouched(&b, dir.path());
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_valid_certificate_cannot_speak_for_another_member() {
    let dir = tempfile::tempdir().unwrap();
    let b = open_node(dir.path(), "n2").await;
    let addr = b.bound_peer_addr().unwrap().to_string();

    // Authenticated as n1, an append that says it is from n0.
    let spoofed = append_frame(&b, "n0", 77, "/spoofed");
    let tls = fixture::dial(&addr, "n2", "n1").await;
    let reply = exchange_over(tls, &spoofed).await;
    assert!(!matches!(reply, Ok(Some(_))), "a spoofed append was answered: {reply:?}");
    untouched(&b, dir.path());

    // So is a heartbeat claiming to be n0, one claiming nobody, and one inventing a
    // member that is not configured.
    for from in ["n0", "", "!evil"] {
        let hb = ZapFrame {
            msg_type: MSG_HEARTBEAT_REQ,
            flags: 0,
            req_id: 8,
            payload: encode_heartbeat(&HeartbeatMsg {
                node_id: from.into(),
                addr: "127.0.0.1:9".into(),
                term: 5,
                ..Default::default()
            }),
        };
        let tls = fixture::dial(&addr, "n2", "n1").await;
        let reply = exchange_over(tls, &hb).await;
        assert!(!matches!(reply, Ok(Some(_))), "a spoofed heartbeat was answered: {reply:?}");
    }
    {
        let st = b.state.read().unwrap();
        assert_eq!(
            st.alive.keys().cloned().collect::<Vec<_>>(),
            vec!["n2".to_string()],
            "a spoofed heartbeat added a member"
        );
    }
    untouched(&b, dir.path());

    // The same member, speaking for itself, is answered and followed.
    let honest = append_frame(&b, "n1", 77, "/honest");
    let tls = fixture::dial(&addr, "n2", "n1").await;
    let (resp, _) = exchange_over(tls, &honest).await.unwrap().unwrap();
    assert!(decode_append_resp(&resp.payload).unwrap().ok);
    assert_eq!(promised(dir.path()), (77, "n1".to_string()));
    StorageBackend::stop(&b).await;
}

#[test]
fn the_frames_that_name_a_sender_are_the_four_the_member_acts_on() {
    let hb = encode_heartbeat(&HeartbeatMsg {
        node_id: "n1".into(),
        ..Default::default()
    });
    let ap = encode_append_req(&AppendReq {
        writer_id: "n1".into(),
        ..Default::default()
    });
    for (ty, payload) in [(MSG_HEARTBEAT_REQ, &hb), (MSG_APPEND_REQ, &ap)] {
        assert_eq!(frame_sender(ty, payload).unwrap().as_deref(), Some("n1"));
    }
    let mut named = BinWriter::with_capacity(8);
    named.str("n1");
    for ty in [MSG_BFT_VOTE_REQ, MSG_BFT_COMMIT_REQ] {
        assert_eq!(frame_sender(ty, &named.buf).unwrap().as_deref(), Some("n1"));
    }
    // Frames that name no sender, and one that names a sender it cannot be read from.
    for ty in [MSG_SYNC_REQ, MSG_READ_INDEX_REQ, MSG_SNAPSHOT, MSG_FORWARD_WRITE_REQ, MSG_BFT_SYNC_REQ] {
        assert_eq!(frame_sender(ty, &named.buf).unwrap(), None);
    }
    assert!(frame_sender(MSG_APPEND_REQ, &[1, 2]).is_err());
}

#[tokio::test]
async fn a_dial_is_refused_when_the_certificate_names_another_member() {
    // A server that answers as n2, at the address configured for n1.
    let addr = tls_peer("n2", |s| async move {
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
    })
    .await;
    let t = transport();
    match t
        .call_once(&peer("n1", &addr), MSG_HEARTBEAT_REQ, heartbeat_payload(), Duration::from_secs(2))
        .await
    {
        Err(f) => assert_eq!(f.fate, Fate::NotSent, "nothing was sent to the wrong member"),
        Ok(_) => panic!("n2 answered for n1"),
    }
    // And a member nobody configured is not dialed at all.
    match t
        .call_once(&peer("n7", &addr), MSG_HEARTBEAT_REQ, heartbeat_payload(), Duration::from_secs(2))
        .await
    {
        Err(f) => assert_eq!(f.fate, Fate::NotSent),
        Ok(_) => panic!("an unconfigured member was dialed"),
    }
}

#[tokio::test]
async fn a_heartbeat_reply_from_another_member_is_not_believed() {
    // n1's address answers the probe with a heartbeat that says it is n2.
    let addr = tls_peer("n1", |s| async move {
        let mut br = BufReader::new(s);
        while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
            let out = ZapFrame {
                msg_type: MSG_HEARTBEAT_RESP,
                flags: 0,
                req_id: req.req_id,
                payload: encode_heartbeat(&HeartbeatMsg {
                    node_id: "n2".into(),
                    addr: "127.0.0.1:9".into(),
                    term: 3,
                    ..Default::default()
                }),
            };
            if write_frame_async(br.get_mut(), &out).await.is_err() {
                return;
            }
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let mut c = cfg(dir.path(), "n0");
    c.peers = vec![peer("n0", "127.0.0.1:1"), peer("n1", &addr), peer("n2", "127.0.0.1:1")];
    let b = QuasarBackend::open(c).await.unwrap();
    b.probe_one(&peer("n1", &addr), heartbeat_payload(), Duration::from_secs(2)).await;
    assert!(
        !b.state.read().unwrap().alive.contains_key("n2"),
        "a heartbeat for n2 was taken from n1's connection"
    );
    assert!(b.is_peer_failing("n1"), "n1 answered for someone else and was not marked failed");
    StorageBackend::stop(&b).await;
}

#[tokio::test]
async fn a_node_without_the_bundle_does_not_open_the_mesh() {
    let port_addr = free_addr();
    for (what, tls) in [
        ("no bundle", QuasarZapTlsConfig::default()),
        (
            "no CA",
            QuasarZapTlsConfig {
                ca_pem: None,
                ..fixture::tls("n2")
            },
        ),
        ("another node's certificate", fixture::tls("n1")),
        ("an unreadable bundle", QuasarZapTlsConfig {
            cert_pem: None,
            cert_path: Some("/nonexistent/tls.crt".into()),
            ..fixture::tls("n2")
        }),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut c = cfg(dir.path(), "n2");
        c.listen_addr = port_addr.clone();
        c.tls = tls;
        let err = match QuasarBackend::open(c).await {
            Err(e) => e.to_string(),
            Ok(_) => panic!("{what}: the mesh opened"),
        };
        assert!(err.contains("quasar mesh"), "{what}: {err}");
        assert!(!dir.path().join(hardstate::STATE_FILE).exists(), "{what}: the node wrote state");
        assert!(
            TcpStream::connect(&port_addr).await.is_err(),
            "{what}: the node is listening on the mesh port"
        );
    }

    // A node with no mesh needs no bundle.
    let dir = tempfile::tempdir().unwrap();
    let mut solo = cfg(dir.path(), "n2");
    solo.peers = Vec::new();
    solo.listen_addr = String::new();
    solo.tls = QuasarZapTlsConfig::default();
    let b = QuasarBackend::open(solo).await.unwrap();
    assert!(b.bound_peer_addr().is_none());
    StorageBackend::stop(&b).await;
}

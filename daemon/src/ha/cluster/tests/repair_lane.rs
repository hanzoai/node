// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;

async fn request(stream: &mut TcpStream, kind: u8) -> ZapFrame {
    let (frame, _) = read_frame_async(stream).await.unwrap().unwrap();
    assert_eq!(frame.msg_type, kind);
    frame
}

async fn answer(stream: &mut TcpStream, mut frame: ZapFrame, kind: u8, payload: Vec<u8>) {
    frame.msg_type = kind;
    frame.payload = payload;
    write_frame_async(stream, &frame).await.unwrap();
}

async fn append_answer(stream: &mut TcpStream, response: AppendResp) {
    let frame = request(stream, MSG_APPEND_REQ).await;
    answer(
        stream,
        frame,
        MSG_APPEND_RESP,
        encode_append_resp(&response),
    )
    .await;
}

// Two serial peer fixtures. One refuses the CAS and cannot supply a read
// barrier. The other requests repair and stalls the snapshot response. Only
// its independent read connection can supply the missing read vote.
#[tokio::test]
async fn three_voters_can_read_during_snapshot_repair_without_acking_the_pending_cas() {
    let dir = tempfile::tempdir().unwrap();
    let refusing = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lagging = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = cfg(dir.path(), "n0");
    config.peers[1].addr = refusing.local_addr().unwrap().to_string();
    config.peers[2].addr = lagging.local_addr().unwrap().to_string();
    let b = QuasarBackend::open_with_overrides(config, HashMap::new())
        .await
        .unwrap();
    end_loops(&b);
    b.store
        .commit_records(&[
            tail(1, 1, "/a", "a"),
            tail(1, 2, "/b", "b"),
            tail(1, 3, "/lease", "old"),
        ])
        .unwrap();
    let (compact, _, _) = b.store.prepare_compact(1, 2).unwrap();
    b.store.commit_records(&[compact]).unwrap();
    b.ingest_heartbeat(beat("n1", 3)).await;
    b.ingest_heartbeat(beat("n2", 0)).await;
    let term = b.next_term(1);
    b.claim_selected_term(term, 0).await.unwrap();
    b.state.write().unwrap().writer_synced_term = term;

    tokio::time::timeout(Duration::from_secs(10), async {
        let cas = b.grouped(GroupOp::Update {
            key: "/lease".into(),
            value: b"renewed".to_vec(),
            revision: 3,
            lease: 0,
        });
        tokio::pin!(cas);
        let peers = async {
            let mut first = refusing.accept().await.unwrap().0;
            let mut normal = lagging.accept().await.unwrap().0;
            append_answer(&mut first, AppendResp::default()).await;
            append_answer(
                &mut normal,
                AppendResp {
                    need_sync: true,
                    ..Default::default()
                },
            )
            .await;
            let mut repair = lagging.accept().await.unwrap().0;
            let snapshot = request(&mut repair, MSG_SNAPSHOT).await;

            let heartbeat = async {
                let mut hb = lagging.accept().await.unwrap().0;
                let req = request(&mut hb, MSG_HEARTBEAT_REQ).await;
                let mut reply = beat("n2", 0);
                reply.term = term;
                answer(&mut hb, req, MSG_HEARTBEAT_RESP, encode_heartbeat(&reply)).await;
            };
            let target = b.peers().into_iter().find(|p| p.id == "n2").unwrap();
            let probe = b.probe_one(
                &target,
                encode_heartbeat(&beat("n0", 3)),
                Duration::from_secs(2),
            );
            let ((), reply) = tokio::join!(heartbeat, probe);
            assert_eq!(reply.unwrap().node_id, "n2");
            assert!(b.cluster_role().0);

            let barrier = async {
                let mut reads = lagging.accept().await.unwrap().0;
                let req = request(&mut reads, MSG_READ_INDEX_REQ).await;
                let payload = encode_read_index_resp(&ReadIndexResp {
                    ok: true,
                    term,
                    revision: 0,
                    writer_id: "n0".into(),
                });
                answer(&mut reads, req, MSG_READ_INDEX_RESP, payload).await;
            };
            let ((), read) = tokio::join!(barrier, b.ensure_linearizable_read());
            read.unwrap();
            assert_eq!(b.store.current_revision(), 3);
            assert!(b.write_mu.try_lock().is_err());
            (first, normal, repair, snapshot)
        };
        let (_first, mut normal, mut repair, snapshot) = tokio::select! {
            result = &mut cas => panic!("CAS answered during repair: {result:?}"),
            streams = peers => streams,
        };
        let ok = AppendResp {
            ok: true,
            term,
            revision: 3,
            ..Default::default()
        };
        answer(
            &mut repair,
            snapshot,
            MSG_APPEND_RESP,
            encode_append_resp(&ok),
        )
        .await;
        let retry = tokio::select! {
            result = &mut cas => panic!("snapshot alone decided CAS: {result:?}"),
            frame = request(&mut normal, MSG_APPEND_REQ) => frame,
        };
        answer(
            &mut normal,
            retry,
            MSG_APPEND_RESP,
            encode_append_resp(&AppendResp { revision: 4, ..ok }),
        )
        .await;
        assert!(matches!(cas.await, Ok(GroupOut::Changed(4, _, true))));
        assert_eq!(b.store.current_revision(), 4);
    })
    .await
    .expect("snapshot repair blocked control or ordinary traffic");
    b.stop().await;
}

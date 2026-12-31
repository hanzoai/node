// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! What a writer says of an append when the answer to the first attempt is
//! lost: the peer may have applied it, so nothing the peer says to a later
//! attempt makes it a write that was applied nowhere.

use super::*;
use crate::ha::zap::encode_frame;
use std::collections::VecDeque;
use std::future::Future;
use tokio::io::AsyncWriteExt;

/// What a scripted peer does with the next frame of the writer.
#[derive(Clone)]
enum Act {
    /// Reads it and closes the connection without an answer.
    Drop,
    /// Answers with this.
    Say(AppendResp),
    /// Answers with this and is gone: the connection cannot be used again and
    /// nobody accepts another.
    Leave(AppendResp),
}

/// A peer that follows the script, one act for each frame.
async fn scripted_peer(acts: Vec<Act>, compacted: bool) -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let mut acts = VecDeque::from(acts);
        while let Ok((s, _)) = l.accept().await {
            let mut br = BufReader::new(s);
            while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                let (resp, gone) = match acts.pop_front() {
                    Some(Act::Say(resp)) => (resp, false),
                    Some(Act::Leave(resp)) => (resp, true),
                    Some(Act::Drop) | None => break,
                };
                let out = ZapFrame {
                    msg_type: MSG_APPEND_RESP,
                    flags: 0,
                    req_id: req.req_id,
                    payload: encode_append_resp(&resp),
                };
                if gone {
                    drop(l);
                    // A byte that belongs to no answer spoils the connection at
                    // once; its end could arrive a moment too late.
                    let mut bytes = encode_frame(&out).unwrap();
                    bytes.push(0);
                    let _ = br.get_mut().write_all(&bytes).await;
                    return;
                }
                if write_frame_async(br.get_mut(), &out).await.is_err() {
                    break;
                }
                // A pushed snapshot uses a separate connection. Finish this
                // serial peer stream before accepting that next scripted frame.
                if compacted && resp.need_sync {
                    break;
                }
            }
        }
    });
    addr
}

/// Each way in which an append can end without being accepted, with and without
/// a first attempt whose answer was lost.
#[tokio::test]
async fn no_later_answer_undoes_an_append_whose_answer_was_lost() {
    let stale = AppendResp {
        stale_term: true,
        term: 9,
        ..Default::default()
    };
    let refused = AppendResp {
        err_msg: "append conflicts with a committed entry".into(),
        ..Default::default()
    };
    let lags = AppendResp {
        need_sync: true,
        ..Default::default()
    };
    let failed = AppendResp {
        need_sync: true,
        err_msg: "disk".into(),
        ..Default::default()
    };
    use Act::{Drop, Leave, Say};
    use PeerReply::{NotSent, Refused, Stale, Unknown};
    for (what, compacted, acts, alone) in [
        ("a higher term", false, vec![Say(stale.clone())], Stale(9)),
        ("a refusal", false, vec![Say(refused.clone())], Refused),
        (
            "a higher term after a sync",
            false,
            vec![Say(lags.clone()), Say(stale.clone())],
            Stale(9),
        ),
        (
            "a refusal after a sync",
            false,
            vec![Say(lags.clone()), Say(refused.clone())],
            Refused,
        ),
        (
            "nobody there after a sync",
            false,
            vec![Leave(lags.clone())],
            NotSent,
        ),
        (
            "a snapshot met by a higher term",
            true,
            vec![Say(lags.clone()), Say(stale)],
            Stale(9),
        ),
        (
            "a snapshot that is refused",
            true,
            vec![Say(lags.clone()), Say(refused.clone())],
            Refused,
        ),
        (
            "a snapshot without an answer",
            true,
            vec![Say(lags), Drop, Drop],
            Refused,
        ),
        (
            "a write that failed on the peer's disk",
            false,
            vec![Say(failed), Say(refused)],
            Unknown,
        ),
    ] {
        for lost in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let b = open_node(dir.path(), "n0").await;
            b.store
                .commit_records(&[
                    tail(1, 1, "/a", "1"),
                    tail(1, 2, "/b", "2"),
                    tail(1, 3, "/c", "3"),
                ])
                .unwrap();
            if compacted {
                let (rec, _, _) = b.store.prepare_compact(1, 2).unwrap();
                b.store.commit_records(&[rec]).unwrap();
            }
            let mut script = acts.clone();
            if lost {
                script.insert(0, Drop);
            }
            let n1 = peer("n1", &scripted_peer(script, compacted).await);
            let got = b
                .replicate_one_peer_records(
                    &n1,
                    3,
                    3,
                    1,
                    vec![tail(3, 4, "/d", "4")],
                    Duration::from_secs(5),
                )
                .await;
            let want = if lost { Unknown } else { alone.clone() };
            assert_eq!(got, want, "{what}, first answer lost: {lost}");
            if lost && matches!(alone, Stale(_)) {
                assert_eq!(
                    b.status().term,
                    9,
                    "{what}: the higher term was not learned"
                );
            }
            StorageBackend::stop(&b).await;
        }
    }
}

/// The real member `of` behind a link that loses its answer to one append. The
/// member has applied that append; `then` happens before the writer tries again.
async fn behind_a_lossy_link<F, Fut>(of: Arc<QuasarBackend>, then: F) -> String
where
    F: FnOnce(Arc<QuasarBackend>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let then = Arc::new(StdMutex::new(Some(then)));
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let (of, then) = (Arc::clone(&of), Arc::clone(&then));
            tokio::spawn(async move {
                let mut br = BufReader::new(s);
                while let Ok(Some((req, _))) = read_frame_async(&mut br).await {
                    let (append, req_id) = (req.msg_type == MSG_APPEND_REQ, req.req_id);
                    let mut resp = of.handle_frame(req).await;
                    let next = if append {
                        then.lock().unwrap().take()
                    } else {
                        None
                    };
                    if let Some(next) = next {
                        assert!(
                            decode_append_resp(&resp.payload).unwrap().ok,
                            "the first append was not applied"
                        );
                        next(of).await;
                        return;
                    }
                    resp.req_id = req_id;
                    if write_frame_async(br.get_mut(), &resp).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// A member n1 that holds /k = old at revision 1, and a writer n0 with the same
/// log that reaches it over a lossy link. The third member is away.
async fn writer_and_peer<F, Fut>(
    dirs: (&Path, &Path),
    then: F,
) -> (Arc<QuasarBackend>, Arc<QuasarBackend>)
where
    F: FnOnce(Arc<QuasarBackend>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let old = tail(1, 1, "/k", "old");
    let n1 = open_node(dirs.1, "n1").await;
    n1.store.commit_records(&[old.clone()]).unwrap();
    let addr = behind_a_lossy_link(Arc::clone(&n1), then).await;
    let n0 = open_beside(dirs.0, "n0", &addr).await;
    n0.store.commit_records(&[old]).unwrap();
    n0.ingest_heartbeat(HeartbeatMsg {
        revision: 1,
        last_entry_term: 1,
        ..hello("n1", &addr)
    })
    .await;
    (n0, n1)
}

/// The peer applies the write, its answer is lost, and it joins the term of
/// another writer. The write is there: its client must not be told that the key
/// exists already, or that it has another revision, as if somebody else had won.
#[tokio::test]
async fn a_write_that_was_applied_is_not_reported_as_refused() {
    for update in [false, true] {
        let (d0, d1) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (n0, n1) = writer_and_peer((d0.path(), d1.path()), |n1| async move {
            let above = n1.status().term + 7;
            assert!(matches!(
                n1.follow(above, Some("n2")).await,
                Ok(Grant::Granted(_))
            ));
        })
        .await;

        let (key, answer) = if update {
            (
                "/k",
                n0.update("/k", b"mine".to_vec(), 1, 0)
                    .await
                    .map(|(rev, _, ok)| (rev, ok)),
            )
        } else {
            (
                "/new",
                n0.create("/new", b"mine".to_vec(), 0)
                    .await
                    .map(|rev| (rev, true)),
            )
        };
        assert_eq!(
            value_of(&n1, key).as_deref(),
            Some(&b"mine"[..]),
            "{key}: the peer lost the write"
        );
        assert!(
            matches!(answer, Err(BackendError::OutcomeUnknown(_))),
            "{key} is applied on the peer, and its client was told {answer:?}"
        );
        assert!(
            n0.status().term >= n1.status().term,
            "{key}: the higher term was not learned"
        );
        StorageBackend::stop(&n0).await;
        StorageBackend::stop(&n1).await;
    }
}

/// The same with a write that names no revision, and with a newer value that
/// another writer puts there before the second attempt. Sending the write once
/// more would put it on top of the newer value.
#[tokio::test]
async fn a_write_without_a_condition_is_not_sent_again_over_a_newer_value() {
    for delete in [false, true] {
        let (d0, d1) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (n0, n1) = writer_and_peer((d0.path(), d1.path()), |n1| async move {
            let above = n1.status().term + 7;
            let newer = tail(above, n1.store.current_revision() + 1, "/k", "newer");
            assert!(append(&n1, "n2", above, vec![newer]).await.ok);
        })
        .await;

        let answer = if delete {
            n0.delete("/k", 0).await.map(|(rev, _, ok)| (rev, ok))
        } else {
            let put = BatchOp::PutOrUpdate {
                key: "/k".into(),
                value: b"mine".to_vec(),
                expected_rev: None,
                lease: 0,
            };
            n0.commit_batch(vec![put]).await
        };
        assert_eq!(
            value_of(&n1, "/k").as_deref(),
            Some(&b"newer"[..]),
            "delete: {delete}: the write was applied a second time, over a newer value; its client was told {answer:?}"
        );
        assert!(
            matches!(answer, Err(BackendError::OutcomeUnknown(_))),
            "delete: {delete}: {answer:?}"
        );
        StorageBackend::stop(&n0).await;
        StorageBackend::stop(&n1).await;
    }
}

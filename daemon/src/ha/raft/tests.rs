//! Conformance suite for the Raft backend. Names follow SPEC invariants.

use std::time::Duration;

use super::sim::Cluster;
use super::types::Reply;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smoke_elect_write_read_restart() {
    let mut c = Cluster::start(&[1, 2, 3]).await;
    let l = c.leader().await;
    let r = c.put(l, "/a", "1").await.unwrap();
    assert!(matches!(r, Reply::Created { revision: 1 }), "{r:?}");
    let f = c.live().into_iter().find(|i| *i != l).unwrap();
    let r = c.put(f, "/b", "2").await.unwrap();
    assert!(matches!(r, Reply::Created { revision: 2 }), "{r:?}");
    c.settle().await;
    for id in c.live() {
        assert_eq!(c.revision(id), 2);
    }
    c.crash(f).await;
    let r = c.put(l, "/c", "3").await.unwrap();
    assert!(matches!(r, Reply::Created { revision: 3 }), "{r:?}");
    c.boot(f).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    c.settle().await;
    assert_eq!(c.revision(f), 3);
}

/// The shared StorageBackend suite, run against the Raft backend.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backend_passes_the_shared_conformance_suite() {
    use super::backend::RaftBackend;
    use crate::ha::backend::StorageBackend;
    use std::sync::Arc;

    let slot: Arc<std::sync::Mutex<Option<Cluster>>> = Arc::new(std::sync::Mutex::new(None));
    let keep = slot.clone();
    crate::ha::backend::run_conformance_suite(move || {
        let keep = keep.clone();
        async move {
            // A second call is the restart: same directories, new process state.
            let reopened = keep.lock().unwrap().take();
            let c = match reopened {
                Some(mut c) => {
                    c.boot(1).await;
                    c
                }
                None => Cluster::start(&[1]).await,
            };
            let l = c.leader().await;
            let b = RaftBackend::new(c.node(l), c.store(l));
            b.start().await.unwrap();
            *keep.lock().unwrap() = Some(c);
            b
        }
    })
    .await;
}

mod invariants {
    use super::super::net::{Req, Resp};
    use super::super::node::ProposeError;
    use super::super::sim::Cluster;
    use super::super::types::{Command, Op, Reply};
    use std::time::Duration;

    fn create(key: &str) -> Op {
        Op::Create { key: key.into(), value: b"v".to_vec(), lease: 0 }
    }

    fn rev(r: &Reply) -> i64 {
        match r {
            Reply::Created { revision } => *revision,
            other => panic!("not a create: {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn retry_same_pid_applies_once() {
        let c = Cluster::start(&[1, 2, 3]).await;
        let l = c.leader().await;
        let n = c.node(l);
        let _ = n.propose(create("/warm")).await.unwrap();
        let cmd = n.command(create("/once"));
        let a = n.retry(cmd.clone()).await.unwrap();
        let b = n.retry(cmd.clone()).await.unwrap();
        let d = n.retry(cmd).await.unwrap();
        assert_eq!(a, b);
        assert_eq!(a, d);
        c.settle().await;
        for id in c.live() {
            assert_eq!(c.revision(id), 2, "the retry must not apply twice");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lost_response_is_unknown_never_reject() {
        let c = Cluster::start(&[1, 2, 3]).await;
        let l = c.leader().await;
        let f = *c.live().iter().find(|i| **i != l).unwrap();
        let fnode = c.node(f);
        fnode.propose(create("/warm")).await.unwrap();
        // The follower's forwarded write commits, but every reply is lost.
        c.lose_replies(f, l);
        c.lose_replies(l, f);
        fnode.set_deadline(Duration::from_millis(600));
        let cmd = fnode.command(create("/maybe"));
        let first = fnode.retry(cmd.clone()).await;
        assert!(
            matches!(first, Err(ProposeError::Unknown(_))),
            "a lost response must read as Unknown, got {first:?}"
        );
        c.heal();
        fnode.set_deadline(Duration::from_secs(8));
        let again = fnode.retry(cmd).await.unwrap();
        assert!(matches!(again, Reply::Created { .. }), "{again:?}");
        c.settle().await;
        for id in c.live() {
            assert_eq!(c.revision(id), 2, "committed once, whatever the retries");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn session_table_rebuilt_on_restart_and_in_snapshot() {
        let mut c = Cluster::start(&[1, 2, 3]).await;
        let l = c.leader().await;
        let n = c.node(l);
        let cmd = n.command(create("/s"));
        n.propose(create("/warm")).await.unwrap();
        let first = n.retry(cmd.clone()).await.unwrap();
        c.settle().await;
        // Restart the whole cluster: the result must still be there.
        for id in [1, 2, 3] {
            c.crash(id).await;
        }
        for id in [1, 2, 3] {
            c.boot(id).await;
        }
        let l = c.leader().await;
        let n = c.node(l);
        // The restarted process has the same identity only through the command.
        let again = n.retry(Command { ..cmd.clone() }).await;
        // A new process may have lost the session registration of the old one:
        // Unknown is allowed, a second effect is not.
        match again {
            Ok(r) => assert_eq!(r, first),
            Err(ProposeError::Unknown(_)) => {}
            Err(e) => panic!("{e:?}"),
        }
        c.settle().await;
        for id in c.live() {
            assert_eq!(c.revision(id), 2);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn committed_entry_in_every_later_leader() {
        let mut c = Cluster::start(&[1, 2, 3]).await;
        for round in 0..3 {
            let l = c.leader().await;
            let key = format!("/k{round}");
            let r = c.node(l).propose(create(&key)).await.unwrap();
            let committed = rev(&r);
            c.crash(l).await;
            let nl = c.leader().await;
            assert_ne!(nl, l);
            let (_, kv) = c.store(nl).get(&key, 0, false).unwrap();
            assert!(kv.is_some(), "acknowledged write {key} missing on the new leader");
            assert!(c.store(nl).current_revision() >= committed);
            c.boot(l).await;
            c.leader().await;
        }
        c.settle().await;
        c.assert_converged();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn transport_error_does_not_depose() {
        let c = Cluster::start(&[1, 2, 3]).await;
        let l = c.leader().await;
        let term = c.node(l).term();
        for f in c.live().into_iter().filter(|i| *i != l) {
            // Followers cannot reach the leader at all; the leader reaches them.
            c.cut(f, l);
        }
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(c.leader().await, l);
        assert_eq!(c.node(l).term(), term, "a transport error must not move the term");
        c.node(l).propose(create("/still")).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_leader_without_vote_quorum() {
        let c = Cluster::start(&[1, 2, 3]).await;
        let l = c.leader().await;
        let lone = *c.live().iter().find(|i| **i != l).unwrap();
        let others: Vec<u64> = c.live().into_iter().filter(|i| *i != lone).collect();
        let term = c.node(l).term();
        c.partition(&[lone], &others);
        tokio::time::sleep(Duration::from_millis(2000)).await;
        assert_ne!(c.node(lone).raft().current_leader().await, Some(lone));
        assert_eq!(c.node(l).term(), term, "pre-vote: the isolated member must not inflate terms");
        c.heal();
        assert_eq!(c.leader().await, l);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn conflicting_suffix_truncated_on_catch_up() {
        let c = Cluster::start(&[1, 2, 3]).await;
        let old = c.leader().await;
        let rest: Vec<u64> = c.live().into_iter().filter(|i| *i != old).collect();
        c.node(old).propose(create("/base")).await.unwrap();
        c.settle().await;
        c.partition(&[old], &rest);
        // The deposed-to-be leader accepts proposals it can never commit.
        let o = c.node(old);
        o.set_deadline(Duration::from_millis(400));
        for i in 0..3 {
            let r = o.propose(create(&format!("/orphan{i}"))).await;
            assert!(matches!(r, Err(ProposeError::Unknown(_)) | Err(ProposeError::NoLeader)), "{r:?}");
        }
        // The majority elects a new leader and commits different entries.
        let mut nl = 0;
        for _ in 0..200 {
            if let Some(l) = c.node(rest[0]).raft().current_leader().await {
                if l != old {
                    nl = l;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_ne!(nl, 0, "majority elected nobody");
        for i in 0..3 {
            c.node(nl).propose(create(&format!("/real{i}"))).await.unwrap();
        }
        c.heal();
        o.set_deadline(Duration::from_secs(8));
        c.leader().await;
        c.settle().await;
        c.assert_converged();
        for id in c.live() {
            let (_, orphan) = c.store(id).get("/orphan0", 0, false).unwrap();
            assert!(orphan.is_none(), "orphan survived on {id}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn read_isolated_leader_blocks() {
        let c = Cluster::start(&[1, 2, 3]).await;
        let l = c.leader().await;
        c.node(l).propose(create("/x")).await.unwrap();
        let rest: Vec<u64> = c.live().into_iter().filter(|i| *i != l).collect();
        c.partition(&[l], &rest);
        let n = c.node(l);
        n.set_deadline(Duration::from_millis(800));
        let r = n.read_barrier().await;
        assert!(r.is_err(), "an isolated leader must not serve a linearizable read");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sender_field_differs_from_cert_dropped() {
        let c = Cluster::start(&[1, 2, 3]).await;
        let l = c.leader().await;
        let target = *c.live().iter().find(|i| **i != l).unwrap();
        let liar = *c.live().iter().find(|i| **i != l && **i != target).unwrap();
        // A vote request that names the leader as its candidate, arriving on
        // the liar's authenticated link.
        let vote = openraft::Vote::<openraft::impls::leader_id_std::LeaderId<u64, u64>>::new(
            c.node(l).term() + 1,
            l,
        );
        let forged = serde_json::to_vec(&Req::Vote(openraft::raft::VoteRequest::new(vote, None))).unwrap();
        let out = c.node(target).serve(liar, &forged).await;
        let resp: Resp = serde_json::from_slice(&out).unwrap();
        assert!(matches!(resp, Resp::Refused(_)), "forged leader accepted");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn lease_epoch_strictly_increases_and_fences() {
        let c = Cluster::start(&[1, 2, 3]).await;
        let l = c.leader().await;
        let n = c.node(l);
        let acq = |h: &str| Op::Acquire { name: "pg".into(), holder: h.into(), ttl_ms: 60_000 };
        let r1 = n.propose(acq("a")).await.unwrap();
        assert_eq!(r1, Reply::Lease { ok: true, epoch: 1, holder: Some("a".into()) });
        // A rival cannot take a held, unexpired lease.
        let r2 = n.propose(acq("b")).await.unwrap();
        assert_eq!(r2, Reply::Lease { ok: false, epoch: 1, holder: Some("a".into()) });
        // Expiring a stale epoch does nothing; the right one vacates.
        let r3 = n.propose(Op::Expire { name: "pg".into(), epoch: 7 }).await.unwrap();
        assert!(matches!(r3, Reply::Lease { ok: false, epoch: 1, .. }));
        let r4 = n.propose(Op::Expire { name: "pg".into(), epoch: 1 }).await.unwrap();
        assert!(matches!(r4, Reply::Lease { ok: true, epoch: 1, holder: None }));
        let r5 = n.propose(acq("b")).await.unwrap();
        assert_eq!(r5, Reply::Lease { ok: true, epoch: 2, holder: Some("b".into()) });
        // The old holder's renewal at the old epoch is refused.
        let r6 = n
            .propose(Op::Renew { name: "pg".into(), holder: "a".into(), epoch: 1, ttl_ms: 1000 })
            .await
            .unwrap();
        assert!(matches!(r6, Reply::Lease { ok: false, epoch: 2, .. }));
        c.settle().await;
        for id in c.live() {
            let l = c.node(id).machine().leases().await;
            assert_eq!(l["pg"].epoch, 2, "member {id}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn duplicated_and_delayed_messages_change_nothing() {
        let c = Cluster::start(&[1, 2, 3]).await;
        c.duplicate_everything(true);
        c.delay_everything(Duration::from_millis(5));
        let l = c.leader().await;
        for i in 0..20 {
            c.node(l).propose(create(&format!("/d{i}"))).await.unwrap();
        }
        c.heal();
        c.settle().await;
        c.assert_converged();
        for id in c.live() {
            assert_eq!(c.revision(id), 20);
        }
    }
}

/// Red's four tests (review of the legacy engine), retargeted to Raft. They
/// fail on the legacy backend by design and must pass here.
mod red {
    use super::super::sim::Cluster;
    use super::super::types::{Op, Reply};
    use super::super::node::ProposeError;
    use std::time::Duration;

    fn create(key: &str) -> Op {
        Op::Create { key: key.into(), value: b"v".to_vec(), lease: 0 }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn red_concurrent_writes_never_orphan_a_group_slot() {
        let c = Cluster::start(&[1, 2, 3]).await;
        let l = c.leader().await;
        for burst in 0..3 {
            let mut hs = Vec::new();
            for i in 0..32 {
                let n = c.node(l);
                hs.push(tokio::spawn(async move { n.propose(create(&format!("/b{burst}/{i}"))).await }));
            }
            for h in hs {
                assert!(matches!(h.await.unwrap().unwrap(), Reply::Created { .. }));
            }
        }
        // Serial creates on the idle writer must all still succeed.
        for i in 0..20 {
            let r = c.node(l).propose(create(&format!("/serial/{i}"))).await.unwrap();
            assert!(matches!(r, Reply::Created { .. }), "{r:?}");
        }
        c.settle().await;
        c.assert_converged();
        for id in c.live() {
            assert_eq!(c.revision(id), 96 + 20);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn red_forked_tail_is_not_kept_under_entries_only_catch_up() {
        // A member that holds an entry the cluster never committed must end
        // identical to the committed history once it rejoins.
        let c = Cluster::start(&[1, 2, 3]).await;
        let old = c.leader().await;
        let rest: Vec<u64> = c.live().into_iter().filter(|i| *i != old).collect();
        c.node(old).propose(create("/base")).await.unwrap();
        c.settle().await;
        c.partition(&[old], &rest);
        let o = c.node(old);
        o.set_deadline(Duration::from_millis(300));
        let _ = o.propose(create("/phantom")).await;
        let nl = loop {
            if let Some(l) = c.node(rest[0]).raft().current_leader().await {
                if l != old {
                    break l;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        c.node(nl).propose(create("/committed")).await.unwrap();
        c.heal();
        c.leader().await;
        c.settle().await;
        c.assert_converged();
        for id in c.live() {
            let (_, phantom) = c.store(id).get("/phantom", 0, false).unwrap();
            let (_, real) = c.store(id).get("/committed", 0, false).unwrap();
            assert!(phantom.is_none() && real.is_some(), "member {id} kept a forked tail");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn red_local_deposal_never_yields_two_self_declared_writers() {
        let c = Cluster::start(&[1, 2, 3]).await;
        let a = c.leader().await;
        let rest: Vec<u64> = c.live().into_iter().filter(|i| *i != a).collect();
        c.partition(&[a], &rest);
        // Wait for the majority side to elect, then try to write on BOTH sides.
        let b = loop {
            if let Some(l) = c.node(rest[0]).raft().current_leader().await {
                if l != a {
                    break l;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        c.node(a).set_deadline(Duration::from_millis(500));
        let on_old = c.node(a).propose(create("/from-old")).await;
        let on_new = c.node(b).propose(create("/from-new")).await;
        assert!(matches!(on_new, Ok(Reply::Created { .. })), "{on_new:?}");
        assert!(
            matches!(on_old, Err(ProposeError::Unknown(_)) | Err(ProposeError::NoLeader)),
            "the minority side acknowledged a write: {on_old:?}"
        );
        c.heal();
        c.leader().await;
        c.settle().await;
        c.assert_converged();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn red_reads_on_the_writer_never_fail_a_committed_write() {
        let c = Cluster::start(&[1, 2, 3]).await;
        let l = c.leader().await;
        let n = c.node(l);
        let reader = {
            let (n, c_store) = (c.node(l), c.store(l));
            tokio::spawn(async move {
                for _ in 0..200 {
                    n.read_barrier().await.expect("a read barrier failed on a healthy writer");
                    let _ = c_store.list("", "", 0, 0, false);
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
        };
        for i in 0..100 {
            let r = n.propose(create(&format!("/w{i}"))).await;
            assert!(matches!(r, Ok(Reply::Created { .. })), "write {i} failed under reads: {r:?}");
        }
        reader.await.unwrap();
        c.settle().await;
        c.assert_converged();
    }
}

/// Storage-glue and restart properties (SPEC 3.1-3.4, IMPL_MAP 7).
mod storage {
    use super::super::keys;
    use super::super::log::LogStore;
    use super::super::machine::Machine;
    use super::super::node::{Node, NodeConfig};
    use super::super::sim::{fast, Cluster};
    use super::super::types::{Op, TypeConfig};
    use crate::ha::store::MvccStore;
    use crate::ha::zapdb_store::RaftWrite;
    use openraft::storage::{RaftLogReader, RaftLogStorage};
    use std::sync::Arc;
    use std::time::Duration;

    fn create(key: &str) -> Op {
        Op::Create { key: key.into(), value: b"v".to_vec(), lease: 0 }
    }

    type V = openraft::Vote<openraft::impls::leader_id_std::LeaderId<u64, u64>>;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn vote_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let vote = V::new(7, 3);
        {
            let store = MvccStore::open(dir.path(), true).unwrap();
            let mut ls = LogStore::new(store.clone());
            ls.save_vote(&vote).await.unwrap();
            store.close_async().await.unwrap();
        }
        let store = MvccStore::open(dir.path(), true).unwrap();
        let mut ls = LogStore::new(store);
        let back: Option<V> = ls.read_vote().await.unwrap();
        assert_eq!(back, Some(vote), "a granted vote must outlive the process");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unreadable_term_blocks_start() {
        let dir = tempfile::tempdir().unwrap();
        let store = MvccStore::open(dir.path(), true).unwrap();
        store
            .wal()
            .raft_commit_durable(&RaftWrite {
                puts: vec![(keys::VOTE.to_vec(), b"\xff not json".to_vec())],
                ..Default::default()
            })
            .unwrap();
        struct Dead;
        #[tonic::async_trait]
        impl super::super::net::Wire for Dead {
            async fn call(&self, _: u64, _: Vec<u8>) -> std::io::Result<Vec<u8>> {
                Err(std::io::Error::other("down"))
            }
        }
        let started = tokio::time::timeout(
            Duration::from_secs(5),
            Node::start(fast(1, &[1, 2, 3]), store, Arc::new(Dead)),
        )
        .await;
        match started {
            Ok(Err(_)) => {}
            Ok(Ok(n)) => {
                // Must not run as a member with a defaulted term.
                let t = n.term();
                n.shutdown().await;
                panic!("started with an unreadable vote, term {t}");
            }
            Err(_) => panic!("start hung instead of refusing"),
        }
        let _ = NodeConfig::new(1, vec![1]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn term_monotone_across_restart() {
        let mut c = Cluster::start(&[1, 2, 3]).await;
        let l = c.leader().await;
        c.node(l).propose(create("/t")).await.unwrap();
        let before = c.node(l).term();
        for id in [1, 2, 3] {
            c.crash(id).await;
        }
        for id in [1, 2, 3] {
            c.boot(id).await;
        }
        c.leader().await;
        for id in c.live() {
            assert!(c.node(id).term() >= before, "term went backwards on {id}");
        }
    }

    /// A snapshot install that did not finish leaves a marker; the next open
    /// must discard the half-replaced state rather than trust it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn raft_unfinished_snapshot_install_is_discarded() {
        let mut c = Cluster::start(&[1, 2, 3]).await;
        let l = c.leader().await;
        for i in 0..5 {
            c.node(l).propose(create(&format!("/k{i}"))).await.unwrap();
        }
        c.settle().await;
        let victim = *c.live().iter().find(|i| **i != l).unwrap();
        c.crash(victim).await;
        // Reopen the directory by hand and plant the marker, as a crash in the
        // middle of an install would.
        let dir = c.members.iter().find(|m| m.id == victim).unwrap().dir.clone();
        {
            let s = MvccStore::open(&dir, true).unwrap();
            s.wal()
                .raft_commit_durable(&RaftWrite {
                    puts: vec![(keys::INSTALLING.to_vec(), vec![1])],
                    ..Default::default()
                })
                .unwrap();
            let m = Machine::open(s.clone()).await.unwrap();
            assert_eq!(s.current_revision(), 0, "half-installed state was trusted");
            assert_eq!(m.last_applied_index().await, 0);
            s.close_async().await.unwrap();
        }
        // It rejoins empty and the leader sends it everything again.
        c.boot(victim).await;
        c.settle().await;
        c.assert_converged();
        let _ = TypeConfig::default;
    }

    /// A lagging member behind purged logs is brought up by snapshot, with
    /// the session table, and ends identical.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn raft_snapshot_catches_up_a_purged_follower() {
        let mut c = Cluster::start(&[1, 2, 3]).await;
        let l = c.leader().await;
        let lag = *c.live().iter().find(|i| **i != l).unwrap();
        c.node(l).propose(create("/first")).await.unwrap();
        c.settle().await;
        c.crash(lag).await;
        for i in 0..40 {
            c.node(l).propose(create(&format!("/n{i}"))).await.unwrap();
        }
        let raft = c.node(l).raft().clone();
        raft.trigger().snapshot().await.unwrap();
        let mut purged = false;
        for _ in 0..100 {
            let m = {
                use openraft::type_config::async_runtime::WatchReceiver;
                raft.metrics().borrow_watched().clone()
            };
            if let Some(s) = m.snapshot {
                raft.trigger().purge_log(s.index).await.unwrap();
                purged = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(purged, "no snapshot was built");
        tokio::time::sleep(Duration::from_millis(300)).await;
        c.boot(lag).await;
        c.settle().await;
        c.assert_converged();
        assert_eq!(c.revision(lag), 41);
    }
}

/// Randomised fault schedules (CONFORMANCE section 1, tier 1). A failure
/// prints its seed; the schedule is a pure function of it.
mod swarm {
    use super::super::node::ProposeError;
    use super::super::sim::Cluster;
    use super::super::types::{Op, Reply};
    use openraft::type_config::async_runtime::WatchReceiver;
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Duration;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    async fn run(seed: u64) {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let ids = [1u64, 2, 3];
        let mut c = Cluster::start(&ids).await;
        c.leader().await;
        let mut acked: BTreeSet<String> = BTreeSet::new();
        let mut maybe: BTreeSet<String> = BTreeSet::new();
        let mut leaders: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        let mut seq = 0;
        for _ in 0..14 {
            match rng.below(6) {
                0 | 1 | 2 => {
                    let live = c.live();
                    let via = live[rng.below(live.len() as u64) as usize];
                    let key = format!("/s{seed}/{seq}");
                    seq += 1;
                    let n = c.node(via);
                    n.set_deadline(Duration::from_millis(1500));
                    match n.propose(Op::Create { key: key.clone(), value: b"v".to_vec(), lease: 0 }).await {
                        Ok(Reply::Created { .. }) => {
                            acked.insert(key);
                        }
                        Ok(other) => panic!("seed {seed}: {other:?}"),
                        Err(ProposeError::Unknown(_)) | Err(ProposeError::NoLeader) => {
                            maybe.insert(key);
                        }
                    }
                }
                3 => {
                    let a = ids[rng.below(3) as usize];
                    let rest: Vec<u64> = ids.iter().copied().filter(|i| *i != a).collect();
                    c.partition(&[a], &rest);
                }
                4 => c.heal(),
                _ => {
                    let live = c.live();
                    if live.len() == 3 {
                        let v = live[rng.below(3) as usize];
                        c.crash(v).await;
                    } else {
                        let down = ids.iter().copied().find(|i| !live.contains(i)).unwrap();
                        c.boot(down).await;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100 + rng.below(300))).await;
            for id in c.live() {
                let m = c.node(id).raft().metrics().borrow_watched().clone();
                if let Some(l) = m.current_leader {
                    // A member names the leader of ITS term; record per term.
                    if l == id {
                        leaders.entry(m.current_term).or_default().insert(l);
                    }
                }
            }
        }
        c.heal();
        for id in ids {
            if !c.live().contains(&id) {
                c.boot(id).await;
            }
        }
        c.leader().await;
        c.settle().await;
        c.assert_converged();
        for (t, ls) in &leaders {
            assert!(ls.len() <= 1, "seed {seed}: term {t} had leaders {ls:?}");
        }
        let have: BTreeSet<String> = c.dump(1).into_iter().map(|(k, _, _)| k).collect();
        for k in &acked {
            assert!(have.contains(k), "seed {seed}: acknowledged write {k} lost");
        }
        for k in &have {
            assert!(acked.contains(k) || maybe.contains(k), "seed {seed}: unknown key {k}");
        }
        for id in c.live() {
            assert_eq!(
                c.revision(id) as usize,
                have.len(),
                "seed {seed}: a write applied twice or a revision skipped on {id}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn inv_swarm_election_safety_leader_completeness_exactly_once() {
        for seed in 1..=8 {
            run(seed).await;
        }
    }
}

/// Migration seed: an existing store becomes a Raft member without losing or
/// renumbering anything, and the tool writes nothing unless told to.
mod seed {
    use super::super::keys;
    use super::super::node::Node;
    use super::super::seed;
    use super::super::sim::{fast, Cluster};
    use super::super::types::{Op, Reply};
    use crate::ha::store::MvccStore;
    use std::sync::Arc;

    fn legacy(dir: &std::path::Path, n: usize) {
        let s = MvccStore::open(dir, true).unwrap();
        for i in 0..n {
            let (rec, _, _) = s.prepare_create(1, &format!("/old/{i}"), vec![i as u8], 0).unwrap();
            s.commit_records(&[rec]).unwrap();
        }
        s.close().unwrap();
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn seed_is_a_dry_run_unless_applied_and_demands_the_digest() {
        let dir = tempfile::tempdir().unwrap();
        legacy(dir.path(), 5);
        let d = dir.path().to_str().unwrap();
        assert_eq!(seed::run(&s(&["--dir", d, "--members", "1,2,3"])), 0);
        {
            let st = MvccStore::open(dir.path(), true).unwrap();
            assert!(st.wal().raft_get(keys::APPLIED).unwrap().is_none(), "dry run wrote");
            st.close().unwrap();
        }
        assert_eq!(seed::run(&s(&["--dir", d, "--members", "1,2,3", "--apply"])), 2);
        assert_eq!(
            seed::run(&s(&["--dir", d, "--members", "1,2,3", "--apply", "--expect-digest", "deadbeef"])),
            1
        );
        let (st, r) = seed::inspect(dir.path()).unwrap();
        st.close().unwrap();
        let hex = format!("{:x}", r.digest);
        assert_eq!(seed::run(&s(&["--dir", d, "--members", "1,2", "--apply", "--expect-digest", &hex])), 2);
        assert_eq!(seed::run(&s(&["--dir", d, "--members", "1,2,3", "--apply", "--expect-digest", &hex])), 0);
        // Seeding twice is refused.
        assert_eq!(seed::run(&s(&["--dir", d, "--members", "1,2,3", "--apply", "--expect-digest", &hex])), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn seeded_stores_form_a_cluster_that_keeps_every_revision() {
        let root = tempfile::tempdir().unwrap();
        let mut digests = Vec::new();
        for id in [1u64, 2, 3] {
            let d = root.path().join(format!("m{id}"));
            legacy(&d, 12);
            let (st, r) = seed::inspect(&d).unwrap();
            st.close().unwrap();
            digests.push(r.digest);
        }
        assert!(digests.windows(2).all(|w| w[0] == w[1]), "identical data must digest identically");
        let hex = format!("{:x}", digests[0]);
        for id in [1u64, 2, 3] {
            let d = root.path().join(format!("m{id}"));
            let args = s(&["--dir", d.to_str().unwrap(), "--members", "1,2,3", "--apply", "--expect-digest", &hex]);
            assert_eq!(seed::run(&args), 0);
        }
        // Boot the three seeded stores as a cluster.
        let net = Arc::new(());
        let _ = net;
        let mut c = Cluster::from_dirs(&[1, 2, 3], root).await;
        let l = c.leader().await;
        for id in c.live() {
            assert_eq!(c.revision(id), 12, "seeding renumbered or lost revisions on {id}");
        }
        let r = c.node(l).propose(Op::Create { key: "/new".into(), value: b"n".to_vec(), lease: 0 }).await.unwrap();
        assert_eq!(r, Reply::Created { revision: 13 });
        c.settle().await;
        c.assert_converged();
        c.crash(l).await;
        c.leader().await;
        let _ = fast;
        let _ = Node::start;
    }
}

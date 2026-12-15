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

//! A watch event cancels the server's read of the next request. The bytes it
//! has already taken must stay part of that request.

use super::*;
use tokio::io::DuplexStream;

/// A client of the real connection loop over a one byte pipe, so that a write
/// returns only when the server has taken all but the last byte of it.
async fn connect(adapter: &Arc<KeeperAdapter>) -> (TestZkClient<DuplexStream>, JoinHandle<()>) {
    let (near, far) = tokio::io::duplex(1);
    let server = tokio::spawn(handle_connection(
        far,
        Arc::clone(adapter),
        Arc::new(KeeperServerMetrics::new()),
        Arc::new(AtomicBool::new(false)),
        Arc::new(Notify::new()),
    ));
    let client = TestZkClient::handshake_stream(near, 30_000, 0, &[0u8; PASSWORD_LENGTH])
        .await
        .unwrap();
    (client, server)
}

fn heartbeat() -> Vec<u8> {
    let mut w = WireWriter::with_capacity(8);
    w.write_i32(PING_XID as i32);
    w.write_i32(OP_HEARTBEAT);
    w.into_framed()
}

#[tokio::test]
async fn a_watch_event_inside_a_length_prefix_keeps_the_frame() {
    let dir = tempfile::tempdir().unwrap();
    let dsn = format!(
        "quasar://{}?node-id=zk-cancel&sync=false",
        dir.path().display()
    );
    let backend: Arc<dyn StorageBackend> = Arc::new(
        QuasarBackend::open(parse_quasar_dsn(&dsn).unwrap())
            .await
            .unwrap(),
    );
    let adapter = KeeperAdapter::start(Arc::clone(&backend)).await.unwrap();
    let (mut writer, writer_task) = connect(&adapter).await;
    let frame = heartbeat();

    // At least `cut - 1` bytes of the prefix are with the server when the event fires.
    for cut in 2..=3 {
        let path = format!("/watched-{cut}");
        assert_eq!(writer.create(&path, b"0", 0).await.0, ZOK);
        let (mut watcher, watcher_task) = connect(&adapter).await;
        assert_eq!(watcher.get(&path, true).await.0, ZOK);

        watcher.stream.write_all(&frame[..cut]).await.unwrap();
        assert_eq!(writer.set(&path, b"1", -1).await, ZOK);
        assert_eq!(watcher.read_frame().await.0, WATCH_XID as i32);

        // The interrupted request, then the one after it.
        for part in [&frame[cut..], &frame[..]] {
            tokio::time::timeout(Duration::from_secs(5), async {
                watcher.stream.write_all(part).await.unwrap();
                let (xid, _, err, _) = watcher.read_frame().await;
                assert_eq!((xid, err), (PING_XID as i32, ZOK), "cut at {cut}");
            })
            .await
            .unwrap_or_else(|_| panic!("no reply after a cut at {cut}"));
        }
        drop(watcher);
        watcher_task.await.unwrap();
    }

    drop(writer);
    writer_task.await.unwrap();
    backend.stop().await;
}

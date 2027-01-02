//! The one local ZAP socket, `<data>/hanzo/hanzod.zap.sock`, mode 0600.
//!
//! Pure binary zero-copy ZAP (`ZAP\0` v2) only — zero `ZAP-HTTP`:
//! - RFC 6455 Binary WebSocket (`OP_BIN = 0x2`) carrying `ZAP\0` v2 RPC frames
//!   (`0x10..0x14`) and SI @ Home frames (`0x50..0x5D`).
//! - Direct stream-framed SI @ Home ZAP frames (`0x50..0x5D`, `[u32 BE len]`).
//! - Multiplexed router envelopes (`FRAME_ROUTER = 200`, `[u32 LE len]`) for Dev sessions.

use crate::daemon::{Daemon, Via};
use crate::paths;
use crate::table::Reply;
use crate::zap::{self, FRAME_ROUTER};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::{UnixListener as Listener, UnixStream as Stream};
#[cfg(not(unix))]
use tokio::net::{TcpListener as Listener, TcpStream as Stream};

/// One resident per brand and Linux network namespace, even across users,
/// private home directories and different HTTP ports. The kernel drops the
/// abstract address on exit, including a crash. No PID files or polling.
#[cfg(target_os = "linux")]
pub(crate) fn claim(brand: crate::brand::Brand) -> io::Result<std::os::unix::net::UnixDatagram> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};

    let name = brand.daemon_name();
    let addr = SocketAddr::from_abstract_name(format!("ai.hanzo.{name}").as_bytes())?;
    UnixDatagram::bind_addr(&addr).map_err(|err| {
        if err.kind() == io::ErrorKind::AddrInUse {
            io::Error::new(err.kind(), format!("{name} is already running"))
        } else {
            err
        }
    })
}

/// Exclusive non-blocking `flock(LOCK_EX | LOCK_NB)` guard held for the
/// lifetime of a Unix `hanzod` listener so concurrent `launchd`/Desktop
/// launches can never race and unlink each other's live socket.
#[cfg(unix)]
pub(crate) struct SocketLock {
    file: std::fs::File,
}

#[cfg(unix)]
impl Drop for SocketLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Bound local ZAP listener paired with its single-daemon Unix lock guard.
pub struct BoundListener {
    listener: Listener,
    #[cfg(unix)]
    _lock: Option<SocketLock>,
}

impl From<Listener> for BoundListener {
    fn from(listener: Listener) -> Self {
        Self {
            listener,
            #[cfg(unix)]
            _lock: None,
        }
    }
}

#[cfg(unix)]
pub(crate) fn lock_path_for(socket_path: &Path) -> PathBuf {
    socket_path.with_file_name("hanzod.lock")
}

#[cfg(unix)]
pub(crate) fn acquire_lock(lock_path: &Path) -> io::Result<SocketLock> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    if let Some(dir) = lock_path.parent() {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).ok();
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .open(lock_path)?;

    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if err.kind() == io::ErrorKind::WouldBlock {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!(
                    "another hanzod already holds exclusive lock {}",
                    lock_path.display()
                ),
            ));
        }
        return Err(err);
    }

    let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    let _ = file.set_len(0);
    let _ = write!(file, "{}\n", std::process::id());
    Ok(SocketLock { file })
}

/// Makes the folder of `path` one that only this user can enter, or says why it is not.
#[cfg(unix)]
fn private_folder(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let refuse = |why: String| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} cannot hold a private socket: {why}", dir.display()),
        )
    };
    std::fs::create_dir_all(dir)?;
    let meta = std::fs::metadata(dir)?;
    // A folder like /tmp is shared on purpose. It is refused, not closed to everyone else.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o1000 != 0 {
        return Err(refuse("it is not this user's own folder".into()));
    }
    if meta.mode() & 0o777 != 0o700 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| refuse(e.to_string()))?;
    }
    Ok(())
}

/// Bind a Unix socket that only this user can reach, refusing if another process answers
/// on it. The folder is private before the socket exists, so the socket is never open to
/// others, not even before its own mode is set. The umask stays out of it: it belongs to
/// the whole process, and a folder another thread makes meanwhile would lose its x bit.
#[cfg(unix)]
pub(crate) async fn bind_private(path: &Path) -> io::Result<Listener> {
    private_folder(path)?;
    if Stream::connect(path).await.is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("another hanzod is already serving {}", path.display()),
        ));
    }
    let _ = std::fs::remove_file(path);
    let listener = Listener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Bind a Unix socket at `path`, acquiring the sibling `hanzod.lock` exclusive
/// non-blocking `flock` BEFORE checking or removing the socket path.
#[cfg(unix)]
pub(crate) async fn bind_at(path: &Path) -> io::Result<BoundListener> {
    private_folder(path)?;
    let lock = acquire_lock(&lock_path_for(path))?;
    let listener = bind_private(path).await?;
    Ok(BoundListener {
        listener,
        _lock: Some(lock),
    })
}

/// Bind the socket, refusing if another hanzod already holds the lock or answers on it.
#[cfg(unix)]
pub async fn bind() -> io::Result<BoundListener> {
    bind_at(&paths::socket()).await
}

#[cfg(not(unix))]
pub async fn bind() -> io::Result<BoundListener> {
    let path = paths::socket();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    Ok(BoundListener::from(Listener::bind("127.0.0.1:0").await?))
}

#[cfg(unix)]
pub async fn serve(l: impl Into<BoundListener>, d: Arc<Daemon>) {
    let bound = l.into();
    let me = unsafe { libc::geteuid() };
    loop {
        let (conn, _) = match bound.listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                crate::proc::rate_limited_eprintln(
                    "socket.accept",
                    &format!("hanzod socket accept error: {e}"),
                );
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        // Belt over the 0600 mode: only this user's processes are served.
        if conn.peer_cred().map(|c| c.uid() != me).unwrap_or(true) {
            continue;
        }
        let d = d.clone();
        tokio::spawn(async move {
            let _ = connection(conn, d).await;
        });
    }
}

#[cfg(not(unix))]
pub async fn serve(l: impl Into<BoundListener>, d: Arc<Daemon>) {
    let bound = l.into();
    loop {
        let (conn, _) = match bound.listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                crate::proc::rate_limited_eprintln(
                    "socket.accept",
                    &format!("hanzod socket accept error: {e}"),
                );
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        let d = d.clone();
        tokio::spawn(async move {
            let _ = connection(conn, d).await;
        });
    }
}

/// Perform a local binary ZAP RPC call over a Unix domain socket
/// (`<data>/hanzo/hanzod.zap.sock`, `0600`), preferring UDS over loopback TCP.
#[cfg(unix)]
#[allow(dead_code)]
pub async fn local_zap_call_at(
    sock_path: &Path,
    req: &zap::Request,
    timeout: std::time::Duration,
) -> io::Result<zap::Response> {
    tokio::time::timeout(timeout, async {
        let stream = Stream::connect(sock_path).await?;
        zap::ws_call_stream(stream, "localhost", req).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "local UDS ZAP request timed out"))?
}

/// Perform a local binary ZAP RPC call over the default daemon UDS socket (`paths::socket()`).
#[cfg(unix)]
#[allow(dead_code)]
pub async fn local_zap_call(
    req: &zap::Request,
    timeout: std::time::Duration,
) -> io::Result<zap::Response> {
    local_zap_call_at(&paths::socket(), req, timeout).await
}

async fn not_http(mut conn: Stream) -> io::Result<()> {
    const BODY: &str = r#"{"error":"this socket does not take HTTP requests: use the hanzo command, or send HTTP to 127.0.0.1:3690 with a bearer"}"#;
    let reply = format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
        BODY.len()
    );
    conn.write_all(reply.as_bytes()).await?;
    conn.shutdown().await?;
    // Closing with the request unread would reset the connection and lose the answer.
    let mut sink = tokio::io::sink();
    let rest = tokio::io::copy(&mut conn, &mut sink);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), rest).await;
    Ok(())
}

async fn connection(mut conn: Stream, d: Arc<Daemon>) -> io::Result<()> {
    let mut p4 = [0u8; 4];
    match conn.read_exact(&mut p4).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
        Err(e) => return Err(e),
    }

    // Primary local RPC transport: RFC 6455 Binary WebSocket (`OP_BIN = 0x2`)
    // carrying pure binary zero-copy `ZAP\0` v2 frames.
    if &p4 == b"GET " {
        let (rh, mut wh) = tokio::io::split(conn);
        let chained = tokio::io::AsyncReadExt::chain(&b"GET "[..], rh);
        let mut reader = tokio::io::BufReader::with_capacity(16 * 1024, chained);
        zap::ws_server_accept(&mut reader, &mut wh).await?;
        let mut frame = Vec::with_capacity(512);
        while zap::ws_read_bin_into(&mut reader, &mut wh, false, &mut frame).await? {
            if crate::si_at_home_zap::peek_op(&frame)
                .is_some_and(crate::si_at_home_zap::is_request_op)
            {
                if let Some(resp_frame) = d.handle_si_at_home_zap(&frame) {
                    zap::ws_write_server_bin(&mut wh, &resp_frame).await?;
                    continue;
                }
            }
            let (req_id, req) = match zap::decode_request_with_id(&frame) {
                Ok(v) => v,
                Err(_) => return Ok(()),
            };
            let (reply, _busy) = d.handle(Via::Socket, req).await;
            match reply {
                Reply::Whole(r) => {
                    zap::ws_write_server_bin(&mut wh, &zap::encode_response_for(req_id, &r)).await?;
                }
                Reply::Frames(mut rx) => {
                    while let Some(f) = rx.recv().await {
                        zap::ws_write_server_bin(&mut wh, &f).await?;
                    }
                }
            }
        }
        return Ok(());
    }

    // Plain HTTP would read as an oversized frame and end in a bare close.
    if matches!(&p4, b"POST" | b"PUT " | b"PATC" | b"DELE" | b"HEAD" | b"OPTI") {
        return not_http(conn).await;
    }

    let mut head = [0u8; 4 + zap::HEADER];
    head[0..4].copy_from_slice(&p4);
    conn.read_exact(&mut head[4..]).await?;
    if zap::frame_type(&head[4..]) == Some(FRAME_ROUTER) {
        return session(conn, head, d).await;
    }

    // Raw stream-framed pure binary SI @ Home ZAP (`0x50..0x5D`, `[u32 BE len]`).
    let mut first = Some(head);
    loop {
        let frame = match first.take() {
            Some(h) => {
                let n = u32::from_be_bytes(h[0..4].try_into().unwrap());
                if n < zap::HEADER as u32 || n > zap::MAX_FRAME {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "frame size"));
                }
                let mut f = h[4..].to_vec();
                f.resize(n as usize, 0);
                conn.read_exact(&mut f[zap::HEADER..]).await?;
                f
            }
            None => match crate::si_at_home_zap::read_stream_frame(&mut conn).await? {
                Some(f) => f,
                None => return Ok(()),
            },
        };
        if crate::si_at_home_zap::peek_op(&frame).is_some_and(crate::si_at_home_zap::is_request_op)
        {
            if let Some(resp_frame) = d.handle_si_at_home_zap(&frame) {
                crate::si_at_home_zap::write_stream_frame(&mut conn, &resp_frame).await?;
                continue;
            }
        }
        return Ok(());
    }
}

/// A Dev session: the first envelope's cap is the caller's bearer, checked
/// before a byte reaches the worker.
async fn session(mut conn: Stream, head: [u8; 4 + zap::HEADER], d: Arc<Daemon>) -> io::Result<()> {
    let n = u32::from_le_bytes(head[0..4].try_into().unwrap());
    if n < zap::HEADER as u32 || n > 32 << 20 {
        return Ok(());
    }
    let mut first = head.to_vec();
    first.resize(4 + n as usize, 0);
    conn.read_exact(&mut first[4 + zap::HEADER..]).await?;
    let bearer = match zap::router_cap(&first[4..]) {
        Ok(c) if !c.is_empty() => String::from_utf8_lossy(c).into_owned(),
        _ => {
            conn.write_all(&zap::router_refusal(401)).await?;
            return Ok(());
        }
    };
    if d.who(&bearer).await.is_err() {
        conn.write_all(&zap::router_refusal(401)).await?;
        return Ok(());
    }
    let (sub, _busy) = match d.table.route("/v1/dev").await {
        Ok(r) => r,
        Err(_) => {
            conn.write_all(&zap::router_refusal(500)).await?;
            return Ok(());
        }
    };
    if sub.stream(first, Box::new(conn)).await.is_err() {
        d.table.down("/v1/dev");
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_http_request_is_answered_not_dropped() {
        let (mut client, server) = Stream::pair().unwrap();
        let d = Arc::new(Daemon::test_daemon());
        let served = tokio::spawn(connection(server, d));
        client
            .write_all(b"POST /v1/sandbox/create HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n{}")
            .await
            .unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
        assert!(reply.contains("127.0.0.1:3690"), "{reply}");
        drop(client);
        served.await.unwrap().unwrap();
    }

    #[test]
    fn single_daemon_lock_rejects_second_holder_and_releases_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let lock_path = tmp.path().join("hanzod.lock");

        let guard1 = acquire_lock(&lock_path).expect("first lock succeeds");
        let err = acquire_lock(&lock_path)
            .err()
            .expect("second lock must fail while first guard is held");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);

        drop(guard1);

        let _guard2 = acquire_lock(&lock_path)
            .expect("lock must succeed once first guard is dropped");
    }

    #[tokio::test]
    async fn bind_at_prevents_concurrent_socket_unlink_and_rebinds_after_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("hanzod.zap.sock");
        let lock_path = lock_path_for(&sock_path);

        let bound1 = bind_at(&sock_path).await.expect("initial bind succeeds");
        assert!(lock_path.is_file(), "sibling hanzod.lock must exist");
        assert!(sock_path.exists(), "unix socket must exist");

        let err = bind_at(&sock_path)
            .await
            .err()
            .expect("second bind must fail while first listener holds lock");
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        assert!(
            sock_path.exists(),
            "second failed bind must never unlink live socket"
        );

        drop(bound1);

        let _bound2 = bind_at(&sock_path)
            .await
            .expect("rebind succeeds cleanly after first listener drops");
        assert!(sock_path.exists());
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[tokio::test]
    async fn a_socket_and_its_folder_are_private() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("run");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sock = dir.join("s");
        let _l = bind_private(&sock).await.unwrap();
        assert_eq!((mode(&dir), mode(&sock)), (0o700, 0o600));
    }

    #[tokio::test]
    async fn a_shared_folder_is_refused_and_left_as_it_was() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("shared");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let err = bind_private(&dir.join("s")).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(mode(&dir), 0o1777);
        assert!(!dir.join("s").exists());
    }

    /// Threads make folders while others bind. Every folder has the mode it would have
    /// had without them, during the binds and after.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn binding_leaves_the_folders_of_other_threads_alone() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let tmp = tempfile::tempdir().unwrap();
        let make = |name: String| {
            let dir = tmp.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            mode(&dir)
        };
        let usual = make("usual".into());
        let done = Arc::new(AtomicBool::new(false));
        let makers: Vec<_> = (0..2)
            .map(|m| {
                let (root, done) = (tmp.path().to_path_buf(), done.clone());
                std::thread::spawn(move || {
                    let mut odd = Vec::new();
                    for i in 0.. {
                        if done.load(Ordering::Relaxed) {
                            break;
                        }
                        let dir = root.join(format!("made-{m}-{i}"));
                        std::fs::create_dir(&dir).unwrap();
                        let got = mode(&dir);
                        if got != usual {
                            odd.push(format!("{got:o}"));
                        }
                        std::fs::remove_dir(&dir).ok();
                    }
                    odd
                })
            })
            .collect();
        let binders: Vec<_> = (0..4)
            .map(|b| {
                let dir = tmp.path().join(format!("b{b}"));
                tokio::spawn(async move {
                    for i in 0..250 {
                        drop(bind_private(&dir.join(i.to_string())).await.unwrap());
                    }
                })
            })
            .collect();
        for b in binders {
            b.await.unwrap();
        }
        done.store(true, Ordering::Relaxed);
        for m in makers {
            let odd = m.join().unwrap();
            assert!(odd.is_empty(), "folders with a mode of {odd:?}, not {usual:o}");
        }
        assert_eq!(make("after".into()), usual);
    }
}

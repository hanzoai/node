//! The way in to this computer's seat.
//!
//!   unix door.sock      GET /v1/computer/seat  Upgrade: zapd   the seat holder waits
//!   127.0.0.1:3695      GET /v1/computer/dial  Upgrade: zapd   a caller, `Caller: person|agent`
//!
//! The socket is the daemon's own: in `/run/hanzo` when it runs as the system
//! service, else beside its other socket. The network's service for this
//! computer forwards to the port, which answers nothing but the dial.
//!
//! A dial names the computer it wants (`Computer: dev_...`); another computer's
//! is refused, so what one does never lands on a second machine that shares its
//! network identity.
//!
//! A caller is joined to a waiting seat and the two streams are piped, so what
//! runs over them is the seat's own frames and nothing is read here. The seat is
//! answered only when its caller arrives, and that answer's `Caller` says who
//! dialled. It dials again to wait for the next.
//!
//! The network decides who reaches this; the daemon does not decide again.
//!
//! The port also lends this computer's loaded model to another of the
//! organisation that has none: `GET /v1/models` and `POST /v1/chat/completions`
//! go to the engine while one is up, and nowhere else.

use crate::engine::Engine;
use std::collections::VecDeque;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::sync::Notify;

/// Where callers arrive: what the network's service forwards to.
pub const PORT: u16 = 3695;
/// Seats kept waiting; an older one is closed for a newer.
const WAITING: usize = 4;
/// How long a caller waits for the seat to dial back in.
const PATIENCE: Duration = Duration::from_secs(5);
/// The largest request lent to the engine: a screen and what is said about it.
const BODY: usize = 32 << 20;
/// How long a connection has to say what it is.
const HEAD: Duration = Duration::from_secs(5);

/// The system service's directory, which only it can write; else our own.
fn socket() -> PathBuf {
    let system = Path::new("/run/hanzo");
    // SAFETY: a NUL-terminated constant.
    let ours = unsafe { libc::access(c"/run/hanzo".as_ptr(), libc::W_OK) } == 0;
    if ours {
        system.join("door.sock")
    } else {
        crate::paths::data().join("door.sock")
    }
}

/// This computer's device id, empty while it is not linked.
type Own = Box<dyn Fn() -> String + Send + Sync>;

/// Opens both sides. A side that cannot open is said and left closed.
pub async fn open(own: impl Fn() -> String + Send + Sync + 'static, engine: Arc<Engine>) {
    let door = Arc::new(Door::new(Box::new(own), engine));
    match bind(&socket()).await {
        Ok(seats) => {
            tokio::spawn(door.clone().seats(seats));
        }
        Err(e) => eprintln!("hanzod: computer door {}: {e}", socket().display()),
    }
    match TcpListener::bind(("127.0.0.1", PORT)).await {
        Ok(callers) => {
            tokio::spawn(door.callers(callers));
        }
        Err(e) => eprintln!("hanzod: computer door 127.0.0.1:{PORT}: {e}"),
    }
}

/// Authorized local logins may wait here: mode `0660` (owner + group) with
/// parent `/run/hanzo` locked to `0750`, reinforced by Linux `SO_PEERCRED`.
async fn bind(path: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        if dir == Path::new("/run/hanzo") {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750));
        }
    }
    if UnixStream::connect(path).await.is_ok() {
        return Err(io::ErrorKind::AddrInUse.into());
    }
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

fn parse_allowed_ids(env_var: &str) -> Vec<u32> {
    std::env::var(env_var)
        .ok()
        .map(|raw| {
            raw.split([',', ' ', '\t'])
                .filter_map(|tok| tok.trim().parse::<u32>().ok())
                .collect()
        })
        .unwrap_or_default()
}

fn uid_in_supplementary_group(uid: u32, target_gid: u32) -> bool {
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut buf = vec![0u8; 4096];
    let mut res: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            pwd.as_mut_ptr(),
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut res,
        )
    };
    if rc != 0 || res.is_null() {
        return false;
    }
    let pwd = unsafe { pwd.assume_init() };
    if pwd.pw_gid == target_gid {
        return true;
    }
    #[cfg(target_vendor = "apple")]
    type GroupElem = libc::c_int;
    #[cfg(not(target_vendor = "apple"))]
    type GroupElem = libc::gid_t;

    let mut ngroups: libc::c_int = 64;
    let mut groups: Vec<GroupElem> = vec![0; ngroups as usize];
    let base_gid = pwd.pw_gid as GroupElem;
    let got = unsafe { libc::getgrouplist(pwd.pw_name, base_gid, groups.as_mut_ptr(), &mut ngroups) };
    if got < 0 && ngroups > 0 {
        groups.resize(ngroups as usize, 0);
        if unsafe { libc::getgrouplist(pwd.pw_name, base_gid, groups.as_mut_ptr(), &mut ngroups) } < 0 {
            return false;
        }
    }
    let len = (ngroups.max(0) as usize).min(groups.len());
    let target = target_gid as GroupElem;
    groups[..len].contains(&target)
}

fn peer_authorized(
    peer_uid: u32,
    peer_gid: u32,
    self_uid: u32,
    self_gid: u32,
    extra_uids: &[u32],
    extra_gids: &[u32],
) -> bool {
    if peer_uid == 0 || peer_uid == self_uid || peer_gid == self_gid {
        return true;
    }
    if extra_uids.contains(&peer_uid) || extra_gids.contains(&peer_gid) {
        return true;
    }
    uid_in_supplementary_group(peer_uid, self_gid)
}

fn verify_seat_peer_cred(seat: &UnixStream) -> io::Result<()> {
    let cred = seat.peer_cred()?;
    let self_uid = unsafe { libc::geteuid() };
    let self_gid = unsafe { libc::getegid() };
    let extra_uids = parse_allowed_ids("HANZO_DOOR_ALLOWED_UIDS");
    let extra_gids = parse_allowed_ids("HANZO_DOOR_ALLOWED_GIDS");
    if peer_authorized(
        cred.uid(),
        cred.gid(),
        self_uid,
        self_gid,
        &extra_uids,
        &extra_gids,
    ) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "door.sock peer uid={} gid={} refused (requires root, uid={self_uid}, or gid={self_gid})",
                cred.uid(),
                cred.gid()
            ),
        ))
    }
}

/// A request's head, and what was read past it.
struct Head {
    text: String,
    rest: Vec<u8>,
}

impl Head {
    async fn read(from: &mut (impl AsyncRead + Unpin)) -> io::Result<Head> {
        let mut all = Vec::new();
        let mut chunk = [0; 1024];
        loop {
            if let Some(end) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                let rest = all.split_off(end + 4);
                return Ok(Head {
                    text: String::from_utf8_lossy(&all).into_owned(),
                    rest,
                });
            }
            let n = from.read(&mut chunk).await?;
            if n == 0 || all.len() + n > 4096 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            all.extend_from_slice(&chunk[..n]);
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.text
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    }

    fn wants(&self, method: &str, path: &str) -> bool {
        let line = self.text.lines().next().unwrap_or_default();
        let mut parts = line.split(' ');
        parts.next() == Some(method) && parts.next() == Some(path)
    }

    /// An upgrade to the seat's frames on `path`, and nothing else.
    fn asks(&self, path: &str) -> bool {
        let line = self.text.lines().next().unwrap_or_default();
        let mut parts = line.split(' ');
        parts.next() == Some("GET")
            && parts.next() == Some(path)
            && self
                .header("upgrade")
                .is_some_and(|u| u.eq_ignore_ascii_case("zapd"))
    }
}

async fn refuse(
    to: &mut (impl tokio::io::AsyncWrite + Unpin),
    status: &str,
    why: &str,
) -> io::Result<()> {
    let refusal = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{why}",
        why.len()
    );
    to.write_all(refusal.as_bytes()).await
}

struct Door {
    own: Own,
    engine: Arc<Engine>,
    seats: Mutex<VecDeque<UnixStream>>,
    came: Notify,
}

impl Door {
    fn new(own: Own, engine: Arc<Engine>) -> Door {
        Door {
            own,
            engine,
            seats: Mutex::new(VecDeque::new()),
            came: Notify::new(),
        }
    }

    async fn seats(self: Arc<Self>, on: UnixListener) {
        loop {
            let Ok((seat, _)) = on.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            if let Err(e) = verify_seat_peer_cred(&seat) {
                eprintln!("hanzod: computer door rejected unauthorized peer: {e}");
                continue;
            }
            let door = self.clone();
            tokio::spawn(async move { door.wait(seat).await });
        }
    }

    async fn callers(self: Arc<Self>, on: TcpListener) {
        loop {
            let Ok((caller, _)) = on.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let door = self.clone();
            tokio::spawn(async move { door.join(caller).await });
        }
    }

    /// Passes one model request to the engine and its answer back.
    async fn lend(&self, mut caller: TcpStream, head: Head) -> io::Result<()> {
        let Some(port) = self.engine.port() else {
            return refuse(
                &mut caller,
                "503 Service Unavailable",
                "no model is loaded here",
            )
            .await;
        };
        let length = head
            .header("content-length")
            .map_or(Ok(0), str::parse::<usize>)
            .ok()
            .filter(|n| *n <= BODY);
        let Some(length) = length else {
            return refuse(&mut caller, "413 Content Too Large", "too large a request").await;
        };
        let line: Vec<&str> = head
            .text
            .lines()
            .next()
            .unwrap_or_default()
            .split(' ')
            .collect();
        let asked = format!("{} {}", line[0], line[1]);
        let mut body = head.rest;
        let have = body.len().min(length);
        body.resize(length, 0);
        caller.read_exact(&mut body[have..]).await?;
        if length > 0 {
            body = self.engine.normalize_body_for_active(body);
            self.engine.touch();
        }
        let mut engine = TcpStream::connect(("127.0.0.1", port)).await?;
        engine.set_nodelay(true)?;
        let request = format!(
            "{asked} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        engine.write_all(request.as_bytes()).await?;
        engine.write_all(&body).await?;
        tokio::io::copy(&mut engine, &mut caller).await?;
        caller.shutdown().await
    }

    /// Keeps a seat until a caller comes for it.
    async fn wait(&self, mut seat: UnixStream) -> io::Result<()> {
        let head = tokio::time::timeout(HEAD, Head::read(&mut seat)).await??;
        if !head.asks("/v1/computer/seat") {
            return refuse(&mut seat, "404 Not Found", "only a seat waits here").await;
        }
        let mut seats = self.seats.lock().unwrap_or_else(PoisonError::into_inner);
        seats.push_back(seat);
        if seats.len() > WAITING {
            seats.pop_front();
        }
        drop(seats);
        self.came.notify_waiters();
        Ok(())
    }

    async fn join(&self, mut caller: TcpStream) -> io::Result<()> {
        caller.set_nodelay(true)?;
        let head = tokio::time::timeout(HEAD, Head::read(&mut caller)).await??;
        if head.wants("GET", "/v1/models") || head.wants("POST", "/v1/chat/completions") {
            return self.lend(caller, head).await;
        }
        if !head.asks("/v1/computer/dial") {
            return refuse(&mut caller, "404 Not Found", "only a dial is answered here").await;
        }
        let own = (self.own)();
        if own.is_empty() || head.header("computer") != Some(own.as_str()) {
            return refuse(
                &mut caller,
                "421 Misdirected Request",
                "that is another computer",
            )
            .await;
        }
        // Unsaid is an agent: only a person allows a held step.
        let who = match head.header("caller") {
            Some(c) if c.eq_ignore_ascii_case("person") => "person",
            _ => "agent",
        };
        let answer = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: zapd\r\nConnection: Upgrade\r\nCaller: {who}\r\n\r\n");
        let Ok(mut seat) = tokio::time::timeout(PATIENCE, self.seat(&answer)).await else {
            return refuse(
                &mut caller,
                "503 Service Unavailable",
                "no seat is waiting on this computer",
            )
            .await;
        };
        caller.write_all(answer.as_bytes()).await?;
        seat.write_all(&head.rest).await?;
        tokio::io::copy_bidirectional(&mut caller, &mut seat)
            .await
            .map(drop)
    }

    /// The newest seat still there, told who has come.
    async fn seat(&self, answer: &str) -> UnixStream {
        loop {
            let came = self.came.notified();
            tokio::pin!(came);
            // Registered before looking, so a seat arriving in between is not missed.
            came.as_mut().enable();
            loop {
                let next = self
                    .seats
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .pop_back();
                let Some(mut seat) = next else { break };
                // A waiting seat sends nothing: readable means it has gone.
                let gone = !matches!(seat.try_read(&mut [0]), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
                if !gone && seat.write_all(answer.as_bytes()).await.is_ok() {
                    return seat;
                }
            }
            came.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEAT: &[u8] = b"GET /v1/computer/seat HTTP/1.1\r\nUpgrade: zapd\r\n\r\n";

    async fn head(s: &mut (impl AsyncRead + Unpin)) -> String {
        let mut h = Vec::new();
        while !h.ends_with(b"\r\n\r\n") {
            h.push(s.read_u8().await.unwrap());
        }
        String::from_utf8(h).unwrap()
    }

    async fn open(dir: &Path) -> (PathBuf, std::net::SocketAddr) {
        let pins = Arc::new(crate::pins::Pins::of("{}", "{}"));
        let engine = Arc::new(Engine::new(pins));
        let door = Arc::new(Door::new(Box::new(|| "dev_a".to_string()), engine));
        let path = dir.join("door.sock");
        let seats = bind(&path).await.unwrap();
        let callers = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = callers.local_addr().unwrap();
        tokio::spawn(door.clone().seats(seats));
        tokio::spawn(door.callers(callers));
        (path, at)
    }

    async fn sit(path: &Path) -> UnixStream {
        let mut seat = UnixStream::connect(path).await.unwrap();
        seat.write_all(SEAT).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        seat
    }

    #[tokio::test]
    async fn a_model_request_with_nothing_loaded_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (_, at) = open(dir.path()).await;
        for request in [
            "GET /v1/models HTTP/1.1\r\n\r\n",
            "POST /v1/chat/completions HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}",
        ] {
            let mut caller = TcpStream::connect(at).await.unwrap();
            caller.write_all(request.as_bytes()).await.unwrap();
            assert!(head(&mut caller).await.starts_with("HTTP/1.1 503"));
        }
    }

    #[tokio::test]
    async fn a_caller_is_joined_to_the_seat_and_the_bytes_pass_both_ways() {
        let dir = tempfile::tempdir().unwrap();
        let (path, at) = open(dir.path()).await;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o660
        );
        for (said, heard) in [("Caller: person\r\n", "person"), ("", "agent")] {
            let mut seat = sit(&path).await;
            // One that has already gone, newer than the one that waits. Shut down,
            // not dropped: a child another test spawns may still hold its descriptor.
            sit(&path).await.shutdown().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            let mut caller = TcpStream::connect(at).await.unwrap();
            let dial = format!("GET /v1/computer/dial HTTP/1.1\r\nUpgrade: zapd\r\nComputer: dev_a\r\n{said}\r\nearly");
            caller.write_all(dial.as_bytes()).await.unwrap();
            assert!(head(&mut seat)
                .await
                .contains(&format!("Caller: {heard}\r\n")));
            assert!(head(&mut caller).await.starts_with("HTTP/1.1 101 "));
            let mut got = [0; 5];
            seat.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"early");
            seat.write_all(b"back!").await.unwrap();
            caller.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"back!");
        }
    }

    #[tokio::test]
    async fn a_caller_waits_for_a_seat_and_the_port_answers_nothing_else() {
        let dir = tempfile::tempdir().unwrap();
        let (path, at) = open(dir.path()).await;
        for other in [
            SEAT,
            b"GET /v1/node HTTP/1.1\r\n\r\n",
            b"GET /v1/computer/dial HTTP/1.1\r\n\r\n",
        ] {
            let mut caller = TcpStream::connect(at).await.unwrap();
            caller.write_all(other).await.unwrap();
            assert!(head(&mut caller).await.starts_with("HTTP/1.1 404 "));
        }
        let mut caller = TcpStream::connect(at).await.unwrap();
        caller
            .write_all(
                b"GET /v1/computer/dial HTTP/1.1\r\nUpgrade: zapd\r\nComputer: dev_a\r\n\r\n",
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut seat = sit(&path).await;
        assert!(head(&mut seat).await.contains("Caller: agent"));
        assert!(head(&mut caller).await.starts_with("HTTP/1.1 101 "));
    }

    #[tokio::test]
    async fn a_dial_for_another_computer_reaches_no_seat() {
        let dir = tempfile::tempdir().unwrap();
        let (path, at) = open(dir.path()).await;
        let mut seat = sit(&path).await;
        for named in ["Computer: dev_b\r\n", ""] {
            let mut caller = TcpStream::connect(at).await.unwrap();
            let dial = format!("GET /v1/computer/dial HTTP/1.1\r\nUpgrade: zapd\r\n{named}\r\n");
            caller.write_all(dial.as_bytes()).await.unwrap();
            assert!(
                head(&mut caller).await.starts_with("HTTP/1.1 421 "),
                "{named}"
            );
        }
        // The seat was not told of either.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), seat.read_u8())
                .await
                .is_err()
        );
    }

    #[test]
    fn peer_cred_authorization_enforces_root_owner_group_and_refuses_foreign_uid() {
        assert!(peer_authorized(0, 0, 980, 980, &[], &[]));
        assert!(peer_authorized(980, 980, 980, 980, &[], &[]));
        assert!(peer_authorized(1000, 980, 980, 980, &[], &[]));
        assert!(peer_authorized(1000, 1000, 980, 980, &[1000], &[]));
        assert!(!peer_authorized(65534, 65534, 980, 980, &[], &[]));
    }
}

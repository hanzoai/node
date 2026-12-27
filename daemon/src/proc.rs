/// Child-process helpers shared by the subsystems.
use std::ffi::OsStr;
use std::io;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::process::Child;

/// Process-wide single-flight lock preventing overlapping `nvidia-smi` spawns
/// across all `hanzod` subsystems (`tasks_worker`, `engine_spec`, `tee`, `hardware`).
/// If a child blocks in Linux kernel `D` state (e.g. NVIDIA RM write lock),
/// the reaper holds the guard until that child actually exits so `hanzod` never
/// piles up hundreds of unkillable `nvidia-smi` children.
static NVIDIA_SMI_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

/// RAII guard for `NVIDIA_SMI_IN_FLIGHT`. Resets the atomic on normal exit,
/// early return, or panic unwind.
pub struct NvidiaSmiGuard;

impl NvidiaSmiGuard {
    pub fn try_acquire() -> Option<Self> {
        NVIDIA_SMI_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for NvidiaSmiGuard {
    fn drop(&mut self) {
        NVIDIA_SMI_IN_FLIGHT.store(false, Ordering::Release);
    }
}

/// Whether an `nvidia-smi` child process is currently in flight in this daemon.
#[allow(dead_code)]
pub fn nvidia_smi_in_flight() -> bool {
    NVIDIA_SMI_IN_FLIGHT.load(Ordering::Acquire)
}

/// Result of a single-flight guarded `nvidia-smi` invocation.
#[derive(Debug)]
pub enum NvidiaSmiOutcome {
    /// Subprocess exited within the timeout and produced `Output`.
    Output(std::process::Output),
    /// Skipped because another `nvidia-smi` is already in flight, or timed out
    /// (the reaper keeps the guard held until the timed-out child exits).
    Skipped,
    /// Binary missing or failed to spawn/wait.
    Failed,
}

/// Run `nvidia-smi` asynchronously under the process-wide single-flight guard
/// with a bounded timeout.
pub async fn run_nvidia_smi_async(args: &[&str], timeout: Duration) -> NvidiaSmiOutcome {
    run_guarded_cmd_async("nvidia-smi", args, timeout).await
}

/// Run `nvidia-smi` synchronously under the process-wide single-flight guard
/// with a bounded timeout.
pub fn run_nvidia_smi_sync(args: &[&str], timeout: Duration) -> NvidiaSmiOutcome {
    run_guarded_cmd_sync("nvidia-smi", args, timeout)
}

pub(crate) async fn run_guarded_cmd_async(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> NvidiaSmiOutcome {
    let Some(guard) = NvidiaSmiGuard::try_acquire() else {
        return NvidiaSmiOutcome::Skipped;
    };
    let mut cmd = bg_tokio_cmd(program);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return NvidiaSmiOutcome::Failed,
    };

    let (tx, rx) = tokio::sync::oneshot::channel::<NvidiaSmiOutcome>();
    tokio::spawn(async move {
        let guard = guard;
        let stdout_pipe = child.stdout.take();
        let read_stdout = async move {
            let mut buf = Vec::new();
            if let Some(mut out) = stdout_pipe {
                let _ = tokio::io::AsyncReadExt::read_to_end(&mut out, &mut buf).await;
            }
            buf
        };
        match tokio::time::timeout(timeout, async {
            let (stdout, status) = tokio::join!(read_stdout, child.wait());
            status.map(|status| std::process::Output {
                status,
                stdout,
                stderr: Vec::new(),
            })
        })
        .await
        {
            Ok(Ok(output)) => {
                // Child exited and was reaped; release guard BEFORE waking caller.
                drop(guard);
                let _ = tx.send(NvidiaSmiOutcome::Output(output));
            }
            Ok(Err(_)) => {
                drop(guard);
                let _ = tx.send(NvidiaSmiOutcome::Failed);
            }
            Err(_) => {
                // Timed out: unblock caller immediately, signal kill, and keep
                // `guard` held until the child actually exits and is reaped.
                let _ = tx.send(NvidiaSmiOutcome::Skipped);
                let _ = child.start_kill();
                let _ = child.wait().await;
                drop(guard);
            }
        }
    });

    rx.await.unwrap_or(NvidiaSmiOutcome::Skipped)
}

pub(crate) fn run_guarded_cmd_sync(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> NvidiaSmiOutcome {
    let Some(guard) = NvidiaSmiGuard::try_acquire() else {
        return NvidiaSmiOutcome::Skipped;
    };
    let mut cmd = bg_std_cmd(program);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());

    let (tx, rx) = std::sync::mpsc::sync_channel::<NvidiaSmiOutcome>(1);
    let spawned = std::thread::Builder::new()
        .name("nvidia-smi-reap".into())
        .spawn(move || {
            let guard = guard;
            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(_) => {
                    drop(guard);
                    let _ = tx.send(NvidiaSmiOutcome::Failed);
                    return;
                }
            };
            let deadline = std::time::Instant::now() + timeout;
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let mut stdout = Vec::new();
                        if let Some(mut pipe) = child.stdout.take() {
                            let _ = std::io::Read::read_to_end(&mut pipe, &mut stdout);
                        }
                        drop(guard);
                        let _ = tx.send(NvidiaSmiOutcome::Output(std::process::Output {
                            status,
                            stdout,
                            stderr: Vec::new(),
                        }));
                        return;
                    }
                    Ok(None) => {
                        if std::time::Instant::now() >= deadline {
                            let _ = tx.send(NvidiaSmiOutcome::Skipped);
                            let _ = child.kill();
                            let _ = child.wait();
                            drop(guard);
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    Err(_) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        drop(guard);
                        let _ = tx.send(NvidiaSmiOutcome::Failed);
                        return;
                    }
                }
            }
        });
    if spawned.is_err() {
        return NvidiaSmiOutcome::Failed;
    }
    rx.recv().unwrap_or(NvidiaSmiOutcome::Skipped)
}

/// Win32 `CREATE_NO_WINDOW` process creation flag (`0x0800_0000`).
#[allow(dead_code)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Build a background `std::process::Command` that never pops up a console window on Windows,
/// isolates children into their own Unix process group, and sets Linux `PR_SET_PDEATHSIG`
/// so orphaned workers are reaped if `hanzod` dies unexpectedly.
pub fn bg_std_cmd(program: impl AsRef<OsStr>) -> std::process::Command {
    #[allow(unused_mut)]
    let mut cmd = std::process::Command::new(program);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt as _;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        #[cfg(target_os = "linux")]
        let parent_pid = unsafe { libc::getpid() };
        // Safety: async-signal-safe syscalls only (`setpgid`, `prctl`, `getppid`, `_exit`).
        unsafe {
            cmd.pre_exec(move || {
                let _ = libc::setpgid(0, 0);
                #[cfg(target_os = "linux")]
                {
                    let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                    if libc::getppid() != parent_pid {
                        libc::_exit(1);
                    }
                }
                Ok(())
            });
        }
    }
    cmd
}

/// Build a background `tokio::process::Command` that never pops up a console window on Windows,
/// isolates children into their own Unix process group, and sets Linux `PR_SET_PDEATHSIG`.
pub fn bg_tokio_cmd(program: impl AsRef<OsStr>) -> tokio::process::Command {
    #[allow(unused_mut)]
    let mut cmd = tokio::process::Command::new(program);
    #[cfg(target_os = "windows")]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        let parent_pid = unsafe { libc::getpid() };
        // Safety: async-signal-safe syscalls only (`setpgid`, `prctl`, `getppid`, `_exit`).
        unsafe {
            cmd.pre_exec(move || {
                let _ = libc::setpgid(0, 0);
                #[cfg(target_os = "linux")]
                {
                    let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                    if libc::getppid() != parent_pid {
                        libc::_exit(1);
                    }
                }
                Ok(())
            });
        }
    }
    cmd
}

/// Per-signature error log rate limiter (at most 1 emission per second per signature).
/// Returns `Some(suppressed_count)` when allowed to emit, or `None` when suppressed.
pub fn should_log_signature(signature: &str, min_interval: Duration) -> Option<u64> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;

    static STATE: OnceLock<Mutex<HashMap<String, (Instant, u64)>>> = OnceLock::new();
    let map = STATE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    // Bound map size to prevent unbounded growth from high-cardinality signatures.
    if guard.len() > 1024 {
        guard.retain(|_, (ts, _)| now.saturating_duration_since(*ts) < Duration::from_secs(60));
    }
    match guard.get_mut(signature) {
        Some((last, suppressed)) => {
            if now.saturating_duration_since(*last) < min_interval {
                *suppressed = suppressed.saturating_add(1);
                None
            } else {
                let prev = *suppressed;
                *last = now;
                *suppressed = 0;
                Some(prev)
            }
        }
        None => {
            guard.insert(signature.to_string(), (now, 0));
            Some(0)
        }
    }
}

/// Emit an error line to stderr at most once per second per `signature`.
pub fn rate_limited_eprintln(signature: &str, msg: &str) {
    if let Some(suppressed) = should_log_signature(signature, Duration::from_secs(1)) {
        if suppressed > 0 {
            eprintln!("{msg} (suppressed {suppressed} repeated occurrences)");
        } else {
            eprintln!("{msg}");
        }
    }
}

/// If Windows allocated a dedicated console solely for `hanzod.exe` (e.g. launched
/// without `CREATE_NO_WINDOW`), detach immediately so no console window stays open.
/// Interactive shells (`powershell`/`cmd`, where `count >= 2`) keep their console.
#[cfg(target_os = "windows")]
#[allow(dead_code)]
pub fn detach_standalone_console() {
    extern "system" {
        fn GetConsoleProcessList(lpdw_process_list: *mut u32, dw_process_count: u32) -> u32;
        fn FreeConsole() -> i32;
    }
    let mut pids = [0u32; 2];
    unsafe {
        if GetConsoleProcessList(pids.as_mut_ptr(), 2) == 1 {
            let _ = FreeConsole();
        }
    }
}

#[cfg(not(target_os = "windows"))]
#[allow(dead_code)]
pub fn detach_standalone_console() {}

/// A free loopback port. The probe socket is closed before the child binds it,
/// so another process could take it in between; the child then fails to start
/// and the next frame retries with a new port.
pub fn free_port() -> io::Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

/// Default grace period between `SIGTERM` and `SIGKILL` during process-group teardown.
pub const PGID_TERM_GRACE: Duration = Duration::from_secs(3);

/// Returns `true` if any process in Unix process group `pgid` still exists.
#[cfg(unix)]
pub fn process_group_alive(pgid: u32) -> bool {
    if pgid == 0 {
        return false;
    }
    let rc = unsafe { libc::kill(-(pgid as libc::pid_t), 0) };
    if rc == 0 {
        true
    } else {
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

/// On Linux, walks `/proc` to collect every descendant PID of `root_pid` (breadth-first)
/// so grandchildren that created their own process group/session (e.g. `hanzo-gate` ->
/// `hanzo-engine`) are also terminated alongside `-pgid`.
#[cfg(target_os = "linux")]
pub fn collect_descendant_pids(root_pid: u32) -> Vec<u32> {
    use std::collections::{HashMap, VecDeque};
    let mut children_of: HashMap<u32, Vec<u32>> = HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(rparen) = stat.rfind(')') else {
            continue;
        };
        // Field 4 of /proc/<pid>/stat is PPID (index 1 after ') <state> ').
        if let Some(ppid) = stat
            .get(rparen + 2..)
            .and_then(|rest| rest.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u32>().ok())
        {
            children_of.entry(ppid).or_default().push(pid);
        }
    }
    let mut out = Vec::new();
    let mut q = VecDeque::new();
    q.push_back(root_pid);
    while let Some(cur) = q.pop_front() {
        if let Some(kids) = children_of.get(&cur) {
            for &kid in kids {
                if kid != root_pid && !out.contains(&kid) {
                    out.push(kid);
                    q.push_back(kid);
                }
            }
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
pub fn collect_descendant_pids(_root_pid: u32) -> Vec<u32> {
    Vec::new()
}

#[cfg(unix)]
fn signal_group_and_descendants(pgid: u32, extra_pids: &[u32], sig: libc::c_int) {
    let my_pgid = unsafe { libc::getpgrp() };
    let target_pgid = pgid as libc::pid_t;
    if target_pgid > 0 && target_pgid != my_pgid {
        unsafe {
            let _ = libc::kill(-target_pgid, sig);
        }
    }
    for &pid in extra_pids {
        if pid == 0 {
            continue;
        }
        let p = pid as libc::pid_t;
        unsafe {
            let dpgid = libc::getpgid(p);
            if dpgid > 0 && dpgid != my_pgid && dpgid != target_pgid {
                let _ = libc::kill(-dpgid, sig);
            }
            let _ = libc::kill(p, sig);
        }
    }
}

#[cfg(unix)]
fn any_target_alive(pgid: u32, extra_pids: &[u32]) -> bool {
    if process_group_alive(pgid) {
        return true;
    }
    extra_pids.iter().any(|&pid| {
        if pid == 0 {
            return false;
        }
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        rc == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    })
}

/// Cleanly tears down a child and its entire Unix process group (`-pgid`, plus any
/// Linux `/proc` descendants that created nested process groups):
/// `SIGTERM` -> brief grace period (polling until child + group exit) -> `SIGKILL` -> reap.
pub async fn terminate_process_group(child: &mut Child, pgid: Option<u32>, grace: Duration) {
    #[cfg(unix)]
    let pgid = pgid.or_else(|| child.id());
    #[cfg(unix)]
    let extra = pgid.map(collect_descendant_pids).unwrap_or_default();
    #[cfg(unix)]
    if let Some(pg) = pgid {
        signal_group_and_descendants(pg, &extra, libc::SIGTERM);
        unsafe {
            let _ = libc::kill(pg as libc::pid_t, libc::SIGTERM);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (pgid, grace);
        let _ = child.kill().await;
    }

    let deadline = tokio::time::Instant::now() + grace;
    let reaped = tokio::time::timeout(grace, child.wait()).await.is_ok();

    #[cfg(unix)]
    if let Some(pg) = pgid {
        if reaped {
            // Child itself exited; give remaining group members the remainder of `grace`
            // to honor SIGTERM before escalating to SIGKILL.
            while any_target_alive(pg, &extra) && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        if !reaped || any_target_alive(pg, &extra) {
            signal_group_and_descendants(pg, &extra, libc::SIGKILL);
        }
        if !reaped {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        // Re-check briefly after SIGKILL so callers observe zero surviving group members.
        let kill_wait = tokio::time::Instant::now() + Duration::from_millis(500);
        while any_target_alive(pg, &extra) && tokio::time::Instant::now() < kill_wait {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    #[cfg(not(unix))]
    if !reaped {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

/// Drop-safe background process-group teardown (`SIGTERM` -> grace -> `SIGKILL` to `-pgid`
/// and captured descendants) for cancelled/dropped tasks.
pub fn spawn_process_group_teardown(pgid: u32, extra_pids: Vec<u32>, grace: Duration) {
    #[cfg(unix)]
    {
        signal_group_and_descendants(pgid, &extra_pids, libc::SIGTERM);
        std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + grace;
            while any_target_alive(pgid, &extra_pids) && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            if any_target_alive(pgid, &extra_pids) {
                signal_group_and_descendants(pgid, &extra_pids, libc::SIGKILL);
            }
        });
    }
    #[cfg(not(unix))]
    let _ = (pgid, extra_pids, grace);
}

/// SIGTERM the process group (and child PID), then SIGKILL the process group after `grace`.
/// Signaling `-pid` guarantees grandchildren spawned by a child do not survive as orphans.
pub async fn terminate(child: &mut Child, grace: Duration) {
    let saved_pid = child.id();
    terminate_process_group(child, saved_pid, grace).await;
}

/// `~/.hanzo/bin/<name>`, else beside this executable.
pub fn find(name: &str) -> Option<PathBuf> {
    let candidates: Vec<String> = if cfg!(windows) && !name.ends_with(".exe") {
        vec![format!("{name}.exe"), name.to_string()]
    } else {
        vec![name.to_string()]
    };
    for cand in &candidates {
        let a = crate::paths::bin().join(cand);
        if a.is_file() {
            return Some(a);
        }
    }
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    for cand in &candidates {
        let b = dir.join(cand);
        if b.is_file() {
            return Some(b);
        }
    }
    None
}

/// A program another user could replace is not run, whatever its digest was.
#[cfg(unix)]
pub fn owned_by_us_alone(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let m = std::fs::metadata(path)?;
    let me = unsafe { libc::geteuid() };
    if (m.uid() != me && m.uid() != 0) || m.permissions().mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is writable by someone else", path.display()),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn owned_by_us_alone(_: &Path) -> io::Result<()> {
    Ok(())
}

/// `e` with the file it is about, and with its owner where that is why access was refused.
pub fn at(path: &Path, e: io::Error) -> io::Error {
    let owner = owner_in_the_way(path, &e).unwrap_or_default();
    io::Error::new(e.kind(), format!("{}: {e}{owner}", path.display()))
}

#[cfg(unix)]
fn owner_in_the_way(path: &Path, e: &io::Error) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    if e.kind() != io::ErrorKind::PermissionDenied {
        return None;
    }
    // A file that is not there yet was refused by its folder.
    let (what, m) = match std::fs::metadata(path) {
        Ok(m) => ("it", m),
        Err(_) => ("its folder", std::fs::metadata(path.parent()?).ok()?),
    };
    let me = unsafe { libc::geteuid() };
    (m.uid() != me).then(|| format!(" ({what} belongs to uid {}, hanzod runs as uid {me})", m.uid()))
}

#[cfg(not(unix))]
fn owner_in_the_way(_: &Path, _: &io::Error) -> Option<String> {
    None
}

/// Retry `probe` every 100 ms until it answers or `limit` passes.
pub async fn until<F, Fut>(limit: Duration, mut probe: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let end = tokio::time::Instant::now() + limit;
    loop {
        if probe().await {
            return true;
        }
        if tokio::time::Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub fn refuse(why: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why.into())
}

/// One HTTP request off `stream`: the head and the body its length names. A client
/// may send the two apart, so one `read` is not enough to have it all.
#[cfg(test)]
pub(crate) fn read_request(stream: &mut std::net::TcpStream) -> String {
    use std::io::Read;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut content_len: Option<usize> = None;
    let mut header_end: Option<usize> = None;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdrs = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdrs.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse::<usize>().ok();
                                }
                            }
                        }
                    }
                }
                if let Some(he) = header_end {
                    if buf.len() >= he + content_len.unwrap_or(0) {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_refused_file_is_named_with_the_account_that_owns_it() {
        let me = unsafe { libc::geteuid() };
        let refused = || io::Error::from(io::ErrorKind::PermissionDenied);
        // Root owns /etc on every system this runs on.
        let own = at(Path::new("/etc"), refused()).to_string();
        let folder = at(Path::new("/etc/hanzo-is-not-here"), refused()).to_string();
        assert!(own.starts_with("/etc: ") && folder.starts_with("/etc/hanzo-is-not-here: "));
        if me != 0 {
            assert!(own.ends_with(&format!("(it belongs to uid 0, hanzod runs as uid {me})")), "{own}");
            assert!(folder.contains("(its folder belongs to uid 0,"), "{folder}");
        }
        // Another failure has nothing to do with the owner.
        let full = at(Path::new("/etc"), io::Error::from_raw_os_error(libc::ENOSPC));
        assert!(!full.to_string().contains("belongs to"), "{full}");
    }

    fn strip_inline_test_module(src: &str) -> &str {
        for marker in ["\n#[cfg(test)]", "\n#[cfg(all(test,"] {
            if let Some(idx) = src.find(marker) {
                return &src[..idx];
            }
        }
        src
    }

    #[test]
    fn bg_std_cmd_executes_cleanly() {
        let mut cmd = if cfg!(target_os = "windows") {
            let mut c = bg_std_cmd("cmd.exe");
            c.args(["/C", "echo", "ok"]);
            c
        } else {
            let mut c = bg_std_cmd("sh");
            c.args(["-c", "printf ok"]);
            c
        };
        let out = cmd.output().expect("bg_std_cmd output");
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ok");
    }

    #[tokio::test]
    async fn bg_tokio_cmd_executes_cleanly() {
        let mut cmd = if cfg!(target_os = "windows") {
            let mut c = bg_tokio_cmd("cmd.exe");
            c.args(["/C", "echo", "ok"]);
            c
        } else {
            let mut c = bg_tokio_cmd("sh");
            c.args(["-c", "printf ok"]);
            c
        };
        let out = cmd.output().await.expect("bg_tokio_cmd output");
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "ok");
    }

    #[test]
    fn no_unguarded_command_new_in_daemon_src() {
        let src_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let proc_file = src_root.join("proc.rs");
        let proc_src = std::fs::read_to_string(&proc_file).expect("read proc.rs");
        let proc_prod = strip_inline_test_module(&proc_src);
        assert!(
            proc_prod.contains("pub fn bg_std_cmd(")
                && proc_prod.contains("pub fn bg_tokio_cmd(")
                && proc_prod.contains("creation_flags(CREATE_NO_WINDOW)"),
            "proc.rs must define bg_std_cmd and bg_tokio_cmd with CREATE_NO_WINDOW"
        );

        let needle = ["Command", "::", "new("].concat();
        let mut stack = vec![src_root];
        let mut violations = Vec::new();
        let mut scanned = 0usize;

        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read_dir").flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                if path == proc_file
                    || path.file_name().and_then(|n| n.to_str()) == Some("tests.rs")
                {
                    continue;
                }
                scanned += 1;
                let content = std::fs::read_to_string(&path).expect("read rs");
                let prod = strip_inline_test_module(&content);
                for (lineno, line) in prod.lines().enumerate() {
                    let trimmed = line.trim_start();
                    if trimmed.starts_with("//") {
                        continue;
                    }
                    if line.contains(&needle) {
                        violations.push(format!("{}:{}: {}", path.display(), lineno + 1, trimmed));
                    }
                }
            }
        }

        assert!(
            scanned >= 25,
            "expected daemon/src/*.rs files, scanned {scanned}"
        );
        assert!(
            violations.is_empty(),
            "all daemon/src subprocesses must use proc::bg_std_cmd or proc::bg_tokio_cmd (CREATE_NO_WINDOW on Windows); found unguarded Command::new:\n{}",
            violations.join("\n")
        );
    }

    #[test]
    fn test_rate_limited_signature_suppression() {
        let sig = "proc.test.rate_limit_unique_sig";
        assert_eq!(should_log_signature(sig, Duration::from_secs(1)), Some(0));
        assert_eq!(should_log_signature(sig, Duration::from_secs(1)), None);
        assert_eq!(should_log_signature(sig, Duration::from_secs(1)), None);
        // Zero interval allows immediate re-emission and reports suppressed count.
        assert_eq!(should_log_signature(sig, Duration::ZERO), Some(2));
        assert_eq!(should_log_signature(sig, Duration::ZERO), Some(0));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_terminate_reaps_process_group_grandchildren() {
        let pid_file =
            std::env::temp_dir().join(format!("hanzod-pg-test-{}.pid", std::process::id()));
        let _ = std::fs::remove_file(&pid_file);
        let script = format!("sleep 30 & echo $! > {} && wait", pid_file.display());
        let mut child = bg_tokio_cmd("sh")
            .arg("-c")
            .arg(&script)
            .spawn()
            .expect("spawn sh");

        let mut gc_pid = None;
        for _ in 0..40 {
            if let Ok(s) = std::fs::read_to_string(&pid_file) {
                if let Ok(p) = s.trim().parse::<i32>() {
                    gc_pid = Some(p);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let gc_pid = gc_pid.expect("grandchild pid written");
        terminate(&mut child, Duration::from_millis(250)).await;
        let _ = std::fs::remove_file(&pid_file);

        // Wait briefly for kernel to clean up the terminated grandchild.
        let mut alive = true;
        for _ in 0..20 {
            let rc = unsafe { libc::kill(gc_pid, 0) };
            if rc != 0 {
                alive = false;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !alive,
            "grandchild pid {gc_pid} survived process-group terminate"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nvidia_smi_single_flight_blocks_overlapping_spawns_and_releases_on_panic() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::Arc;

        // 1. Panic safety: dropping `NvidiaSmiGuard` during unwind clears the atomic.
        assert!(!nvidia_smi_in_flight());
        let panicked = std::panic::catch_unwind(|| {
            let _guard = NvidiaSmiGuard::try_acquire().expect("acquire before panic");
            assert!(nvidia_smi_in_flight());
            assert!(
                NvidiaSmiGuard::try_acquire().is_none(),
                "second acquire must fail while guard is held"
            );
            panic!("simulated panic while nvidia-smi guard is held");
        });
        assert!(panicked.is_err());
        assert!(
            !nvidia_smi_in_flight(),
            "RAII guard must reset NVIDIA_SMI_IN_FLIGHT on panic unwind"
        );

        // 2. Concurrent async + sync callers must never spawn overlapping probes.
        let dir = tempfile::tempdir().expect("tempdir");
        let count_file = dir.path().join("invocations.log");
        let script = format!(
            "echo hit >> '{}' && sleep 0.25 && printf '42\\n'",
            count_file.display()
        );
        let script_arc = Arc::new(script);

        let mut handles = Vec::new();
        for _ in 0..8 {
            let s = Arc::clone(&script_arc);
            handles.push(tokio::spawn(async move {
                run_guarded_cmd_async("sh", &["-c", &s], Duration::from_secs(2)).await
            }));
        }
        // Also fire a concurrent synchronous caller on a blocking thread while the async one runs.
        let s_sync = Arc::clone(&script_arc);
        let sync_handle = tokio::task::spawn_blocking(move || {
            std::thread::sleep(Duration::from_millis(30));
            run_guarded_cmd_sync("sh", &["-c", &s_sync], Duration::from_secs(2))
        });

        let ok_count = AtomicUsize::new(0);
        let skipped_count = AtomicUsize::new(0);
        for h in handles {
            match h.await.expect("join async") {
                NvidiaSmiOutcome::Output(o) => {
                    assert!(o.status.success());
                    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "42");
                    ok_count.fetch_add(1, Ordering::Relaxed);
                }
                NvidiaSmiOutcome::Skipped => {
                    skipped_count.fetch_add(1, Ordering::Relaxed);
                }
                NvidiaSmiOutcome::Failed => panic!("unexpected Failed outcome"),
            }
        }
        match sync_handle.await.expect("join sync") {
            NvidiaSmiOutcome::Skipped => {
                skipped_count.fetch_add(1, Ordering::Relaxed);
            }
            NvidiaSmiOutcome::Output(_) => {
                ok_count.fetch_add(1, Ordering::Relaxed);
            }
            NvidiaSmiOutcome::Failed => panic!("unexpected sync Failed outcome"),
        }
        assert_eq!(
            ok_count.load(Ordering::Relaxed),
            1,
            "exactly one probe should execute across all concurrent async/sync callers"
        );
        assert_eq!(skipped_count.load(Ordering::Relaxed), 8);
        let hits = std::fs::read_to_string(&count_file)
            .expect("read invocations")
            .lines()
            .count();
        assert_eq!(
            hits, 1,
            "only 1 subprocess may have been spawned, got {hits}"
        );
        assert!(
            !nvidia_smi_in_flight(),
            "guard must be released cleanly once the in-flight probe finishes"
        );

        // 3. Timeout: caller unblocks promptly, hung child is killed & reaped, guard resets.
        let t0 = std::time::Instant::now();
        let outcome =
            run_guarded_cmd_async("sh", &["-c", "sleep 10"], Duration::from_millis(80)).await;
        assert!(matches!(outcome, NvidiaSmiOutcome::Skipped));
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "caller must unblock promptly at timeout"
        );
        // Wait briefly for the reaper task to finish killing & reaping the timed-out child.
        let cleared = until(Duration::from_secs(2), || async { !nvidia_smi_in_flight() }).await;
        assert!(
            cleared,
            "guard must reset once the timed-out child is killed and reaped"
        );

        // 4. Sync runner happy path after reset.
        match run_guarded_cmd_sync("sh", &["-c", "printf '77\\n'"], Duration::from_secs(2)) {
            NvidiaSmiOutcome::Output(o) => {
                assert!(o.status.success());
                assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "77");
            }
            other => panic!("expected Output after reset, got {other:?}"),
        }
        assert!(!nvidia_smi_in_flight());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn terminate_process_group_kills_background_child_and_sigterm_trapper() {
        let dir = tempfile::tempdir().unwrap();
        let bg_pid_file = dir.path().join("bg.pid");
        let trap_pid_file = dir.path().join("trap.pid");
        let script = format!(
            "sleep 300 & echo $! > '{}'; \
             sh -c \"trap '' TERM; sleep 300\" & echo $! > '{}'; \
             sleep 300",
            bg_pid_file.display(),
            trap_pid_file.display(),
        );
        let mut cmd = bg_tokio_cmd("sh");
        cmd.arg("-c").arg(&script);
        let mut child = cmd.spawn().expect("spawn shell");
        let pgid = child.id().expect("child pid");

        let ready = until(Duration::from_secs(3), || {
            let a = bg_pid_file.clone();
            let b = trap_pid_file.clone();
            async move {
                std::fs::read_to_string(&a)
                    .ok()
                    .and_then(|s| s.trim().parse::<i32>().ok())
                    .is_some()
                    && std::fs::read_to_string(&b)
                        .ok()
                        .and_then(|s| s.trim().parse::<i32>().ok())
                        .is_some()
            }
        })
        .await;
        assert!(ready, "background child pids were not written");
        let bg_pid: i32 = std::fs::read_to_string(&bg_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let trap_pid: i32 = std::fs::read_to_string(&trap_pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(
            unsafe { libc::kill(bg_pid, 0) },
            0,
            "bg child alive before teardown"
        );
        assert_eq!(
            unsafe { libc::kill(trap_pid, 0) },
            0,
            "trapper alive before teardown"
        );

        terminate_process_group(&mut child, Some(pgid), Duration::from_millis(150)).await;

        assert!(
            !process_group_alive(pgid),
            "process group {pgid} must be dead"
        );
        assert_ne!(
            unsafe { libc::kill(bg_pid, 0) },
            0,
            "background child {bg_pid} survived"
        );
        assert_ne!(
            unsafe { libc::kill(trap_pid, 0) },
            0,
            "sigterm-trapping child {trap_pid} survived"
        );
    }
}

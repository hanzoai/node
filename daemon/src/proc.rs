/// Child-process helpers shared by the subsystems.
use std::ffi::OsStr;
use std::io;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::process::Child;

pub mod held;
pub use held::{Held, Name, Tail};
#[cfg(unix)]
mod live;
#[cfg(unix)]
pub use live::{process_alive, process_group_alive, process_start};
#[allow(dead_code)]
mod nofile;
#[cfg(unix)]
#[allow(unused_imports)]
pub use nofile::raise_open_files;
mod teardown;
pub use teardown::{collect_descendant_pids, spawn_process_group_teardown, RunProcesses};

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

/// Win32 `DETACHED_PROCESS` creation flag (`0x0000_0008`).
#[allow(dead_code)]
pub const DETACHED_PROCESS: u32 = 0x0000_0008;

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
        // Safety: async-signal-safe syscalls only (`setpgid`, `getrlimit`, `setrlimit`,
        // `prctl`, `getppid`, `_exit`).
        unsafe {
            cmd.pre_exec(move || {
                let _ = libc::setpgid(0, 0);
                nofile::restore_in_child();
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
        // Safety: async-signal-safe syscalls only (`setpgid`, `getrlimit`, `setrlimit`,
        // `prctl`, `getppid`, `_exit`).
        unsafe {
            cmd.pre_exec(move || {
                let _ = libc::setpgid(0, 0);
                nofile::restore_in_child();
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

#[cfg(target_os = "linux")]
const IOPRIO_WHO_PROCESS: libc::c_int = 1;
/// Best effort, level 4 of 0..=7 (`ioprio_set(2)`).
#[cfg(target_os = "linux")]
const IOPRIO_DEFAULT: libc::c_int = (2 << 13) | 4;

/// Build a detached `tokio::process::Command` that outlives `hanzod` restarts and
/// binary upgrades: starts its own Unix session/process group (`setsid`) and
/// explicitly clears Linux `PR_SET_PDEATHSIG` to `0` so parent exit never sends
/// `SIGTERM` or `SIGHUP` to a running `k3s-node` VM. On Linux it takes the default
/// disk priority: `hanzod` runs in the realtime class so that consensus writes go
/// first, and a child that inherited the class would compete with them.
pub fn detached_tokio_cmd(program: impl AsRef<OsStr>) -> tokio::process::Command {
    #[allow(unused_mut)]
    let mut cmd = tokio::process::Command::new(program);
    #[cfg(target_os = "windows")]
    {
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }
    #[cfg(unix)]
    {
        // Safety: async-signal-safe syscalls only (`setsid`, `getrlimit`, `setrlimit`, `prctl`).
        unsafe {
            cmd.pre_exec(move || {
                let _ = libc::setsid();
                nofile::restore_in_child();
                #[cfg(target_os = "linux")]
                {
                    let _ = libc::prctl(libc::PR_SET_PDEATHSIG, 0);
                    // Lowering the class needs no privilege.
                    let _ =
                        libc::syscall(libc::SYS_ioprio_set, IOPRIO_WHO_PROCESS, 0, IOPRIO_DEFAULT);
                }
                Ok(())
            });
        }
    }
    cmd
}

#[cfg(any(target_os = "linux", test))]
const NORMAL_CHILD_NICE: i32 = 0;
#[cfg(any(target_os = "linux", test))]
const IOPRIO_CLASS_SHIFT: u32 = 13;
#[cfg(any(target_os = "linux", test))]
const IOPRIO_PRIO_MASK: libc::c_long = (1 << IOPRIO_CLASS_SHIFT) - 1;
#[cfg(any(target_os = "linux", test))]
const IOPRIO_CLASS_NONE: libc::c_long = 0;
#[cfg(any(target_os = "linux", test))]
const IOPRIO_CLASS_RT: libc::c_long = 1;
#[cfg(any(target_os = "linux", test))]
const IOPRIO_CLASS_BE: libc::c_long = 2;
#[cfg(any(target_os = "linux", test))]
const IOPRIO_BE_NORMAL_LEVEL: libc::c_long = 4;
#[cfg(target_os = "linux")]
const IOPRIO_BE_NORMAL: libc::c_int = (2 << 13) | 4;

#[cfg(any(target_os = "linux", test))]
fn should_reset_nice(current_nice: i32) -> bool {
    current_nice < NORMAL_CHILD_NICE
}

#[cfg(any(target_os = "linux", test))]
fn should_reset_ioprio(current_ioprio: libc::c_long) -> bool {
    if current_ioprio < 0 {
        return true;
    }
    let class = (current_ioprio >> IOPRIO_CLASS_SHIFT) & 0x7;
    let level = current_ioprio & IOPRIO_PRIO_MASK;
    class == IOPRIO_CLASS_NONE
        || class == IOPRIO_CLASS_RT
        || (class == IOPRIO_CLASS_BE && level < IOPRIO_BE_NORMAL_LEVEL)
}

/// Reset CPU nice (`0`) and I/O priority (`best-effort: prio 4`) before `exec`
/// when `hanzod` runs with elevated scheduling priority (e.g. `Nice=-10` and
/// `IOSchedulingClass=realtime` under systemd). Without this reset, spawned
/// `hanzo-vm` guests and cluster runtimes inherit Quasar Raft's realtime CPU
/// and NVMe priority and can starve consensus fsyncs.
///
/// Processes whose parent is already at or below normal priority (`nice >= 0`,
/// `IOPRIO_CLASS_IDLE`, or `IOPRIO_CLASS_BE` with `prio >= 4`) keep their lower
/// scheduling class so `capacity::confine` and unprivileged callers never
/// attempt a privileged raise.
pub fn reset_child_scheduling_priority(cmd: &mut tokio::process::Command) {
    #[cfg(target_os = "linux")]
    {
        const IOPRIO_WHO_PROCESS: libc::c_int = 1;
        // Safety: async-signal-safe bare syscalls (`getpriority`, `setpriority`,
        // `syscall(SYS_ioprio_get/set)`) only; no heap allocation or locks.
        unsafe {
            cmd.pre_exec(|| {
                let nice = libc::getpriority(libc::PRIO_PROCESS, 0);
                if should_reset_nice(nice)
                    && libc::setpriority(libc::PRIO_PROCESS, 0, NORMAL_CHILD_NICE) != 0
                {
                    let err = io::Error::last_os_error();
                    if !matches!(
                        err.raw_os_error(),
                        Some(libc::EPERM | libc::EACCES | libc::ENOSYS)
                    ) {
                        return Err(err);
                    }
                }

                let cur_ioprio = libc::syscall(libc::SYS_ioprio_get, IOPRIO_WHO_PROCESS, 0);
                if should_reset_ioprio(cur_ioprio)
                    && libc::syscall(
                        libc::SYS_ioprio_set,
                        IOPRIO_WHO_PROCESS,
                        0,
                        IOPRIO_BE_NORMAL,
                    ) != 0
                {
                    let err = io::Error::last_os_error();
                    if !matches!(
                        err.raw_os_error(),
                        Some(libc::EPERM | libc::EACCES | libc::ENOSYS)
                    ) {
                        return Err(err);
                    }
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cmd;
}

/// Runs the child behind everything else on the host: nice 19 and, on Linux, the
/// idle I/O class. For work that must never slow what the machine serves.
pub fn lowest_child_priority(cmd: &mut tokio::process::Command) {
    // Safety: async-signal-safe syscalls only. Lowering priority needs no privilege.
    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setpriority(libc::PRIO_PROCESS, 0, 19);
            #[cfg(target_os = "linux")]
            let _ = libc::syscall(libc::SYS_ioprio_set, 1, 0, 3 << 13);
            Ok(())
        });
    }
    #[cfg(not(unix))]
    let _ = cmd;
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
    extra_pids.iter().any(|&pid| process_alive(pid))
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
        RunProcesses::cut_short();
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

/// Asks the group of a process that is not our child to end, and kills it after `grace`.
pub async fn end_group(pgid: u32, grace: Duration) {
    #[cfg(unix)]
    {
        let extra = collect_descendant_pids(pgid);
        for (signal, wait) in [(libc::SIGTERM, grace), (libc::SIGKILL, Duration::from_millis(500))] {
            signal_group_and_descendants(pgid, &extra, signal);
            let end = tokio::time::Instant::now() + wait;
            while any_target_alive(pgid, &extra) && tokio::time::Instant::now() < end {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            if !any_target_alive(pgid, &extra) {
                return;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (pgid, grace);
}

/// Kills the group of a process that is not our child.
pub fn kill_group(pgid: u32) {
    #[cfg(unix)]
    signal_group_and_descendants(pgid, &[], libc::SIGKILL);
    #[cfg(not(unix))]
    let _ = pgid;
}

/// No process but our own child is known here.
#[cfg(not(unix))]
pub fn process_alive(_: u32) -> bool {
    false
}

#[cfg(not(unix))]
pub fn process_start(_: u32) -> Option<u64> {
    None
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
mod tests;

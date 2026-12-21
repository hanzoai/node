//! Child-process helpers shared by the subsystems.

use std::ffi::OsStr;
use std::io;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Child;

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

/// Emit a rate-limited warning at most once per second per `signature` via tracing.
pub fn rate_limited_eprintln(signature: &str, msg: &str) {
    if let Some(suppressed) = should_log_signature(signature, Duration::from_secs(1)) {
        if suppressed > 0 {
            tracing::warn!(signature, suppressed, "{msg}");
        } else {
            tracing::warn!(signature, "{msg}");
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

/// SIGTERM the process group (and child PID), then SIGKILL the process group after `grace`.
/// Signaling `-pid` guarantees grandchildren spawned by a child do not survive as orphans.
pub async fn terminate(child: &mut Child, grace: Duration) {
    #[cfg(unix)]
    let saved_pid = child.id();
    #[cfg(unix)]
    if let Some(pid) = saved_pid {
        unsafe {
            let _ = libc::kill(-(pid as i32), libc::SIGTERM);
            let _ = libc::kill(pid as i32, libc::SIGTERM);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill().await;
    }
    if tokio::time::timeout(grace, child.wait()).await.is_err() {
        #[cfg(unix)]
        if let Some(pid) = saved_pid {
            unsafe {
                let _ = libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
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
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} is writable by someone else", path.display())));
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn owned_by_us_alone(_: &Path) -> io::Result<()> {
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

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
                        violations.push(format!(
                            "{}:{}: {}",
                            path.display(),
                            lineno + 1,
                            trimmed
                        ));
                    }
                }
            }
        }

        assert!(scanned >= 25, "expected daemon/src/*.rs files, scanned {scanned}");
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
        let pid_file = std::env::temp_dir().join(format!(
            "hanzod-pg-test-{}.pid",
            std::process::id()
        ));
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
        assert!(!alive, "grandchild pid {gc_pid} survived process-group terminate");
    }
}

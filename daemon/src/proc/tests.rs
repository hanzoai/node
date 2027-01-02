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
        assert!(
            own.ends_with(&format!("(it belongs to uid 0, hanzod runs as uid {me})")),
            "{own}"
        );
        assert!(folder.contains("(its folder belongs to uid 0,"), "{folder}");
    }
    // Another failure has nothing to do with the owner.
    let full = at(
        Path::new("/etc"),
        io::Error::from_raw_os_error(libc::ENOSPC),
    );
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
            if path == proc_file || path.file_name().and_then(|n| n.to_str()) == Some("tests.rs") {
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
    let pid_file = std::env::temp_dir().join(format!("hanzod-pg-test-{}.pid", std::process::id()));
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
        if !process_alive(gc_pid as u32) {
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
    let outcome = run_guarded_cmd_async("sh", &["-c", "sleep 10"], Duration::from_millis(80)).await;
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
    assert!(
        !process_alive(bg_pid as u32),
        "background child {bg_pid} survived"
    );
    assert!(
        !process_alive(trap_pid as u32),
        "sigterm-trapping child {trap_pid} survived"
    );
}

/// A command in its own group that exits at once and is not waited for.
#[cfg(unix)]
async fn gone_but_unreaped(cmd: &mut tokio::process::Command) -> tokio::process::Child {
    let child = cmd.spawn().unwrap();
    let pid = child.id().unwrap();
    for _ in 0..500 {
        if !process_alive(pid) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    child
}

#[cfg(unix)]
fn exists(pid: i32) -> bool {
    // SAFETY: signal 0 delivers nothing.
    let rc = unsafe { libc::kill(pid, 0) };
    rc == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(unix)]
#[tokio::test]
async fn a_zombie_is_not_a_live_process_group_pipe_or_mark() {
    let run = RunProcesses::new();
    let mut child = run
        .scope(async {
            let mut cmd = bg_tokio_cmd("sh");
            cmd.args(["-c", "exit 0"]);
            RunProcesses::adopt(&mut cmd);
            let child = gone_but_unreaped(&mut cmd).await;
            RunProcesses::spawned(child.id());
            child
        })
        .await;
    let pid = child.id().unwrap();

    assert!(exists(pid as i32), "the zombie is there to be judged");
    assert!(!process_alive(pid));
    assert!(!process_group_alive(pid));
    // Asked as the daemon asks: a command another test has forked and not yet exec'd holds
    // a copy of every descriptor for that moment. The zombie itself stays unwaited.
    assert_eq!(run.settle().await, None);
    child.wait().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn a_group_is_alive_while_one_member_runs() {
    // The leader becomes a zombie and leaves a member behind.
    let mut cmd = bg_tokio_cmd("sh");
    cmd.args(["-c", "sleep 30 & exit 0"]);
    let mut leader = gone_but_unreaped(&mut cmd).await;
    let group = leader.id().unwrap();

    let alive = process_group_alive(group);
    // SAFETY: the group is the one spawned above.
    unsafe { libc::kill(-(group as libc::pid_t), libc::SIGKILL) };
    assert!(alive, "a running member keeps its group alive");
    for _ in 0..500 {
        if !process_group_alive(group) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!process_group_alive(group));
    leader.wait().await.unwrap();
}

/// `hanzod` runs in the realtime disk class; what it starts must not.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_detached_child_takes_the_default_disk_priority() {
    let out = detached_tokio_cmd("ionice").output().await.unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "best-effort: prio 4"
    );
}

#[test]
fn reset_child_scheduling_priority_decision_rules() {
    assert!(should_reset_nice(-10));
    assert!(should_reset_nice(-5));
    assert!(should_reset_nice(-1));
    assert!(!should_reset_nice(0));
    assert!(!should_reset_nice(10));

    assert!(should_reset_ioprio(0));
    assert!(should_reset_ioprio(1 << 13));
    assert!(should_reset_ioprio((1 << 13) | 7));
    assert!(should_reset_ioprio(2 << 13));
    assert!(should_reset_ioprio((2 << 13) | 3));
    assert!(should_reset_ioprio(-1));
    assert!(!should_reset_ioprio((2 << 13) | 4));
    assert!(!should_reset_ioprio((2 << 13) | 7));
    assert!(!should_reset_ioprio(3 << 13));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn reset_child_scheduling_priority_avoids_elevated_inheritance() {
    const IOPRIO_WHO_PROCESS: libc::c_int = 1;
    let own_nice = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
    let own_ioprio = unsafe { libc::syscall(libc::SYS_ioprio_get, IOPRIO_WHO_PROCESS, 0) };
    let own_class = if own_ioprio >= 0 {
        (own_ioprio >> 13) & 0x7
    } else {
        0
    };
    let own_level = own_ioprio & ((1 << 13) - 1);

    for detached in [false, true] {
        let mut cmd = if detached {
            detached_tokio_cmd("sh")
        } else {
            bg_tokio_cmd("sh")
        };
        cmd.args(["-c", "nice; ionice"]);
        reset_child_scheduling_priority(&mut cmd);
        let out = cmd.output().await.expect("spawn sh for nice/ionice check");
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        let mut lines = text.lines();
        let child_nice: i32 = lines
            .next()
            .expect("nice line")
            .trim()
            .parse()
            .expect("nice int");
        let child_ionice = lines.next().expect("ionice line").trim();
        assert_eq!(child_nice, own_nice.max(0), "detached={detached}: {text}");
        assert!(
            !child_ionice.starts_with("realtime"),
            "child must never inherit realtime ioprio: {child_ionice}"
        );
        if own_class == 3 {
            assert_eq!(child_ionice, "idle");
        } else if own_class == 2 && own_level >= 4 {
            assert_eq!(child_ionice, format!("best-effort: prio {own_level}"));
        } else {
            assert_eq!(child_ionice, "best-effort: prio 4");
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_lowest_priority_child_runs_at_nice_19() {
    let mut cmd = tokio::process::Command::new("sh");
    cmd.args(["-c", "nice"]);
    lowest_child_priority(&mut cmd);
    let out = cmd.output().await.unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "19");
}

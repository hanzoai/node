use super::*;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const CHILD: &str = "HANZO_TEST_ONLY_HELD_VM_PIN";
const DISK: &str = "vm/disks/test.ext4";

fn config() -> SystemVmConfig {
    SystemVmConfig {
        name: "test".into(),
        disk_size_mb: Some(1024),
        tap: Some("tap0".into()),
        boot_cmd: Some("fixture".into()),
        kernel: Some("/kernel".into()),
        initrd: Some("/initrd".into()),
        rootfs: Some("/rootfs".into()),
        ..Default::default()
    }
}

fn site<'a>(root: &'a File, cfg: &'a SystemVmConfig) -> Site<'a> {
    let uid = unsafe { libc::geteuid() };
    Site {
        root,
        admin: uid,
        uid,
        home: Path::new("/vm"),
        ledger: Path::new("/ledger"),
        cfg,
        vm_sha256: [1; 32],
        daemon_sha256: [[2; 32], [3; 32]],
    }
}

fn fixture() -> (tempfile::TempDir, File) {
    let tmp = tempfile::tempdir().unwrap();
    let root = File::open(tmp.path()).unwrap();
    for dir in ["etc", "etc/hanzo", "vm", "vm/disks"] {
        let path = tmp.path().join(dir);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = tmp.path().join(DISK);
    File::create(&path).unwrap().set_len(1 << 30).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    let cfg = config();
    let s = site(&root, &cfg);
    let pin = s.expected(&s.disk().unwrap()).unwrap();
    for (file, text) in [(PIN, pin.as_str()), (LOCK, "")] {
        let path = tmp.path().join(&file[1..]);
        fs::write(&path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o444)).unwrap();
    }
    (tmp, root)
}

#[test]
fn rejects_unprotected_or_drifted_identity_without_creating_disks() {
    let (tmp, root) = fixture();
    let mut cfg = config();
    assert!(matches!(
        site(&root, &cfg).publish(Owner::Invalid),
        Err(Denied::Daemon)
    ));
    assert!(matches!(
        site(&root, &cfg).publish(Owner::Local),
        Err(Denied::Daemon)
    ));
    cfg.cpus += 1;
    assert!(matches!(site(&root, &cfg).pinned(), Err(Denied::Pin)));
    cfg = config();
    let mut s = site(&root, &cfg);
    s.vm_sha256 = [3; 32];
    assert!(matches!(s.pinned(), Err(Denied::Pin)));
    let s = site(&root, &cfg);
    let pin = tmp.path().join(&PIN[1..]);
    fs::set_permissions(&pin, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(s.pinned(), Err(Denied::File)));
    fs::set_permissions(&pin, fs::Permissions::from_mode(0o444)).unwrap();
    let disk = tmp.path().join(DISK);
    let old = tmp.path().join("saved");
    fs::rename(&disk, &old).unwrap();
    assert!(matches!(s.pinned(), Err(Denied::File)));
    assert!(!disk.exists());
    std::os::unix::fs::symlink(old, disk).unwrap();
    assert!(matches!(s.pinned(), Err(Denied::File)));
}

#[test]
fn existing_disk_prefix_is_bound_to_the_checked_file_and_visible_to_local_control() {
    let (_tmp, root) = fixture();
    let mut cfg = config();
    let s = site(&root, &cfg);
    let m = meta(&s.pinned().unwrap().disk).unwrap();
    let args = s.existing_args(&m).unwrap();
    assert_eq!(
        args[0],
        format!("--require-existing-persist={}:{}", m.dev(), m.ino())
    );
    assert_eq!(args[1..], cfg.build_args());
    assert_eq!(&args[1..4], &["run", "--stdio", "--persist=test"]);
    let proc = format!("hanzo-vm\0{}\0", args.join("\0"));
    assert!(crate::system_vm::cmdline_holds_persist_disk(
        proc.as_bytes(),
        &cfg.name
    ));
    cfg.disks.push("/secondary.ext4:rw".into());
    assert!(cfg.validate().is_ok());
    assert!(matches!(site(&root, &cfg).disk(), Err(Denied::Profile)));
}

struct Mock(Daemon, Option<bool>);
impl Manager for Mock {
    fn running(&self) -> Check<Daemon> {
        Ok(self.0)
    }
    fn masked_inactive_dead(&self, _: bool, _: &str) -> Check<bool> {
        self.1.ok_or(Denied::Units)
    }
}

#[test]
fn independent_process_proves_guard_and_exclusive_admission() {
    if let Some(path) = std::env::var_os(CHILD) {
        let root = File::open(path).unwrap();
        let _lease = site(&root, &config()).publish(Owner::External).unwrap();
        // Bound even the child side if the parent test stalls.
        let mut poll = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid writable pollfd entry; 10s deadline.
        assert_eq!(unsafe { libc::poll(&mut poll, 1, 10_000) }, 1);
        return;
    }
    // A concurrent fork in another test can temporarily inherit a locked
    // descriptor until exec, even with CLOEXEC. Exercise the whole sequence
    // in its own process so the only forks here are the real observers.
    const SUPERVISOR: &str = "HANZO_TEST_ONLY_VM_SUPERVISOR";
    let command = || {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            concat!(
                module_path!(),
                "::independent_process_proves_guard_and_exclusive_admission"
            )
            .split_once("::")
            .unwrap()
            .1,
            "--test-threads=1",
        ])
        .env_clear();
        cmd
    };
    if std::env::var_os(SUPERVISOR).is_none() {
        let result = command().env(SUPERVISOR, "1").output().unwrap();
        assert!(
            result.status.success()
                && String::from_utf8_lossy(&result.stdout).contains("test result: ok. 1 passed;"),
            "{result:?}"
        );
        return;
    }
    let (tmp, root) = fixture();
    let cfg = config();
    let s = site(&root, &cfg);
    let spawn_observer = || {
        command()
            .env(CHILD, tmp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap()
    };
    let mut child = spawn_observer();
    let pid = child.id() as i32;
    let pin = s.pinned().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while record(&pin.pin, false) != Ok(pid) {
        assert!(Instant::now() < deadline && child.try_wait().unwrap().is_none());
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut m = Mock(
        Daemon {
            pid,
            uid: s.uid,
            invocation: [1; 16],
            sha256: s.daemon_sha256[0],
        },
        Some(true),
    );
    assert!(matches!(s.publish(Owner::External), Err(Denied::Busy)));
    m.0.pid += 1;
    assert!(matches!(s.admit(&m), Err(Denied::Daemon)));
    m.0.pid = pid;
    m.0.sha256 = [9; 32];
    assert!(matches!(s.admit(&m), Err(Denied::Daemon)));
    m.0.sha256 = s.daemon_sha256[1];
    m.0.uid = 0;
    assert!(matches!(s.admit(&m), Err(Denied::Daemon)));
    m.0.uid = s.uid;
    for state in [None, Some(false)] {
        m.1 = state;
        assert!(matches!(s.admit(&m), Err(Denied::Units)));
    }
    m.1 = Some(true);
    let mut gate = s.admit(&m).unwrap();
    let first = continuity::sample(pid, m.0.invocation, 100);
    let second = continuity::sample(pid, m.0.invocation, 105);
    let mut direct = second;
    direct.vm_parent = pid;
    assert_eq!(
        gate.baseline(&s, &m, first, direct),
        Err(Denied::Continuity)
    );
    gate.baseline(&s, &m, first, second).unwrap();
    assert!(matches!(s.admit(&m), Err(Denied::Busy)));
    m.0.invocation = [2; 16];
    assert_eq!(gate.recheck(&s, &m), Err(Denied::Daemon));
    assert_eq!(gate.rebind(&s, &m, second), Err(Denied::Daemon));
    m.0.invocation = [1; 16];
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
    assert_eq!(gate.recheck(&s, &m), Err(Denied::Daemon));
    assert!(matches!(s.admit(&m), Err(Denied::Busy)));

    // Replace only the observer process. Never release or reacquire the
    // supervisor lock, even when rollback evidence is stale or incomplete.
    for (i, digest) in s.daemon_sha256.iter().enumerate() {
        let old = gate.daemon;
        let mut next = spawn_observer();
        let pid = next.id() as i32;
        let deadline = Instant::now() + Duration::from_secs(5);
        while record(&pin.pin, false) != Ok(pid) {
            assert!(Instant::now() < deadline && next.try_wait().unwrap().is_none());
            std::thread::sleep(Duration::from_millis(10));
        }
        m.0.pid = pid;
        let observation = continuity::sample(pid, [i as u8 + 2; 16], 110 + 5 * i as u64);
        assert_eq!(gate.rebind(&s, &m, observation), Err(Denied::Daemon));
        m.0.invocation = [i as u8 + 2; 16];
        m.0.sha256 = [9; 32];
        assert_eq!(gate.rebind(&s, &m, observation), Err(Denied::Daemon));
        m.0.sha256 = *digest;
        m.1 = Some(false);
        assert_eq!(gate.rebind(&s, &m, observation), Err(Denied::Units));
        assert!(gate.daemon == old);
        m.1 = Some(true);
        assert!(matches!(s.admit(&m), Err(Denied::Busy)));
        assert_eq!(gate.recheck(&s, &m), Err(Denied::Daemon));
        let mut drift = observation;
        drift.guest.boot = [9; 16];
        assert_eq!(gate.rebind(&s, &m, drift), Err(Denied::Continuity));
        assert!(gate.daemon == old);
        gate.rebind(&s, &m, observation).unwrap();
        gate.recheck(&s, &m).unwrap();
        assert!(matches!(s.admit(&m), Err(Denied::Busy)));
        drop(next.stdin.take());
        assert!(next.wait().unwrap().success());
        assert_eq!(gate.recheck(&s, &m), Err(Denied::Daemon));
    }
    drop(gate);
    assert!(matches!(s.admit(&m), Err(Denied::Daemon)));
}

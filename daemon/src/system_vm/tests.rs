use super::*;
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};

fn lookup_map(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    move |k: &str| map.get(k).cloned()
}

#[test]
fn config_parses_env_and_constructs_system_vm_args() {
    let cfg = SystemVmConfig::from_lookup(lookup_map(&[
        ("HANZO_K3S_VM_ENABLED", "1"),
        ("HANZO_K3S_VM_CPUS", "8"),
        ("HANZO_K3S_VM_MEMORY_MB", "16384"),
        ("HANZO_K3S_VM_KERNEL", "/var/lib/hanzo/vmlinux"),
        ("HANZO_K3S_VM_INITRD", "/var/lib/hanzo/initramfs.cpio.gz"),
        ("HANZO_K3S_VM_ROOTFS", "/var/lib/hanzo/k3s-rootfs.ext4"),
        ("HANZO_K3S_VM_TAP", "tap-k3s0"),
        ("HANZO_K3S_VM_DISKS", "/var/lib/hanzo/k3s-data.ext4,/var/lib/hanzo/etcd.ext4"),
        ("HANZO_K3S_VM_MOUNTS", "/etc/hanzo/pki:/etc/hanzo/pki:ro,/var/log/k3s:/var/log/k3s:rw"),
        ("HANZO_K3S_VM_EXPOSE_HOST", "2379:2379,9999:9999,9731:9731,9732:9732"),
    ]));
    assert!(cfg.enabled);
    assert_eq!(cfg.name, "k3s-node");
    assert_eq!(cfg.cpus, 8);
    assert_eq!(cfg.memory_mb, 16384);
    assert_eq!(cfg.reserved_bytes(), (16384 + VMM_OVERHEAD_MB as usize) * 1024 * 1024);
    assert!(cfg.validate().is_ok());

    let args = cfg.build_args();
    assert_eq!(
        args,
        vec![
            "run",
            "--stdio",
            "--persist=k3s-node",
            "--allow-absolute-mounts",
            "--cpus=8",
            "--memory=16384",
            "--kernel=/var/lib/hanzo/vmlinux",
            "--initrd=/var/lib/hanzo/initramfs.cpio.gz",
            "--rootfs=/var/lib/hanzo/k3s-rootfs.ext4",
            "--net-tap=tap-k3s0",
            "--disk=/var/lib/hanzo/k3s-data.ext4",
            "--disk=/var/lib/hanzo/etcd.ext4",
            "--mount=/etc/hanzo/pki:/etc/hanzo/pki:ro",
            "--mount=/var/log/k3s:/var/log/k3s:rw",
            "--allow-host-writes",
        ]
    );
    assert!(!args.iter().any(|a| a == "--no-copy-rootfs"));
    assert!(!args.iter().any(|a| a.starts_with("--expose-host=")));
}

#[test]
fn config_validation_rejects_malformed_specs() {
    let mut bad_expose = SystemVmConfig::default();
    bad_expose.expose_host = vec!["notaport".into()];
    assert!(bad_expose.validate().is_err());

    let mut bad_mount = SystemVmConfig::default();
    bad_mount.mounts = vec!["/only-one-part".into()];
    assert!(bad_mount.validate().is_err());

    let mut bad_tap = SystemVmConfig::default();
    bad_tap.tap = Some("--injected".into());
    assert!(bad_tap.validate().is_err());
}

#[test]
fn exponential_backoff_doubles_and_caps() {
    let init = Duration::from_millis(100);
    let cap = Duration::from_millis(500);
    assert_eq!(next_backoff(init, cap, 1), Duration::from_millis(100));
    assert_eq!(next_backoff(init, cap, 2), Duration::from_millis(200));
    assert_eq!(next_backoff(init, cap, 3), Duration::from_millis(400));
    assert_eq!(next_backoff(init, cap, 4), Duration::from_millis(500));
    assert_eq!(next_backoff(init, cap, 20), Duration::from_millis(500));
}

fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, body).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
    p
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_reaches_ready_and_shuts_down_gracefully() {
    let dir = tempfile::tempdir().unwrap();
    let script = write_script(
        dir.path(),
        "fake-hanzo-vm",
        r#"#!/bin/sh
trap 'printf "sigterm\n" >> "$(dirname "$HANZO_VM_ZAP_SOCKET")/events"; exit 0' TERM
printf '%s\n' "$@" > "$(dirname "$HANZO_VM_ZAP_SOCKET")/argv"
printf '{"method":"ready"}\n'
while IFS= read -r _line; do
  :
done
printf 'eof\n' >> "$(dirname "$HANZO_VM_ZAP_SOCKET")/events"
"#,
    );
    let mem_ledger = dir.path().join("memory-admission.json");
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let mut cfg = SystemVmConfig::from_lookup(lookup_map(&[
        ("HANZO_K3S_VM_ENABLED", "1"),
        ("HANZO_K3S_VM_CPUS", "2"),
        ("HANZO_K3S_VM_MEMORY_MB", "512"),
        ("HANZO_K3S_VM_TAP", "tap-k3s0"),
        ("HANZO_K3S_VM_EXPOSE_HOST", "2379:2379,9999:9999"),
    ]));
    cfg.ready_timeout = Duration::from_secs(5);
    cfg.shutdown_grace = Duration::from_secs(3);
    cfg.initial_backoff = Duration::from_millis(20);
    cfg.max_backoff = Duration::from_millis(80);

    let led_path = mem_ledger.clone();
    let host = SystemVmHost {
        vmm: Arc::new(move || Some(script.clone())),
        reserve: Arc::new(move |id, _bytes| {
            memory_admission::reserve_job_at(led_path.clone(), id, 1024 * 1024, 0, None)
        }),
        home: dir.path().join("system"),
        check_ownership: true,
    };
    let svm = SystemVm::with_host(ledger, cfg, host);
    assert_eq!(svm.status().state, "stopped");

    svm.start("test").await.unwrap();
    let ready = proc::until(Duration::from_secs(3), || async { svm.is_ready() }).await;
    assert!(ready, "system vm must transition to ready: {:?}", svm.status());
    let st = svm.status();
    assert_eq!(st.state, "ready");
    assert!(st.pid.is_some());
    assert_eq!(st.restarts, 0);
    assert!(st.zap_endpoint.as_deref().is_some_and(|e| e.starts_with("zap+unix://")));

    // Verify `job:system-vm:k3s-node` in memory-admission.json records the `hanzo-vm`
    // child PID rather than `hanzod`'s PID so `hanzo-engine` credits VM RSS accurately.
    let child_pid = st.pid.unwrap();
    assert_ne!(child_pid, std::process::id());
    let active = memory_admission::active_leases_at(&mem_ledger).unwrap();
    let vm_lease = active
        .iter()
        .find(|l| l.model_id == "job:system-vm:k3s-node")
        .expect("system-vm lease must be present in memory-admission.json");
    assert_eq!(
        vm_lease.pid, child_pid,
        "system-vm lease must carry hanzo-vm child PID, not hanzod PID"
    );

    let argv = std::fs::read_to_string(dir.path().join("system/k3s-node/argv")).unwrap();
    assert!(argv.contains("--persist=k3s-node"));
    assert!(!argv.contains("--no-copy-rootfs"));
    assert!(argv.contains("--allow-absolute-mounts"));
    assert!(argv.contains("--net-tap=tap-k3s0"));
    assert!(!argv.contains("--expose-host="));

    let stopped = svm.stop("test").await;
    assert_eq!(stopped.state, "stopped");
    assert!(stopped.pid.is_none());
    let events = std::fs::read_to_string(dir.path().join("system/k3s-node/events")).unwrap();
    assert!(
        events.contains("eof") || events.contains("sigterm"),
        "expected graceful shutdown event, got {events:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_restarts_with_backoff_after_vmm_crash() {
    let dir = tempfile::tempdir().unwrap();
    let script = write_script(
        dir.path(),
        "flaky-hanzo-vm",
        r#"#!/bin/sh
count_file="$(dirname "$HANZO_VM_ZAP_SOCKET")/boots"
count=0
if [ -f "$count_file" ]; then
  count=$(cat "$count_file")
fi
count=$((count + 1))
printf '%s\n' "$count" > "$count_file"
printf '{"method":"ready"}\n'
if [ "$count" -eq 1 ]; then
  exit 42
fi
while IFS= read -r _line; do
  :
done
"#,
    );
    let mem_ledger = dir.path().join("memory-admission.json");
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let mut cfg = SystemVmConfig::default();
    cfg.enabled = true;
    cfg.ready_timeout = Duration::from_secs(5);
    cfg.shutdown_grace = Duration::from_secs(3);
    cfg.initial_backoff = Duration::from_millis(30);
    cfg.max_backoff = Duration::from_millis(120);

    let led_path = mem_ledger.clone();
    let host = SystemVmHost {
        vmm: Arc::new(move || Some(script.clone())),
        reserve: Arc::new(move |id, _| {
            memory_admission::reserve_job_at(led_path.clone(), id, 1024 * 1024, 0, None)
        }),
        home: dir.path().join("system"),
        check_ownership: true,
    };
    let svm = SystemVm::with_host(ledger, cfg, host);
    svm.start("test").await.unwrap();

    let recovered = proc::until(Duration::from_secs(5), || async {
        let st = svm.status();
        st.ready && st.restarts >= 1
    })
    .await;
    assert!(recovered, "expected crash recovery with restart >= 1: {:?}", svm.status());
    let st = svm.status();
    assert_eq!(st.consecutive_failures, 0);
    assert_eq!(st.backoff_ms, 0);
    let respawned_pid = st.pid.expect("respawned VM must report child PID");
    let active = memory_admission::active_leases_at(&mem_ledger).unwrap();
    let vm_lease = active
        .iter()
        .find(|l| l.model_id == "job:system-vm:k3s-node")
        .expect("respawned system-vm lease must exist");
    assert_eq!(
        vm_lease.pid, respawned_pid,
        "respawned system-vm lease must carry new hanzo-vm child PID"
    );

    let stopped = svm.stop("test").await;
    assert_eq!(stopped.state, "stopped");
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_backs_off_on_oom_admission_denial_then_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let script = write_script(
        dir.path(),
        "ok-hanzo-vm",
        r#"#!/bin/sh
printf '{"method":"ready"}\n'
while IFS= read -r _line; do
  :
done
"#,
    );
    let mem_ledger = dir.path().join("memory-admission.json");
    let ceiling = Some(2 * 1024 * 1024);
    let engine_lease = memory_admission::reserve_job_at(
        mem_ledger.clone(),
        "hanzo-engine",
        1536 * 1024,
        0,
        ceiling,
    )
    .unwrap();

    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let mut cfg = SystemVmConfig::default();
    cfg.enabled = true;
    cfg.ready_timeout = Duration::from_secs(5);
    cfg.shutdown_grace = Duration::from_secs(3);
    cfg.initial_backoff = Duration::from_millis(30);
    cfg.max_backoff = Duration::from_millis(80);

    let denied_once = Arc::new(AtomicBool::new(false));
    let denied_flag = denied_once.clone();
    let led_path = mem_ledger.clone();
    let host = SystemVmHost {
        vmm: Arc::new(move || Some(script.clone())),
        reserve: Arc::new(move |id, _| {
            let res = memory_admission::reserve_job_at(
                led_path.clone(),
                id,
                1024 * 1024,
                0,
                ceiling,
            );
            if res.is_err() {
                denied_flag.store(true, Ordering::SeqCst);
            }
            res
        }),
        home: dir.path().join("system"),
        check_ownership: true,
    };

    let svm = SystemVm::with_host(ledger, cfg, host);
    svm.start("test").await.unwrap();

    let backed_off = proc::until(Duration::from_secs(3), || async {
        let st = svm.status();
        st.state == "backoff"
            && st.last_error.as_deref().is_some_and(|e| e.contains("ERR_JOB_ADMISSION_DENIED"))
    })
    .await;
    assert!(backed_off, "expected OOM admission backoff: {:?}", svm.status());
    assert!(denied_once.load(Ordering::SeqCst));

    drop(engine_lease);
    let recovered = proc::until(Duration::from_secs(3), || async { svm.is_ready() }).await;
    assert!(recovered, "expected recovery after RAM freed: {:?}", svm.status());

    let stopped = svm.stop("test").await;
    assert_eq!(stopped.state, "stopped");
}

#[test]
fn boot_cmd_and_disk_size_config_and_spawn_frame() {
    let env: HashMap<&str, &str> = HashMap::from([
        ("HANZO_K3S_VM_ENABLED", "1"),
        ("HANZO_K3S_VM_DISK_SIZE_MB", "32768"),
        ("HANZO_K3S_VM_BOOT_CMD", "/opt/hanzo-stage3/boot-k3s-node.sh --node-name van"),
    ]);
    let cfg = SystemVmConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_string()));
    assert!(cfg.validate().is_ok());
    assert_eq!(cfg.disk_size_mb, Some(32768));
    assert_eq!(
        cfg.boot_cmd.as_deref(),
        Some("/opt/hanzo-stage3/boot-k3s-node.sh --node-name van")
    );
    let args = cfg.build_args();
    assert!(args.iter().any(|a| a == "--disk-size=32768"));
    let req: Value = serde_json::from_str(&build_spawn_request(1, cfg.boot_cmd.as_deref().unwrap())).unwrap();
    assert_eq!(req["method"], "spawn");
    assert_eq!(req["params"]["argv"][0], "/bin/sh");
    assert_eq!(req["params"]["argv"][2], "/opt/hanzo-stage3/boot-k3s-node.sh --node-name van");

    let mut bad = cfg.clone();
    bad.boot_cmd = Some("echo hi\necho bad".into());
    assert!(bad.validate().is_err());
}

#[test]
fn short_enable_flag_and_host_auto_discovery_work_out_of_box() {
    let env: HashMap<&str, &str> = HashMap::from([("HANZO_K3S_VM", "1")]);
    let cfg = SystemVmConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_string()));
    assert!(cfg.enabled);
    assert!(cfg.validate().is_ok());

    let dir = tempfile::tempdir().unwrap();
    let stage3 = dir.path().join(".hanzo/stage3");
    std::fs::create_dir_all(&stage3).unwrap();
    std::fs::write(stage3.join("boot-k3s-node.sh"), "#!/bin/sh\n").unwrap();
    std::fs::create_dir_all(dir.path().join("local-prod")).unwrap();

    let (_tap, mounts, boot_cmd) = stdio::auto_discover_host(dir.path());
    assert_eq!(boot_cmd.as_deref(), Some("/opt/hanzo-stage3/boot-k3s-node.sh"));
    assert!(mounts.iter().any(|m| m.ends_with(":/opt/hanzo-stage3:ro")));
    assert!(mounts.iter().any(|m| m.contains("local-prod") && m.ends_with(":rw")));
}

#[test]
fn persist_and_no_copy_rootfs_are_mutually_exclusive() {
    let mut persistent = SystemVmConfig::default();
    assert!(!persistent.has_explicit_config());
    let persist_args = persistent.build_args();
    assert!(persist_args.iter().any(|a| a == "--persist=k3s-node"));
    assert!(!persist_args.iter().any(|a| a == "--no-copy-rootfs"));

    persistent.name.clear();
    let ro_args = persistent.build_args();
    assert!(ro_args.iter().any(|a| a == "--no-copy-rootfs"));
    assert!(!ro_args.iter().any(|a| a.starts_with("--persist=")));
}

#[test]
fn net_tap_suppresses_expose_host_while_proxy_mode_emits_it() {
    let mut cfg = SystemVmConfig::default();
    cfg.expose_host = vec!["2379:2379".into(), "9999:9999".into()];

    cfg.tap = None;
    assert!(cfg.validate().is_ok());
    let proxy_args = cfg.build_args();
    assert!(proxy_args.iter().any(|a| a == "--expose-host=2379:2379"));
    assert!(proxy_args.iter().any(|a| a == "--expose-host=9999:9999"));

    cfg.tap = Some("tap-k3s0".into());
    assert!(cfg.validate().is_ok());
    let tap_args = cfg.build_args();
    assert!(tap_args.iter().any(|a| a == "--net-tap=tap-k3s0"));
    assert!(!tap_args.iter().any(|a| a.starts_with("--expose-host=")));
}

#[test]
fn initrd_and_spawn_protocol_match_hanzo_vm_stdio() {
    let env: HashMap<&str, &str> = HashMap::from([
        ("HANZO_K3S_VM_ENABLED", "1"),
        ("HANZO_K3S_VM_INITRD", "/var/lib/hanzo/k3s-initrd.cpio.gz"),
    ]);
    let cfg = SystemVmConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_string()));
    assert!(cfg.has_explicit_config());
    assert_eq!(cfg.initrd.as_deref(), Some(Path::new("/var/lib/hanzo/k3s-initrd.cpio.gz")));
    assert!(cfg.build_args().iter().any(|a| a == "--initrd=/var/lib/hanzo/k3s-initrd.cpio.gz"));

    let req: Value = serde_json::from_str(&build_spawn_request(1, "k3s server --write-kubeconfig-mode=644")).unwrap();
    assert_eq!(req["jsonrpc"], "2.0");
    assert_eq!(req["id"], 1);
    assert_eq!(req["method"], "spawn");
    assert_eq!(req["params"]["argv"], json!(["/bin/sh", "-lc", "k3s server --write-kubeconfig-mode=644"]));

    let mut boot_pid = None;
    assert!(stdio::handle_stdio_event("k3s-node", r#"{"jsonrpc":"2.0","id":1,"result":{"pid":"p1"}}"#, &mut boot_pid).is_none());
    assert_eq!(boot_pid.as_deref(), Some("p1"));
    assert!(stdio::handle_stdio_event("k3s-node", r#"{"jsonrpc":"2.0","method":"output","params":{"pid":"p1","stream":"stdout","data":"a2V5LW9rCg=="}}"#, &mut boot_pid).is_none());
    let exit = stdio::handle_stdio_event("k3s-node", r#"{"jsonrpc":"2.0","method":"exit","params":{"pid":"p1","code":2}}"#, &mut boot_pid);
    assert_eq!(exit.as_deref(), Some("boot_cmd exited (code 2)"));
}

#[test]
fn nested_virt_flag_emitted_iff_enabled() {
    let default_cfg = SystemVmConfig::default();
    assert!(!default_cfg.nested_virt);
    assert!(!default_cfg.build_args().iter().any(|a| a == "--nested-virt"));

    let disabled = SystemVmConfig::from_lookup(lookup_map(&[
        ("HANZO_K3S_VM_ENABLED", "1"),
        ("HANZO_K3S_VM_NESTED_VIRT", "0"),
    ]));
    assert!(!disabled.nested_virt);
    assert!(!disabled.build_args().iter().any(|a| a == "--nested-virt"));

    let enabled = SystemVmConfig::from_lookup(lookup_map(&[
        ("HANZO_K3S_VM_ENABLED", "1"),
        ("HANZO_K3S_VM_NESTED_VIRT", "1"),
    ]));
    assert!(enabled.nested_virt);
    assert!(enabled.build_args().iter().any(|a| a == "--nested-virt"));
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_waits_for_boot_kill_and_eof_before_sigterm() {
    let dir = tempfile::tempdir().unwrap();
    let script = write_script(
        dir.path(),
        "clean-stop-hanzo-vm",
        r#"#!/bin/sh
ev="$(dirname "$HANZO_VM_ZAP_SOCKET")/events"
trap 'printf "sigterm\n" >> "$ev"; exit 0' TERM
printf '{"method":"ready"}\n'
while IFS= read -r line; do
  case "$line" in
    *'"method":"spawn"'*)
      printf 'spawn\n' >> "$ev"
      printf '{"jsonrpc":"2.0","id":1,"result":{"pid":"p1"}}\n'
      ;;
    *'"method":"kill"'*)
      printf 'kill\n' >> "$ev"
      printf '{"jsonrpc":"2.0","method":"exit","params":{"pid":"p1","code":0}}\n'
      ;;
  esac
done
printf 'eof\n' >> "$ev"
"#,
    );
    let mem_ledger = dir.path().join("memory-admission.json");
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let mut cfg = SystemVmConfig::default();
    cfg.enabled = true;
    cfg.boot_cmd = Some("k3s server".into());
    cfg.ready_timeout = Duration::from_secs(5);
    cfg.shutdown_grace = Duration::from_secs(6);
    cfg.initial_backoff = Duration::from_millis(20);
    cfg.max_backoff = Duration::from_millis(80);

    let led_path = mem_ledger.clone();
    let host = SystemVmHost {
        vmm: Arc::new(move || Some(script.clone())),
        reserve: Arc::new(move |id, _| {
            memory_admission::reserve_job_at(led_path.clone(), id, 1024 * 1024, 0, None)
        }),
        home: dir.path().join("system"),
        check_ownership: true,
    };
    let svm = SystemVm::with_host(ledger, cfg, host);
    svm.start("test").await.unwrap();

    let events_path = dir.path().join("system/k3s-node/events");
    let spawned = proc::until(Duration::from_secs(3), || {
        let p = events_path.clone();
        async move {
            std::fs::read_to_string(&p)
                .unwrap_or_default()
                .contains("spawn")
        }
    })
    .await;
    assert!(spawned, "expected boot_cmd spawn before stop: {:?}", svm.status());

    let stopped = svm.stop("test").await;
    assert_eq!(stopped.state, "stopped");
    let events = std::fs::read_to_string(&events_path).unwrap();
    assert_eq!(events, "spawn\nkill\neof\n");
}

#[test]
fn mount_cache_flag_passthrough_and_rw_detection() {
    let cfg = SystemVmConfig::from_lookup(lookup_map(&[
        ("HANZO_K3S_VM_ENABLED", "1"),
        (
            "HANZO_K3S_VM_MOUNTS",
            "/data/hanzo-s3:/data/hanzo-s3:rw:cache=never,/var/log/k3s:/var/log/k3s:nocache:rw,/home/z/.hanzo/stage3:/opt/hanzo-stage3:ro:cache=auto,/data/ro:/data/ro:cache=always",
        ),
    ]));
    assert!(cfg.validate().is_ok(), "unexpected error: {:?}", cfg.validate());

    let args = cfg.build_args();
    assert!(args.iter().any(|a| a == "--mount=/data/hanzo-s3:/data/hanzo-s3:rw:cache=never"));
    assert!(args.iter().any(|a| a == "--mount=/var/log/k3s:/var/log/k3s:nocache:rw"));
    assert!(args.iter().any(|a| a == "--mount=/home/z/.hanzo/stage3:/opt/hanzo-stage3:ro:cache=auto"));
    assert!(args.iter().any(|a| a == "--mount=/data/ro:/data/ro:cache=always"));
    assert!(
        args.iter().any(|a| a == "--allow-host-writes"),
        "rw mount with trailing or leading :cache=/:nocache must still emit --allow-host-writes"
    );

    // Pure read-only cached mounts must NOT emit --allow-host-writes.
    let ro_only = SystemVmConfig::from_lookup(lookup_map(&[
        ("HANZO_K3S_VM_ENABLED", "1"),
        ("HANZO_K3S_VM_MOUNTS", "/a:/b:ro:nocache,/c:/d:cache=auto"),
    ]));
    assert!(ro_only.validate().is_ok());
    assert!(!ro_only.build_args().iter().any(|a| a == "--allow-host-writes"));

    // Invalid or conflicting mount options must be rejected.
    for bad in [
        "/a:/b:rw:cache=bogus",
        "/a:/b:ro:rw",
        "/a:/b:nocache:cache=always",
    ] {
        let mut bad_mount = SystemVmConfig::default();
        bad_mount.mounts = vec![bad.into()];
        assert!(bad_mount.validate().is_err(), "expected mount '{bad}' to be rejected");
    }
}

#[test]
fn virtio_blk_disk_spec_validation_and_passthrough() {
    let cfg = SystemVmConfig::from_lookup(lookup_map(&[
        ("HANZO_K3S_VM_ENABLED", "1"),
        (
            "HANZO_K3S_VM_DISKS",
            "/var/lib/hanzo/pv-data.ext4:rw:direct:discard,/var/lib/hanzo/seed.img:ro:cached:nodiscard,/var/lib/hanzo/raw.img",
        ),
    ]));
    assert!(cfg.validate().is_ok());
    let args = cfg.build_args();
    assert!(args.iter().any(|a| a == "--disk=/var/lib/hanzo/pv-data.ext4:rw:direct:discard"));
    assert!(args.iter().any(|a| a == "--disk=/var/lib/hanzo/seed.img:ro:cached:nodiscard"));
    assert!(args.iter().any(|a| a == "--disk=/var/lib/hanzo/raw.img"));

    for bad in [
        ":rw",
        "/var/lib/hanzo/x.ext4:invalid",
        "/var/lib/hanzo/x.ext4:ro:rw",
        "/var/lib/hanzo/x.ext4:direct:cached",
        "/var/lib/hanzo/x.ext4:discard:nodiscard",
        "--injected",
    ] {
        let mut c = SystemVmConfig::default();
        c.disks = vec![bad.into()];
        assert!(c.validate().is_err(), "expected disk '{bad}' to be rejected");
    }
}

#[test]
fn dgx_full_parity_config_tap_mac_units_and_args() {
    let cfg = SystemVmConfig::from_lookup(lookup_map(&[
        ("HANZO_K3S_VM", "1"),
        ("HANZO_K3S_VM_NAME", "dgx-k3s"),
        ("HANZO_K3S_VM_CPUS", "12"),
        ("HANZO_K3S_VM_MEMORY_MB", "48GiB"),
        ("HANZO_K3S_VM_HEADROOM_MB", "12GiB"),
        ("HANZO_K3S_VM_DISK_SIZE_MB", "96GiB"),
        ("HANZO_K3S_VM_SHUTDOWN_GRACE_SECS", "60"),
        ("HANZO_K3S_VM_KERNEL", "/home/z/.hanzo/vm-k3s/Image"),
        ("HANZO_K3S_VM_INITRD", "/home/z/.hanzo/vm-k3s/initramfs.cpio.gz"),
        ("HANZO_K3S_VM_ROOTFS", "/home/z/.hanzo/vm-k3s/dgx-rootfs.ext4"),
        ("HANZO_K3S_VM_TAP", "hanzo-k3s0:02:aa:bb:cc:dd:22"),
        ("HANZO_K3S_VM_BOOT_CMD", "/run/hanzo-guest/boot-dgx-k3s.sh"),
        (
            "HANZO_K3S_VM_MOUNTS",
            "/home/hanzo/.hanzo/vm-k3s/secret:/run/hanzo-join:ro,/home/hanzo/.hanzo/vm-k3s/guest:/run/hanzo-guest:ro,/var/lib/hanzo/storage:/var/lib/hanzo/storage:rw,/data/hanzo-s3:/data/hanzo-s3:rw",
        ),
    ]));
    assert!(cfg.validate().is_ok(), "dgx config failed validation: {:?}", cfg.validate());
    assert_eq!(cfg.name, "dgx-k3s");
    assert_eq!(cfg.cpus, 12);
    assert_eq!(cfg.memory_mb, 49152);
    assert_eq!(cfg.headroom_mb, Some(12288));
    assert_eq!(cfg.disk_size_mb, Some(98304));
    assert_eq!(cfg.shutdown_grace, Duration::from_secs(60));

    let args = cfg.build_args();
    assert!(args.iter().any(|a| a == "--persist=dgx-k3s"));
    assert!(args.iter().any(|a| a == "--cpus=12"));
    assert!(args.iter().any(|a| a == "--memory=49152"));
    assert!(args.iter().any(|a| a == "--disk-size=98304"));
    assert!(args.iter().any(|a| a == "--kernel=/home/z/.hanzo/vm-k3s/Image"));
    assert!(args.iter().any(|a| a == "--initrd=/home/z/.hanzo/vm-k3s/initramfs.cpio.gz"));
    assert!(args.iter().any(|a| a == "--rootfs=/home/z/.hanzo/vm-k3s/dgx-rootfs.ext4"));
    assert!(args.iter().any(|a| a == "--net-tap=hanzo-k3s0:02:aa:bb:cc:dd:22"));
    assert!(args.iter().any(|a| a == "--allow-host-writes"));

    let mut bad_mac = cfg.clone();
    bad_mac.tap = Some("hanzo-k3s0:not-a-mac".into());
    assert!(bad_mac.validate().is_err());
}

#[test]
fn effective_headroom_respects_override_and_large_host_floor() {
    let gib = 1024 * 1024 * 1024usize;
    let dgx = PhysicalMemory {
        total_bytes: 121 * gib,
        available_bytes: 70 * gib,
        swap_used_bytes: 0,
    };
    assert_eq!(effective_headroom_bytes(dgx, Some(12288)), 12 * gib);
    // Floor prevents dangerously zeroing headroom on >=16 GiB hosts.
    assert_eq!(effective_headroom_bytes(dgx, Some(512)), 2 * gib);
    // Without override, delegates to AdmissionPolicy::for_host.
    assert_eq!(
        effective_headroom_bytes(dgx, None),
        AdmissionPolicy::for_host(dgx).infra_reserve_bytes
    );
}

#[test]
fn cmdline_persist_conflict_detection_handles_both_flag_forms() {
    let split_form = b"/home/z/.local/bin/hanzo-vm\0run\0--persist\0dgx-k3s\0--cpus\012\0";
    let eq_form = b"/home/z/.local/bin/hanzo-vm\0run\0--stdio\0--persist=dgx-k3s\0";
    let other_disk = b"/home/z/.local/bin/hanzo-vm\0run\0--persist=k3s-node\0";
    let other_bin = b"/usr/bin/python3\0run\0--persist\0dgx-k3s\0";

    assert!(cmdline_holds_persist_disk(split_form, "dgx-k3s"));
    assert!(cmdline_holds_persist_disk(eq_form, "dgx-k3s"));
    assert!(!cmdline_holds_persist_disk(other_disk, "dgx-k3s"));
    assert!(!cmdline_holds_persist_disk(other_bin, "dgx-k3s"));
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_enforces_exclusive_vm_lock() {
    let dir = tempfile::tempdir().unwrap();
    let script = write_script(
        dir.path(),
        "lock-check-hanzo-vm",
        r#"#!/bin/sh
printf '{"method":"ready"}\n'
while IFS= read -r _line; do
  :
done
"#,
    );
    let mem_ledger = dir.path().join("memory-admission.json");
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let mut cfg = SystemVmConfig::from_lookup(lookup_map(&[
        ("HANZO_K3S_VM_ENABLED", "1"),
        ("HANZO_K3S_VM_NAME", "test-lock-busy-vm"),
    ]));
    cfg.ready_timeout = Duration::from_secs(5);
    cfg.shutdown_grace = Duration::from_secs(3);
    cfg.initial_backoff = Duration::from_millis(25);
    cfg.max_backoff = Duration::from_millis(80);

    // Pre-acquire the exclusive VM lock to prove supervisor refuses duplicate launch and backs off.
    let vm_dir = dir.path().join("system/test-lock-busy-vm");
    std::fs::create_dir_all(&vm_dir).unwrap();
    let held_lock = VmLock::acquire(&vm_dir.join("vm.lock")).unwrap();

    let led_path = mem_ledger.clone();
    let host = SystemVmHost {
        vmm: Arc::new(move || Some(script.clone())),
        reserve: Arc::new(move |id, _| {
            memory_admission::reserve_job_at(led_path.clone(), id, 1024 * 1024, 0, None)
        }),
        home: dir.path().join("system"),
        check_ownership: true,
    };
    let svm = SystemVm::with_host(ledger, cfg, host);
    svm.start("test").await.unwrap();

    let locked_backoff = proc::until(Duration::from_secs(3), || async {
        let st = svm.status();
        st.state == "backoff"
            && st.last_error.as_deref().is_some_and(|e| e.contains("system vm lock busy"))
    })
    .await;
    assert!(locked_backoff, "expected lock contention backoff: {:?}", svm.status());

    // Release lock -> supervisor boots cleanly.
    drop(held_lock);
    let ready = proc::until(Duration::from_secs(3), || async { svm.is_ready() }).await;
    assert!(ready, "expected recovery after vm.lock released: {:?}", svm.status());

    let stopped = svm.stop("test").await;
    assert_eq!(stopped.state, "stopped");
}

#[test]
fn shutdown_budget_scales_with_vm_grace_and_clamps() {
    assert_eq!(shutdown_budget_for(None), Duration::from_secs(DEFAULT_SHUTDOWN_GRACE_SECS + 30));
    assert_eq!(shutdown_budget_for(Some(60)), Duration::from_secs(90));
    assert_eq!(shutdown_budget_for(Some(5)), Duration::from_secs(45));
    assert_eq!(shutdown_budget_for(Some(300)), Duration::from_secs(150));
    assert!(shutdown_budget() >= Duration::from_secs(45));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn supervisor_detects_ready_spawns_boot_cmd_and_stops_via_zero_copy_zap_v2_socket() {
    use crate::vm_zap::{
        self, ZapMessage, MAX_CONTROL_SIZE, OP_KILL_REQ, OP_PING_REQ, OP_SHUTDOWN_REQ,
        OP_SPAWN_REQ, OP_WAIT_REQ, VM_CAP_HEALTHY, VM_STATE_RUNNING,
    };

    let dir = tempfile::tempdir().unwrap();
    // Script emits ZERO stdout JSON; readiness, boot_cmd spawn, wait, kill, and
    // shutdown all flow over canonical Zero-Copy Native ZAP (`ZAP\0` v2) on ONE UnixStream!
    let script = write_script(
        dir.path(),
        "zap-v2-only-hanzo-vm",
        r#"#!/bin/sh
while IFS= read -r _line; do :; done
exit 0
"#,
    );
    let home = dir.path().join("system");
    let vm_dir = home.join("k3s-zap-v2");
    std::fs::create_dir_all(&vm_dir).unwrap();
    let zap_sock = vm_dir.join("vm.zap.sock");

    let mem_ledger = dir.path().join("memory-admission.json");
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let mut cfg = SystemVmConfig::default();
    cfg.enabled = true;
    cfg.name = "k3s-zap-v2".into();
    cfg.boot_cmd = Some("/opt/hanzo-stage3/boot-k3s-node.sh".into());
    cfg.ready_timeout = Duration::from_secs(5);
    cfg.shutdown_grace = Duration::from_secs(4);
    cfg.initial_backoff = Duration::from_millis(20);
    cfg.max_backoff = Duration::from_millis(80);

    let led_path = mem_ledger.clone();
    let host = SystemVmHost {
        vmm: Arc::new(move || Some(script.clone())),
        reserve: Arc::new(move |id, _| {
            memory_admission::reserve_job_at(led_path.clone(), id, 1024 * 1024, 0, None)
        }),
        home,
        check_ownership: true,
    };
    let svm = SystemVm::with_host(ledger, cfg, host);
    svm.start("test").await.unwrap();

    let spawned = proc::until(Duration::from_secs(2), || async { svm.status().pid.is_some() }).await;
    assert!(spawned);
    let listener = tokio::net::UnixListener::bind(&zap_sock).unwrap();
    let got_spawn = Arc::new(AtomicBool::new(false));
    let got_kill = Arc::new(AtomicBool::new(false));
    let got_shutdown = Arc::new(AtomicBool::new(false));
    let got_spawn_srv = got_spawn.clone();
    let got_kill_srv = got_kill.clone();
    let got_shutdown_srv = got_shutdown.clone();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (rh, mut wh) = stream.into_split();
        let mut reader = tokio::io::BufReader::new(rh);
        crate::zap::ws_server_accept(&mut reader, &mut wh).await.unwrap();
        let mut slab = Vec::new();
        let mut killed = false;
        while vm_zap::ws_read_zap_async_into(&mut reader, &mut wh, false, MAX_CONTROL_SIZE, &mut slab)
            .await
            .unwrap()
        {
            let msg = ZapMessage::parse(&slab).unwrap();
            let req_id = msg.req_id();
            match msg.op() {
                OP_PING_REQ => {
                    let resp = vm_zap::encode_ping_resp(req_id, VM_STATE_RUNNING, VM_CAP_HEALTHY);
                    vm_zap::ws_write_server_zap_async(&mut wh, &resp).await.unwrap();
                }
                OP_SPAWN_REQ => {
                    let list = msg.root().text_list_at(8).unwrap();
                    assert_eq!(list.len(), 3);
                    assert_eq!(list.get(0).unwrap(), "/bin/sh");
                    assert_eq!(list.get(1).unwrap(), "-lc");
                    let cmd = list.get(2).unwrap();
                    assert!(
                        cmd.starts_with("export GOGC=20 GOMEMLIMIT=768MiB; /opt/hanzo-stage3/boot-k3s-node.sh "),
                        "unexpected ZAP spawn cmd: {cmd}"
                    );
                    assert!(cmd.contains("--kube-controller-manager-arg=leader-elect-lease-duration=120s"));
                    assert!(cmd.contains("--kube-controller-manager-arg=leader-elect-renew-deadline=90s"));
                    assert!(cmd.contains("--kube-controller-manager-arg=leader-elect-retry-period=15s"));
                    assert!(cmd.contains("--kube-scheduler-arg=leader-elect-lease-duration=120s"));
                    assert!(cmd.contains("--kube-cloud-controller-manager-arg=leader-elect-lease-duration=120s"));
                    got_spawn_srv.store(true, Ordering::Release);
                    let resp = vm_zap::encode_spawn_resp(req_id, 77);
                    vm_zap::ws_write_server_zap_async(&mut wh, &resp).await.unwrap();
                }
                OP_WAIT_REQ => {
                    assert_eq!(msg.root().u32_at(8), 77);
                    if killed {
                        let resp = vm_zap::encode_wait_resp(req_id, 77, true, 143);
                        vm_zap::ws_write_server_zap_async(&mut wh, &resp).await.unwrap();
                    } else {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        let resp = vm_zap::encode_wait_resp(req_id, 77, false, 0);
                        vm_zap::ws_write_server_zap_async(&mut wh, &resp).await.unwrap();
                    }
                }
                OP_KILL_REQ => {
                    assert_eq!(msg.root().u32_at(8), 77);
                    killed = true;
                    got_kill_srv.store(true, Ordering::Release);
                    let resp = vm_zap::encode_kill_resp(req_id, 77, true);
                    vm_zap::ws_write_server_zap_async(&mut wh, &resp).await.unwrap();
                }
                OP_SHUTDOWN_REQ => {
                    got_shutdown_srv.store(true, Ordering::Release);
                    let resp = vm_zap::encode_shutdown_resp(req_id);
                    vm_zap::ws_write_server_zap_async(&mut wh, &resp).await.unwrap();
                    break;
                }
                other => panic!("unexpected native ZAP opcode 0x{other:02x}"),
            }
        }
    });

    // Must reach Ready and spawn boot_cmd purely over zero-copy ZAP v2 (with zero stdout lines)!
    let ready = proc::until(Duration::from_secs(3), || async {
        svm.is_ready() && got_spawn.load(Ordering::Acquire)
    })
    .await;
    assert!(ready, "expected ready + ZAP spawn without stdout JSON: {:?}", svm.status());

    let stopped = svm.stop("test").await;
    assert_eq!(stopped.state, "stopped");
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    assert!(got_kill.load(Ordering::Acquire));
    assert!(got_shutdown.load(Ordering::Acquire));
}

#[test]
fn k3s_heap_bounds_and_leader_election_hardening_in_effective_boot_cmd() {
    let mut cfg = SystemVmConfig::default();
    assert_eq!(cfg.k3s_gogc, DEFAULT_K3S_GOGC);
    assert_eq!(cfg.k3s_gogc, 20);
    assert_eq!(cfg.k3s_gomemlimit, "768MiB");

    cfg.boot_cmd = Some("/opt/hanzo-stage3/boot-k3s-node.sh --node-name evo".into());
    let rendered = cfg.effective_boot_cmd().unwrap();
    assert!(rendered.starts_with("export GOGC=20 GOMEMLIMIT=768MiB; /opt/hanzo-stage3/boot-k3s-node.sh --node-name evo "));
    for expected in [
        "--kube-controller-manager-arg=leader-elect-lease-duration=120s",
        "--kube-controller-manager-arg=leader-elect-renew-deadline=90s",
        "--kube-controller-manager-arg=leader-elect-retry-period=15s",
        "--kube-scheduler-arg=leader-elect-lease-duration=120s",
        "--kube-scheduler-arg=leader-elect-renew-deadline=90s",
        "--kube-scheduler-arg=leader-elect-retry-period=15s",
        "--kube-cloud-controller-manager-arg=leader-elect-lease-duration=120s",
        "--kube-cloud-controller-manager-arg=leader-elect-renew-deadline=90s",
        "--kube-cloud-controller-manager-arg=leader-elect-retry-period=15s",
    ] {
        assert!(rendered.contains(expected), "missing {expected} in {rendered}");
    }

    // Direct `k3s server` also receives hardened leader-election flags.
    cfg.boot_cmd = Some("k3s server --write-kubeconfig-mode=644".into());
    let direct = cfg.effective_boot_cmd().unwrap();
    assert!(direct.contains("export GOGC=20 GOMEMLIMIT=768MiB; k3s server --write-kubeconfig-mode=644 "));
    assert!(direct.contains("--kube-controller-manager-arg=leader-elect-lease-duration=120s"));

    // Custom / smoke-test / compound scripts still get GOGC + GOMEMLIMIT without injecting flags.
    cfg.boot_cmd = Some("/run/hanzo-guest/boot-dgx-k3s.sh".into());
    assert_eq!(
        cfg.effective_boot_cmd().as_deref(),
        Some("export GOGC=20 GOMEMLIMIT=768MiB; /run/hanzo-guest/boot-dgx-k3s.sh")
    );
    cfg.boot_cmd = Some("/opt/hanzo-stage3/boot-k3s-node.sh --smoke-test".into());
    assert_eq!(
        cfg.effective_boot_cmd().as_deref(),
        Some("export GOGC=20 GOMEMLIMIT=768MiB; /opt/hanzo-stage3/boot-k3s-node.sh --smoke-test")
    );

    // Env overrides & strict GOMEMLIMIT validation prevent shell injection.
    let tuned = SystemVmConfig::from_lookup(lookup_map(&[
        ("HANZO_K3S_GOGC", "25"),
        ("HANZO_K3S_GOMEMLIMIT", "640MiB"),
        ("HANZO_K3S_VM_BOOT_CMD", "k3s server"),
    ]));
    assert!(tuned.validate().is_ok());
    assert_eq!(tuned.k3s_gogc, 25);
    assert_eq!(tuned.k3s_gomemlimit, "640MiB");
    assert!(tuned.effective_boot_cmd().unwrap().starts_with("export GOGC=25 GOMEMLIMIT=640MiB; "));

    for bad in ["", "0MiB", "768MiB; rm -rf /", "abc", "-10MiB"] {
        let mut invalid = SystemVmConfig::default();
        invalid.k3s_gomemlimit = bad.into();
        assert!(invalid.validate().is_err(), "expected '{bad}' to be rejected");
    }
    let mut off = SystemVmConfig::default();
    off.k3s_gomemlimit = "off".into();
    assert!(off.validate().is_ok());
}

#[test]
fn the_guest_is_given_the_members_hanzod_json_lists_its_own_hosts_first() {
    let file = json!({ "ha": {
        "node_id": "evo",
        "zap_addr": "0.0.0.0:9999",
        "peers": "dgx@192.0.2.19:9999,evo@192.0.2.57:9999,van@192.0.2.235:9999",
    }});
    let none = Default::default();
    let (peers, port) = stdio::store(&crate::ha::HaConfig::from_sources(&file, &none)).unwrap();
    assert_eq!(
        stdio::resolve_ha_quasar_endpoints(&peers, port.parse().unwrap()),
        [
            "zap+pq://192.0.2.57:9999",
            "zap+pq://192.0.2.19:9999",
            "zap+pq://192.0.2.235:9999",
        ]
    );
    let alone = crate::ha::HaConfig::from_sources(&json!({}), &none);
    assert!(stdio::store(&alone).is_none());
}

#[test]
fn multi_peer_quasar_datastore_endpoints_exported_and_detached_args_omit_stdio() {
    let cfg = SystemVmConfig::from_lookup(lookup_map(&[
        ("HANZO_K3S_VM", "1"),
        ("HANZO_K3S_VM_NAME", "k3s-node"),
        ("HANZO_K3S_VM_BOOT_CMD", "/opt/hanzo-stage3/boot-k3s-node.sh --node-name evo"),
        ("K3S_DATASTORE_ENDPOINT", "zap+pq://127.0.0.1:9999"),
        (
            "HANZO_HA_PEERS",
            "dgx@10.0.0.19:9999,evo@10.0.0.57:9999,van@10.0.0.235:9999",
        ),
    ]));
    assert!(cfg.detach, "from_lookup defaults detach=true for zero-downtime reloads");
    assert!(cfg.validate().is_ok());
    assert_eq!(
        cfg.datastore_endpoints,
        vec![
            "zap+pq://10.0.0.19:9999",
            "zap+pq://10.0.0.57:9999",
            "zap+pq://10.0.0.235:9999",
        ]
    );
    let boot = cfg.effective_boot_cmd().unwrap();
    assert!(boot.contains(
        "K3S_DATASTORE_ENDPOINT=zap+pq://10.0.0.19:9999,zap+pq://10.0.0.57:9999,zap+pq://10.0.0.235:9999"
    ));
    assert!(boot.contains(
        "HANZO_QUASAR_ENDPOINTS=zap+pq://10.0.0.19:9999,zap+pq://10.0.0.57:9999,zap+pq://10.0.0.235:9999"
    ));
    assert!(!boot.contains("127.0.0.1"));

    let detached = cfg.build_detached_args();
    assert!(!detached.iter().any(|a| a == "--stdio"));
    assert!(detached.iter().any(|a| a == "--persist=k3s-node"));
    let dash_pos = detached.iter().position(|a| a == "--").expect("guest command delimiter");
    assert_eq!(detached[dash_pos + 1], "/bin/sh");
    assert_eq!(detached[dash_pos + 2], "-lc");
    assert_eq!(detached[dash_pos + 3], boot);
}

#[test]
fn compat_9182_phase_a_directs_guest_k3s_datastore_to_9182() {
    // When `quasar_compat_9182` is enabled on `:9999`, un-upgraded peers only serve `:9182`.
    let file = json!({ "ha": {
        "node_id": "evo",
        "zap_addr": "0.0.0.0:9999",
        "quasar_compat_9182": true,
        "peers": "dgx@192.0.2.19:2380,evo@192.0.2.57:2380,van@192.0.2.235:2380",
    }});
    let none = Default::default();
    let (peers, port) = stdio::store(&crate::ha::HaConfig::from_sources(&file, &none)).unwrap();
    assert_eq!(port, "9182");
    assert_eq!(
        stdio::resolve_ha_quasar_endpoints(&peers, port.parse().unwrap()),
        [
            "zap+pq://192.0.2.57:9182",
            "zap+pq://192.0.2.19:9182",
            "zap+pq://192.0.2.235:9182",
        ]
    );

    // Env `HANZO_QUASAR_COMPAT_9182=1` overrides both default and `:9999` primary port hints.
    for extra in [&[][..], &[("HANZO_ZAP_PORT", "9999")][..]] {
        let mut pairs = vec![
            ("HANZO_K3S_VM", "1"),
            (
                "HANZO_K3S_VM_BOOT_CMD",
                "/opt/hanzo-stage3/boot-k3s-node.sh --node-name evo",
            ),
            ("K3S_DATASTORE_ENDPOINT", "zap+pq://127.0.0.1:9999"),
            ("HANZO_QUASAR_COMPAT_9182", "1"),
            (
                "HANZO_HA_PEERS",
                "dgx@10.0.0.19:2380,evo@10.0.0.57:2380,van@10.0.0.235:2380",
            ),
        ];
        pairs.extend_from_slice(extra);
        let cfg = SystemVmConfig::from_lookup(lookup_map(&pairs));
        assert_eq!(
            cfg.datastore_endpoints,
            [
                "zap+pq://10.0.0.19:9182",
                "zap+pq://10.0.0.57:9182",
                "zap+pq://10.0.0.235:9182",
            ]
        );
        let boot = cfg.effective_boot_cmd().unwrap();
        assert!(boot.contains(
            "K3S_DATASTORE_ENDPOINT=zap+pq://10.0.0.19:9182,zap+pq://10.0.0.57:9182,zap+pq://10.0.0.235:9182"
        ));
    }

    // Without compat (Phase B / C), default stays `:9999`, and non-canonical custom ports still win.
    let phase_b = SystemVmConfig::from_lookup(lookup_map(&[
        ("HANZO_K3S_VM", "1"),
        ("HANZO_QUASAR_COMPAT_9182", "0"),
        ("HANZO_HA_PEERS", "dgx@10.0.0.19:9999,evo@10.0.0.57:9999"),
    ]));
    assert_eq!(
        phase_b.datastore_endpoints,
        ["zap+pq://10.0.0.19:9999", "zap+pq://10.0.0.57:9999"]
    );
    let custom = SystemVmConfig::from_lookup(lookup_map(&[
        ("HANZO_K3S_VM", "1"),
        ("HANZO_QUASAR_COMPAT_9182", "1"),
        ("HANZO_ZAP_PORT", "19999"),
        ("HANZO_HA_PEERS", "dgx@10.0.0.19:9999"),
    ]));
    assert_eq!(custom.datastore_endpoints, ["zap+pq://10.0.0.19:19999"]);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn detached_vm_survives_hanzod_reload_and_is_adopted_with_drift_and_quorum_gate() {
    let dir = tempfile::tempdir().unwrap();
    let script = write_script(
        dir.path(),
        "detached-hanzo-vm",
        r#"#!/bin/sh
trap 'exit 0' TERM INT
while :; do
  sleep 1
done
"#,
    );
    let home = dir.path().join("system");
    let mem_ledger = dir.path().join("memory-admission.json");
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));

    let make_svm = |bin: PathBuf, name: &str| {
        let mut cfg = SystemVmConfig::default();
        cfg.enabled = true;
        cfg.detach = true;
        cfg.name = name.to_string();
        cfg.boot_cmd = Some("/opt/hanzo-stage3/boot-k3s-node.sh".into());
        cfg.ready_timeout = Duration::from_secs(5);
        cfg.shutdown_grace = Duration::from_secs(3);
        cfg.initial_backoff = Duration::from_millis(25);
        cfg.max_backoff = Duration::from_millis(100);
        let led = mem_ledger.clone();
        let host = SystemVmHost {
            vmm: Arc::new(move || Some(bin.clone())),
            reserve: Arc::new(move |id, _| {
                memory_admission::reserve_job_at(led.clone(), id, 1024 * 1024, 0, None)
            }),
            home: home.clone(),
            check_ownership: true,
        };
        SystemVm::with_host(ledger.clone(), cfg, host)
    };

    let vm_name = format!("k3s-detach-test-{}", std::process::id());
    let svm1 = make_svm(script.clone(), &vm_name);
    svm1.start("hanzod").await.unwrap();
    let ready = proc::until(Duration::from_secs(3), || async { svm1.is_ready() }).await;
    assert!(ready, "detached vm must reach ready: {:?}", svm1.status());

    let st1 = svm1.status();
    let orig_pid = st1.pid.expect("detached vm pid");
    assert!(st1.detached);
    assert!(!st1.adopted);

    let manifest_path = state::state_manifest_path(&home, &vm_name);
    let m1 = state::read_manifest(&manifest_path)
        .unwrap()
        .expect("manifest persisted on spawn");
    assert_eq!(m1.pid, orig_pid);
    assert!(m1.start_ticks.is_some());
    assert!(m1.detached);

    // Simulate routine `hanzod` restart/upgrade: detach leaves VM running untouched!
    let detached_status = svm1.detach("hanzod").await;
    assert_eq!(detached_status.state, "detached");
    assert!(proc::process_alive(orig_pid), "detached VM must survive hanzod detach");
    assert!(manifest_path.is_file(), "manifest must remain on disk for incoming hanzod");

    // Simulate incoming `hanzod` startup: adopts the live VM with ZERO downtime!
    let svm2 = make_svm(script.clone(), &vm_name);
    svm2.start("hanzod").await.unwrap();
    let adopted = proc::until(Duration::from_secs(3), || async {
        let s = svm2.status();
        s.ready && s.adopted
    })
    .await;
    assert!(adopted, "incoming hanzod must adopt running detached VM: {:?}", svm2.status());
    let st2 = svm2.status();
    assert_eq!(st2.pid, Some(orig_pid), "adopted VM must keep the exact same PID");
    assert!(!st2.drift);
    assert!(!st2.upgrade_pending);

    // Rolling upgrade refused while HA quorum is degraded or another node holds lock.
    let err_quorum = svm2
        .rolling_upgrade("tester", false, None, "evo")
        .await
        .unwrap_err();
    assert_eq!(err_quorum.0, 409);
    let err_lock = svm2
        .rolling_upgrade("tester", true, Some("dgx"), "evo")
        .await
        .unwrap_err();
    assert_eq!(err_lock.0, 409);
    assert!(proc::process_alive(orig_pid), "refused rolling upgrade must never kill VM");

    // Admitted rolling upgrade replaces the VM cleanly with a new PID.
    svm2.rolling_upgrade("tester", true, Some("evo"), "evo")
        .await
        .unwrap();
    let upgraded = proc::until(Duration::from_secs(4), || async {
        let s = svm2.status();
        s.ready && s.pid.is_some_and(|p| p != orig_pid)
    })
    .await;
    assert!(upgraded, "admitted rolling upgrade must start fresh VM: {:?}", svm2.status());
    let new_pid = svm2.status().pid.unwrap();
    assert_ne!(new_pid, orig_pid);

    // Explicit stop tears down the VM and cleans up its manifest.
    let stopped = svm2.stop("test").await;
    assert_eq!(stopped.state, "stopped");
    assert!(!manifest_path.exists());
    assert!(!proc::process_alive(new_pid));
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn stale_manifest_with_mismatched_start_ticks_is_rejected_and_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let script = write_script(
        dir.path(),
        "stale-replace-hanzo-vm",
        r#"#!/bin/sh
trap 'exit 0' TERM INT
while :; do
  sleep 1
done
"#,
    );
    let home = dir.path().join("system");
    let vm_name = format!("k3s-stale-test-{}", std::process::id());
    let manifest_path = state::state_manifest_path(&home, &vm_name);

    // Plant a stale manifest pointing at our own live PID with bogus start_ticks=1
    // (simulating kernel PID reuse after the real VM died).
    let stale = state::SystemVmStateManifest {
        version: state::STATE_SCHEMA_VERSION,
        name: vm_name.clone(),
        pid: std::process::id(),
        start_ticks: Some(1),
        vm_binary_path: script.clone(),
        vm_binary_sha256: "0".repeat(64),
        k3s_version: None,
        args_hash: "0".repeat(64),
        socket_path: home.join(&vm_name).join("vm.zap.sock"),
        started_at_ms: 1,
        detached: true,
    };
    state::write_manifest_atomic(&manifest_path, &stale).unwrap();

    let mem_ledger = dir.path().join("memory-admission.json");
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let mut cfg = SystemVmConfig::default();
    cfg.enabled = true;
    cfg.detach = true;
    cfg.name = vm_name.clone();
    cfg.boot_cmd = Some("/opt/hanzo-stage3/boot-k3s-node.sh".into());
    cfg.ready_timeout = Duration::from_secs(5);
    cfg.shutdown_grace = Duration::from_secs(3);
    cfg.initial_backoff = Duration::from_millis(25);
    cfg.max_backoff = Duration::from_millis(100);
    let bin = script.clone();
    let host = SystemVmHost {
        vmm: Arc::new(move || Some(bin.clone())),
        reserve: Arc::new(move |id, _| {
            memory_admission::reserve_job_at(mem_ledger.clone(), id, 1024 * 1024, 0, None)
        }),
        home: home.clone(),
        check_ownership: true,
    };
    let svm = SystemVm::with_host(ledger, cfg, host);
    svm.start("hanzod").await.unwrap();

    let ready = proc::until(Duration::from_secs(3), || async { svm.is_ready() }).await;
    assert!(ready, "stale manifest must be rejected and fresh VM spawned: {:?}", svm.status());
    let st = svm.status();
    assert!(!st.adopted, "stale PID must never be adopted");
    assert_ne!(st.pid, Some(std::process::id()));

    let stopped = svm.stop("test").await;
    assert_eq!(stopped.state, "stopped");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn supervisor_resets_vm_child_scheduling_priority() {
    let dir = tempfile::tempdir().unwrap();
    let script = write_script(
        dir.path(),
        "prio-hanzo-vm",
        r#"#!/bin/sh
trap 'exit 0' TERM
{ nice; ionice; } > "$(dirname "$HANZO_VM_ZAP_SOCKET")/prio"
printf '{"method":"ready"}\n'
while IFS= read -r _line; do
  :
done
"#,
    );
    let mem_ledger = dir.path().join("memory-admission.json");
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let mut cfg = SystemVmConfig::from_lookup(lookup_map(&[
        ("HANZO_K3S_VM_ENABLED", "1"),
        ("HANZO_K3S_VM_CPUS", "2"),
        ("HANZO_K3S_VM_MEMORY_MB", "512"),
        ("HANZO_K3S_VM_TAP", "tap-k3s0"),
    ]));
    cfg.ready_timeout = Duration::from_secs(5);
    cfg.shutdown_grace = Duration::from_secs(3);
    cfg.initial_backoff = Duration::from_millis(20);
    cfg.max_backoff = Duration::from_millis(80);
    let home = dir.path().join("system");
    let host = SystemVmHost {
        vmm: Arc::new(move || Some(script.clone())),
        reserve: Arc::new(move |id, _bytes| {
            memory_admission::reserve_job_at(mem_ledger.clone(), id, 1024 * 1024, 0, None)
        }),
        home: home.clone(),
        check_ownership: true,
    };
    let svm = SystemVm::with_host(ledger, cfg, host);
    svm.start("test").await.unwrap();
    let ready = proc::until(Duration::from_secs(3), || async { svm.is_ready() }).await;
    assert!(ready, "system vm must reach ready: {:?}", svm.status());

    let prio = std::fs::read_to_string(home.join("k3s-node/prio")).unwrap();
    let mut lines = prio.lines();
    let child_nice: i32 = lines
        .next()
        .expect("nice line")
        .trim()
        .parse()
        .expect("nice int");
    let child_ionice = lines.next().expect("ionice line").trim();
    assert!(
        child_nice >= 0,
        "vm child must not inherit negative nice: {child_nice}"
    );
    assert!(
        !child_ionice.starts_with("realtime"),
        "vm child must not inherit realtime ioprio: {child_ionice}"
    );
    let _ = svm.stop("test").await;
}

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
        ("HANZO_K3S_VM_EXPOSE_HOST", "2379:2379,9182:9182,9731:9731,9732:9732"),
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
        ("HANZO_K3S_VM_EXPOSE_HOST", "2379:2379,9182:9182"),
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
    cfg.expose_host = vec!["2379:2379".into(), "9182:9182".into()];

    cfg.tap = None;
    assert!(cfg.validate().is_ok());
    let proxy_args = cfg.build_args();
    assert!(proxy_args.iter().any(|a| a == "--expose-host=2379:2379"));
    assert!(proxy_args.iter().any(|a| a == "--expose-host=9182:9182"));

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

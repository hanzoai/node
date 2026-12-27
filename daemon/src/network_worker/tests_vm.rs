// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Unit and mock-HTTP tests for microVM + OS-native GPU capability reporting and
//! fail-closed `vm_workload` gating in `network_worker`.

use super::*;
use crate::engine::Engine;
use crate::ledger::Ledger;
use crate::pins::Pins;
use crate::tasks_worker::GpuInventory;
use crate::vm_manager::{detect_vm_gpu_profile_with, VmGpuProbe, VmGpuProfile};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;

const VALID_DIGEST: &str =
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn hw_linux_cuda() -> HardwareInventory {
    HardwareInventory {
        hostname: "gpu-box".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        cpus: 16,
        cpu_model: "AMD EPYC".into(),
        memory_bytes: 64 << 30,
        cuda: "12.8".into(),
        driver: "570.0".into(),
        rocm: String::new(),
        gpus: vec![GpuInventory {
            name: "NVIDIA RTX 4090".into(),
            memory_total: "24576 MiB".into(),
            arch: "sm_89".into(),
            unified: false,
            uuid: String::new(),
        }],
        backends: vec!["CPU".into(), "CUDA".into()],
    }
}

fn vm_profile_linux_cuda(vm_binary_present: bool, vfio_available: bool) -> VmGpuProfile {
    detect_vm_gpu_profile_with(&VmGpuProbe {
        os: "linux".into(),
        arch: "x86_64".into(),
        vm_binary_present,
        kvm_available: true,
        whp_available: false,
        cuda_available: true,
        rocm_available: false,
        vulkan_available: false,
        vfio_available,
        vfio_requested: false,
        wgpu_available: false,
    })
}

fn vm_workload_lease(device_id: &str) -> TaskLease {
    TaskLease {
        lease_id: "clse_vm_001".into(),
        task_id: "task-vm-001".into(),
        task_kind: "vm_workload".into(),
        device_id: device_id.into(),
        epoch_date: "2026-12-25".into(),
        tier: Some(DeviceTier::Tier2Gpu),
        backend: Some(ComputeBackend::Cuda),
        model_id: "sandbox-eval".into(),
        model_params_b: 0.0,
        required_memory_gb: Some(2),
        payload_hash: "deadbeef".into(),
        requires_full_precision: false,
        consolidation_shard: false,
        orthogonal_composition: false,
        blind_holdout: false,
        vm_image_digest: Some(VALID_DIGEST.into()),
        vm_cpus: Some(2),
        vm_memory_mb: Some(2048),
        vm_gpu_mode: Some("auto".into()),
        nonce: "nonce-vm-1".into(),
        issued_at: "2026-12-25T04:00:00Z".into(),
        expires_at: "2026-12-25T04:10:00Z".into(),
        extra: BTreeMap::new(),
    }
}

#[test]
fn vm_workload_gating_requires_vm_capable_digest_caps_and_always_rejects_shell() {
    let hw = hw_linux_cuda();
    let capable =
        detect_community_profile_with_vm(&hw, None, None, &vm_profile_linux_cuda(true, true));
    let incapable =
        detect_community_profile_with_vm(&hw, None, None, &vm_profile_linux_cuda(false, true));
    assert!(capable.vm_capable);
    assert!(!incapable.vm_capable);

    let lease = vm_workload_lease("node-vm-1");

    // Accepted when vm_capable == true with valid digest + caps.
    assert_eq!(
        validate_leased_task(&lease, "node-vm-1", &capable).unwrap(),
        AllowedTaskKind::VmWorkload
    );

    // Explicit `vfio` succeeds on Linux KVM + CUDA + VFIO.
    let mut vfio_lease = lease.clone();
    vfio_lease.vm_gpu_mode = Some("vfio".into());
    assert_eq!(
        validate_leased_task(&vfio_lease, "node-vm-1", &capable).unwrap(),
        AllowedTaskKind::VmWorkload
    );

    // Rejected fail-closed when vm_capable == false.
    assert!(matches!(
        validate_leased_task(&lease, "node-vm-1", &incapable),
        Err(TaskValidationError::VmWorkloadUnavailable(_))
    ));

    // Rejected when digest missing/malformed or caps out of bounds or GPU unsupported.
    let mut no_digest = lease.clone();
    no_digest.vm_image_digest = None;
    assert!(matches!(
        validate_leased_task(&no_digest, "node-vm-1", &capable),
        Err(TaskValidationError::InvalidVmWorkload(_))
    ));

    let mut bad_digest = lease.clone();
    bad_digest.vm_image_digest = Some("sha256:short".into());
    assert!(matches!(
        validate_leased_task(&bad_digest, "node-vm-1", &capable),
        Err(TaskValidationError::InvalidVmWorkload(_))
    ));

    let mut bad_cpus = lease.clone();
    bad_cpus.vm_cpus = Some(16);
    assert!(matches!(
        validate_leased_task(&bad_cpus, "node-vm-1", &capable),
        Err(TaskValidationError::InvalidVmWorkload(_))
    ));

    let mut bad_mem = lease.clone();
    bad_mem.vm_memory_mb = Some(32768);
    assert!(matches!(
        validate_leased_task(&bad_mem, "node-vm-1", &capable),
        Err(TaskValidationError::InvalidVmWorkload(_))
    ));

    let mut bad_gpu = lease.clone();
    bad_gpu.vm_gpu_mode = Some("metal".into());
    assert!(matches!(
        validate_leased_task(&bad_gpu, "node-vm-1", &capable),
        Err(TaskValidationError::InvalidVmWorkload(_))
    ));

    // Shell/exec/blind_holdout are ALWAYS rejected even when vm_capable == true.
    let mut shell_task = lease.clone();
    shell_task.task_kind = "shell".into();
    assert!(matches!(
        validate_leased_task(&shell_task, "node-vm-1", &capable),
        Err(TaskValidationError::ShellTaskForbidden(_))
    ));

    let mut smuggled_argv = lease.clone();
    smuggled_argv
        .extra
        .insert("argv".into(), json!(["/bin/sh", "-c", "id"]));
    assert!(matches!(
        validate_leased_task(&smuggled_argv, "node-vm-1", &capable),
        Err(TaskValidationError::ForbiddenPayloadField(_))
    ));

    let mut holdout = lease;
    holdout.blind_holdout = true;
    assert!(matches!(
        validate_leased_task(&holdout, "node-vm-1", &capable),
        Err(TaskValidationError::BlindHoldoutForbidden(_))
    ));
}

#[test]
fn execution_classes_include_microvm_only_when_vm_capable() {
    let base = vec!["zen8-evo".to_string()];
    assert_eq!(
        execution_classes_for(true, &base),
        vec!["zen8-evo".to_string(), "microvm".to_string()]
    );
    assert_eq!(
        execution_classes_for(false, &base),
        vec!["zen8-evo".to_string()]
    );
    assert_eq!(
        execution_classes_for(false, &["zen8-evo".into(), "microvm".into()]),
        vec!["zen8-evo".to_string()]
    );
}

fn build_worker_for_vm_test(dir: &Path, cloud_api: &str) -> Arc<NetworkWorker> {
    let ledger = Arc::new(Ledger::open(dir.join("ledger")));
    let pins = Arc::new(Pins::load(&dir.join("pins.json")));
    let engine = Arc::new(Engine::new(pins));
    let idle = Arc::new(Notify::new());
    let dev = Arc::new(Dev::with_notify(ledger.clone(), Some(engine), idle.clone()));
    let research = Arc::new(Research::with_db_path_and_notify(
        dir.join("research.sqlite"),
        ledger,
        idle.clone(),
    ));
    let cfg = NetworkWorkerConfig {
        cloud_api: cloud_api.to_string(),
        policy_path: dir.join("contribute").join("policy.json"),
        key_path: dir.join("contribute").join("node.ed25519"),
        heartbeat_interval: Duration::from_secs(30),
        max_gpu_util_pct: 5.0,
        probe_gpu_util: false,
        safe_memory_cap_gb: None,
        force_busy_reason: None,
    };
    NetworkWorker::for_test(
        cfg,
        hw_linux_cuda(),
        dev,
        research,
        idle,
        Some("test-token"),
        dir.join("gpu.lock"),
    )
}

fn write_valid_policy(dir: &Path, kp: &NodeKeypair) {
    let mut p = ContributionPolicy {
        version: 1,
        node_id: kp.node_id(),
        public_key_b64: B64_STD.encode(kp.public_key_bytes()),
        network: "mainnet".into(),
        enabled: true,
        consent_granted: Some(true),
        share_scope: "network".into(),
        execution_classes: vec!["zen8-evo".into()],
        max_cpu_cores: Some(8),
        max_memory_gb: Some(24),
        max_gpu_percent: Some(5),
        hours_per_day: Some(24.0),
        schedule: None,
        zen8_beta_opt_in: true,
        light_verifier: false,
        min_availability_pct: Some(99.0),
        qualification_hours: Some(24),
        committed_epoch_hours: Some(24),
        when_idle_only: Some(true),
        stake_amount: Some(100.0),
        owner_subject: Some("hanzo/alice".into()),
        org_id: Some("hanzo".into()),
        issued_at_unix: 1_766_400_000,
        nonce: "nonce-vm-reg".into(),
        payload_sha256: String::new(),
        signature_b64: String::new(),
    };
    let pre = p.canonical_preimage();
    p.payload_sha256 = hex_lower(&Sha256::digest(pre.as_bytes()));
    p.signature_b64 = B64_STD.encode(kp.sign(p.payload_sha256.as_bytes()));
    let path = dir.join("contribute").join("policy.json");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, serde_json::to_vec(&p).unwrap()).unwrap();
}

#[tokio::test]
async fn registration_and_status_advertise_vm_gpu_and_microvm_execution_class() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let captured_reg: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let stop = Arc::new(AtomicBool::new(false));
    let cap_c = Arc::clone(&captured_reg);
    let stop_c = Arc::clone(&stop);

    let srv = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut cl = 0usize;
            while let Ok(n) = stream.read(&mut tmp) {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        for line in String::from_utf8_lossy(&buf[..pos]).lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    cl = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(e) = header_end {
                    if buf.len() >= e + cl {
                        break;
                    }
                }
            }
            let Some(end) = header_end else { continue };
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let body = String::from_utf8_lossy(&buf[end..(end + cl).min(buf.len())]).into_owned();
            let path = head
                .lines()
                .next()
                .unwrap_or("")
                .split_whitespace()
                .nth(1)
                .unwrap_or("");
            let resp = if path == "/v1/network/nodes/register" {
                *cap_c.lock().unwrap() = serde_json::from_str(&body).ok();
                json!({ "ok": true }).to_string()
            } else {
                json!({ "recorded": 1 }).to_string()
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp.len(),
                resp
            );
            let _ = stream.write_all(reply.as_bytes());
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let worker = build_worker_for_vm_test(dir.path(), &addr);
    worker.set_vm_gpu_profile(vm_profile_linux_cuda(true, true));
    let kp = worker.ensure_keypair().unwrap();
    write_valid_policy(dir.path(), &kp);

    let policy = load_contribution_policy(&dir.path().join("contribute/policy.json"))
        .unwrap()
        .unwrap();
    worker.register_node(&policy).await.unwrap();

    let reg = captured_reg
        .lock()
        .unwrap()
        .clone()
        .expect("captured registration");
    assert_eq!(reg["vm_capable"], true);
    assert_eq!(reg["hypervisor"], "linux-kvm");
    assert_eq!(reg["gpu_backend"], "cuda");
    assert_eq!(reg["gpu_bridge"], "cuda-vsock");
    assert_eq!(reg["execution_classes"], json!(["zen8-evo", "microvm"]));

    let st = worker.status_json();
    assert_eq!(st["vm_capable"], true);
    assert_eq!(st["hypervisor"], "linux-kvm");
    assert_eq!(st["gpu_backend"], "cuda");
    assert_eq!(st["gpu_bridge"], "cuda-vsock");
    assert_eq!(st["execution_classes"], json!(["zen8-evo", "microvm"]));

    // When vm_capable becomes false, `microvm` is dropped from status execution_classes.
    worker.set_vm_gpu_profile(vm_profile_linux_cuda(false, false));
    let st_off = worker.status_json();
    assert_eq!(st_off["vm_capable"], false);
    assert_eq!(st_off["execution_classes"], json!(["zen8-evo"]));

    stop.store(true, Ordering::SeqCst);
    let _ = srv.join();
}

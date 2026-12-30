// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;
use crate::engine::Engine;
use crate::ledger::Ledger;
use crate::pins::Pins;
use crate::tasks_worker::GpuInventory;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;

fn test_hw_tier2_gpu() -> HardwareInventory {
    HardwareInventory {
        hostname: "workstation".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        cpus: 16,
        cpu_model: "AMD Ryzen".into(),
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

fn test_hw_tier0_edge() -> HardwareInventory {
    HardwareInventory {
        hostname: "edge-mac".into(),
        os: "darwin".into(),
        arch: "arm64".into(),
        cpus: 8,
        cpu_model: "Apple M2".into(),
        memory_bytes: 8 << 30,
        cuda: String::new(),
        driver: String::new(),
        rocm: String::new(),
        gpus: vec![GpuInventory {
            name: "Apple M2".into(),
            memory_total: "8192 MiB".into(),
            arch: "metal".into(),
            unified: true,
            uuid: String::new(),
        }],
        backends: vec!["CPU".into(), "METAL".into()],
    }
}

fn make_signed_policy(
    kp: &NodeKeypair,
    enabled: bool,
    zen8_beta_opt_in: bool,
    share_scope: &str,
    consent_granted: bool,
) -> ContributionPolicy {
    let mut p = ContributionPolicy {
        version: 1,
        node_id: kp.node_id(),
        public_key_b64: B64_STD.encode(kp.public_key_bytes()),
        network: "mainnet".to_string(),
        enabled,
        consent_granted: Some(consent_granted),
        share_scope: share_scope.to_string(),
        execution_classes: vec!["zen8-evo".to_string()],
        max_cpu_cores: Some(8),
        max_memory_gb: Some(24),
        max_gpu_percent: Some(5),
        hours_per_day: Some(24.0),
        schedule: None,
        zen8_beta_opt_in,
        light_verifier: false,
        min_availability_pct: Some(99.0),
        qualification_hours: Some(24),
        committed_epoch_hours: Some(24),
        when_idle_only: Some(true),
        stake_amount: Some(1000.0),
        owner_subject: Some("hanzo/alice".to_string()),
        org_id: Some("hanzo".to_string()),
        issued_at_unix: 1_766_400_000,
        nonce: "nonce-001".to_string(),
        payload_sha256: String::new(),
        signature_b64: String::new(),
    };
    let pre = p.canonical_preimage();
    p.payload_sha256 = hex_lower(&Sha256::digest(pre.as_bytes()));
    let sig = kp.sign(p.payload_sha256.as_bytes());
    p.signature_b64 = B64_STD.encode(sig);
    p
}

fn build_worker(
    dir: &Path,
    cloud_api: &str,
    hw: HardwareInventory,
) -> (Arc<NetworkWorker>, Arc<Research>) {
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
    let worker = NetworkWorker::for_test(
        cfg,
        hw,
        dev,
        research.clone(),
        idle,
        Some("test-token"),
        dir.join("gpu.lock"),
    );
    (worker, research)
}

// 1. Policy Opt-In Gate Tests
#[tokio::test]
async fn policy_opt_in_gate_stays_dormant_unless_strictly_enabled() {
    let dir = tempfile::tempdir().unwrap();
    let (worker, _) = build_worker(dir.path(), "http://127.0.0.1:9", test_hw_tier2_gpu());

    // Missing policy file -> Dormant, zero network calls.
    let out = worker.run_once().await.unwrap();
    assert!(matches!(out, TickOutcome::Dormant(_)));
    assert_eq!(worker.metrics.dormant_skips.load(Ordering::Relaxed), 1);

    let policy_path = dir.path().join("contribute").join("policy.json");
    std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
    let (kp, _) = NodeKeypair::generate().unwrap();

    // enabled=false -> Dormant
    let p_disabled = make_signed_policy(&kp, false, true, "network", true);
    std::fs::write(&policy_path, serde_json::to_vec(&p_disabled).unwrap()).unwrap();
    assert!(matches!(
        worker.run_once().await.unwrap(),
        TickOutcome::Dormant(_)
    ));

    // zen8_beta_opt_in=false -> Dormant
    let p_no_zen8 = make_signed_policy(&kp, true, false, "network", true);
    std::fs::write(&policy_path, serde_json::to_vec(&p_no_zen8).unwrap()).unwrap();
    assert!(matches!(
        worker.run_once().await.unwrap(),
        TickOutcome::Dormant(_)
    ));

    // share_scope != "network" (e.g. "private", "team", "org") -> Dormant
    for bad_scope in ["", "private", "devices", "team", "org"] {
        let p_bad_scope = make_signed_policy(&kp, true, true, bad_scope, true);
        std::fs::write(&policy_path, serde_json::to_vec(&p_bad_scope).unwrap()).unwrap();
        assert!(
            matches!(worker.run_once().await.unwrap(), TickOutcome::Dormant(_)),
            "scope {bad_scope:?} must remain dormant"
        );
    }

    // Tampered signed policy -> Dormant (fail-closed)
    let mut p_tampered = make_signed_policy(&kp, true, true, "network", true);
    p_tampered.stake_amount = Some(999_999.0);
    std::fs::write(&policy_path, serde_json::to_vec(&p_tampered).unwrap()).unwrap();
    assert!(matches!(
        worker.run_once().await.unwrap(),
        TickOutcome::Dormant(_)
    ));

    // Valid signed policy passes opt-in check cleanly
    let p_valid = make_signed_policy(&kp, true, true, "network", true);
    assert!(p_valid.is_network_opted_in());
}

// 2. Persistent Keypair Mode 0600 & Determinism
#[test]
fn keypair_persists_with_0600_and_reloads_identically() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("contribute").join("node.ed25519");
    let kp1 = NodeKeypair::load_or_create(&key_path).unwrap();
    let kp2 = NodeKeypair::load_or_create(&key_path).unwrap();
    assert_eq!(kp1.public_key_hex(), kp2.public_key_hex());
    assert_eq!(kp1.public_key_b64(), kp2.public_key_b64());
    assert_eq!(kp1.public_key_bytes().len(), MLDSA65_PUBKEY_BYTES);
    assert_eq!(kp1.public_key_hex().len(), MLDSA65_PUBKEY_BYTES * 2);
    assert!(kp1.node_id().starts_with("node-"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "node.ed25519 must be chmod 600");
    }
}

// 3. Defense-in-Depth Local Task Validator Tests
#[test]
fn validate_leased_task_enforces_typed_allowlist_and_rejects_shell_holdout_oversized() {
    let edge_profile = detect_community_profile(&test_hw_tier0_edge(), None, None);
    assert_eq!(edge_profile.tier, DeviceTier::Tier0Edge);
    assert_eq!(edge_profile.memory_gb, 6); // 75% of 8GB unified RAM

    let base_lease = TaskLease {
        lease_id: "clse_001".into(),
        task_id: "task-1".into(),
        task_kind: "zen8_inference_eval".into(),
        device_id: "node-abc".into(),
        epoch_date: "2026-12-22".into(),
        tier: Some(DeviceTier::Tier0Edge),
        backend: Some(ComputeBackend::Metal),
        model_id: "zen-2b".into(),
        model_params_b: 2.0,
        required_memory_gb: Some(4),
        payload_hash: "deadbeef".into(),
        requires_full_precision: false,
        consolidation_shard: false,
        orthogonal_composition: false,
        blind_holdout: false,
        vm_image_digest: None,
        vm_cpus: None,
        vm_memory_mb: None,
        vm_gpu_mode: None,
        nonce: "n1".into(),
        issued_at: "2026-12-22T12:00:00Z".into(),
        expires_at: "2026-12-22T12:10:00Z".into(),
        extra: BTreeMap::new(),
    };

    // All 4 Zen 8 typed kinds + Cloud canonical kinds pass when within memory tier.
    for kind in [
        "zen8_inference_eval",
        "zen8_distill_trace",
        "zen8_lora_micro_grad",
        "zen8_synthetic_verify",
        "inference_shard",
        "verifier_eval",
        "lora_step",
        "data_synthesis",
        "hmem_embed",
    ] {
        let mut l = base_lease.clone();
        l.task_kind = kind.to_string();
        assert!(
            validate_leased_task(&l, "node-abc", &edge_profile).is_ok(),
            "expected {kind} to pass on Tier0Edge at 2B/4GB"
        );
    }

    // Shell / exec / command kinds MUST be rejected.
    for bad in [
        "shell",
        "exec",
        "command",
        "bash",
        "sh",
        "cmd",
        "script",
        "exec_python",
        "shell_job",
    ] {
        let mut l = base_lease.clone();
        l.task_kind = bad.to_string();
        assert!(
            matches!(
                validate_leased_task(&l, "node-abc", &edge_profile),
                Err(TaskValidationError::ShellTaskForbidden(_))
            ),
            "kind {bad} must fail with ShellTaskForbidden"
        );
    }

    // Smuggled executable / provider_accounts extra fields MUST be rejected.
    for bad_field in ["command", "shell", "script", "exec", "provider_accounts"] {
        let mut l = base_lease.clone();
        l.extra.insert(bad_field.to_string(), json!("rm -rf /"));
        assert!(
            matches!(
                validate_leased_task(&l, "node-abc", &edge_profile),
                Err(TaskValidationError::ForbiddenPayloadField(_))
            ),
            "smuggled field {bad_field} must be rejected"
        );
    }

    // blind_holdout by flag, kind, or model_id MUST be rejected.
    let mut bh_flag = base_lease.clone();
    bh_flag.blind_holdout = true;
    assert!(matches!(
        validate_leased_task(&bh_flag, "node-abc", &edge_profile),
        Err(TaskValidationError::BlindHoldoutForbidden(_))
    ));
    let mut bh_kind = base_lease.clone();
    bh_kind.task_kind = "blind_holdout_eval".into();
    assert!(matches!(
        validate_leased_task(&bh_kind, "node-abc", &edge_profile),
        Err(TaskValidationError::BlindHoldoutForbidden(_))
    ));

    // Oversized model (35B on Tier0Edge or required_memory_gb > local safe cap) MUST be rejected.
    let mut big_model = base_lease.clone();
    big_model.model_params_b = 35.0;
    assert!(matches!(
        validate_leased_task(&big_model, "node-abc", &edge_profile),
        Err(TaskValidationError::ModelTooLargeForTier(_))
    ));
    let mut big_mem = base_lease.clone();
    big_mem.required_memory_gb = Some(12);
    assert!(matches!(
        validate_leased_task(&big_mem, "node-abc", &edge_profile),
        Err(TaskValidationError::ModelTooLargeForTier(_))
    ));
    let mut tier3_only = base_lease;
    tier3_only.consolidation_shard = true;
    assert!(matches!(
        validate_leased_task(&tier3_only, "node-abc", &edge_profile),
        Err(TaskValidationError::ModelTooLargeForTier(_))
    ));
}

// 4. Unified FIPS 204 ML-DSA-65 Receipt Signing & Verification (HIP-1482 §4)
#[test]
fn canonical_receipt_and_mldsa65_signature_roundtrip_and_reject_tamper() {
    let seed: [u8; 32] = std::array::from_fn(|i| (i + 1) as u8);
    let kp = NodeKeypair::from_seed(&seed).unwrap();
    let (other_kp, _) = NodeKeypair::generate().unwrap();

    // Matches Go `poaireceipt.deriveNodeID(mldsa65_pub)` byte-for-byte.
    assert_eq!(kp.node_id(), "node-e933697f7a3d671b");
    assert_eq!(kp.public_key_bytes().len(), MLDSA65_PUBKEY_BYTES);

    let payload = ReceiptPayload {
        lease_id: "clse_0123456789abcdef01234567".into(),
        task_id: "task-zen8-eval-001".into(),
        task_kind: "verifier_eval".into(),
        device_id: kp.node_id(),
        epoch_date: "2026-12-22".into(),
        nonce: "aabbccddeeff00112233445566778899".into(),
        output_digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            .into(),
        verifier_passed: true,
        verifier_pass_rate: 0.987654,
        frobenius_norm: 1.25,
        cosine_similarity: 0.991234,
        issued_at: "2026-12-22T18:30:45Z".into(),
    };
    let (rcpt_id, sig_b64) = sign_community_receipt(&kp, &payload).unwrap();
    assert!(rcpt_id.starts_with("rcpt-"));
    assert_eq!(B64_STD.decode(&sig_b64).unwrap().len(), MLDSA65_SIG_BYTES);
    verify_community_receipt(&kp.public_key_b64(), &rcpt_id, &payload, &sig_b64).unwrap();

    // Wrong key MUST be rejected.
    assert!(
        verify_community_receipt(&other_kp.public_key_b64(), &rcpt_id, &payload, &sig_b64).is_err()
    );

    // Tampered payload MUST be rejected.
    let mut tampered = payload.clone();
    tampered.cosine_similarity = 0.5;
    assert!(verify_community_receipt(&kp.public_key_b64(), &rcpt_id, &tampered, &sig_b64).is_err());

    // Unsigned / legacy Ed25519 receipt MUST be rejected.
    assert!(verify_community_receipt(&kp.public_key_b64(), &rcpt_id, &payload, "").is_err());
    let fake_ed25519_pk = B64_URL.encode([0x42u8; 32]);
    let fake_ed25519_sig = B64_URL.encode([0x11u8; 64]);
    assert!(
        verify_community_receipt(&fake_ed25519_pk, &rcpt_id, &payload, &fake_ed25519_sig).is_err()
    );

    // Fractional nanosecond timestamp normalizes identically to Go RFC3339Nano.
    let mut payload_ns = payload;
    payload_ns.issued_at = format_rfc3339_nano_utc(1_797_964_245, 123_450_000);
    assert_eq!(payload_ns.issued_at, "2026-12-22T18:30:45.12345Z");
    let (rcpt_id_ns, sig_b64_ns) = sign_community_receipt(&kp, &payload_ns).unwrap();
    verify_community_receipt(&kp.public_key_b64(), &rcpt_id_ns, &payload_ns, &sig_b64_ns).unwrap();
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Option<(String, String, String)> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut content_length: usize = 0;

    loop {
        let n = match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        buf.extend_from_slice(&tmp[..n]);
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let head_str = String::from_utf8_lossy(&buf[..pos]);
                for line in head_str.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse::<usize>().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(end) = header_end {
            if buf.len() >= end + content_length {
                break;
            }
        }
    }
    let end = header_end?;
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let body_end = (end + content_length).min(buf.len());
    let body = String::from_utf8_lossy(&buf[end..body_end]).into_owned();
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    Some((method, path, body))
}

// 5. Full Mock-HTTP Round-Trip (register -> heartbeat -> lease -> execute -> sign -> submit)
struct MockNetworkCloud {
    addr: String,
    regs: Arc<AtomicU64>,
    heartbeats: Arc<AtomicU64>,
    leases: Arc<AtomicU64>,
    submits: Arc<AtomicU64>,
    next_lease: Arc<Mutex<Option<Value>>>,
    stop: Arc<AtomicBool>,
}

impl MockNetworkCloud {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let regs = Arc::new(AtomicU64::new(0));
        let heartbeats = Arc::new(AtomicU64::new(0));
        let leases = Arc::new(AtomicU64::new(0));
        let submits = Arc::new(AtomicU64::new(0));
        let registered_pubkey = Arc::new(Mutex::new(None));
        let next_lease: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));

        let regs_c = Arc::clone(&regs);
        let hb_c = Arc::clone(&heartbeats);
        let ls_c = Arc::clone(&leases);
        let sub_c = Arc::clone(&submits);
        let pk_c = Arc::clone(&registered_pubkey);
        let nl_c = Arc::clone(&next_lease);
        let st_c = Arc::clone(&stop);

        std::thread::spawn(move || {
            while !st_c.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let Some((method, path, body_str)) = read_http_request(&mut stream) else {
                    continue;
                };

                let (status, resp_body) = match (method.as_str(), path.as_str()) {
                    ("POST", "/v1/network/nodes/register") => {
                        regs_c.fetch_add(1, Ordering::SeqCst);
                        let v: Value = serde_json::from_str(&body_str).unwrap_or_default();
                        // Enforce flat wire contract matching Cloud CommunityNodeRegisterIn
                        // plus zero personal provider_accounts leakage & share_scope == "network".
                        assert_eq!(v["share_scope"], "network");
                        assert!(v["device_id"].as_str().is_some_and(|s| !s.is_empty()));
                        assert!(v.get("device").is_none());
                        assert!(v.get("provider_accounts").is_none());
                        if let Some(pk) = v.get("public_key").and_then(Value::as_str) {
                            *pk_c.lock().unwrap() = Some(pk.to_string());
                        }
                        (
                            201,
                            json!({
                                "device_id": v["device_id"],
                                "share_scope": "network",
                                "backend": v["backend"],
                                "tier": v["tier"],
                            })
                            .to_string(),
                        )
                    }
                    ("POST", "/v1/network/nodes/heartbeat") => {
                        hb_c.fetch_add(1, Ordering::SeqCst);
                        let v: Value = serde_json::from_str(&body_str).unwrap_or_default();
                        let count = v["heartbeats"].as_array().map(|a| a.len()).unwrap_or(0);
                        (200, json!({ "recorded": count }).to_string())
                    }
                    ("POST", "/v1/network/tasks/lease") => {
                        ls_c.fetch_add(1, Ordering::SeqCst);
                        if let Some(lease) = nl_c.lock().unwrap().take() {
                            (200, lease.to_string())
                        } else {
                            (404, json!({ "error": "no matching task" }).to_string())
                        }
                    }
                    ("POST", "/v1/network/tasks/submit") => {
                        sub_c.fetch_add(1, Ordering::SeqCst);
                        let req: SubmitReceiptRequest =
                            serde_json::from_str(&body_str).expect("valid SubmitReceiptRequest");
                        let pk = pk_c
                            .lock()
                            .unwrap()
                            .clone()
                            .expect("node must register before submit");
                        verify_community_receipt(
                            &pk,
                            &req.receipt_id,
                            &req.payload,
                            &req.signature,
                        )
                        .expect("receipt ML-DSA-65 signature and rcpt-<sha256[:16]> must verify");
                        assert_eq!(req.version, POAI_RECEIPT_VERSION);
                        assert_eq!(req.sig_alg, POAI_SIG_ALG_MLDSA65);
                        if let Some(ref poai) = req.poai_receipt {
                            poai.verify(Some("mainnet"), 0, 0, None, None)
                                .expect("unified PoAI v1 ML-DSA-65 receipt must verify");
                        }
                        (
                            200,
                            json!({
                                "accepted": true,
                                "slashed": false,
                                "receipt_id": req.receipt_id,
                                "zen8_beta_unlocked": true,
                                "si_weight": 55.0,
                                "credit_earned": 55.0,
                            })
                            .to_string(),
                        )
                    }
                    _ => (404, json!({ "error": "not found" }).to_string()),
                };

                let status_text = match status {
                    200 => "200 OK",
                    201 => "201 Created",
                    _ => "404 Not Found",
                };
                let reply = format!(
                        "HTTP/1.1 {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
        });

        Self {
            addr,
            regs,
            heartbeats,
            leases,
            submits,
            next_lease,
            stop,
        }
    }
}

impl Drop for MockNetworkCloud {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn full_mock_http_round_trip_register_heartbeat_lease_sign_submit_and_busy_gate() {
    let srv = MockNetworkCloud::start();
    let dir = tempfile::tempdir().unwrap();
    let (worker, research) = build_worker(dir.path(), &srv.addr, test_hw_tier2_gpu());

    let kp = worker.ensure_keypair().unwrap();
    let policy = make_signed_policy(&kp, true, true, "network", true);
    let policy_path = dir.path().join("contribute").join("policy.json");
    std::fs::create_dir_all(policy_path.parent().unwrap()).unwrap();
    std::fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();

    // Queue one valid typed task matching the node's device_id and CUDA backend.
    *srv.next_lease.lock().unwrap() = Some(json!({
        "lease_id": "clse_roundtrip_1",
        "task_id": "task-zen8-verify-1",
        "task_kind": "zen8_synthetic_verify",
        "device_id": kp.node_id(),
        "epoch_date": "2026-12-22",
        "tier": "tier1_cpu",
        "backend": "cuda",
        "model_id": "zen-4b",
        "model_params_b": 4.0,
        "required_memory_gb": 8,
        "payload_hash": "cafebabe",
        "nonce": "nonce_roundtrip_1",
        "issued_at": "2026-12-22T12:00:00Z",
        "expires_at": "2026-12-22T12:10:00Z"
    }));

    // 1. Busy research guard prevents leasing while still sending register + heartbeat (idle=false).
    let busy_guard = research.hold_active_guard();
    let out_busy = worker.run_once().await.unwrap();
    assert_eq!(
        out_busy,
        TickOutcome::Busy("active_research_run".to_string())
    );
    assert_eq!(srv.regs.load(Ordering::SeqCst), 1);
    assert_eq!(srv.heartbeats.load(Ordering::SeqCst), 1);
    assert_eq!(srv.leases.load(Ordering::SeqCst), 0);
    drop(busy_guard);

    // 2. Simulated metadata-only stub is NOT real compute: run_once fails closed
    // with Err before signing/submitting any receipt or triggering settlement.
    let err = worker.run_once().await.unwrap_err();
    assert!(
        err.contains("simulated") || err.contains("refusing"),
        "expected simulated-compute refusal, got {err}"
    );
    assert_eq!(srv.leases.load(Ordering::SeqCst), 1);
    assert_eq!(
        srv.submits.load(Ordering::SeqCst),
        0,
        "simulated stub must never submit a receipt"
    );
    assert_eq!(worker.metrics.receipts_accepted.load(Ordering::Relaxed), 0);

    // 3. Defense-in-depth: if server tries to hand out a `shell` task, worker rejects locally & never submits!
    *srv.next_lease.lock().unwrap() = Some(json!({
        "lease_id": "clse_malicious_1",
        "task_id": "task-shell-evil",
        "task_kind": "shell",
        "device_id": kp.node_id(),
        "epoch_date": "2026-12-22",
        "backend": "cuda",
        "model_id": "none",
        "model_params_b": 0.0,
        "payload_hash": "evil",
        "nonce": "nonce_evil",
        "issued_at": "2026-12-22T12:05:00Z",
        "expires_at": "2026-12-22T12:15:00Z"
    }));
    let out_rej = worker.run_once().await.unwrap();
    assert!(matches!(
        out_rej,
        TickOutcome::TaskRejectedLocally { ref task_id, .. } if task_id == "task-shell-evil"
    ));
    assert_eq!(
        srv.submits.load(Ordering::SeqCst),
        0,
        "rejected task must never submit receipt"
    );
    assert_eq!(
        worker.metrics.tasks_rejected_local.load(Ordering::Relaxed),
        1
    );

    // 4. Clean status JSON never exposes private key material.
    let st = worker.status_json();
    assert_eq!(st["registered"], true);
    assert_eq!(st["receipt_version"], POAI_RECEIPT_VERSION);
    assert_eq!(st["sig_alg"], POAI_SIG_ALG_MLDSA65);
    assert_eq!(st["mldsa65_public_key"], kp.public_key_hex());
    assert!(st.get("private_key").is_none());
}

// 6. On-Chain Settlement Validation, ABI Encoding, Fail-Closed Gate & Verified Finality Flow
fn sign_settlement(auth_kp: &NodeKeypair, mut rec: SettlementRecord) -> SettlementRecord {
    let canonical = rec.canonical_preimage();
    rec.payload_sha256 = hex_lower(&Sha256::digest(canonical.as_bytes()));
    rec.signature_b64 = auth_kp.sign_b64(canonical.as_bytes());
    rec
}

#[test]
fn settlement_client_fail_closed_validation_and_idempotent_ack_flow() {
    // 1. Default config is strictly disabled / fail-closed.
    let disabled = SettlementClient::new(SettlementConfig::default());
    assert!(disabled.check_ready().is_err());

    // 2. Enabled without signer key or RPC URL is still fail-closed.
    let missing_signer = SettlementClient::new(SettlementConfig {
        enabled: true,
        chain_rpc_url: Some("http://127.0.0.1:9630/v1/bc/C/rpc".into()),
        settlement_contract: Some("0x1111111111111111111111111111111111111111".into()),
        ..Default::default()
    });
    assert!(missing_signer.check_ready().is_err());

    // 3. Spin up mock Cloud settlements + mock Hanzo L1 36963 JSON-RPC server.
    let (auth_kp, _) = NodeKeypair::generate().unwrap();
    let (bad_operator_kp, _) = NodeKeypair::generate().unwrap();
    let (_, relayer_seed) = NodeKeypair::generate().unwrap();
    let pq_safe_addr = "0xf20a4a5500000000000000000000000000000001";
    let anchor_env_b64 = B64_STD.encode(b"LWZP\x01mock-anchor-envelope");
    let mint_env_b64 = B64_STD.encode(b"LWZP\x01mock-mint-envelope");

    // Retired legacy configs (hanzo_submitSettlement, ed25519, non-0x0300...0000 contract) fail closed.
    let legacy_contract = SettlementClient::new(SettlementConfig {
        enabled: true,
        cloud_api: "http://127.0.0.1:9".into(),
        chain_rpc_url: Some("http://127.0.0.1:9/rpc".into()),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some("0x2222222222222222222222222222222222222222".into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_b64()),
        ..Default::default()
    });
    assert!(legacy_contract
        .check_ready()
        .unwrap_err()
        .contains("retired"));

    let legacy_rpc_method = SettlementClient::new(SettlementConfig {
        enabled: true,
        cloud_api: "http://127.0.0.1:9".into(),
        chain_rpc_url: Some("http://127.0.0.1:9/rpc".into()),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some(POAI_PRECOMPILE_ADDRESS.into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_b64()),
        rpc_method: Some("hanzo_submitSettlement".into()),
        ..Default::default()
    });
    assert!(legacy_rpc_method
        .check_ready()
        .unwrap_err()
        .contains("hanzo_submitSettlement"));

    let legacy_ed25519 = SettlementClient::new(SettlementConfig {
        enabled: true,
        cloud_api: "http://127.0.0.1:9".into(),
        chain_rpc_url: Some("http://127.0.0.1:9/rpc".into()),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some(POAI_PRECOMPILE_ADDRESS.into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_b64()),
        sig_alg: Some("ed25519".into()),
        ..Default::default()
    });
    assert!(legacy_ed25519.check_ready().unwrap_err().contains("ed25519"));

    let rec_credit = sign_settlement(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-credit-001".into(),
            kind: SettlementKind::SiCredit,
            device_id: "node-abc1234567890000".into(),
            owner_address: pq_safe_addr.into(),
            epoch_date: "2026-12-22".into(),
            receipt_id: "rcpt-0185e440d3018dfe".into(),
            si_credit_units: 55_000_000,
            stake_amount_units: 0,
            slash_bps: 0,
            slash_reason: None,
            fault_evidence: None,
            poai_envelope_b64: Some(mint_env_b64),
            nonce: "stl-nonce-1".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    let rec_anchor = sign_settlement(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-anchor-002".into(),
            kind: SettlementKind::ApplyAnchor,
            device_id: "node-abc1234567890000".into(),
            owner_address: pq_safe_addr.into(),
            epoch_date: "2026-12-22".into(),
            receipt_id: "rcpt-anchor0000000002".into(),
            si_credit_units: 0,
            stake_amount_units: 0,
            slash_bps: 0,
            slash_reason: None,
            fault_evidence: None,
            poai_envelope_b64: Some(anchor_env_b64),
            nonce: "stl-nonce-2".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    let equiv_sha_a = "1111111111111111111111111111111111111111111111111111111111111111";
    let equiv_sha_b = "2222222222222222222222222222222222222222222222222222222222222222";
    let equiv_sig_a = bad_operator_kp
        .sign_b64(format!("{POAI_DOMAIN_RECEIPT_PREFIX}{equiv_sha_a}").as_bytes());
    let equiv_sig_b = bad_operator_kp
        .sign_b64(format!("{POAI_DOMAIN_RECEIPT_PREFIX}{equiv_sha_b}").as_bytes());
    let rec_slash_retired = sign_settlement(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-slash-retired-003".into(),
            kind: SettlementKind::ByzantineSlash,
            device_id: bad_operator_kp.node_id(),
            owner_address: pq_safe_addr.into(),
            epoch_date: "2026-12-22".into(),
            receipt_id: "rcpt-deadbeefcafebabe".into(),
            si_credit_units: 0,
            stake_amount_units: 1_000_000_000,
            slash_bps: 2500,
            slash_reason: Some("equivocation_double_sign".into()),
            fault_evidence: Some(FaultEvidence::Equivocation {
                operator_pubkey_b64: bad_operator_kp.public_key_b64(),
                nonce: "nonce-equiv-1".into(),
                receipt_a_id: "rcpt-1111111111111111".into(),
                payload_a_sha256: equiv_sha_a.into(),
                signature_a_b64: equiv_sig_a,
                receipt_b_id: "rcpt-2222222222222222".into(),
                payload_b_sha256: equiv_sha_b.into(),
                signature_b_b64: equiv_sig_b,
                preimage_a: String::new(),
                preimage_b: String::new(),
            }),
            poai_envelope_b64: None,
            nonce: "stl-nonce-3".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    // Tampered record (wrong slash_bps=9000 & broken digest) MUST be rejected!
    let mut rec_tampered = rec_slash_retired.clone();
    rec_tampered.settlement_id = "stl-tampered-004".into();
    rec_tampered.receipt_id = "rcpt-tampered00000001".into();
    rec_tampered.slash_bps = 9000;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let rpc_calls = Arc::new(AtomicU64::new(0));
    let ack_calls = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let records_payload = json!({
        "settlements": [rec_credit, rec_anchor, rec_slash_retired, rec_tampered]
    });

    let rpc_c = Arc::clone(&rpc_calls);
    let ack_c = Arc::clone(&ack_calls);
    let stop_c = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            };
            let Some((method, path, body_str)) = read_http_request(&mut stream) else {
                continue;
            };

            let resp_body = match (method.as_str(), path.as_str()) {
                ("GET", "/v1/network/settlements") => records_payload.to_string(),
                ("POST", "/rpc") => {
                    let v: Value = serde_json::from_str(&body_str).unwrap();
                    assert_eq!(v["jsonrpc"], "2.0");
                    match v["method"].as_str().unwrap_or("") {
                        "eth_chainId" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": format!("0x{:x}", HANZO_L1_MAINNET_CHAIN_ID),
                        })
                        .to_string(),
                        "eth_getCode" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": "0x608060405260043610610022",
                        })
                        .to_string(),
                        "eth_getTransactionCount" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": "0x7",
                        })
                        .to_string(),
                        "eth_sendRawTransaction" => {
                            let idx = rpc_c.fetch_add(1, Ordering::SeqCst) + 1;
                            let raw_hex = v["params"][0].as_str().unwrap();
                            let raw_bytes = hex_decode(raw_hex).unwrap();
                            assert_eq!(raw_bytes[0], PQ_TX_TYPE);
                            let mut slice = raw_bytes.as_slice();
                            let decoded = lux_evm::pq_tx::LuxTx::decode_2718(&mut slice).unwrap();
                            assert!(decoded.is_pq());
                            assert_eq!(decoded.chain_id(), Some(HANZO_L1_MAINNET_CHAIN_ID));
                            assert_eq!(decoded.to(), Some(lux_evm::poai::ADDRESS));
                            assert!(decoded.recover_signer().is_ok());
                            let sel = u32::from_be_bytes(decoded.input()[..4].try_into().unwrap());
                            assert!(sel == POAI_SELECTOR_MINT || sel == POAI_SELECTOR_APPLY_ANCHOR);
                            json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "result": format!("0x{:064x}", idx),
                            })
                            .to_string()
                        }
                        other => panic!("unexpected rpc method {other}"),
                    }
                }
                ("POST", "/v1/admin/network/settlements/ack") => {
                    ack_c.fetch_add(1, Ordering::SeqCst);
                    let v: Value = serde_json::from_str(&body_str).unwrap();
                    assert_eq!(v["chain_id"], HANZO_L1_MAINNET_CHAIN_ID);
                    assert_eq!(v["status"], "finalized");
                    assert!(
                        v["block_number"].as_u64().unwrap()
                            <= v["finalized_head"].as_u64().unwrap()
                    );
                    json!({ "ok": true }).to_string()
                }
                _ => json!({ "error": "unexpected path" }).to_string(),
            };
            let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
            let _ = stream.write_all(reply.as_bytes());
            let _ = stream.flush();
        }
    });

    let state_dir = tempfile::tempdir().unwrap();
    let client = SettlementClient::new(SettlementConfig {
        enabled: true,
        cloud_api: addr.clone(),
        chain_rpc_url: Some(format!("{addr}/rpc")),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some(POAI_PRECOMPILE_ADDRESS.into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_b64()),
        admin_token: Some("admin-test-token".into()),
        state_path: Some(state_dir.path().join("settlement_state.json")),
        ..Default::default()
    });

    // Cycle 1: 4 polled -> 2 valid submitted (MINT + APPLY_ANCHOR, NOT confirmed/acked yet!),
    // 2 rejected (retired slashStake + tampered record).
    let r1 = client.poll_and_settle_once().unwrap();
    assert_eq!(
        r1,
        SettlementCycleReport {
            polled: 4,
            validated: 2,
            submitted: 2,
            finalized: 0,
            acknowledged: 0,
            skipped_duplicate: 0,
            rejected: 2,
        }
    );
    assert_eq!(rpc_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        ack_calls.load(Ordering::SeqCst),
        0,
        "must NEVER ack before finality"
    );
    let tx1 = client.submitted_tx_hash("stl-credit-001").unwrap();
    let tx2 = client.submitted_tx_hash("stl-anchor-002").unwrap();
    assert!(client.confirmed_tx_hash("stl-credit-001").is_none());
    assert!(client.confirmed_tx_hash("stl-anchor-002").is_none());
    assert!(client.submitted_tx_hash("stl-slash-retired-003").is_none());
    assert!(client.submitted_tx_hash("stl-tampered-004").is_none());

    // Reactive on-chain finality events finalize both transactions idempotently.
    let t1 = client
        .on_chain_receipt(
            OnChainTxReceipt {
                tx_hash: tx1.clone(),
                chain_id: HANZO_L1_MAINNET_CHAIN_ID,
                status: 1,
                block_number: Some(100),
            },
            105,
        )
        .unwrap();
    assert!(matches!(
        t1,
        FinalityTransition::Finalized {
            block_number: 100,
            ..
        }
    ));
    let t2 = client
        .on_chain_receipt(
            OnChainTxReceipt {
                tx_hash: tx2.clone(),
                chain_id: HANZO_L1_MAINNET_CHAIN_ID,
                status: 1,
                block_number: Some(101),
            },
            105,
        )
        .unwrap();
    assert!(matches!(
        t2,
        FinalityTransition::Finalized {
            block_number: 101,
            ..
        }
    ));
    assert_eq!(ack_calls.load(Ordering::SeqCst), 2);
    assert_eq!(client.confirmed_tx_hash("stl-credit-001"), Some(tx1));
    assert_eq!(client.confirmed_tx_hash("stl-anchor-002"), Some(tx2));

    // Cycle 2 (idempotency): re-polling same records skips the 2 finalized ones with 0 new RPC calls!
    let r2 = client.poll_and_settle_once().unwrap();
    assert_eq!(
        r2,
        SettlementCycleReport {
            polled: 4,
            validated: 0,
            submitted: 0,
            finalized: 0,
            acknowledged: 0,
            skipped_duplicate: 2,
            rejected: 2,
        }
    );
    assert_eq!(
        rpc_calls.load(Ordering::SeqCst),
        2,
        "must not double-submit on chain"
    );
    assert_eq!(ack_calls.load(Ordering::SeqCst), 2);

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
}

#[tokio::test]
async fn network_worker_routes_register_heartbeat_and_submit_over_shared_zap_client() {
    use crate::zap_ws::{
        BinWriter, METHOD_NET_ATTACH, METHOD_NET_STATE, METHOD_NET_SUBMIT, METHOD_ZAP_AUTH,
        METHOD_ZAP_TICKET, ZAP_WIRE_V1,
    };
    use base64::Engine as _;
    use ring::digest;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use hanzo_zap::{router_request_parts, router_response};

    const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    async fn read_ws(sock: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut h = [0u8; 2];
        sock.read_exact(&mut h).await.unwrap();
        let mut len = (h[1] & 0x7F) as usize;
        if len == 126 {
            let mut ext = [0u8; 2];
            sock.read_exact(&mut ext).await.unwrap();
            len = u16::from_be_bytes(ext) as usize;
        }
        let mut mask = [0u8; 4];
        sock.read_exact(&mut mask).await.unwrap();
        let mut payload = vec![0u8; len];
        sock.read_exact(&mut payload).await.unwrap();
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        payload
    }

    async fn write_ws(sock: &mut tokio::net::TcpStream, payload: &[u8]) {
        let mut out = vec![0x82u8];
        if payload.len() < 126 {
            out.push(payload.len() as u8);
        } else {
            out.push(126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(payload);
        sock.write_all(&out).await.unwrap();
    }

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = ln.accept().await.unwrap();
        let mut req = Vec::new();
        let mut b = [0u8; 1];
        while !req.ends_with(b"\r\n\r\n") {
            sock.read_exact(&mut b).await.unwrap();
            req.push(b[0]);
        }
        let key = String::from_utf8_lossy(&req)
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim().to_string())
            })
            .unwrap();
        let mut ctx = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(key.as_bytes());
        ctx.update(WS_GUID.as_bytes());
        let accept = base64::engine::general_purpose::STANDARD.encode(ctx.finish().as_ref());
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await.unwrap();

        let mut seen = Vec::new();
        for _ in 0..5 {
            let raw = read_ws(&mut sock).await;
            let (m, p, _, body) = router_request_parts(&raw).unwrap();
            seen.push(m);
            match m {
                METHOD_ZAP_AUTH => {
                    write_ws(&mut sock, &router_response(200, p, &[ZAP_WIRE_V1])).await;
                }
                METHOD_ZAP_TICKET => {
                    write_ws(&mut sock, &router_response(501, p, b"no-ticket")).await;
                }
                METHOD_NET_ATTACH => {
                    assert_eq!(body[0], ZAP_WIRE_V1);
                    assert!(!body.contains(&b'{'), "must be pure binary ZAP, not JSON");
                    let tee = crate::zap_ws::decode_net_attach_tee_bin(&body)
                        .unwrap()
                        .expect("TEE TLV must be attached to 0x0200");
                    assert!(!tee.tier.is_empty());
                    write_ws(&mut sock, &router_response(200, p, &[ZAP_WIRE_V1, 1])).await;
                }
                METHOD_NET_STATE => {
                    assert_eq!(body[0], ZAP_WIRE_V1);
                    assert!(!body.contains(&b'{'), "must be pure binary ZAP, not JSON");
                    let tee = crate::zap_ws::decode_net_state_tee_bin(&body)
                        .unwrap()
                        .expect("TEE TLV must be attached to 0x0201");
                    assert!(!tee.tier.is_empty());
                    write_ws(&mut sock, &router_response(200, p, &[ZAP_WIRE_V1, 1])).await;
                }
                METHOD_NET_SUBMIT => {
                    assert_eq!(body[0], ZAP_WIRE_V1);
                    let mut ack = BinWriter::with_capacity(64);
                    ack.u8(ZAP_WIRE_V1);
                    ack.u8(1); // accepted=true
                    ack.f64(1.0);
                    ack.f64(0.25);
                    ack.f64(1.0);
                    ack.str("rcpt-zap-01");
                    ack.str("sha256:abc");
                    ack.str("verified");
                    write_ws(&mut sock, &router_response(200, p, &ack.finish())).await;
                }
                other => panic!("unexpected method 0x{other:04x}"),
            }
        }
        assert_eq!(
            seen,
            vec![
                METHOD_ZAP_AUTH,
                METHOD_ZAP_TICKET,
                METHOD_NET_ATTACH,
                METHOD_NET_STATE,
                METHOD_NET_SUBMIT,
            ]
        );
    });

    let dir = tempfile::tempdir().unwrap();
    // Point HTTP cloud_api to dead port 1 to prove zero HTTP fallback is ever used!
    let (worker, _research) = build_worker(dir.path(), "http://127.0.0.1:1", test_hw_tier2_gpu());
    let shared_zap = crate::zap_client::ZapClient::spawn(
        format!("http://{addr}"),
        Arc::new(|| Some("zap-tok".to_string())),
    );
    assert!(shared_zap.wait_connected().await.is_some());
    worker.set_shared_zap(shared_zap.clone());

    let kp = worker.ensure_keypair().unwrap();
    let policy = make_signed_policy(&kp, true, true, "network", true);

    let reg = worker.register_node(&policy).await.unwrap();
    assert_eq!(reg["transport"], "zap");
    let hb = worker.send_heartbeat(&policy, true, Some(2.0)).await.unwrap();
    assert_eq!(hb["transport"], "zap");

    let payload = ReceiptPayload {
        lease_id: "clse_zap_1".into(),
        task_id: "task-zap-1".into(),
        task_kind: "zen8_synthetic_verify".into(),
        device_id: kp.node_id(),
        epoch_date: "2026-12-26".into(),
        nonce: "nonce_zap_1".into(),
        output_digest: format!("sha256:{}", "de".repeat(32)),
        verifier_passed: true,
        verifier_pass_rate: 1.0,
        frobenius_norm: 0.01,
        cosine_similarity: 0.999,
        issued_at: rfc3339_now_utc(),
    };
    let (receipt_id, sig) = sign_community_receipt(&kp, &payload).unwrap();
    let submit = worker
        .submit_receipt(&SubmitReceiptRequest {
            version: POAI_RECEIPT_VERSION,
            receipt_id,
            sig_alg: POAI_SIG_ALG_MLDSA65.to_string(),
            payload,
            signature: sig,
            poai_receipt: None,
            observed_frobenius_norm: None,
        })
        .await
        .unwrap();
    assert!(submit.accepted);
    assert_eq!(submit.receipt_id, "rcpt-zap-01");

    shared_zap.stop();
    server.await.unwrap();
}

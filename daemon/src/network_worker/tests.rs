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
    assert_eq!(kp1.public_key_base64url(), kp2.public_key_base64url());
    assert_eq!(kp1.public_key_hex().len(), 64);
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

// 4. Cross-Language Canonical Payload & FIPS 204 ML-DSA-65 Receipt Signing/Verification
#[test]
fn canonical_receipt_and_mldsa65_signature_roundtrip_and_fail_closed_rejections() {
    // Deterministic 32-byte FIPS 204 ML-DSA-65 seed (shared cross-language test vector with Go).
    let seed_vec = B64_URL
        .decode("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")
        .unwrap();
    let seed: [u8; 32] = seed_vec.try_into().unwrap();
    let pq = PqNodeKeypair::from_seed(&seed).unwrap();
    assert_eq!(pq.public_key_bytes().len(), MLDSA65_PUBLIC_KEY_LEN);
    let pk_b64 = pq.public_key_base64url();
    assert!(!pk_b64.contains('='));
    // Exact bit-for-bit parity with Go `mldsa65.NewKeyFromSeed` (`apps/entitlement/community_scheduler_test.go`).
    assert!(
        pk_b64.starts_with("KEFSipXlzaNdmbyNeXd0tXeyVMoGgN5a"),
        "ML-DSA-65 pubkey prefix mismatch with Go circl/mldsa65: got {}",
        &pk_b64[..32]
    );

    // NodeKeypair embeds a deterministic domain-separated ML-DSA-65 keypair too.
    let kp = NodeKeypair::from_seed(&seed).unwrap();
    assert_eq!(kp.mldsa65_public_key_bytes().len(), MLDSA65_PUBLIC_KEY_LEN);
    assert_eq!(
        kp.public_key_hex(),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );

    // Vector 1: Whole-second UTC timestamp (canonical payload & rcpt_id match Go byte-for-byte).
    let payload = ReceiptPayload {
        lease_id: "clse_0123456789abcdef01234567".into(),
        task_id: "task-zen8-eval-001".into(),
        task_kind: "verifier_eval".into(),
        device_id: "dev-test-node-01".into(),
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
    let (rcpt_id, sig_b64) = sign_community_receipt_pq(&pq, &payload).unwrap();
    assert_eq!(rcpt_id, "rcpt-0185e440d3018dfe");
    let sig_raw = B64_URL.decode(&sig_b64).unwrap();
    assert_eq!(sig_raw.len(), MLDSA65_SIGNATURE_LEN);
    assert!(!sig_b64.contains('='));
    // Exact bit-for-bit parity with Go `entitlement.SignReceipt` (`mldsa65.SignTo(..., nil, false, ...)`).
    assert!(
        sig_b64.starts_with("oIvNM87Ql5W2nB37SVqtq0jESNY415RV"),
        "ML-DSA-65 signature prefix mismatch with Go circl/mldsa65: got {}",
        &sig_b64[..32]
    );
    verify_community_receipt(
        &pk_b64,
        &rcpt_id,
        &payload,
        RECEIPT_SIG_ALGORITHM_MLDSA65,
        &sig_b64,
    )
    .unwrap();

    // Deterministic signing produces identical bytes across calls.
    let (rcpt_id_2, sig_b64_2) = sign_community_receipt_pq(&pq, &payload).unwrap();
    assert_eq!(rcpt_id, rcpt_id_2);
    assert_eq!(sig_b64, sig_b64_2);

    // Fail-closed: reject wrong/missing/legacy algorithms (including Ed25519!).
    for bad_alg in ["", "ed25519", "ECDSA", "p-256", "rsa", "ml-dsa-44"] {
        assert!(
            verify_community_receipt(&pk_b64, &rcpt_id, &payload, bad_alg, &sig_b64).is_err(),
            "algorithm {bad_alg:?} must be rejected"
        );
    }

    // Fail-closed: reject 32-byte Ed25519 public key or 64-byte Ed25519 signature.
    let ed_sig = kp.sign_base64url(&canonical_receipt_payload(&payload).unwrap());
    assert!(verify_community_receipt(
        &kp.public_key_base64url(),
        &rcpt_id,
        &payload,
        RECEIPT_SIG_ALGORITHM_MLDSA65,
        &ed_sig,
    )
    .is_err());
    assert!(verify_community_receipt(
        &pk_b64,
        &rcpt_id,
        &payload,
        RECEIPT_SIG_ALGORITHM_MLDSA65,
        &ed_sig,
    )
    .is_err());

    // Fail-closed: reject tampered payload, mismatched receipt_id, and wrong ML-DSA-65 key.
    let mut tampered = payload.clone();
    tampered.cosine_similarity = 0.991235;
    assert!(verify_community_receipt(
        &pk_b64,
        &rcpt_id,
        &tampered,
        RECEIPT_SIG_ALGORITHM_MLDSA65,
        &sig_b64,
    )
    .is_err());
    assert!(verify_community_receipt(
        &pk_b64,
        "rcpt-0000000000000000",
        &payload,
        RECEIPT_SIG_ALGORITHM_MLDSA65,
        &sig_b64,
    )
    .is_err());
    let (other_pq, _) = PqNodeKeypair::generate().unwrap();
    assert!(verify_community_receipt(
        &other_pq.public_key_base64url(),
        &rcpt_id,
        &payload,
        RECEIPT_SIG_ALGORITHM_MLDSA65,
        &sig_b64,
    )
    .is_err());

    // Fail-closed: reject flipped byte inside 3309-byte ML-DSA-65 signature.
    let mut bad_sig_raw = sig_raw;
    bad_sig_raw[0] ^= 0xff;
    let bad_sig_b64 = B64_URL.encode(&bad_sig_raw);
    assert!(verify_community_receipt(
        &pk_b64,
        &rcpt_id,
        &payload,
        RECEIPT_SIG_ALGORITHM_MLDSA65,
        &bad_sig_b64,
    )
    .is_err());

    // Vector 2: Fractional nanosecond timestamp (Go RFC3339Nano strips trailing zeros) via NodeKeypair.
    let mut payload_ns = payload;
    payload_ns.issued_at = format_rfc3339_nano_utc(1_797_964_245, 123_450_000);
    assert_eq!(payload_ns.issued_at, "2026-12-22T18:30:45.12345Z");
    let (rcpt_id_ns, sig_b64_ns) = sign_community_receipt(&kp, &payload_ns).unwrap();
    assert_eq!(rcpt_id_ns, "rcpt-4df279cd807f7b1a");
    verify_community_receipt(
        &kp.mldsa65_public_key_base64url(),
        &rcpt_id_ns,
        &payload_ns,
        RECEIPT_SIG_ALGORITHM_MLDSA65,
        &sig_b64_ns,
    )
    .unwrap();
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
                        assert_eq!(v["signature_algorithm"], RECEIPT_SIG_ALGORITHM_MLDSA65);
                        assert!(v["device_id"].as_str().is_some_and(|s| !s.is_empty()));
                        assert!(v.get("device").is_none());
                        assert!(v.get("provider_accounts").is_none());
                        if let Some(pk) = v.get("public_key").and_then(Value::as_str) {
                            assert_eq!(
                                B64_URL.decode(pk).unwrap().len(),
                                MLDSA65_PUBLIC_KEY_LEN,
                                "registered public_key must be 1952-byte FIPS 204 ML-DSA-65"
                            );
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
                        assert_eq!(req.signature_algorithm, RECEIPT_SIG_ALGORITHM_MLDSA65);
                        verify_community_receipt_request(&pk, &req)
                            .expect("receipt ML-DSA-65 signature and rcpt-<sha256[:16]> must verify");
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

    // 2. Now idle -> leases task, executes typed task, signs canonical receipt, submits & verifies!
    let out_ok = worker.run_once().await.unwrap();
    match out_ok {
        TickOutcome::TaskCompleted {
            task_id,
            receipt_id,
            accepted,
        } => {
            assert_eq!(task_id, "task-zen8-verify-1");
            assert!(receipt_id.starts_with("rcpt-"));
            assert!(accepted);
        }
        other => panic!("expected TaskCompleted, got {other:?}"),
    }
    assert_eq!(srv.leases.load(Ordering::SeqCst), 1);
    assert_eq!(srv.submits.load(Ordering::SeqCst), 1);
    assert_eq!(worker.metrics.receipts_accepted.load(Ordering::Relaxed), 1);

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
        1,
        "rejected task must never submit receipt"
    );
    assert_eq!(
        worker.metrics.tasks_rejected_local.load(Ordering::Relaxed),
        1
    );

    // 4. Clean status JSON never exposes private key material.
    let st = worker.status_json();
    assert_eq!(st["registered"], true);
    assert_eq!(st["ed25519_public_key"], kp.public_key_hex());
    assert!(st.get("private_key").is_none());
}

// 6. On-Chain Settlement Validation, ABI Encoding, Fail-Closed Gate & Idempotent Ack Flow
fn sign_settlement(auth_kp: &NodeKeypair, mut rec: SettlementRecord) -> SettlementRecord {
    let canonical = rec.canonical_preimage();
    rec.payload_sha256 = hex_lower(&Sha256::digest(canonical.as_bytes()));
    rec.signature_b64 = auth_kp.sign_base64url(canonical.as_bytes());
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

    // 3. Spin up mock Cloud settlements + mock Hanzo L1 JSON-RPC server.
    let (auth_kp, _) = NodeKeypair::generate().unwrap();
    let (_, relayer_seed) = NodeKeypair::generate().unwrap();

    let rec_credit = sign_settlement(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-credit-001".into(),
            kind: SettlementKind::SiCredit,
            device_id: "node-abc1234567890000".into(),
            owner_address: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            epoch_date: "2026-12-22".into(),
            receipt_id: "rcpt-0185e440d3018dfe".into(),
            si_credit_units: 55_000_000,
            stake_amount_units: 0,
            slash_bps: 0,
            slash_reason: None,
            nonce: "stl-nonce-1".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    let rec_slash = sign_settlement(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-slash-002".into(),
            kind: SettlementKind::ByzantineSlash,
            device_id: "node-bad1234567890000".into(),
            owner_address: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            epoch_date: "2026-12-22".into(),
            receipt_id: "rcpt-deadbeefcafebabe".into(),
            si_credit_units: 0,
            stake_amount_units: 1_000_000_000,
            slash_bps: 2500, // 25% fraud slash
            slash_reason: Some("forged_signature".into()),
            nonce: "stl-nonce-2".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    // Tampered record (wrong slash_bps=9000 & broken digest) MUST be rejected!
    let mut rec_tampered = rec_slash.clone();
    rec_tampered.settlement_id = "stl-tampered-003".into();
    rec_tampered.slash_bps = 9000;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let rpc_calls = Arc::new(AtomicU64::new(0));
    let ack_calls = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let records_payload = json!({
        "settlements": [rec_credit, rec_slash, rec_tampered]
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
                        "hanzo_submitSettlement" => {
                            let idx = rpc_c.fetch_add(1, Ordering::SeqCst) + 1;
                            assert_eq!(
                                v["params"][0]["chainId"],
                                format!("0x{:x}", HANZO_L1_MAINNET_CHAIN_ID)
                            );
                            let data = v["params"][0]["data"].as_str().unwrap();
                            assert!(data.starts_with("0x") && data.len() >= 10 + 64 * 5);
                            json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "result": format!("0x{:064x}", idx),
                            })
                            .to_string()
                        }
                        "eth_getTransactionReceipt" => {
                            let tx = v["params"][0].as_str().unwrap();
                            json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "result": {
                                    "transactionHash": tx,
                                    "status": "0x1",
                                    "blockNumber": "0x64",
                                    "blockHash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                }
                            })
                            .to_string()
                        }
                        "eth_getBlockByNumber" => {
                            assert_eq!(v["params"][0], "finalized");
                            json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "result": { "number": "0x66" }
                            })
                            .to_string()
                        }
                        other => panic!("unexpected RPC method {other}"),
                    }
                }
                ("POST", "/v1/admin/network/settlements/ack") => {
                    ack_c.fetch_add(1, Ordering::SeqCst);
                    let v: Value = serde_json::from_str(&body_str).unwrap();
                    assert_eq!(v["chain_id"], HANZO_L1_MAINNET_CHAIN_ID);
                    assert_eq!(v["status"], "finalized");
                    assert_eq!(v["block_number"], 100);
                    assert_eq!(
                        v["block_hash"],
                        "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    );
                    assert_eq!(v["confirmations"], 3);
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

    let client = SettlementClient::new(SettlementConfig {
        enabled: true,
        cloud_api: addr.clone(),
        chain_rpc_url: Some(format!("{addr}/rpc")),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some("0x2222222222222222222222222222222222222222".into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_base64url()),
        admin_token: Some("admin-test-token".into()),
        ..Default::default()
    });

    // Cycle 1: 3 polled -> 2 valid submitted & finalized & acked, 1 tampered rejected.
    let r1 = client.poll_and_settle_once().unwrap();
    assert_eq!(
        r1,
        SettlementCycleReport {
            polled: 3,
            validated: 2,
            submitted: 2,
            pending_finality: 0,
            reverted: 0,
            acknowledged: 2,
            skipped_duplicate: 0,
            rejected: 1,
        }
    );
    assert_eq!(rpc_calls.load(Ordering::SeqCst), 2);
    assert_eq!(ack_calls.load(Ordering::SeqCst), 2);
    assert!(client.confirmed_tx_hash("stl-credit-001").is_some());
    assert!(client.confirmed_tx_hash("stl-slash-002").is_some());
    assert!(client.confirmed_tx_hash("stl-tampered-003").is_none());

    // Cycle 2 (idempotency): re-polling same records skips the 2 already-settled ones with 0 new RPC calls!
    let r2 = client.poll_and_settle_once().unwrap();
    assert_eq!(
        r2,
        SettlementCycleReport {
            polled: 3,
            validated: 0,
            submitted: 0,
            pending_finality: 0,
            reverted: 0,
            acknowledged: 0,
            skipped_duplicate: 2,
            rejected: 1,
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

#[test]
fn settlement_finality_gates_mempool_reverted_unfinalized_and_block_number_fallback() {
    let (auth_kp, _) = NodeKeypair::generate().unwrap();
    let (_, relayer_seed) = NodeKeypair::generate().unwrap();

    let rec_pending = sign_settlement(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-fin-001".into(),
            kind: SettlementKind::SiCredit,
            device_id: "node-fin-01".into(),
            owner_address: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            epoch_date: "2026-12-25".into(),
            receipt_id: "rcpt-0185e440d3018dfe".into(),
            si_credit_units: 100_000,
            stake_amount_units: 0,
            slash_bps: 0,
            slash_reason: None,
            nonce: "fin-nonce-1".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    let rec_revert = sign_settlement(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-rev-002".into(),
            kind: SettlementKind::ByzantineSlash,
            device_id: "node-fin-02".into(),
            owner_address: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
            epoch_date: "2026-12-25".into(),
            receipt_id: "rcpt-deadbeefcafebabe".into(),
            si_credit_units: 0,
            stake_amount_units: 500_000,
            slash_bps: 1000,
            slash_reason: Some("norm_exceeds_cap".into()),
            nonce: "fin-nonce-2".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );

    #[derive(Clone)]
    struct MockRpcState {
        records: Vec<SettlementRecord>,
        receipt_mode: String, // "null" | "reverted" | "ok"
        receipt_block: u64,
        finalized_block: Option<u64>, // None => RPC does not support "finalized" tag
        head_block: u64,
        submit_calls: u64,
        acks: Vec<Value>,
    }

    let state = Arc::new(Mutex::new(MockRpcState {
        records: vec![rec_pending.clone()],
        receipt_mode: "null".into(),
        receipt_block: 105,
        finalized_block: Some(100),
        head_block: 105,
        submit_calls: 0,
        acks: Vec::new(),
    }));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let st_c = Arc::clone(&state);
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
                ("GET", "/v1/network/settlements") => {
                    let st = st_c.lock().unwrap();
                    json!({ "settlements": st.records }).to_string()
                }
                ("POST", "/rpc") => {
                    let v: Value = serde_json::from_str(&body_str).unwrap();
                    let mut st = st_c.lock().unwrap();
                    match v["method"].as_str().unwrap_or("") {
                        "hanzo_submitSettlement" => {
                            st.submit_calls += 1;
                            let idx = st.submit_calls;
                            json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "result": format!("0x{:064x}", idx),
                            })
                            .to_string()
                        }
                        "eth_getTransactionReceipt" => {
                            let tx = v["params"][0].as_str().unwrap();
                            match st.receipt_mode.as_str() {
                                "null" => json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "result": Value::Null,
                                })
                                .to_string(),
                                "reverted" => json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "result": {
                                        "transactionHash": tx,
                                        "status": "0x0",
                                        "blockNumber": format!("0x{:x}", st.receipt_block),
                                        "blockHash": "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                                    }
                                })
                                .to_string(),
                                "ok" => json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "result": {
                                        "transactionHash": tx,
                                        "status": "0x1",
                                        "blockNumber": format!("0x{:x}", st.receipt_block),
                                        "blockHash": "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
                                    }
                                })
                                .to_string(),
                                other => panic!("bad receipt_mode {other}"),
                            }
                        }
                        "eth_getBlockByNumber" => {
                            if let Some(fin) = st.finalized_block {
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "result": { "number": format!("0x{:x}", fin) }
                                })
                                .to_string()
                            } else {
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "error": { "code": -32602, "message": "unsupported block tag finalized" }
                                })
                                .to_string()
                            }
                        }
                        "eth_blockNumber" => json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": format!("0x{:x}", st.head_block),
                        })
                        .to_string(),
                        other => panic!("unexpected RPC method {other}"),
                    }
                }
                ("POST", "/v1/admin/network/settlements/ack") => {
                    let v: Value = serde_json::from_str(&body_str).unwrap();
                    st_c.lock().unwrap().acks.push(v);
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

    let client = SettlementClient::new(SettlementConfig {
        enabled: true,
        cloud_api: addr.clone(),
        chain_rpc_url: Some(format!("{addr}/rpc")),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some("0x2222222222222222222222222222222222222222".into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_base64url()),
        admin_token: Some("admin-test-token".into()),
        min_confirmations: 1,
        require_finalized_tag: true,
    });

    // 1. Mempool pending (receipt == null): submits once, does NOT ack, tracks pending_txs.
    let r_mem1 = client.poll_and_settle_once().unwrap();
    assert_eq!(r_mem1.submitted, 1);
    assert_eq!(r_mem1.pending_finality, 1);
    assert_eq!(r_mem1.acknowledged, 0);
    assert!(client.pending_tx_hash("stl-fin-001").is_some());
    assert!(client.confirmed_tx_hash("stl-fin-001").is_none());
    assert_eq!(state.lock().unwrap().submit_calls, 1);
    assert!(state.lock().unwrap().acks.is_empty());

    // 2. Re-poll while still in mempool: NEVER double-submits, still pending_finality!
    let r_mem2 = client.poll_and_settle_once().unwrap();
    assert_eq!(r_mem2.submitted, 0, "must never double-submit pending tx");
    assert_eq!(r_mem2.pending_finality, 1);
    assert_eq!(r_mem2.acknowledged, 0);
    assert_eq!(state.lock().unwrap().submit_calls, 1);
    assert!(state.lock().unwrap().acks.is_empty());

    // 3. Included (0x1 at block 105) but finalized head is only 100 -> still pending_finality, NO ack!
    state.lock().unwrap().receipt_mode = "ok".into();
    let r_unfin = client.poll_and_settle_once().unwrap();
    assert_eq!(r_unfin.submitted, 0);
    assert_eq!(r_unfin.pending_finality, 1);
    assert_eq!(r_unfin.acknowledged, 0);
    assert!(state.lock().unwrap().acks.is_empty());

    // 4. Finalized tag reaches block 105 -> acked with status="finalized" + receipt proof!
    state.lock().unwrap().finalized_block = Some(105);
    let r_fin = client.poll_and_settle_once().unwrap();
    assert_eq!(r_fin.submitted, 0);
    assert_eq!(r_fin.pending_finality, 0);
    assert_eq!(r_fin.acknowledged, 1);
    assert!(client.pending_tx_hash("stl-fin-001").is_none());
    assert!(client.confirmed_tx_hash("stl-fin-001").is_some());
    {
        let st = state.lock().unwrap();
        assert_eq!(st.acks.len(), 1);
        assert_eq!(st.acks[0]["settlement_id"], "stl-fin-001");
        assert_eq!(st.acks[0]["status"], "finalized");
        assert_eq!(st.acks[0]["block_number"], 105);
        assert_eq!(
            st.acks[0]["block_hash"],
            "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
        );
        assert_eq!(st.acks[0]["confirmations"], 1);
    }

    // 5. Reverted transaction (`0x0`): counted as reverted, removed from pending_txs, NEVER acked!
    {
        let mut st = state.lock().unwrap();
        st.records = vec![rec_revert];
        st.receipt_mode = "reverted".into();
    }
    let r_rev = client.poll_and_settle_once().unwrap();
    assert_eq!(r_rev.submitted, 1);
    assert_eq!(r_rev.reverted, 1);
    assert_eq!(r_rev.acknowledged, 0);
    assert!(client.pending_tx_hash("stl-rev-002").is_none());
    assert!(client.confirmed_tx_hash("stl-rev-002").is_none());
    assert_eq!(state.lock().unwrap().acks.len(), 1);

    // 6. Safe fallback when RPC does not support `"finalized"` tag: uses eth_blockNumber + min_confirmations.
    let rec_fb = sign_settlement(
        &auth_kp,
        SettlementRecord {
            settlement_id: "stl-fb-003".into(),
            kind: SettlementKind::SiCredit,
            device_id: "node-fin-03".into(),
            owner_address: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            epoch_date: "2026-12-25".into(),
            receipt_id: "rcpt-0185e440d3018dfe".into(),
            si_credit_units: 200_000,
            stake_amount_units: 0,
            slash_bps: 0,
            slash_reason: None,
            nonce: "fin-nonce-3".into(),
            payload_sha256: String::new(),
            signature_b64: String::new(),
        },
    );
    {
        let mut st = state.lock().unwrap();
        st.records = vec![rec_fb];
        st.receipt_mode = "ok".into();
        st.receipt_block = 200;
        st.finalized_block = None; // RPC rejects "finalized" block tag
        st.head_block = 201; // only 1 conf, below min_confirmations=2
    }
    let fb_client = SettlementClient::new(SettlementConfig {
        enabled: true,
        cloud_api: addr.clone(),
        chain_rpc_url: Some(format!("{addr}/rpc")),
        chain_id: HANZO_L1_MAINNET_CHAIN_ID,
        settlement_contract: Some("0x2222222222222222222222222222222222222222".into()),
        signer_key_hex: Some(hex_lower(&relayer_seed)),
        trusted_authority_pubkey_b64: Some(auth_kp.public_key_base64url()),
        admin_token: Some("admin-test-token".into()),
        min_confirmations: 2,
        require_finalized_tag: true,
    });
    let r_fb1 = fb_client.poll_and_settle_once().unwrap();
    assert_eq!(r_fb1.submitted, 1);
    assert_eq!(r_fb1.pending_finality, 1);
    assert_eq!(r_fb1.acknowledged, 0);

    // Advance head_block to 202 (202 >= 200 + 2) -> finalized with 2 confirmations!
    state.lock().unwrap().head_block = 202;
    let r_fb2 = fb_client.poll_and_settle_once().unwrap();
    assert_eq!(r_fb2.submitted, 0);
    assert_eq!(r_fb2.acknowledged, 1);
    {
        let st = state.lock().unwrap();
        assert_eq!(st.acks.len(), 2);
        assert_eq!(st.acks[1]["settlement_id"], "stl-fb-003");
        assert_eq!(st.acks[1]["status"], "finalized");
        assert_eq!(st.acks[1]["block_number"], 200);
        assert_eq!(st.acks[1]["confirmations"], 2);
    }

    stop.store(true, Ordering::SeqCst);
    let _ = handle.join();
}

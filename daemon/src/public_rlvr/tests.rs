// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::*;
use crate::network_worker::{hex_lower, ContributionPolicy, NodeKeypair};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PINNED_ZEN8_SHA: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OTHER_MODEL_SHA: &str =
    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const TEST_WALLET: &str = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01";
const TEST_WALLET_LOWER: &str = "0xabcdef0123456789abcdef0123456789abcdef01";

struct MockResourceGate {
    snapshot: Mutex<ResourceSnapshot>,
}

impl MockResourceGate {
    fn idle() -> Arc<Self> {
        Arc::new(Self {
            snapshot: Mutex::new(ResourceSnapshot {
                gpu_util_pct: Some(1.0),
                host_idle: true,
                busy_reason: None,
            }),
        })
    }

    fn set(&self, snap: ResourceSnapshot) {
        *self.snapshot.lock().unwrap() = snap;
    }
}

impl ResourceGate for MockResourceGate {
    fn sample(&self) -> ResourceSnapshot {
        self.snapshot.lock().unwrap().clone()
    }
}

fn make_signed_policy_full(
    kp: &NodeKeypair,
    enabled: bool,
    consent_granted: Option<bool>,
    share_scope: &str,
    hours_per_day: Option<f64>,
    when_idle_only: Option<bool>,
    execution_classes: Vec<String>,
) -> ContributionPolicy {
    let mut p = ContributionPolicy {
        version: 1,
        node_id: kp.node_id(),
        public_key_b64: B64_STD.encode(kp.public_key_bytes()),
        network: "mainnet".to_string(),
        enabled,
        consent_granted,
        share_scope: share_scope.to_string(),
        execution_classes,
        max_cpu_cores: Some(4),
        max_memory_gb: Some(16),
        max_gpu_percent: Some(5),
        hours_per_day,
        schedule: None,
        zen8_beta_opt_in: true,
        light_verifier: false,
        min_availability_pct: Some(95.0),
        qualification_hours: Some(24),
        committed_epoch_hours: Some(24),
        when_idle_only,
        stake_amount: Some(0.0),
        owner_subject: Some("hanzo/community-alice".to_string()),
        org_id: Some("hanzo".to_string()),
        issued_at_unix: 1_767_000_000,
        nonce: "rlvr-nonce-001".to_string(),
        payload_sha256: String::new(),
        signature_b64: String::new(),
    };
    let pre = p.canonical_preimage();
    p.payload_sha256 = hex_lower(&Sha256::digest(pre.as_bytes()));
    let sig = kp.sign(p.payload_sha256.as_bytes());
    p.signature_b64 = B64_STD.encode(sig);
    p
}

fn make_signed_policy(
    kp: &NodeKeypair,
    enabled: bool,
    consent_granted: Option<bool>,
    hours_per_day: Option<f64>,
    execution_classes: Vec<String>,
) -> ContributionPolicy {
    make_signed_policy_full(
        kp,
        enabled,
        consent_granted,
        "network",
        hours_per_day,
        Some(true),
        execution_classes,
    )
}

fn write_policy(path: &Path, policy: &ContributionPolicy) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, serde_json::to_vec_pretty(policy).unwrap()).unwrap();
}

fn setup_test_dir_with_policy(
    enabled: bool,
    consent_granted: Option<bool>,
    hours_per_day: Option<f64>,
) -> (TempDir, PathBuf, PathBuf, NodeKeypair) {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("contribute").join("node.mldsa65");
    let policy_path = dir.path().join("contribute").join("policy.json");
    let kp = NodeKeypair::load_or_create(&key_path).unwrap();
    let policy = make_signed_policy(
        &kp,
        enabled,
        consent_granted,
        hours_per_day,
        vec!["public_rlvr".to_string()],
    );
    write_policy(&policy_path, &policy);
    (dir, policy_path, key_path, kp)
}

fn valid_cloud_lease_json(model_sha: &str) -> Value {
    json!({
        "lease_id": "lease-cloud-001",
        "task_id": "task-math-42",
        "domain": "math",
        "prompt": "Compute 6 * 7 and explain briefly.",
        "pinned_model_id": "zenlm/zen8",
        "pinned_model_sha": model_sha,
        "epoch_id": 14,
        "issued_at": "2026-12-30T00:00:00Z",
        "expires_at": "2099-12-31T23:59:59Z",
        "signing_domain": "hanzo-rlvr-submit-v2"
    })
}

#[derive(Debug, Clone)]
struct CapturedHttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct MockHttpReply {
    status_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    omit_content_length: bool,
}

impl MockHttpReply {
    fn json(status: u16, value: &Value) -> Self {
        let reason = match status {
            200 => "OK",
            201 => "Created",
            202 => "Accepted",
            400 => "Bad Request",
            500 => "Internal Server Error",
            _ => "Status",
        };
        Self {
            status_line: format!("HTTP/1.1 {status} {reason}"),
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: serde_json::to_vec(value).unwrap(),
            omit_content_length: false,
        }
    }

    fn no_content() -> Self {
        Self {
            status_line: "HTTP/1.1 204 No Content".to_string(),
            headers: vec![],
            body: Vec::new(),
            omit_content_length: false,
        }
    }

    fn redirect(location: &str) -> Self {
        Self {
            status_line: "HTTP/1.1 302 Found".to_string(),
            headers: vec![("Location".to_string(), location.to_string())],
            body: Vec::new(),
            omit_content_length: false,
        }
    }
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<CapturedHttpRequest> {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 64 * 1024 {
            return None;
        }
    };
    let head_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head_str.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = raw[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Some(CapturedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

async fn spawn_mock_http_server<F>(
    handler: F,
) -> (
    String,
    Arc<Mutex<Vec<CapturedHttpRequest>>>,
    tokio::task::JoinHandle<()>,
)
where
    F: Fn(&CapturedHttpRequest) -> MockHttpReply + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);
    let handler = Arc::new(handler);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&captured_bg);
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                if let Some(req) = read_http_request(&mut stream).await {
                    let reply = h(&req);
                    cap.lock().unwrap().push(req);
                    let mut resp_bytes = format!("{}\r\n", reply.status_line).into_bytes();
                    for (k, v) in &reply.headers {
                        resp_bytes.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
                    }
                    if !reply.omit_content_length {
                        resp_bytes.extend_from_slice(
                            format!("Content-Length: {}\r\n", reply.body.len()).as_bytes(),
                        );
                    }
                    resp_bytes.extend_from_slice(b"Connection: close\r\n\r\n");
                    resp_bytes.extend_from_slice(&reply.body);
                    let _ = stream.write_all(&resp_bytes).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });

    (format!("http://{addr}"), captured, handle)
}

// ---------------------------------------------------------------------------
// 1. Hard Policy, Symlink/TOCTOU, Key Existence, share_scope & 1952B Pubkey Binding
// ---------------------------------------------------------------------------

#[test]
fn public_rlvr_refuses_start_when_policy_or_key_missing_and_never_creates_key() {
    let dir = TempDir::new().unwrap();
    let key_path = dir.path().join("node.mldsa65");
    let mut cfg = PublicRlvrConfig::new(PINNED_ZEN8_SHA);
    cfg.policy_path = dir.path().join("missing-policy.json");
    cfg.key_path = key_path.clone();

    let err = PublicRlvrWorker::new(cfg).err().expect("must fail closed");
    assert!(matches!(err, PublicRlvrError::PolicyMissing(_)));
    assert!(
        !key_path.exists(),
        "worker must NEVER create keypair file when policy is missing"
    );

    // Even when policy exists, missing keypair fails closed without creating a key file.
    let (ephemeral_kp, _) = NodeKeypair::generate().unwrap();
    let policy_path = dir.path().join("policy.json");
    write_policy(
        &policy_path,
        &make_signed_policy(&ephemeral_kp, true, Some(true), Some(8.0), vec!["rlvr".into()]),
    );
    let mut cfg2 = PublicRlvrConfig::new(PINNED_ZEN8_SHA);
    cfg2.policy_path = policy_path;
    cfg2.key_path = key_path.clone();
    let err2 = PublicRlvrWorker::new(cfg2).err().expect("must fail closed");
    assert!(matches!(err2, PublicRlvrError::Crypto(_)));
    assert!(
        !key_path.exists(),
        "worker must NEVER silently auto-create missing keypair file"
    );
}

#[test]
fn public_rlvr_enforces_share_scope_full_1952b_pubkey_and_rejects_symlinks() {
    let (kp, _) = NodeKeypair::generate().unwrap();

    // share_scope = "private" or "" MUST be rejected (P0-5).
    for bad_scope in ["private", "", "local", "org"] {
        let p = make_signed_policy_full(
            &kp,
            true,
            Some(true),
            bad_scope,
            Some(8.0),
            Some(true),
            vec!["public_rlvr".into()],
        );
        assert!(
            matches!(
                validate_public_rlvr_policy(&p, &kp),
                Err(PublicRlvrError::PolicyRejected(_))
            ),
            "expected PolicyRejected for share_scope={bad_scope:?}"
        );
    }

    // Valid share_scope = "network" succeeds.
    let ok_policy = make_signed_policy_full(
        &kp,
        true,
        Some(true),
        "network",
        Some(8.0),
        Some(true),
        vec!["public_rlvr".into()],
    );
    assert!(validate_public_rlvr_policy(&ok_policy, &kp).is_ok());

    // Foreign keypair fails 1952-byte constant-time pubkey binding.
    let (other_kp, _) = NodeKeypair::generate().unwrap();
    assert!(matches!(
        validate_public_rlvr_policy(&ok_policy, &other_kp),
        Err(PublicRlvrError::PolicyRejected(_))
    ));

    // Symlinked policy.json MUST be rejected via O_NOFOLLOW (Unix).
    #[cfg(unix)]
    {
        let dir = TempDir::new().unwrap();
        let real_path = dir.path().join("real-policy.json");
        let link_path = dir.path().join("symlink-policy.json");
        write_policy(&real_path, &ok_policy);
        std::os::unix::fs::symlink(&real_path, &link_path).unwrap();
        let err = load_policy_bounded(&link_path, DEFAULT_MAX_POLICY_BYTES)
            .err()
            .expect("symlinked policy must be rejected");
        assert!(matches!(err, PublicRlvrError::PolicyRejected(_)));
    }
}

#[test]
fn public_rlvr_refuses_start_when_disabled_or_consent_false_or_unsigned_or_tampered() {
    // consent_granted = Some(false)
    {
        let (_dir, policy_path, key_path, _) =
            setup_test_dir_with_policy(true, Some(false), Some(8.0));
        let mut cfg = PublicRlvrConfig::new(PINNED_ZEN8_SHA);
        cfg.policy_path = policy_path;
        cfg.key_path = key_path;
        assert!(matches!(
            PublicRlvrWorker::new(cfg),
            Err(PublicRlvrError::PolicyRejected(_))
        ));
    }

    // consent_granted = None
    {
        let (_dir, policy_path, key_path, _) = setup_test_dir_with_policy(true, None, Some(8.0));
        let mut cfg = PublicRlvrConfig::new(PINNED_ZEN8_SHA);
        cfg.policy_path = policy_path;
        cfg.key_path = key_path;
        assert!(matches!(
            PublicRlvrWorker::new(cfg),
            Err(PublicRlvrError::PolicyRejected(_))
        ));
    }

    // enabled = false
    {
        let (_dir, policy_path, key_path, _) =
            setup_test_dir_with_policy(false, Some(true), Some(8.0));
        let mut cfg = PublicRlvrConfig::new(PINNED_ZEN8_SHA);
        cfg.policy_path = policy_path;
        cfg.key_path = key_path;
        assert!(matches!(
            PublicRlvrWorker::new(cfg),
            Err(PublicRlvrError::PolicyRejected(_))
        ));
    }

    // unsigned & tampered
    {
        let dir = TempDir::new().unwrap();
        let key_path = dir.path().join("node.mldsa65");
        let policy_path = dir.path().join("policy.json");
        let kp = NodeKeypair::load_or_create(&key_path).unwrap();

        let mut unsigned = make_signed_policy(&kp, true, Some(true), Some(8.0), vec!["rlvr".into()]);
        unsigned.signature_b64.clear();
        unsigned.payload_sha256.clear();
        unsigned.public_key_b64.clear();
        write_policy(&policy_path, &unsigned);

        let mut cfg = PublicRlvrConfig::new(PINNED_ZEN8_SHA);
        cfg.policy_path = policy_path.clone();
        cfg.key_path = key_path.clone();
        assert!(matches!(
            PublicRlvrWorker::new(cfg),
            Err(PublicRlvrError::PolicyRejected(_))
        ));

        let mut tampered = make_signed_policy(&kp, true, Some(true), Some(4.0), vec!["rlvr".into()]);
        tampered.hours_per_day = Some(24.0);
        write_policy(&policy_path, &tampered);

        let mut cfg2 = PublicRlvrConfig::new(PINNED_ZEN8_SHA);
        cfg2.policy_path = policy_path;
        cfg2.key_path = key_path;
        assert!(matches!(
            PublicRlvrWorker::new(cfg2),
            Err(PublicRlvrError::PolicyRejected(_))
        ));
    }
}

// ---------------------------------------------------------------------------
// 2. Strict SSRF, Non-Public IP, Path Prefix & Percent-Encoding Guards (P1-3)
// ---------------------------------------------------------------------------

#[test]
fn public_rlvr_rejects_non_https_ssrf_internal_ips_and_zt_hosts() {
    assert_eq!(
        validate_api_base("https://api.hanzo.ai/", false).unwrap(),
        "https://api.hanzo.ai"
    );

    // Production strict mode rejects plain HTTP, internal/private IPs, mDNS, ZT, path prefixes, %-encoding.
    for bad in [
        "http://api.hanzo.ai",
        "http://127.0.0.1:8080",
        "https://127.0.0.1:8080",
        "https://[::1]:8080",
        "https://localhost:8080",
        "https://foo.localhost",
        "https://dgx.local",
        "https://10.0.0.19",
        "https://172.16.0.1",
        "https://192.168.1.1",
        "https://169.254.169.254",
        "https://100.64.0.1",
        "https://[fd00::1]",
        "https://[fe80::1]",
        "https://[::ffff:127.0.0.1]",
        "https://[::ffff:169.254.169.254]",
        "https://2130706433",
        "https://0x7f000001",
        "https://git.hanzo.zt",
        "https://api.hanzo.ai/evil-prefix",
        "https://api.hanzo.ai%2f",
        "https://api.hanzo.ai?next=http://evil",
        "https://api.hanzo.ai#frag",
        "https://user:pass@api.hanzo.ai",
        "file:///etc/passwd",
        "zap://api.hanzo.ai",
    ] {
        assert!(
            matches!(
                validate_api_base(bad, false),
                Err(PublicRlvrError::InvalidApiBase(_))
            ),
            "expected InvalidApiBase for {bad:?}"
        );
    }

    // Verify helper covers all internal CIDR blocks directly.
    assert!(is_public_routable_ip("8.8.8.8".parse().unwrap()));
    assert!(!is_public_routable_ip("10.1.2.3".parse().unwrap()));
    assert!(!is_public_routable_ip("172.20.0.1".parse().unwrap()));
    assert!(!is_public_routable_ip("192.168.0.1".parse().unwrap()));
    assert!(!is_public_routable_ip("169.254.169.254".parse().unwrap()));
    assert!(!is_public_routable_ip("100.64.1.1".parse().unwrap()));
    assert!(!is_public_routable_ip("127.0.0.1".parse().unwrap()));
    assert!(!is_public_routable_ip("::1".parse().unwrap()));
    assert!(!is_public_routable_ip("fc00::1".parse().unwrap()));
    assert!(!is_public_routable_ip("fe80::1".parse().unwrap()));
    assert!(!is_public_routable_ip("::ffff:10.0.0.1".parse().unwrap()));
}

#[test]
fn public_rlvr_rejects_non_loopback_and_prefixed_engine_urls() {
    for ok in [
        "http://127.0.0.1:36900",
        "http://localhost:36900/",
        "http://[::1]:36900",
        "https://127.0.0.1:36900",
    ] {
        assert!(validate_engine_url(ok).is_ok(), "expected ok for {ok:?}");
    }

    for bad in [
        "http://192.168.1.50:36900",
        "http://10.0.0.19:1235",
        "http://dgx.local:1235",
        "https://api.hanzo.ai",
        "http://0.0.0.0:36900",
        "http://127.0.0.2:36900",
        "http://127.0.0.1.evil.com:36900",
        "http://localhost.evil.com:36900",
        "http://127.0.0.1@evil.com:36900",
        "http://127.0.0.1:36900/prefix",
        "http://127.0.0.1:36900%2f",
        "http://2130706433:36900",
        "http://0x7f000001:36900",
        "http://engine.hanzo.zt:36900",
        "file:///usr/bin/hanzo-engine",
    ] {
        assert!(
            matches!(
                validate_engine_url(bad),
                Err(PublicRlvrError::InvalidEngineUrl(_))
            ),
            "expected InvalidEngineUrl for {bad:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Exact Cloud Lease Fixture Validation & Sandbox Enforcement (P0-1)
// ---------------------------------------------------------------------------

#[test]
fn public_rlvr_validates_exact_cloud_lease_fixture_and_rejects_tampering() {
    let lease: RlvrTaskLease = serde_json::from_value(valid_cloud_lease_json(PINNED_ZEN8_SHA))
        .expect("exact Cloud lease JSON fixture must deserialize");
    let now = parse_rfc3339_to_unix_secs("2026-12-30T07:00:00Z").unwrap();

    let validated = validate_rlvr_lease(&lease, PINNED_ZEN8_SHA, 4096, now)
        .expect("valid Cloud lease must pass");
    assert_eq!(validated.model_id, "zenlm/zen8");
    assert_eq!(validated.model_sha, PINNED_ZEN8_SHA);
    assert_eq!(validated.domain, "math");
    assert_eq!(validated.epoch_id, 14);

    // Wrong signing_domain rejected.
    let mut bad_domain_sig = lease.clone();
    bad_domain_sig.signing_domain = "hanzo-rlvr-submit-v1".to_string();
    assert!(matches!(
        validate_rlvr_lease(&bad_domain_sig, PINNED_ZEN8_SHA, 4096, now),
        Err(PublicRlvrError::RejectedPayload(_))
    ));

    // Disallowed task domain rejected.
    let mut bad_domain = lease.clone();
    bad_domain.domain = "shell".to_string();
    assert!(matches!(
        validate_rlvr_lease(&bad_domain, PINNED_ZEN8_SHA, 4096, now),
        Err(PublicRlvrError::RejectedPayload(_))
    ));

    // pinned_model_sha mismatch rejected.
    let mut bad_sha = lease.clone();
    bad_sha.pinned_model_sha = OTHER_MODEL_SHA.to_string();
    assert!(matches!(
        validate_rlvr_lease(&bad_sha, PINNED_ZEN8_SHA, 4096, now),
        Err(PublicRlvrError::ModelShaMismatch { .. })
    ));

    // Unsafe pinned_model_id rejected.
    for bad_mid in ["../etc/passwd", "/zenlm/zen8", "zenlm/zen8/", "a/b/c", "zenlm\\zen8", "x.zt"] {
        let mut l = lease.clone();
        l.pinned_model_id = bad_mid.to_string();
        assert!(
            matches!(
                validate_rlvr_lease(&l, PINNED_ZEN8_SHA, 4096, now),
                Err(PublicRlvrError::RejectedPayload(_))
            ),
            "expected RejectedPayload for pinned_model_id={bad_mid:?}"
        );
    }

    // Expired RFC3339 expires_at rejected.
    let mut expired = lease.clone();
    expired.expires_at = "2026-12-30T06:59:59Z".to_string();
    assert!(matches!(
        validate_rlvr_lease(&expired, PINNED_ZEN8_SHA, 4096, now),
        Err(PublicRlvrError::RejectedPayload(_))
    ));

    // Shell, file path, ZT tunneling, and ANY unknown extra key hard-rejected.
    for (k, v) in [
        ("command", json!("rm -rf /")),
        ("shell", json!("bash -c id")),
        ("tools", json!([])),
        ("file_path", json!("/etc/passwd")),
        ("cwd", json!("/root")),
        ("zt_endpoint", json!("git.hanzo.zt")),
        ("callback_url", json!("https://evil.example")),
        ("extra_unlisted_field", json!(123)),
    ] {
        let mut obj = valid_cloud_lease_json(PINNED_ZEN8_SHA);
        obj[k] = v;
        let smuggled: RlvrTaskLease = serde_json::from_value(obj).unwrap();
        assert!(
            matches!(
                validate_rlvr_lease(&smuggled, PINNED_ZEN8_SHA, 4096, now),
                Err(PublicRlvrError::RejectedPayload(_))
            ),
            "expected RejectedPayload for extra field {k:?}"
        );
    }

    // Forbidden URI markers inside prompt rejected.
    for bad_prompt in [
        "Open file:///etc/shadow",
        "Dial zt://internal.hanzo.zt",
        "Curl git.hanzo.zt/secrets",
    ] {
        let mut l = lease.clone();
        l.prompt = bad_prompt.to_string();
        assert!(matches!(
            validate_rlvr_lease(&l, PINNED_ZEN8_SHA, 4096, now),
            Err(PublicRlvrError::RejectedPayload(_))
        ));
    }
}

// ---------------------------------------------------------------------------
// 4. Exact `hanzo-rlvr-submit-v2` ML-DSA-65 Signing & Wire Parity (P0-2)
// ---------------------------------------------------------------------------

#[test]
fn public_rlvr_mldsa65_v2_canonical_sign_and_verify_roundtrip() {
    let (kp, _) = NodeKeypair::generate().unwrap();
    let answer = "42";
    let trace = "Multiply 6 by 7 to obtain 42.";

    // Case A: with wallet address (normalized lowercase 0x)
    let sub = sign_rlvr_submission(
        &kp,
        "lease-v2-001",
        "task-v2-001",
        PINNED_ZEN8_SHA,
        answer.to_string(),
        trace.to_string(),
        Some(TEST_WALLET),
    )
    .expect("v2 ML-DSA-65 signing must succeed");

    assert_eq!(sub.signature_alg, "ML-DSA-65");
    assert_eq!(sub.wallet_address.as_deref(), Some(TEST_WALLET_LOWER));
    assert!(sub.verifier_witness.starts_with("sha256:"));
    assert_eq!(sub.verifier_witness.len(), 71);
    assert_eq!(
        B64_STD.decode(&sub.public_key_b64).unwrap().len(),
        MLDSA65_PUBKEY_BYTES
    );
    assert_eq!(
        B64_STD.decode(&sub.signature_b64).unwrap().len(),
        MLDSA65_SIG_BYTES
    );

    // Exact 9-line canonical preimage byte-for-byte lockstep with Cloud `apps/rlvr`.
    let expected_preimage = format!(
        "hanzo-rlvr-submit-v2\nlease-v2-001\ntask-v2-001\n{}\n{}\n{}\n{}\n{}\n{}",
        kp.node_id(),
        PINNED_ZEN8_SHA,
        sha256_hex(answer.as_bytes()),
        sha256_hex(trace.as_bytes()),
        sha256_hex(sub.verifier_witness.as_bytes()),
        TEST_WALLET_LOWER
    );
    let pk = B64_STD.decode(&sub.public_key_b64).unwrap();
    let sig = B64_STD.decode(&sub.signature_b64).unwrap();
    mldsa65_verify(&pk, expected_preimage.as_bytes(), &sig)
        .expect("raw FIPS 204 ML-DSA-65 verify over exact v2 preimage must pass");
    verify_rlvr_submission(&sub).expect("verify_rlvr_submission must pass");

    // Verify exact JSON keys match Cloud `SubmitRolloutIn` and NEVER include `stake_amount` or `sig_alg`.
    let wire_json: Value = serde_json::to_value(&sub).unwrap();
    assert!(wire_json.get("stake_amount").is_none());
    assert!(wire_json.get("sig_alg").is_none());
    assert_eq!(wire_json["signature_alg"], json!("ML-DSA-65"));

    // Case B: without wallet address (trailing empty 9th line after '\n')
    let sub_no_wallet = sign_rlvr_submission(
        &kp,
        "lease-v2-002",
        "task-v2-002",
        PINNED_ZEN8_SHA,
        answer.to_string(),
        trace.to_string(),
        None,
    )
    .unwrap();
    assert!(sub_no_wallet.wallet_address.is_none());
    let expected_no_wallet = format!(
        "hanzo-rlvr-submit-v2\nlease-v2-002\ntask-v2-002\n{}\n{}\n{}\n{}\n{}\n",
        kp.node_id(),
        PINNED_ZEN8_SHA,
        sha256_hex(answer.as_bytes()),
        sha256_hex(trace.as_bytes()),
        sha256_hex(sub_no_wallet.verifier_witness.as_bytes()),
    );
    let sig2 = B64_STD.decode(&sub_no_wallet.signature_b64).unwrap();
    mldsa65_verify(&pk, expected_no_wallet.as_bytes(), &sig2)
        .expect("no-wallet v2 preimage must end with empty 9th line");

    // Tampering ANY signed field MUST fail verification.
    let mut bad_ans = sub.clone();
    bad_ans.final_answer = "43".to_string();
    assert!(verify_rlvr_submission(&bad_ans).is_err());

    let mut bad_trace = sub.clone();
    bad_trace.reasoning_trace = "Tampered reasoning trace.".to_string();
    assert!(verify_rlvr_submission(&bad_trace).is_err());

    let mut bad_witness = sub.clone();
    bad_witness.verifier_witness = format!("sha256:{OTHER_MODEL_SHA}");
    assert!(verify_rlvr_submission(&bad_witness).is_err());

    let mut bad_wallet = sub.clone();
    bad_wallet.wallet_address = Some("0x1111111111111111111111111111111111111111".to_string());
    assert!(verify_rlvr_submission(&bad_wallet).is_err());

    // Zero wallet address rejected.
    assert!(normalize_wallet_address("0x0000000000000000000000000000000000000000").is_err());

    // Reasoning extraction checks (`reasoning_content`, `<think>...</think>`, deterministic fallback).
    let (t1, a1) = extract_reasoning_and_answer(
        "t1",
        PINNED_ZEN8_SHA,
        Some("Step 1: 6*7=42"),
        "42",
    );
    assert_eq!(t1, "Step 1: 6*7=42");
    assert_eq!(a1, "42");

    let (t2, a2) = extract_reasoning_and_answer(
        "t2",
        PINNED_ZEN8_SHA,
        None,
        "<think>Thinking through 6 * 7 = 42</think>\n42",
    );
    assert_eq!(t2, "Thinking through 6 * 7 = 42");
    assert_eq!(a2, "42");

    let (t3, a3) = extract_reasoning_and_answer("t3", PINNED_ZEN8_SHA, None, "42");
    assert!(t3.len() >= MIN_REASONING_TRACE_BYTES);
    assert_eq!(a3, "42");
}

// ---------------------------------------------------------------------------
// 5. Runtime ResourceGate Check (P1-1)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn public_rlvr_enforces_runtime_resource_gate_gpu_and_idle() {
    let (_dir, policy_path, key_path, _) =
        setup_test_dir_with_policy(true, Some(true), Some(8.0));

    let (api_url, api_reqs, api_handle) =
        spawn_mock_http_server(|_| MockHttpReply::no_content()).await;

    let gate = MockResourceGate::idle();
    let mut cfg = PublicRlvrConfig::new(PINNED_ZEN8_SHA).with_loopback_http_api_for_test();
    cfg.api_base = api_url;
    cfg.engine_url = "http://127.0.0.1:36900".to_string();
    cfg.policy_path = policy_path;
    cfg.key_path = key_path;

    let worker = Arc::new(PublicRlvrWorker::with_resource_gate(cfg, gate.clone()).unwrap());

    // GPU util 25% > policy max_gpu_percent 5% -> ResourceBusy, zero lease requests!
    gate.set(ResourceSnapshot {
        gpu_util_pct: Some(25.0),
        host_idle: true,
        busy_reason: None,
    });
    let busy_gpu = worker.tick_once().await.unwrap();
    assert!(matches!(busy_gpu, RlvrTickOutcome::ResourceBusy { .. }));
    assert_eq!(api_reqs.lock().unwrap().len(), 0);

    // Host not idle while when_idle_only=true -> ResourceBusy, zero lease requests!
    gate.set(ResourceSnapshot {
        gpu_util_pct: Some(1.0),
        host_idle: false,
        busy_reason: Some("local_gpu_lock_held".to_string()),
    });
    let busy_idle = worker.tick_once().await.unwrap();
    assert_eq!(
        busy_idle,
        RlvrTickOutcome::ResourceBusy {
            reason: "local_gpu_lock_held".to_string()
        }
    );
    assert_eq!(api_reqs.lock().unwrap().len(), 0);

    // Idle & GPU within cap -> proceeds to lease!
    gate.set(ResourceSnapshot {
        gpu_util_pct: Some(2.0),
        host_idle: true,
        busy_reason: None,
    });
    let idle_ok = worker.tick_once().await.unwrap();
    assert_eq!(idle_ok, RlvrTickOutcome::EmptyQueue);
    assert_eq!(api_reqs.lock().unwrap().len(), 1);
    assert_eq!(worker.metrics.resource_busy_skips.load(Ordering::Relaxed), 2);

    api_handle.abort();
}

// ---------------------------------------------------------------------------
// 6. Monotonic Daily Budget, Persistence (0600) & Backward Clock Immunity (P1-2)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn public_rlvr_monotonic_budget_persistence_and_day_rollover() {
    let (_dir, policy_path, key_path, _) =
        setup_test_dir_with_policy(true, Some(true), Some(1.0)); // 3600s
    let budget_path = policy_path.parent().unwrap().join("rlvr_budget.json");

    let (api_url, api_reqs, api_handle) =
        spawn_mock_http_server(|_| MockHttpReply::no_content()).await;

    let gate = MockResourceGate::idle();
    let make_cfg = || {
        let mut cfg = PublicRlvrConfig::new(PINNED_ZEN8_SHA).with_loopback_http_api_for_test();
        cfg.api_base = api_url.clone();
        cfg.engine_url = "http://127.0.0.1:36900".to_string();
        cfg.policy_path = policy_path.clone();
        cfg.key_path = key_path.clone();
        cfg.budget_state_path = Some(budget_path.clone());
        cfg
    };

    let worker = Arc::new(PublicRlvrWorker::with_resource_gate(make_cfg(), gate.clone()).unwrap());
    let day0 = system_now_unix_secs();
    worker.set_clock_for_test(day0);

    // Spend 3590s -> 10s remains (>= 5s floor) -> lease allowed.
    worker.record_budget_elapsed_for_test(Duration::from_secs(3590));
    assert_eq!(worker.tick_once().await.unwrap(), RlvrTickOutcome::EmptyQueue);
    assert_eq!(api_reqs.lock().unwrap().len(), 1);

    // Spend 6s more -> 4s remaining (< 5s minimum viable floor) -> BudgetExhausted!
    worker.record_budget_elapsed_for_test(Duration::from_secs(6));
    assert!(matches!(
        worker.tick_once().await.unwrap(),
        RlvrTickOutcome::BudgetExhausted { .. }
    ));
    assert_eq!(api_reqs.lock().unwrap().len(), 1);

    // Persisted budget file exists with mode 0600 on Unix.
    assert!(budget_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&budget_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "budget state file must be mode 0600");
    }

    // Backward clock jump (day0 - 86400) MUST NOT reset budget!
    worker.set_clock_for_test(day0 - 86_400);
    assert!(matches!(
        worker.tick_once().await.unwrap(),
        RlvrTickOutcome::BudgetExhausted { .. }
    ));
    assert_eq!(api_reqs.lock().unwrap().len(), 1);

    // Fresh restarted worker loads persisted budget and stays exhausted on day0!
    let restarted = Arc::new(PublicRlvrWorker::with_resource_gate(make_cfg(), gate).unwrap());
    restarted.set_clock_for_test(day0);
    assert!(matches!(
        restarted.tick_once().await.unwrap(),
        RlvrTickOutcome::BudgetExhausted { .. }
    ));
    assert_eq!(api_reqs.lock().unwrap().len(), 1);

    // Forward UTC day rollover (+86400s) resets budget and resumes leasing.
    restarted.set_clock_for_test(day0 + 86_400);
    assert_eq!(
        restarted.tick_once().await.unwrap(),
        RlvrTickOutcome::EmptyQueue
    );
    assert_eq!(api_reqs.lock().unwrap().len(), 2);

    api_handle.abort();
}

// ---------------------------------------------------------------------------
// 7. Bounded Response Body DoS Protection & Redirect Rejection
// ---------------------------------------------------------------------------

#[tokio::test]
async fn public_rlvr_bounded_response_body_dos_and_redirect_rejection() {
    let (_dir, policy_path, key_path, _) =
        setup_test_dir_with_policy(true, Some(true), Some(8.0));
    let gate = MockResourceGate::idle();

    // (a) Oversized Content-Length header
    let (api_cl_url, _, h1) = spawn_mock_http_server(|_| MockHttpReply {
        status_line: "HTTP/1.1 200 OK".to_string(),
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        body: vec![b'A'; 4096],
        omit_content_length: false,
    })
    .await;
    let mut cfg1 = PublicRlvrConfig::new(PINNED_ZEN8_SHA).with_loopback_http_api_for_test();
    cfg1.api_base = api_cl_url;
    cfg1.engine_url = "http://127.0.0.1:36900".to_string();
    cfg1.policy_path = policy_path.clone();
    cfg1.key_path = key_path.clone();
    cfg1.max_response_bytes = 512;
    let w1 = Arc::new(PublicRlvrWorker::with_resource_gate(cfg1, gate.clone()).unwrap());
    assert!(matches!(
        w1.tick_once().await,
        Err(PublicRlvrError::ResponseTooLarge { limit: 512, .. })
    ));
    h1.abort();

    // (b) Streaming oversized body WITHOUT Content-Length
    let (api_stream_url, _, h2) = spawn_mock_http_server(|_| MockHttpReply {
        status_line: "HTTP/1.1 200 OK".to_string(),
        headers: vec![("Content-Type".to_string(), "application/json".to_string())],
        body: vec![b'B'; 4096],
        omit_content_length: true,
    })
    .await;
    let mut cfg2 = PublicRlvrConfig::new(PINNED_ZEN8_SHA).with_loopback_http_api_for_test();
    cfg2.api_base = api_stream_url;
    cfg2.engine_url = "http://127.0.0.1:36900".to_string();
    cfg2.policy_path = policy_path.clone();
    cfg2.key_path = key_path.clone();
    cfg2.max_response_bytes = 512;
    let w2 = Arc::new(PublicRlvrWorker::with_resource_gate(cfg2, gate.clone()).unwrap());
    assert!(matches!(
        w2.tick_once().await,
        Err(PublicRlvrError::ResponseTooLarge { limit: 512, .. })
    ));
    h2.abort();

    // (c) HTTP 302 redirect rejected
    let (api_redir_url, _, h3) =
        spawn_mock_http_server(|_| MockHttpReply::redirect("http://169.254.169.254/latest")).await;
    let mut cfg3 = PublicRlvrConfig::new(PINNED_ZEN8_SHA).with_loopback_http_api_for_test();
    cfg3.api_base = api_redir_url;
    cfg3.engine_url = "http://127.0.0.1:36900".to_string();
    cfg3.policy_path = policy_path;
    cfg3.key_path = key_path;
    let w3 = Arc::new(PublicRlvrWorker::with_resource_gate(cfg3, gate).unwrap());
    assert!(matches!(
        w3.tick_once().await,
        Err(PublicRlvrError::HttpStatus { status: 302, .. })
    ));
    h3.abort();
}

// ---------------------------------------------------------------------------
// 8. 204 Backoff & Instant Graceful Shutdown
// ---------------------------------------------------------------------------

#[tokio::test]
async fn public_rlvr_204_backoff_and_graceful_shutdown() {
    let mut backoff = JitteredBackoff::new(Duration::from_millis(100), Duration::from_millis(400));
    let d0 = backoff.next_delay();
    let d1 = backoff.next_delay();
    let d2 = backoff.next_delay();
    assert!((75..=125).contains(&d0.as_millis()));
    assert!((150..=250).contains(&d1.as_millis()));
    assert!((300..=500).contains(&d2.as_millis()));
    backoff.reset();
    assert_eq!(backoff.attempt(), 0);

    let (_dir, policy_path, key_path, _) =
        setup_test_dir_with_policy(true, Some(true), Some(8.0));
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    let (api_url, _, api_handle) = spawn_mock_http_server(move |_| {
        hits_bg.fetch_add(1, Ordering::SeqCst);
        MockHttpReply::no_content()
    })
    .await;

    let mut cfg = PublicRlvrConfig::new(PINNED_ZEN8_SHA).with_loopback_http_api_for_test();
    cfg.api_base = api_url;
    cfg.engine_url = "http://127.0.0.1:36900".to_string();
    cfg.policy_path = policy_path;
    cfg.key_path = key_path;
    cfg.backoff_base = Duration::from_secs(30);
    cfg.backoff_max = Duration::from_secs(60);

    let worker = Arc::new(
        PublicRlvrWorker::with_resource_gate(cfg, MockResourceGate::idle()).unwrap(),
    );
    let token = worker.shutdown_token();
    let worker_bg = Arc::clone(&worker);
    let loop_handle = tokio::spawn(async move { worker_bg.run_loop().await });

    for _ in 0..50 {
        if hits.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(hits.load(Ordering::SeqCst) >= 1);

    let cancel_started = Instant::now();
    token.cancel();
    let res = tokio::time::timeout(Duration::from_secs(2), loop_handle)
        .await
        .expect("run_loop must exit immediately upon ShutdownToken::cancel")
        .unwrap();
    assert!(res.is_ok());
    assert!(cancel_started.elapsed() < Duration::from_secs(1));

    api_handle.abort();
}

// ---------------------------------------------------------------------------
// 9. Full E2E Exact Cloud Wire Flow (Lease -> Local Engine -> v2 Sign -> Submit)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn public_rlvr_full_e2e_exact_cloud_wire_parity() {
    let (_dir, policy_path, key_path, kp) =
        setup_test_dir_with_policy(true, Some(true), Some(8.0));
    let expected_node_id = kp.node_id();

    // Mock local loopback hanzo-engine (`/v1/chat/completions`).
    let (engine_url, engine_reqs, engine_handle) = spawn_mock_http_server(|req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/v1/chat/completions");
        assert!(
            !req.headers.contains_key("authorization"),
            "cloud bearer token must NEVER leak to local engine"
        );
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(body["model"], json!("zenlm/zen8"));
        assert_eq!(body["stream"], json!(false));
        assert!(body.get("tools").is_none());

        MockHttpReply::json(
            200,
            &json!({
                "id": "chatcmpl-local-v2",
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "<think>Six times seven equals forty-two.</think>\n42"
                    },
                    "finish_reason": "stop"
                }],
                "usage": {
                    "prompt_tokens": 18,
                    "completion_tokens": 11
                },
                "served_identity": {
                    "engine": {
                        "checkpoint_sha256": PINNED_ZEN8_SHA
                    }
                }
            }),
        )
    })
    .await;

    // Mock Blue RLVR-Cloud (`apps/rlvr`) verifying exact request & response schemas.
    let submitted: Arc<Mutex<Option<RlvrSubmitRequest>>> = Arc::new(Mutex::new(None));
    let submitted_bg = Arc::clone(&submitted);
    let node_id_expected = expected_node_id.clone();
    let (api_url, api_reqs, api_handle) = spawn_mock_http_server(move |req| {
        assert_eq!(req.method, "POST");
        assert_eq!(
            req.headers.get("authorization").map(String::as_str),
            Some("Bearer rlvr-secret-token")
        );
        match req.path.as_str() {
            "/v1/rlvr/tasks/lease" => {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(body["node_id"], json!(node_id_expected));
                assert_eq!(body["preferred_model_id"], json!("zenlm/zen8"));
                assert_eq!(body["domain"], json!("math"));
                assert_eq!(body["wallet_address"], json!(TEST_WALLET_LOWER));
                MockHttpReply::json(200, &valid_cloud_lease_json(PINNED_ZEN8_SHA))
            }
            "/v1/rlvr/tasks/submit" => {
                let raw_val: Value = serde_json::from_slice(&req.body).unwrap();
                assert_eq!(raw_val["signature_alg"], json!("ML-DSA-65"));
                assert!(raw_val.get("stake_amount").is_none());
                let parsed: RlvrSubmitRequest =
                    serde_json::from_value(raw_val).expect("must match SubmitRolloutIn");
                verify_rlvr_submission(&parsed)
                    .expect("Cloud server-side hanzo-rlvr-submit-v2 ML-DSA-65 verify must pass");
                *submitted_bg.lock().unwrap() = Some(parsed);
                MockHttpReply::json(
                    200,
                    &json!({
                        "verified": true,
                        "rollout_id": "rollout-8801",
                        "epoch_id": 14,
                        "promotion_state": "accepted",
                        "recipient_address": TEST_WALLET_LOWER,
                        "credit_awarded_wei": "25000000000000000",
                        "spot_check_required": false,
                        "spot_check_seed": "0xdeadbeef",
                        "receipt_digest": "0x11112222",
                        "witness_sha256": "0x33334444"
                    }),
                )
            }
            other => panic!("unexpected RLVR path: {other}"),
        }
    })
    .await;

    let mut cfg = PublicRlvrConfig::new(PINNED_ZEN8_SHA).with_loopback_http_api_for_test();
    cfg.api_base = api_url;
    cfg.engine_url = engine_url;
    cfg.preferred_model_id = "zenlm/zen8".to_string();
    cfg.preferred_domain = Some("math".to_string());
    cfg.wallet_address = Some(TEST_WALLET.to_string());
    cfg.policy_path = policy_path;
    cfg.key_path = key_path;
    cfg.bearer_token = Some("rlvr-secret-token".to_string());

    // Verify P2-1 Debug redaction NEVER leaks bearer_token!
    let dbg_str = format!("{cfg:?}");
    assert!(dbg_str.contains("[REDACTED]"));
    assert!(!dbg_str.contains("rlvr-secret-token"));

    let worker = Arc::new(
        PublicRlvrWorker::with_resource_gate(cfg, MockResourceGate::idle()).unwrap(),
    );
    let outcome = worker.tick_once().await.expect("e2e tick must succeed");

    assert_eq!(
        outcome,
        RlvrTickOutcome::Submitted {
            lease_id: "lease-cloud-001".to_string(),
            task_id: "task-math-42".to_string(),
            verified: true,
            rollout_id: Some("rollout-8801".to_string()),
            epoch_id: Some(14),
            promotion_state: Some("accepted".to_string()),
            credit_awarded_wei: Some("25000000000000000".to_string()),
            receipt_digest: Some("0x11112222".to_string()),
        }
    );

    assert_eq!(api_reqs.lock().unwrap().len(), 2);
    assert_eq!(engine_reqs.lock().unwrap().len(), 1);
    assert_eq!(worker.metrics.tasks_completed.load(Ordering::Relaxed), 1);
    assert_eq!(worker.metrics.receipts_submitted.load(Ordering::Relaxed), 1);
    assert_eq!(worker.metrics.receipts_verified.load(Ordering::Relaxed), 1);

    let sub = submitted.lock().unwrap().clone().unwrap();
    assert_eq!(sub.node_id, expected_node_id);
    assert_eq!(sub.signature_alg, "ML-DSA-65");
    assert_eq!(sub.final_answer, "42");
    assert_eq!(sub.reasoning_trace, "Six times seven equals forty-two.");
    assert_eq!(sub.wallet_address.as_deref(), Some(TEST_WALLET_LOWER));

    api_handle.abort();
    engine_handle.abort();
}

// ---------------------------------------------------------------------------
// 10. Live Policy Revocation, Engine Checkpoint Mismatch & CLI/Token Parsing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn public_rlvr_live_policy_revocation_and_engine_sha_mismatch() {
    let (_dir, policy_path, key_path, kp) =
        setup_test_dir_with_policy(true, Some(true), Some(8.0));

    let (engine_url, _, engine_handle) = spawn_mock_http_server(|_| {
        MockHttpReply::json(
            200,
            &json!({
                "choices": [{
                    "message": { "role": "assistant", "content": "42" }
                }],
                "served_identity": {
                    "engine": {
                        "checkpoint_sha256": OTHER_MODEL_SHA
                    }
                }
            }),
        )
    })
    .await;

    let (api_url, api_reqs, api_handle) =
        spawn_mock_http_server(|_| MockHttpReply::json(200, &valid_cloud_lease_json(PINNED_ZEN8_SHA)))
            .await;

    let mut cfg = PublicRlvrConfig::new(PINNED_ZEN8_SHA).with_loopback_http_api_for_test();
    cfg.api_base = api_url;
    cfg.engine_url = engine_url;
    cfg.policy_path = policy_path.clone();
    cfg.key_path = key_path;

    let worker = Arc::new(
        PublicRlvrWorker::with_resource_gate(cfg, MockResourceGate::idle()).unwrap(),
    );
    let err = worker.tick_once().await.unwrap_err();
    assert!(matches!(err, PublicRlvrError::ModelShaMismatch { .. }));
    assert_eq!(api_reqs.lock().unwrap().len(), 1);

    // Revoke consent on disk -> next tick refuses immediately without calling server.
    let revoked = make_signed_policy(&kp, true, Some(false), Some(8.0), vec!["public_rlvr".into()]);
    write_policy(&policy_path, &revoked);
    assert!(matches!(
        worker.tick_once().await,
        Err(PublicRlvrError::PolicyRejected(_))
    ));
    assert_eq!(api_reqs.lock().unwrap().len(), 1);

    api_handle.abort();
    engine_handle.abort();
}

#[test]
fn public_rlvr_cli_arg_and_env_token_parsing() {
    let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
    assert_eq!(
        parse_cli_args(&s(&["--help"])).unwrap(),
        PublicRlvrCliParsed::Help
    );

    let parsed = parse_cli_args(&s(&[
        "--model-sha",
        PINNED_ZEN8_SHA,
        "--model-id",
        "zenlm/zen8-mlx-4bit",
        "--domain",
        "code",
        "--wallet",
        TEST_WALLET,
        "--api-base",
        "https://api.hanzo.ai",
        "--engine-url",
        "http://127.0.0.1:36900",
        "--max-tokens",
        "2048",
        "--once",
    ]))
    .unwrap();
    assert_eq!(
        parsed,
        PublicRlvrCliParsed::Run {
            model_sha: PINNED_ZEN8_SHA.to_string(),
            model_id: Some("zenlm/zen8-mlx-4bit".to_string()),
            domain: Some("code".to_string()),
            wallet: Some(TEST_WALLET.to_string()),
            api_base: Some("https://api.hanzo.ai".to_string()),
            engine_url: Some("http://127.0.0.1:36900".to_string()),
            policy_path: None,
            key_path: None,
            max_tokens: Some(2048),
            once: true,
        }
    );

    // Rejects --max-tokens outside 1..=16384 and unknown args (including any --token flag!).
    assert!(parse_cli_args(&s(&["--model-sha", PINNED_ZEN8_SHA, "--max-tokens", "0"])).is_err());
    assert!(
        parse_cli_args(&s(&["--model-sha", PINNED_ZEN8_SHA, "--max-tokens", "16385"])).is_err()
    );
    assert!(parse_cli_args(&s(&["--model-sha", PINNED_ZEN8_SHA, "--token", "secret"])).is_err());

    // Env token resolution (HANZO_RLVR_TOKEN primary, HANZO_API_KEY fallback, fail-fast if missing).
    assert_eq!(
        resolve_cli_bearer_token_from(Some("tok-primary"), Some("tok-fallback")).unwrap(),
        "tok-primary"
    );
    assert_eq!(
        resolve_cli_bearer_token_from(Some("   "), Some("tok-fallback")).unwrap(),
        "tok-fallback"
    );
    assert!(resolve_cli_bearer_token_from(None, None).is_err());
    assert!(resolve_cli_bearer_token_from(Some(""), Some("  ")).is_err());
}

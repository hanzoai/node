use super::policy::*;
use super::*;

#[test]
fn share_policy_rejects_all_forbidden_credential_sources_and_keys() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let policy_path = dir.path().join("hanzod-share-policy.json");
    let research =
        Research::with_paths(dir.path().join("runs.sqlite"), policy_path.clone(), ledger);

    for src in [
        "consumer_subscription",
        "consumer-subscription-pro",
        "personal_subscription",
        "personal-subscription-team",
        "oauth_consumer",
        "consumer_oauth",
        "personal_oauth",
        "subscription_pooling",
        "account_sharing",
        "session_cookie",
        "browser_session",
        "claude_pro",
        "claude_max",
        "chatgpt_plus",
        "chatgpt_pro",
        "copilot_individual",
        "gemini_advanced",
    ] {
        let resp = research.handle_share_policy(
            "alice",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({
                    "enabled": true,
                    "user_confirmed": true,
                    "credential_source": src,
                }))
                .unwrap(),
            },
        );
        assert_eq!(resp.status, 400, "source {src} must return 400");
        assert_eq!(
            serde_json::from_slice::<Value>(&resp.body).unwrap()["code"],
            "FORBIDDEN_CREDENTIAL_POOLING",
            "source {src} must return FORBIDDEN_CREDENTIAL_POOLING"
        );
    }

    // Unknown non-forbidden credential_source -> INVALID_CREDENTIAL_SOURCE.
    let invalid_cred = research.handle_share_policy(
        "alice",
        &Request {
            method: "PUT".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![],
            body: serde_json::to_vec(&json!({
                "enabled": false,
                "credential_source": "carrier_pigeon",
            }))
            .unwrap(),
        },
    );
    assert_eq!(invalid_cred.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&invalid_cred.body).unwrap()["code"],
        "INVALID_CREDENTIAL_SOURCE"
    );

    // Forbidden top-level JSON keys must be rejected with FORBIDDEN_CREDENTIAL_POOLING.
    for bad_key in [
        "consumer_subscription",
        "consumer_token",
        "oauth_token",
        "access_token",
        "refresh_token",
        "session_cookie",
        "session_token",
        "cookie",
        "subscription_token",
        "shared_credentials",
        "credential_pool",
        "claude_session_key",
        "chatgpt_session",
        "api_key",
        "password",
        "consumer_anything",
    ] {
        let mut obj = serde_json::Map::new();
        obj.insert("enabled".into(), json!(true));
        obj.insert("user_confirmed".into(), json!(true));
        obj.insert(bad_key.into(), json!("leaked-value"));
        let resp = research.handle_share_policy(
            "alice",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: serde_json::to_vec(&Value::Object(obj)).unwrap(),
            },
        );
        assert_eq!(resp.status, 400, "key {bad_key} must return 400");
        assert_eq!(
            serde_json::from_slice::<Value>(&resp.body).unwrap()["code"],
            "FORBIDDEN_CREDENTIAL_POOLING",
            "key {bad_key} must return FORBIDDEN_CREDENTIAL_POOLING"
        );
    }

    // Hand-edited on-disk policy with forbidden credential_source triggers defense-in-depth on PUT.
    std::fs::write(
        &policy_path,
        r#"{"enabled":false,"credential_source":"consumer_subscription"}"#,
    )
    .unwrap();
    let disk_guard = research.handle_share_policy(
        "alice",
        &Request {
            method: "PUT".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![],
            body: serde_json::to_vec(&json!({ "enabled": true, "user_confirmed": true })).unwrap(),
        },
    );
    assert_eq!(disk_guard.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&disk_guard.body).unwrap()["code"],
        "FORBIDDEN_CREDENTIAL_POOLING"
    );
}

#[test]
fn share_policy_corrupt_recovery_http_errors_and_atomic_concurrent_reads() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let policy_path = dir.path().join("hanzod-share-policy.json");
    let research = Arc::new(Research::with_paths(
        dir.path().join("runs.sqlite"),
        policy_path.clone(),
        ledger.clone(),
    ));

    // 1. Corrupt / truncated JSON recovers fail-closed (enabled=false) on GET and allows clean PUT overwrite.
    std::fs::write(&policy_path, b"{corrupt-partial-json").unwrap();
    let get_corrupt = research.handle_share_policy(
        "alice",
        &Request {
            method: "GET".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![],
            body: vec![],
        },
    );
    assert_eq!(get_corrupt.status, 200);
    let recovered: SharePolicy = serde_json::from_slice(&get_corrupt.body).unwrap();
    assert!(!recovered.enabled, "corrupt file must fail closed");

    // Whitespace-only file also recovers fail-closed.
    std::fs::write(&policy_path, b"   \n\t  ").unwrap();
    assert!(!research.load_share_policy().unwrap().enabled);

    // Blank tier/credential_source and over-cap values on disk are normalized safely on read.
    std::fs::write(
        &policy_path,
        br#"{"enabled":false,"tier":" ","credential_source":"","max_cpu_pct":120,"max_gpu_pct":200}"#,
    )
    .unwrap();
    let norm = research.load_share_policy().unwrap();
    assert_eq!(norm.tier, "public");
    assert_eq!(norm.credential_source, "none");
    assert_eq!(norm.max_cpu_pct, 95);
    assert_eq!(norm.max_gpu_pct, 95);

    // PUT recovers from corrupt file atomically and writes 0600 JSON.
    std::fs::write(&policy_path, b"{corrupt").unwrap();
    let put_recover = research.handle_share_policy(
        "alice",
        &Request {
            method: "PUT".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![],
            body: serde_json::to_vec(&json!({
                "enabled": true,
                "user_confirmed": true,
                "pools": ["open-research"],
                "max_cpu_pct": 60,
                "max_gpu_pct": 40
            }))
            .unwrap(),
        },
    );
    assert_eq!(put_recover.status, 200);
    assert!(research.load_share_policy().unwrap().enabled);

    // 2. Concurrent readers during repeated atomic writes never observe corrupt/partial JSON.
    let writer_research = research.clone();
    let reader_path = policy_path.clone();
    let writer = std::thread::spawn(move || {
        for i in 0..25u8 {
            let cpu = 10 + (i % 80);
            let res = writer_research.update_share_policy(
                "alice",
                UpdateSharePolicyReq {
                    enabled: Some(true),
                    user_confirmed: Some(true),
                    max_cpu_pct: Some(cpu),
                    ..UpdateSharePolicyReq::default()
                },
            );
            assert!(res.is_ok());
        }
    });
    for _ in 0..50 {
        let raw = std::fs::read(&reader_path).unwrap();
        let parsed: SharePolicy = serde_json::from_slice(&raw)
            .expect("atomic rename guarantees valid JSON on every read");
        assert!(parsed.max_cpu_pct <= 95);
    }
    writer.join().unwrap();

    // 3. Invalid JSON body, wrong schema type, and wrong HTTP method.
    let bad_json = research.handle_share_policy(
        "alice",
        &Request {
            method: "PUT".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![],
            body: b"{nope".to_vec(),
        },
    );
    assert_eq!(bad_json.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_json.body).unwrap()["code"],
        "INVALID_JSON"
    );

    let wrong_type = research.handle_share_policy(
        "alice",
        &Request {
            method: "PUT".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![],
            body: br#"{"max_cpu_pct":"not-a-number"}"#.to_vec(),
        },
    );
    assert_eq!(wrong_type.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&wrong_type.body).unwrap()["code"],
        "INVALID_JSON"
    );

    let method_405 = research.handle_share_policy(
        "alice",
        &Request {
            method: "DELETE".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![],
            body: vec![],
        },
    );
    assert_eq!(method_405.status, 405);

    // 4. Real OS I/O error (policy_path is a directory) returns 500 POLICY_READ_ERROR.
    let dir_policy_path = dir.path().join("is-a-directory");
    std::fs::create_dir_all(&dir_policy_path).unwrap();
    let broken = Research::with_paths(dir.path().join("runs2.sqlite"), dir_policy_path, ledger);
    let io_err = broken.handle_share_policy(
        "alice",
        &Request {
            method: "GET".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![],
            body: vec![],
        },
    );
    assert_eq!(io_err.status, 500);
    assert_eq!(
        serde_json::from_slice::<Value>(&io_err.body).unwrap()["code"],
        "POLICY_READ_ERROR"
    );
}

#[test]
fn secret_scrubber_redacts_tokens_keys_jwts_and_sensitive_kv_pairs() {
    let raw = concat!(
        "ok line\n",
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue123\n",
        "anthropic=sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345\n",
        "openai sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890\n",
        "gh=ghp_1234567890abcdefABCDEF1234567890\n",
        "gcp=AIzaSyA1234567890abcdefABCDEF123456789\n",
        "aws=AKIAIOSFODNN7EXAMPLE\n",
        "hanzo=hz_live_secret_token_9876543210\n",
        "OPENAI_API_KEY=\"custom_secret_value_999\"\n",
        "session_cookie: my_browser_cookie_12345\n",
        "safe_metric=0.987\n"
    );
    let scrubbed = scrub_secrets(raw);
    for leaked in [
        "signaturevalue123",
        "sk-ant-api03",
        "sk-proj-ABC",
        "ghp_1234567890",
        "AIzaSyA1234567890",
        "AKIAIOSFODNN7EXAMPLE",
        "hz_live_secret_token",
        "custom_secret_value_999",
        "my_browser_cookie_12345",
    ] {
        assert!(
            !scrubbed.contains(leaked),
            "secret {leaked} leaked in scrubbed output:\n{scrubbed}"
        );
    }
    assert!(scrubbed.contains("ok line"));
    assert!(scrubbed.contains("safe_metric=0.987"));
    assert!(scrubbed.contains("[REDACTED]"));
}

#[test]
fn secret_scrubber_handles_multibyte_utf8_at_all_offsets_without_panic() {
    // Every padding length 0..16 shifts multi-byte chars across byte offset i + 7,
    // exercising 2-byte ('×'), 3-byte (CJK), and 4-byte (emoji) UTF-8 sequences.
    for pad in 0..=16 {
        let prefix = "a".repeat(pad);
        for sample in [
            "12 × 13 = 156",
            "計算結果：日本語テスト 12 × 13 = 156",
            "🚀🔥✅ 12 × 13 = 156 🧪",
            "×",
            "中×🚀",
        ] {
            let line = format!("{prefix}{sample}");
            assert_eq!(scrub_secrets(&line), line);
        }
    }

    // Multi-byte UTF-8 immediately adjacent to Bearer, prefix tokens, and KV secrets
    let raw = concat!(
        "12 × 13 = 156 | Bearer secret-token-123 × 確認 🚀\n",
        "×Bearer another_secret_98765×\n",
        "🚀sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890🔥\n",
        "日本語 HF_TOKEN=hf_1234567890abcdefABCDEF 完了\n",
        "認証: api_key=my_utf8_neighbor_secret_value 🎉\n",
    );
    let scrubbed = scrub_secrets(raw);
    for leaked in [
        "secret-token-123",
        "another_secret_98765",
        "sk-proj-ABC",
        "hf_1234567890abcdefABCDEF",
        "my_utf8_neighbor_secret_value",
    ] {
        assert!(
            !scrubbed.contains(leaked),
            "secret {leaked} leaked in UTF-8 scrubbed output:\n{scrubbed}"
        );
    }
    assert!(scrubbed.contains("12 × 13 = 156 | Bearer [REDACTED] × 確認 🚀"));
    assert!(scrubbed.contains("×Bearer [REDACTED]×"));
    assert!(scrubbed.contains("🚀[REDACTED]🔥"));
    assert!(scrubbed.contains("日本語 HF_TOKEN=[REDACTED] 完了"));
    assert!(scrubbed.contains("認証: api_key=[REDACTED] 🎉"));
}

#[test]
fn scoped_path_binary_discovery_handles_explicit_override_and_path_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let bin_dir = dir.path().join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();

    let make_script = |name: &str, exec: bool| {
        let p = bin_dir.join(name);
        std::fs::write(&p, "#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                &p,
                std::fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }),
            )
            .unwrap();
        }
        p
    };

    let mcp = make_script("hanzo-mcp", true);
    let vm = make_script("hanzo-vm", true);
    let non_exec = make_script("non-exec-tool", false);

    assert_eq!(
        discover_tool_binary_with(Some(mcp.to_str().unwrap()), "hanzo-mcp", None, false),
        Some(mcp.clone())
    );
    assert_eq!(
        discover_tool_binary_with(None, "hanzo-mcp", Some(bin_dir.as_os_str()), false),
        Some(mcp.clone())
    );
    #[cfg(unix)]
    assert_eq!(
        discover_tool_binary_with(
            Some(non_exec.to_str().unwrap()),
            "non-exec-tool",
            Some(bin_dir.as_os_str()),
            false
        ),
        None
    );
    assert_eq!(
        discover_tool_binary_with(None, "does-not-exist-xyz", Some(bin_dir.as_os_str()), false),
        None
    );

    assert_eq!(
        discover_hanzo_vm_with(Some(vm.to_str().unwrap()), None, false),
        Some(vm.clone())
    );
    assert_eq!(
        discover_hanzo_vm_with(None, Some(bin_dir.as_os_str()), false),
        Some(vm)
    );
    assert_eq!(
        discover_hanzo_vm_with(None, Some(dir.path().as_os_str()), false),
        None
    );
}

#[tokio::test]
async fn bench_covers_validation_failures_timeouts_scrubbing_and_bounded_output() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let policy_path = dir.path().join("hanzod-share-policy.json");
    let research =
        Research::with_paths(dir.path().join("runs.sqlite"), policy_path.clone(), ledger);

    let make_exe = |name: &str, body: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        p
    };

    // Validation errors on tiers, pool, harness, unsupported gen backend.
    let r = research
        .execute_bench_with_bin(
            "alice",
            BenchResearchReq {
                tiers: Some("T1;rm -rf".into()),
                ..Default::default()
            },
            None,
        )
        .await;
    assert_eq!(r.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&r.body).unwrap()["code"],
        "INVALID_TIERS"
    );

    let r = research
        .execute_bench_with_bin(
            "alice",
            BenchResearchReq {
                pool: Some("bad-pool".into()),
                ..Default::default()
            },
            None,
        )
        .await;
    assert_eq!(r.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&r.body).unwrap()["code"],
        "INVALID_POOL"
    );

    // Unsupported harness & unsupported gen backend (`aider`).
    let r = research
        .execute_bench_with_bin(
            "alice",
            BenchResearchReq {
                harness: Some("unknown-harness".into()),
                ..Default::default()
            },
            None,
        )
        .await;
    assert_eq!(r.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&r.body).unwrap()["code"],
        "INVALID_HARNESS"
    );

    let r = research
        .execute_bench_with_bin(
            "alice",
            BenchResearchReq {
                harness: Some("aider".into()),
                ..Default::default()
            },
            None,
        )
        .await;
    assert_eq!(r.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&r.body).unwrap()["code"],
        "UNSUPPORTED_GEN_BACKEND"
    );

    // Defense-in-depth: hand-edited forbidden credential source on disk rejects hanzo-gen bench.
    std::fs::write(
        &policy_path,
        r#"{"enabled":true,"harnesses":["claude"],"credential_source":"consumer_subscription"}"#,
    )
    .unwrap();
    let r = research
        .execute_bench_with_bin(
            "alice",
            BenchResearchReq {
                harness: Some("claude".into()),
                ..Default::default()
            },
            None,
        )
        .await;
    assert_eq!(r.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&r.body).unwrap()["code"],
        "FORBIDDEN_CREDENTIAL_POOLING"
    );

    // Clean opt-in for claude via update_share_policy.
    std::fs::remove_file(&policy_path).unwrap();
    research
        .update_share_policy(
            "alice",
            UpdateSharePolicyReq {
                enabled: Some(true),
                user_confirmed: Some(true),
                pools: Some(vec!["open-research".into()]),
                harnesses: Some(vec!["claude".into()]),
                credential_source: Some("hanzo_cloud_metered".into()),
                ..Default::default()
            },
        )
        .unwrap();

    // Invalid model on gen path.
    let ok_gen = make_exe(
        "ok-gen.sh",
        "#!/bin/sh\necho 'key=sk-proj-secret1234567890abcdef'\necho 'err ghp_secret1234567890abcdef' >&2\nexit 7\n",
    );
    let r = research
        .execute_bench_with_bin(
            "alice",
            BenchResearchReq {
                harness: Some("claude".into()),
                model: Some("bad model;".into()),
                ..Default::default()
            },
            Some(ok_gen.clone()),
        )
        .await;
    assert_eq!(r.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&r.body).unwrap()["code"],
        "INVALID_MODEL"
    );

    // Failing exit code on opted-in harness handled cleanly (502, exit_code=7) + secret scrubbing + default task.
    let r = research
        .execute_bench_with_bin(
            "alice",
            BenchResearchReq {
                harness: Some("claude".into()),
                ..Default::default()
            },
            Some(ok_gen),
        )
        .await;
    assert_eq!(r.status, 502);
    let g_doc: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(g_doc["ok"], false);
    assert_eq!(g_doc["exit_code"], 7);
    assert_eq!(g_doc["scrub_verified"], true);
    assert!(!g_doc["stdout"].as_str().unwrap().contains("sk-proj-secret"));
    assert!(!g_doc["stderr"].as_str().unwrap().contains("ghp_secret"));
    assert!(g_doc["stdout"].as_str().unwrap().contains("[REDACTED]"));
    assert!(g_doc["stderr"].as_str().unwrap().contains("[REDACTED]"));

    // Spawn failure and timeout on gen path.
    let r = research
        .execute_bench_with_bin(
            "alice",
            BenchResearchReq {
                harness: Some("claude".into()),
                ..Default::default()
            },
            Some(dir.path().join("missing-gen-bin")),
        )
        .await;
    assert_eq!(r.status, 500);
    assert_eq!(
        serde_json::from_slice::<Value>(&r.body).unwrap()["code"],
        "BENCH_SPAWN_FAILED"
    );

    let slow_gen = make_exe("slow-gen.sh", "#!/bin/sh\nsleep 5\n");
    let r = research
        .execute_bench_with_bin(
            "alice",
            BenchResearchReq {
                harness: Some("claude".into()),
                timeout_seconds: Some(1),
                ..Default::default()
            },
            Some(slow_gen),
        )
        .await;
    assert_eq!(r.status, 504);
    assert_eq!(
        serde_json::from_slice::<Value>(&r.body).unwrap()["code"],
        "BENCH_TIMEOUT"
    );

    // Bounded subprocess byte cap drains noisy output without stalling or unbounded memory.
    let mut noisy_cmd = proc::bg_tokio_cmd("sh");
    noisy_cmd
        .arg("-c")
        .arg("head -c 65536 /dev/zero | tr '\\0' 'A'");
    let bounded = run_process_bounded(noisy_cmd, Duration::from_secs(5), 1024)
        .await
        .unwrap();
    assert!(bounded.success);
    assert_eq!(bounded.stdout.len(), 1024);
    assert!(bounded.stdout_truncated);
    assert!(!bounded.stderr_truncated);
}

#[tokio::test]
async fn research_subsystem_runs_crud_health_vm_fallback_and_artifact_guards() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let research = Research::with_db_path_and_notify(
        dir.path().join("runs.sqlite"),
        ledger.clone(),
        Arc::new(Notify::new()),
    )
    .allow_workspace_for_test();
    // Exercise constructors & Subsystem trait lifecycle.
    let _r_default = Research::new(ledger.clone());
    assert_eq!(research.name(), "research");
    assert_eq!(research.prefix(), "/v1/research");
    assert!(research.resident());
    research.start().await.unwrap();
    research.stop().await;
    assert_eq!(research.active_runs(), 0);

    let call = |method: &str, target: &str, body: Vec<u8>| {
        research.frame(
            "alice",
            Request {
                method: method.into(),
                target: target.into(),
                headers: vec![],
                body,
            },
        )
    };

    // GET /v1/research/standard, /v1/research/health, /v1/research
    let Reply::Whole(std_r) = call("GET", "/v1/research/standard", vec![]).await.unwrap() else {
        panic!("whole");
    };
    assert_eq!(std_r.status, 200);
    let Reply::Whole(hlth) = call("GET", "/v1/research/health", vec![]).await.unwrap() else {
        panic!("whole");
    };
    assert_eq!(hlth.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&hlth.body).unwrap()["ok"],
        true
    );
    let Reply::Whole(root) = call("GET", "/v1/research", vec![]).await.unwrap() else {
        panic!("whole");
    };
    assert_eq!(root.status, 200);

    // POST /v1/research/runs validation errors (400 invalid JSON, 422 empty benchmark/command, 405 DELETE).
    let Reply::Whole(bad_j) = call("POST", "/v1/research/runs", b"{bad".to_vec())
        .await
        .unwrap()
    else {
        panic!("whole");
    };
    assert_eq!(bad_j.status, 400);

    let Reply::Whole(empty_b) = call(
        "POST",
        "/v1/research/runs",
        serde_json::to_vec(&json!({ "benchmark": " ", "command": "echo hi" })).unwrap(),
    )
    .await
    .unwrap() else {
        panic!("whole");
    };
    assert_eq!(empty_b.status, 422);

    let Reply::Whole(del_405) = call("DELETE", "/v1/research/runs", vec![]).await.unwrap() else {
        panic!("whole");
    };
    assert_eq!(del_405.status, 405);

    // POST /v1/research/runs valid with default id/split/system, partial completion, png snapshot, and traversal guard.
    let ws = dir.path().join("ws_run");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("empty.txt"), b"").unwrap();
    std::fs::write(ws.join("plot.png"), b"\x89PNG\r\n\x1a\nfake").unwrap();

    let Reply::Whole(created) = call(
        "POST",
        "/v1/research/runs",
        serde_json::to_vec(&json!({
            "benchmark": "mini-bench",
            "workspace": ws.display().to_string(),
            "command": "echo 'plain log line'; echo '{\"measures\":[{\"metric\":\"acc\",\"value\":0.5}],\"answered\":1}'",
            "artifact_paths": ["plot.png", "empty.txt", "../escape.txt"],
            "questions": 5,
            "sandbox": "workspace"
        }))
        .unwrap(),
    )
    .await
    .unwrap()
    else {
        panic!("whole");
    };
    assert_eq!(created.status, 200);
    let run: LocalResearchRun = serde_json::from_slice(&created.body).unwrap();
    assert!(run.id.starts_with("run_"));
    assert_eq!(run.split, "test");
    assert_eq!(run.system, "hanzod-local");
    assert_eq!(run.status, "complete");
    // What the command prints about itself is not read: the run answered what it was asked.
    assert_eq!(run.completion, "complete");
    assert_eq!(run.answered, 5);
    assert!(run
        .artifacts
        .iter()
        .any(|a| a.path == "plot.png" && a.kind == "snapshot"));
    assert!(!run.artifacts.iter().any(|a| a.path == "empty.txt"));
    assert!(!run.artifacts.iter().any(|a| a.path.contains("escape")));

    // GET /v1/research/runs & GET /v1/research/runs/<id> & 404 not found & unknown route.
    let Reply::Whole(list_r) = call("GET", "/v1/research/runs", vec![]).await.unwrap() else {
        panic!("whole");
    };
    assert_eq!(list_r.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&list_r.body).unwrap()["total"],
        1
    );

    let Reply::Whole(get_r) = call("GET", &format!("/v1/research/runs/{}", run.id), vec![])
        .await
        .unwrap()
    else {
        panic!("whole");
    };
    assert_eq!(get_r.status, 200);

    let Reply::Whole(miss_r) = call("GET", "/v1/research/runs/nonexistent-id", vec![])
        .await
        .unwrap()
    else {
        panic!("whole");
    };
    assert_eq!(miss_r.status, 404);

    let Reply::Whole(unk_r) = call("GET", "/v1/research/nope/deep", vec![]).await.unwrap() else {
        panic!("whole");
    };
    assert_eq!(unk_r.status, 404);

    // execute with failing exit code and empty stdout.
    let failed = research
        .execute(
            "alice",
            ExecuteResearchReq {
                id: Some("exp-fail".into()),
                hypothesis_id: None,
                candidate_id: None,
                study_id: None,
                benchmark: "mini-bench".into(),
                split: "test".into(),
                system: "hanzod-local".into(),
                workspace: Some(ws.display().to_string()),
                command: "exit 4".into(),
                artifact_paths: vec![],
                max_compute_seconds: Some(5),
                questions: Some(2),
                sandbox: Some("workspace".into()),
                owner_host: false,
                env: Vec::new(),
                checkout: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(failed.status, "faulted");
    assert_eq!(failed.exit_code, Some(4));
    assert_eq!(failed.answered, 0);
    assert_eq!(
        failed.error.as_deref(),
        Some("command exited with status 4")
    );

    // Check the VM CLI contract, fail-closed exit 2, and timeout.
    let make_vm = |name: &str, body: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        p
    };
    let vm_ok = make_vm(
        "vm-ok.sh",
        r#"#!/bin/sh
set -eu
test "$#" = 7
test "$1" = run
test "$2" = --
test "$3" = /bin/sh
test "$4" = -c
test "$5" = 'mkdir -p /workspace && cd /workspace && exec /bin/sh -lc "$1"'
test "$6" = hanzo-research
test "$7" = 'echo hi'
echo vm-ran
"#,
    );
    let (code, so, _se, sb) = run_command_bounded(&ws, "echo hi", Some(&vm_ok), 5, &[])
        .await
        .unwrap();
    assert_eq!(code, 0);
    assert_eq!(sb, "hanzo-vm");
    assert!(String::from_utf8_lossy(&so).contains("vm-ran"));

    let vm_no_exec = make_vm("vm-exit2.sh", "#!/bin/sh\nexit 2\n");
    let vm_refused = run_command_bounded(&ws, "echo fallback-ran", Some(&vm_no_exec), 5, &[])
        .await
        .unwrap_err();
    assert!(
        vm_refused.contains("refused execution (exit 2)"),
        "got {vm_refused}"
    );

    let vm_slow = make_vm("vm-slow.sh", "#!/bin/sh\nsleep 5\n");
    let vm_err = run_command_bounded(&ws, "echo hi", Some(&vm_slow), 1, &[])
        .await
        .unwrap_err();
    assert!(vm_err.contains("inside hanzo-vm"));
}

#[cfg(all(test, unix))]
mod bounded_tests {
    use super::*;

    #[tokio::test]
    async fn timeout_kills_descendants_not_just_the_shell() {
        let dir = tempfile::tempdir().unwrap();
        let cmd = "sleep 60 & echo $! > child.pid; wait";
        let r = run_command_bounded(dir.path(), cmd, None, 1, &[]).await;
        assert!(r.is_err(), "must time out");
        let pid: i32 = std::fs::read_to_string(dir.path().join("child.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "grandchild must be gone");
    }

    #[tokio::test]
    async fn a_background_child_cannot_hold_the_worker_past_the_shell() {
        let dir = tempfile::tempdir().unwrap();
        let start = std::time::Instant::now();
        let r = run_command_bounded(
            dir.path(),
            "sleep 60 & echo $! > child.pid; exit 0",
            None,
            30,
            &[],
        )
        .await;
        assert!(r.is_ok());
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "returned promptly"
        );
        let pid: i32 = std::fs::read_to_string(dir.path().join("child.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "leftover must be killed");
    }

    #[tokio::test]
    async fn chatty_output_is_capped() {
        let dir = tempfile::tempdir().unwrap();
        let (code, so, _, _) = run_command_bounded(
            dir.path(),
            "head -c 8000000 /dev/zero | tr '\\0' x",
            None,
            30,
            &[],
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        assert_eq!(so.len(), MAX_CAPTURE_BYTES);
    }

    #[tokio::test]
    async fn spawn_hook_records_job_child_pid_and_exports_admission_lease_id() {
        let dir = tempfile::tempdir().unwrap();
        let ledger_path = dir.path().join("memory-admission.json");
        let res = crate::memory_admission::reserve_job_at(
            ledger_path.clone(),
            "act-gpu-42",
            1024 * 1024,
            0,
            None,
        )
        .unwrap();
        let handle = res.lease_handle();
        let seen_pid = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let seen_c = seen_pid.clone();
        let on_spawn = move |pid: u32| {
            seen_c.store(pid, Ordering::SeqCst);
            handle.update_pid(pid).unwrap();
        };
        let extra_env = vec![(
            crate::memory_admission::ADMISSION_LEASE_ID_ENV.to_string(),
            res.model_id().to_string(),
        )];
        let ledger_s = ledger_path.display().to_string();
        let cmd = format!(
            "printf 'env=%s pid=%s ledger=%s\\n' \"$HANZO_ADMISSION_LEASE_ID\" \"$$\" \"$(cat '{ledger_s}')\""
        );
        let (code, so, _se, _) = run_command_bounded_with_spawn(
            dir.path(),
            &cmd,
            None,
            15,
            &extra_env,
            Some(&on_spawn),
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        let out = String::from_utf8_lossy(&so);
        let child_pid = seen_pid.load(Ordering::SeqCst);
        assert!(child_pid > 0 && child_pid != std::process::id());
        assert!(
            out.contains("env=job:act-gpu-42"),
            "child must see HANZO_ADMISSION_LEASE_ID=job:act-gpu-42, got: {out}"
        );
        assert!(
            out.contains(&format!("\"pid\":{child_pid}")),
            "memory-admission.json must carry job child pid {child_pid}, got: {out}"
        );
        drop(res);
    }
}

use super::policy::*;
use super::*;

#[test]
fn research_run_ids_cannot_escape_workspace_paths() {
    for id in [
        "",
        ".",
        "..",
        "../outside",
        "/tmp/run",
        "a/b",
        "a\\b",
        "C:run",
    ] {
        assert!(validate_run_id(id).is_err(), "{id}");
    }
    assert!(validate_run_id(&"x".repeat(129)).is_err());
    assert!(validate_run_id("exp-do-001").is_ok());
    assert!(validate_run_id(&next_run_id()).is_ok());
}

#[test]
fn embedded_standard_manifest_satisfies_hip_1400() {
    let doc: Value = serde_json::from_str(STANDARD_JSON).expect("valid hanzo-standard.json");
    assert_eq!(doc["spec_version"], "1.0.0");
    assert_eq!(doc["component"], "daemon/hanzod");
    let hips = doc["implemented_hips"]
        .as_array()
        .expect("implemented_hips");
    assert!(hips.iter().any(|h| h["hip"] == "1400"));
    assert!(hips.iter().any(|h| h["hip"] == "1401"));
    assert!(hips.iter().any(|h| h["hip"] == "1403"));
}

#[test]
fn artifact_capture_rejects_traversal_absolute_paths_and_oversized_files() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    std::fs::create_dir_all(ws.join("nested")).unwrap();
    std::fs::write(ws.join("nested/result.txt"), b"evidence").unwrap();
    std::fs::write(dir.path().join("outside.txt"), b"private").unwrap();
    let (artifact, bytes) = hash_workspace_artifact(&ws, "nested/result.txt").unwrap();
    assert_eq!(artifact.sha256, sha256_hex(b"evidence"));
    assert_eq!(bytes, b"evidence");
    assert!(hash_workspace_artifact(&ws, "../outside.txt").is_none());
    assert!(
        hash_workspace_artifact(&ws, &dir.path().join("outside.txt").display().to_string())
            .is_none()
    );
    assert!(hash_workspace_artifact(&ws, "nested").is_none());
    let large = std::fs::File::create(ws.join("large.bin")).unwrap();
    large.set_len(16 * 1024 * 1024 + 1).unwrap();
    assert!(hash_workspace_artifact(&ws, "large.bin").is_none());
}

#[cfg(unix)]
#[test]
fn artifact_capture_rejects_symlinks_to_files_and_directories() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    std::fs::create_dir(&ws).unwrap();
    std::fs::write(dir.path().join("secret.txt"), b"private").unwrap();
    std::os::unix::fs::symlink(dir.path().join("secret.txt"), ws.join("linked.txt")).unwrap();
    std::os::unix::fs::symlink(dir.path(), ws.join("linked-dir")).unwrap();
    assert!(hash_workspace_artifact(&ws, "linked.txt").is_none());
    assert!(hash_workspace_artifact(&ws, "linked-dir/secret.txt").is_none());
}

#[test]
fn research_runtime_policy_fails_closed() {
    assert!(select_research_runtime(None, false, None).is_err());
    assert!(select_research_runtime(Some("workspace"), false, None).is_err());
    assert!(select_research_runtime(Some("unknown"), true, None).is_err());
    assert!(select_research_runtime(Some("hanzo-vm"), true, None).is_err());
    assert_eq!(
        select_research_runtime(Some("workspace"), true, None).unwrap(),
        None
    );
    let vm = PathBuf::from("hanzo-vm");
    assert_eq!(
        select_research_runtime(None, false, Some(vm.clone())).unwrap(),
        Some(vm)
    );
}

#[test]
fn a_request_body_cannot_claim_owner_host() {
    let req: ExecuteResearchReq = serde_json::from_value(serde_json::json!({
        "benchmark": "b", "command": "true", "owner_host": true, "sandbox": "workspace"
    }))
    .unwrap();
    assert!(!req.owner_host);
    // Without the flag a workspace request stays refused when the host has not opted in.
    assert!(
        select_research_runtime(req.sandbox.as_deref(), false || req.owner_host, None).is_err()
    );
}

#[test]
fn job_receipts_are_explicit_and_bounded() {
    assert_eq!(explicit_job_result(b"unrelated log"), None);
    assert_eq!(explicit_job_result(b"HANZO_RESULT:[]"), None);
    assert_eq!(explicit_job_result(b"HANZO_RESULT:{bad"), None);
    let big = format!("HANZO_RESULT:{}", json!({"a": "x".repeat(4096)}));
    assert_eq!(explicit_job_result(big.as_bytes()), None);
    let out = b"other log\nHANZO_RESULT:{\"verified\":true}\n";
    assert_eq!(explicit_job_result(out), Some(json!({"verified": true})));
}

#[tokio::test]
async fn missing_vm_never_executes_on_host() {
    let dir = tempfile::tempdir().unwrap();
    let vm = dir.path().join("missing-hanzo-vm");
    let result = run_command_bounded(
        dir.path(),
        "echo unsafe > host-executed",
        Some(&vm),
        5,
        &[],
        Gpu::None,
    )
    .await;
    assert!(result.is_err());
    assert!(!dir.path().join("host-executed").exists());
}

#[tokio::test]
async fn durable_execution_hashes_artifacts_enforces_budget_and_files_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("runs.sqlite");
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let mut research = Research::with_db_path(db.clone(), ledger.clone());
    research.allow_workspace = true;

    let ws = dir.path().join("ws1");
    let run = research
        .execute(
            "alice",
            ExecuteResearchReq {
                id: Some("exp-do-001".into()),
                hypothesis_id: Some("sha256:hyp123".into()),
                candidate_id: Some("sha256:cand456".into()),
                study_id: None,
                benchmark: "swe-bench-verified".into(),
                split: "test".into(),
                system: "gen-local".into(),
                workspace: Some(ws.display().to_string()),
                command: "printf 'result-bytes' > out.txt && echo 'HANZO_MEASURES: [{\"category\":\"all\",\"metric\":\"pass@1\",\"value\":0.84}]'".into(),
                artifact_paths: vec!["out.txt".into()],
                max_compute_seconds: Some(15),
                questions: Some(50),
                sandbox: Some("workspace".into()),
                owner_host: false,
                env: Vec::new(),
                gpu: Gpu::None,
                checkout: None,
                lasting: false,
            },
        )
        .await
        .unwrap();

    assert_eq!(run.status, "complete");
    assert_eq!(run.completion, "complete");
    assert_eq!(run.answered, 50);
    assert_eq!(run.artifacts.len(), 2);
    assert!(run
        .artifacts
        .iter()
        .any(|a| a.path == "out.txt" && a.r#ref.starts_with("sha256:")));
    // A score the command prints is not read: the record holds no measure, and nothing
    // says the run was filed anywhere.
    let record = serde_json::to_value(&run).unwrap();
    assert!(
        record.get("measures").is_none() && record.get("cloud_synced").is_none(),
        "{record}"
    );

    // Re-open Research on the same ZapDB directory to prove restart durability!
    drop(research);
    let mut reopened = Research::with_db_path(db, ledger.clone());
    reopened.allow_workspace = true;
    let persisted = reopened
        .get_run("exp-do-001")
        .unwrap()
        .expect("persisted across restart");
    assert_eq!(persisted.artifacts, run.artifacts);

    let duplicate = reopened
        .execute(
            "alice",
            ExecuteResearchReq {
                id: Some("exp-do-001".into()),
                hypothesis_id: None,
                candidate_id: None,
                study_id: None,
                benchmark: "duplicate".into(),
                split: "test".into(),
                system: "gen-local".into(),
                workspace: Some(ws.display().to_string()),
                command: "echo overwritten > duplicate.txt".into(),
                artifact_paths: vec![],
                max_compute_seconds: Some(1),
                questions: Some(1),
                sandbox: Some("workspace".into()),
                owner_host: false,
                env: Vec::new(),
                gpu: Gpu::None,
                checkout: None,
                lasting: false,
            },
        )
        .await;
    assert!(matches!(duplicate, Err(ref e) if e.kind() == io::ErrorKind::AlreadyExists));
    assert!(!ws.join("duplicate.txt").exists());
    assert_eq!(
        reopened.get_run("exp-do-001").unwrap().unwrap().artifacts,
        run.artifacts
    );

    // Verify HIP-1403 §2.2 budget timeout enforcement!
    let timed_out = reopened
        .execute(
            "alice",
            ExecuteResearchReq {
                id: Some("exp-timeout".into()),
                hypothesis_id: None,
                candidate_id: None,
                study_id: None,
                benchmark: "swe-bench-verified".into(),
                split: "test".into(),
                system: "gen-local".into(),
                workspace: None,
                command: "sleep 5".into(),
                artifact_paths: vec![],
                max_compute_seconds: Some(1),
                questions: Some(10),
                sandbox: Some("workspace".into()),
                owner_host: false,
                env: Vec::new(),
                gpu: Gpu::None,
                checkout: None,
                lasting: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(timed_out.status, "faulted");
    assert!(timed_out
        .error
        .as_deref()
        .unwrap_or("")
        .contains("budget exceeded"));
}

#[test]
fn share_policy_defaults_off_per_hip_1475_1477() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let policy_path = dir.path().join("hanzod-share-policy.json");
    let research = Research::with_paths(dir.path().join("runs.sqlite"), policy_path, ledger);

    let resp = research.handle_share_policy(
        "alice",
        &Request {
            method: "GET".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![],
            body: vec![],
        },
    );
    assert_eq!(resp.status, 200);
    let p: SharePolicy = serde_json::from_slice(&resp.body).unwrap();
    assert!(!p.enabled, "HIP-1475/1477 default-off invariant");
    assert!(p.pools.is_empty());
    assert!(p.harnesses.is_empty());
    assert_eq!(p.max_cpu_pct, 50);
    assert_eq!(p.max_gpu_pct, 50);
    assert_eq!(p.tier, "public");
}

#[test]
fn share_policy_rejects_enable_without_consent() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let policy_path = dir.path().join("hanzod-share-policy.json");
    let research =
        Research::with_paths(dir.path().join("runs.sqlite"), policy_path.clone(), ledger);

    for body in [
        json!({ "enabled": true, "pools": ["open-research"] }),
        json!({ "enabled": true, "user_confirmed": false, "pools": ["open-research"] }),
    ] {
        let resp = research.handle_share_policy(
            "alice",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: serde_json::to_vec(&body).unwrap(),
            },
        );
        assert_eq!(resp.status, 400);
        let doc: Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(doc["code"], "CONSENT_REQUIRED");
        assert!(doc["error"].as_str().unwrap().contains("CONSENT_REQUIRED"));
    }

    // File must not be persisted as enabled after rejected attempts.
    assert!(!policy_path.exists());
    assert!(!research.load_share_policy().unwrap().enabled);
}

#[test]
fn share_policy_rejects_consumer_subscription_pooling() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let policy_path = dir.path().join("hanzod-share-policy.json");
    let research =
        Research::with_paths(dir.path().join("runs.sqlite"), policy_path.clone(), ledger);

    let body = json!({
        "enabled": true,
        "user_confirmed": true,
        "pools": ["open-research"],
        "harnesses": ["claude"],
        "credential_source": "consumer_subscription"
    });
    let resp = research.handle_share_policy(
        "alice",
        &Request {
            method: "PUT".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![],
            body: serde_json::to_vec(&body).unwrap(),
        },
    );
    assert_eq!(resp.status, 400);
    let doc: Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(doc["code"], "FORBIDDEN_CREDENTIAL_POOLING");
    assert!(doc["error"]
        .as_str()
        .unwrap()
        .contains("FORBIDDEN_CREDENTIAL_POOLING"));
    assert!(!policy_path.exists());
}

#[test]
fn share_policy_rejects_invalid_pool_harness_and_tier() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let policy_path = dir.path().join("hanzod-share-policy.json");
    let research = Research::with_paths(dir.path().join("runs.sqlite"), policy_path, ledger);

    let bad_pool = research.handle_share_policy(
        "alice",
        &Request {
            method: "PUT".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![],
            body: serde_json::to_vec(&json!({
                "enabled": true,
                "user_confirmed": true,
                "pools": ["unknown-pool"]
            }))
            .unwrap(),
        },
    );
    assert_eq!(bad_pool.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_pool.body).unwrap()["code"],
        "INVALID_POOL"
    );

    let bad_harness = research.handle_share_policy(
        "alice",
        &Request {
            method: "PUT".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![],
            body: serde_json::to_vec(&json!({
                "enabled": true,
                "user_confirmed": true,
                "harnesses": ["nonexistent-agent"]
            }))
            .unwrap(),
        },
    );
    assert_eq!(bad_harness.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_harness.body).unwrap()["code"],
        "INVALID_HARNESS"
    );

    let bad_tier = research.handle_share_policy(
        "alice",
        &Request {
            method: "PUT".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![],
            body: serde_json::to_vec(&json!({
                "enabled": false,
                "tier": "galactic"
            }))
            .unwrap(),
        },
    );
    assert_eq!(bad_tier.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&bad_tier.body).unwrap()["code"],
        "INVALID_TIER"
    );
}

#[test]
fn share_policy_valid_opt_in_caps_resources_persists_0600_and_pauses() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let policy_path = dir.path().join("nested").join("hanzod-share-policy.json");
    let research = Research::with_paths(
        dir.path().join("runs.sqlite"),
        policy_path.clone(),
        ledger.clone(),
    );

    // 0. Over-limit CPU/GPU values (96, 100) must be rejected with 400 INVALID_RESOURCE_CAP.
    for (cpu, gpu) in [(96, 50), (100, 50), (50, 96), (50, 100)] {
        let bad = research.handle_share_policy(
            "alice",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({
                    "enabled": true,
                    "user_confirmed": true,
                    "max_cpu_pct": cpu,
                    "max_gpu_pct": gpu
                }))
                .unwrap(),
            },
        );
        assert_eq!(bad.status, 400, "cpu={cpu} gpu={gpu} must be 400");
        assert_eq!(
            serde_json::from_slice::<Value>(&bad.body).unwrap()["code"],
            "INVALID_RESOURCE_CAP"
        );
    }
    assert!(!policy_path.exists());

    // 1. Valid boundary values (0, 1, 95) succeed and persist with 0600 permissions.
    for (cpu, gpu) in [(0u8, 0u8), (1u8, 1u8), (95u8, 95u8)] {
        let ok = research.handle_share_policy(
            "alice",
            &Request {
                method: "PUT".into(),
                target: "/v1/node/share-policy".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({
                    "enabled": true,
                    "user_confirmed": true,
                    "pools": ["open-research", "open-source", "open-research"],
                    "harnesses": ["hanzo-gen", "hanzo", "claude", "codex"],
                    "max_cpu_pct": cpu,
                    "max_gpu_pct": gpu,
                    "tier": "research",
                    "credential_source": "hanzo_cloud_metered"
                }))
                .unwrap(),
            },
        );
        assert_eq!(ok.status, 200, "cpu={cpu} gpu={gpu} must succeed");
        let parsed: SharePolicy = serde_json::from_slice(&ok.body).unwrap();
        assert_eq!(parsed.max_cpu_pct, cpu);
        assert_eq!(parsed.max_gpu_pct, gpu);
    }

    let active = research.load_share_policy().unwrap();
    assert!(active.enabled);
    assert_eq!(active.pools, vec!["open-research", "open-source"]);
    assert_eq!(
        active.harnesses,
        vec!["hanzo-gen", "zen7", "claude", "codex"]
    );
    assert_eq!(active.max_cpu_pct, 95);
    assert_eq!(active.max_gpu_pct, 95);
    assert_eq!(active.tier, "research");
    assert_eq!(active.credential_source, "hanzo_cloud_metered");
    assert_eq!(active.updated_by.as_deref(), Some("alice"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&policy_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "share policy file must be mode 0600");
    }

    // 2. Re-open Research to verify durable disk persistence.
    let reopened =
        Research::with_paths(dir.path().join("runs.sqlite"), policy_path.clone(), ledger);
    let reloaded = reopened.load_share_policy().unwrap();
    assert_eq!(reloaded, active);

    // 3. Pause (enabled=false) must succeed immediately without requiring user_confirmed.
    let pause = reopened.handle_share_policy(
        "",
        &Request {
            method: "PUT".into(),
            target: "/v1/node/share-policy".into(),
            headers: vec![],
            body: serde_json::to_vec(&json!({ "enabled": false })).unwrap(),
        },
    );
    assert_eq!(pause.status, 200);
    let paused: SharePolicy = serde_json::from_slice(&pause.body).unwrap();
    assert!(!paused.enabled);
    assert_eq!(paused.updated_by, None);
    assert_eq!(paused.pools, vec!["open-research", "open-source"]);
    assert!(!reopened.load_share_policy().unwrap().enabled);
}

#[test]
fn harness_detection_probes_path_natively_and_reports_hanzo_gen_orchestrator() {
    let dir = tempfile::tempdir().unwrap();
    let bin_dir = dir.path().join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();

    let make_exe = |name: &str, executable: bool| {
        let p = bin_dir.join(name);
        std::fs::write(&p, "#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if executable { 0o755 } else { 0o644 };
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        p
    };

    let gen_path = make_exe("hanzo-gen", true);
    let claude_path = make_exe("claude", true);
    let _non_exec_codex = make_exe("codex", false);
    let aider_path = make_exe("aider", true);

    let policy = SharePolicy {
        enabled: true,
        pools: vec!["open-research".into()],
        harnesses: vec!["hanzo-gen".into(), "claude".into()],
        ..SharePolicy::default()
    };

    let doc = detect_harnesses_with_path(Some(bin_dir.as_os_str()), false, &policy);
    assert_eq!(doc["orchestrator"]["id"], "hanzo-gen");
    assert_eq!(doc["orchestrator"]["installed"], true);
    assert_eq!(
        doc["orchestrator"]["binary_path"].as_str().unwrap(),
        gen_path.display().to_string()
    );
    let backends = doc["orchestrator"]["canonical_backends"]
        .as_array()
        .unwrap();
    for want in [
        "dev", "claude", "codex", "cursor", "agy", "gemini", "qwen", "opencode", "kilo", "crush",
        "pi", "copilot", "amp", "grok", "muse",
    ] {
        assert!(
            backends.iter().any(|b| b == want),
            "missing canonical backend {want}"
        );
    }

    let harnesses = doc["harnesses"].as_array().unwrap();
    let find = |id: &str| harnesses.iter().find(|h| h["id"] == id).unwrap();

    let claude = find("claude");
    assert_eq!(claude["installed"], true);
    assert_eq!(claude["binary_path"], claude_path.display().to_string());
    assert_eq!(claude["opted_in"], true);
    assert_eq!(claude["via_hanzo_gen"], true);
    assert!(claude["credential_mode_allowed"]
        .as_array()
        .unwrap()
        .iter()
        .all(|m| m != "consumer_subscription"));

    let codex = find("codex");
    #[cfg(unix)]
    assert_eq!(
        codex["installed"], false,
        "non-executable file should not count as installed"
    );
    assert_eq!(codex["opted_in"], false);
    assert_eq!(codex["via_hanzo_gen"], true);

    let aider = find("aider");
    assert_eq!(aider["installed"], true);
    assert_eq!(aider["binary_path"], aider_path.display().to_string());
    assert_eq!(aider["via_hanzo_gen"], false);
}

#[tokio::test]
async fn bench_enforces_opt_in_plus_cloud_flag_for_hanzo_gen_and_files_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let policy_path = dir.path().join("hanzod-share-policy.json");
    let research = Research::with_paths(dir.path().join("runs.sqlite"), policy_path, ledger);

    // Mock `hanzo-gen` executable asserting --backend, --cloud, --model, --no-link args.
    let mock_gen = dir.path().join("mock-hanzo-gen.sh");
    let args_log = dir.path().join("gen-args.txt");
    std::fs::write(
        &mock_gen,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\necho 'hanzo-gen cloud ok'\n",
            args_log.display()
        ),
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&mock_gen, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    // A run names its harness: there is no default, and no bench runs without one.
    let none = research
        .execute_bench_with_bin("alice", BenchResearchReq::default(), None)
        .await;
    assert_eq!(none.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&none.body).unwrap()["code"],
        "INVALID_HARNESS"
    );

    // Third-party harness `claude` must be refused with 403 HARNESS_NOT_OPTED_IN before opt-in.
    let denied = research
        .execute_bench_with_bin(
            "alice",
            BenchResearchReq {
                harness: Some("claude".into()),
                ..BenchResearchReq::default()
            },
            Some(mock_gen.clone()),
        )
        .await;
    assert_eq!(denied.status, 403);
    assert_eq!(
        serde_json::from_slice::<Value>(&denied.body).unwrap()["code"],
        "HARNESS_NOT_OPTED_IN"
    );

    // Opt into `claude` with explicit user_confirmed=true and metered credential_source.
    let opt = research.update_share_policy(
        "alice",
        UpdateSharePolicyReq {
            enabled: Some(true),
            user_confirmed: Some(true),
            pools: Some(vec!["open-research".into()]),
            harnesses: Some(vec!["claude".into()]),
            credential_source: Some("hanzo_cloud_metered".into()),
            ..UpdateSharePolicyReq::default()
        },
    );
    assert!(opt.is_ok());

    // Now `claude` runs via `hanzo-gen --backend claude --cloud --model enso-auto --no-link "<task>"`.
    let gen_resp = research
        .execute_bench_with_bin(
            "alice",
            BenchResearchReq {
                harness: Some("claude".into()),
                task: Some("run smoke bench".into()),
                ..BenchResearchReq::default()
            },
            Some(mock_gen),
        )
        .await;
    assert_eq!(gen_resp.status, 200);
    let gen_doc: Value = serde_json::from_slice(&gen_resp.body).unwrap();
    assert_eq!(gen_doc["ok"], true);
    assert_eq!(gen_doc["backend"], "claude");
    assert_eq!(gen_doc["credential_mode"], "hanzo_cloud_metered");
    assert_eq!(gen_doc["model"], "enso-auto");
    assert!(
        gen_doc.get("science_receipt").is_none() && gen_doc.get("submitted").is_none(),
        "{gen_doc}"
    );

    let recorded_args: Vec<String> = std::fs::read_to_string(&args_log)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        recorded_args,
        vec![
            "--backend",
            "claude",
            "--cloud",
            "--model",
            "enso-auto",
            "--no-link",
            "run smoke bench",
        ]
    );
}

#[tokio::test]
async fn research_subsystem_routes_canonical_harnesses_and_bench_paths() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
    let research = Research::with_paths(
        dir.path().join("runs.sqlite"),
        dir.path().join("hanzod-share-policy.json"),
        ledger,
    );

    // GET /v1/research/harnesses succeeds via Subsystem::frame.
    let Reply::Whole(h_ok) = research
        .frame(
            "alice",
            Request {
                method: "GET".into(),
                target: "/v1/research/harnesses".into(),
                headers: vec![],
                body: vec![],
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected whole response");
    };
    assert_eq!(h_ok.status, 200);
    let h_doc: Value = serde_json::from_slice(&h_ok.body).unwrap();
    assert_eq!(h_doc["orchestrator"]["id"], "hanzo-gen");
    assert!(h_doc["harnesses"].is_array());

    // Wrong method on /v1/research/harnesses returns 405 citing canonical route.
    let Reply::Whole(h_405) = research
        .frame(
            "alice",
            Request {
                method: "POST".into(),
                target: "/v1/research/harnesses".into(),
                headers: vec![],
                body: vec![],
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected whole response");
    };
    assert_eq!(h_405.status, 405);
    assert!(String::from_utf8_lossy(&h_405.body).contains("/v1/research/harnesses"));

    // GET /v1/research/bench returns 405 citing canonical route; POST with invalid JSON returns 400.
    let Reply::Whole(b_405) = research
        .frame(
            "alice",
            Request {
                method: "GET".into(),
                target: "/v1/research/bench".into(),
                headers: vec![],
                body: vec![],
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected whole response");
    };
    assert_eq!(b_405.status, 405);
    assert!(String::from_utf8_lossy(&b_405.body).contains("/v1/research/bench"));

    let Reply::Whole(b_400) = research
        .frame(
            "alice",
            Request {
                method: "POST".into(),
                target: "/v1/research/bench".into(),
                headers: vec![],
                body: b"{not-json".to_vec(),
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected whole response");
    };
    assert_eq!(b_400.status, 400);
    assert_eq!(
        serde_json::from_slice::<Value>(&b_400.body).unwrap()["code"],
        "INVALID_JSON"
    );
}

#[test]
fn zapdb_research_runs_preserve_seq_order_limit_and_persist_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("runs.zapdb");
    let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));

    let mk = |id: &str, status: &str| LocalResearchRun {
        owner: "alice".into(),
        request: "req".into(),
        job_result: None,
        id: id.into(),
        hypothesis_id: None,
        candidate_id: None,
        study_id: None,
        benchmark: "bench".into(),
        split: "test".into(),
        system: "sys".into(),
        workspace: "/tmp".into(),
        command: "true".into(),
        sandbox: "workspace".into(),
        status: status.into(),
        completion: "complete".into(),
        questions: 1,
        answered: 1,
        exit_code: Some(0),
        commit_sha: String::new(),
        started_at: "2026-01-01T00:00:00Z".into(),
        ended_at: Some("2026-01-01T00:00:01Z".into()),
        duration_ms: 10,
        artifacts: vec![],
        error: None,
        output_tail: String::new(),
        blobs: vec![],
    };

    {
        let r = Research::with_db_path(db_path.clone(), ledger.clone());
        for i in 0..505 {
            assert!(r.reserve_run(&mk(&format!("run-{i:04}"), "running")).unwrap().is_none());
        }
        // Updating an earlier run preserves its original seq rather than bumping it to the top.
        r.save_run(&mk("run-0001", "complete")).unwrap();
    }

    // Reopen fresh Research on same ZapDB directory.
    let r = Research::with_db_path(db_path, ledger);
    let runs = r.list_runs().unwrap();
    assert_eq!(runs.len(), 500);
    assert_eq!(runs[0].id, "run-0504");
    assert_eq!(runs[499].id, "run-0005");
    assert_eq!(r.get_run("run-0001").unwrap().unwrap().status, "complete");
    // Next inserted run continues monotonically above 505.
    assert!(r.reserve_run(&mk("run-0505", "complete")).unwrap().is_none());
    assert_eq!(r.list_runs().unwrap()[0].id, "run-0505");
}

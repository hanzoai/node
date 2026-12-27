// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::policy::{
    coded_error, discover_tool_binary, gen_backend_for_harness, is_forbidden_credential_source,
    is_supported_harness_id, scrub_secrets, BenchResearchReq, TempFileGuard, ALLOWED_SHARE_POOLS,
    CANONICAL_GEN_BACKENDS, DEFAULT_BENCH_TIMEOUT_SECONDS, MAX_CAPTURE_BYTES,
};
use super::runner::{run_process_bounded, ProcessRunError};
use super::types::{now_secs, sha256_hex, valid_cli_token, RUN_COUNTER};
use super::Research;
use crate::proc;
use crate::zap::{Request, Response};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

impl Research {
    pub async fn handle_bench(&self, who: &str, req: &Request) -> Response {
        if req.method != "POST" {
            return Response::error(405, "POST /v1/research/bench");
        }
        let bench_req: BenchResearchReq = if req.body.is_empty() {
            BenchResearchReq::default()
        } else {
            match serde_json::from_slice(&req.body) {
                Ok(r) => r,
                Err(e) => {
                    return coded_error(400, "INVALID_JSON", &format!("invalid JSON body: {e}"));
                }
            }
        };
        self.execute_bench_with_bin(who, bench_req, None).await
    }

    /// Runs a harness through `hanzo-gen --backend <harness> --cloud` and returns its report to
    /// the caller. Nothing is filed: a score is made and held by cloud's eval service.
    pub async fn execute_bench_with_bin(
        &self,
        who: &str,
        req: BenchResearchReq,
        gen_bin_override: Option<PathBuf>,
    ) -> Response {
        let tiers = req
            .tiers
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("T1,T3,T5,T8,T12,T19")
            .to_string();
        if !valid_cli_token(&tiers, 128) {
            return coded_error(400, "INVALID_TIERS", "invalid tiers format");
        }

        let pool = req
            .pool
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("open-research")
            .to_ascii_lowercase();
        if !ALLOWED_SHARE_POOLS.contains(&pool.as_str()) {
            return coded_error(
                400,
                "INVALID_POOL",
                &format!(
                    "unsupported pool '{pool}'; allowed: {}",
                    ALLOWED_SHARE_POOLS.join(", ")
                ),
            );
        }

        let Some(harness) = req
            .harness
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
        else {
            return coded_error(400, "INVALID_HARNESS", "harness is required");
        };

        let timeout_secs = req
            .timeout_seconds
            .unwrap_or(DEFAULT_BENCH_TIMEOUT_SECONDS)
            .clamp(1, 3_600);

        let policy = self.load_share_policy().unwrap_or_default();
        let _active_guard = self.hold_active_guard();
        let run_seq = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
        let run_tag = format!("{}_{}_{}", std::process::id(), now_secs(), run_seq);
        let report_path = std::env::temp_dir().join(format!("hanzo-bench-report-{run_tag}.json"));
        let _report_guard = TempFileGuard(report_path.clone());

        // Opted-in `hanzo-gen --backend <harness>` orchestration via metered Enso/Zen (--cloud)
        if !is_supported_harness_id(&harness) {
            return coded_error(
                400,
                "INVALID_HARNESS",
                &format!("unsupported harness '{harness}'"),
            );
        }
        let Some(gen_backend) = gen_backend_for_harness(&harness) else {
            return coded_error(
                400,
                "UNSUPPORTED_GEN_BACKEND",
                &format!(
                    "harness '{harness}' is not a hanzo-gen --backend target; supported: {}",
                    CANONICAL_GEN_BACKENDS.join(", ")
                ),
            );
        };

        // HIP-1350 defense in depth
        if is_forbidden_credential_source(&policy.credential_source) {
            return coded_error(
                400,
                "FORBIDDEN_CREDENTIAL_POOLING",
                "consumer_subscription credentials cannot be pooled or shared (HIP-1350)",
            );
        }

        // HIP-1475/1477: third-party / harness orchestration MUST be explicitly opted in.
        if !policy.is_harness_opted_in(&harness) {
            return coded_error(
                403,
                "HARNESS_NOT_OPTED_IN",
                &format!(
                    "harness '{harness}' is not opted in; enable sharing and opt in via PUT /v1/node/share-policy with user_confirmed=true"
                ),
            );
        }

        let gen_bin =
            match gen_bin_override.or_else(|| discover_tool_binary("HANZO_GEN_BIN", "hanzo-gen")) {
                Some(p) => p,
                None => {
                    return coded_error(
                        503,
                        "BINARY_NOT_FOUND",
                        "hanzo-gen binary not found in PATH",
                    );
                }
            };

        let model = req
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("enso-auto")
            .to_string();
        if !valid_cli_token(&model, 128) {
            return coded_error(400, "INVALID_MODEL", "invalid model identifier");
        }

        let task = req
            .task
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                format!(
                    "Run native hanzo-mcp bench --tiers {tiers} --model {model} --pool {pool} --out {}",
                    report_path.display()
                )
            });

        self.ledger.record(
            who,
            "research.bench.start",
            &format!(
                "harness={harness} backend={gen_backend} model={model} pool={pool} cloud=true"
            ),
        );

        let t0 = Instant::now();
        // HIP-1350: always enforce `--cloud --model <model> --no-link` so all third-party
        // harness orchestration runs through metered Enso/Zen (api.hanzo.ai) with zero
        // consumer subscription pooling.
        let mut gen_cmd = proc::bg_tokio_cmd(&gen_bin);
        gen_cmd
            .arg("--backend")
            .arg(gen_backend)
            .arg("--cloud")
            .arg("--model")
            .arg(&model)
            .arg("--no-link")
            .arg(&task);
        let output = match run_process_bounded(
            gen_cmd,
            Duration::from_secs(timeout_secs),
            MAX_CAPTURE_BYTES,
        )
        .await
        {
            Ok(o) => o,
            Err(ProcessRunError::Spawn(e)) => {
                return coded_error(
                    500,
                    "BENCH_SPAWN_FAILED",
                    &format!("failed to spawn hanzo-gen: {e}"),
                );
            }
            Err(ProcessRunError::Timeout) => {
                return coded_error(
                    504,
                    "BENCH_TIMEOUT",
                    &format!("hanzo-gen --backend {gen_backend} timed out after {timeout_secs}s"),
                );
            }
        };

        let duration_ms = t0.elapsed().as_millis() as u64;
        let exit_code = output.exit_code;
        let stdout_text = scrub_secrets(&String::from_utf8_lossy(&output.stdout));
        let stderr_text = scrub_secrets(&String::from_utf8_lossy(&output.stderr));

        let (report, report_sha256) = match std::fs::read(&report_path) {
            Ok(bytes) => {
                let sha = sha256_hex(&bytes);
                let parsed = serde_json::from_slice::<Value>(&bytes).ok();
                (parsed, Some(sha))
            }
            Err(_) => (None, None),
        };

        let hw = crate::compute_meter::host_hardware();
        let mut bench_hint = crate::compute_meter::default_hint_for_host(hw, Some("CPU"), None);
        bench_hint.job_id = format!("bench_{}_{}", now_secs(), duration_ms);
        bench_hint.worker_id = hw.hostname.clone();
        bench_hint.benchmark = format!("{harness}:{model}");
        bench_hint.source = "research_bench".to_string();
        bench_hint.status = if output.success { "complete" } else { "faulted" }.to_string();
        bench_hint.owner = who.to_string();
        let mut sampled = output.sampled.clone();
        sampled.wall_ms = duration_ms.max(1);
        let compute_cost = crate::compute_meter::price_compute(
            hw,
            &bench_hint,
            &sampled,
            &crate::hip0310_economics::MarketRateSchedule::default(),
        );
        let _ = self.compute_store().record(&compute_cost);
        self.ledger.record_with(
            who,
            "research.bench.finish",
            &format!("harness={harness} backend={gen_backend} exit={exit_code}"),
            json!({
                "duration_ms": duration_ms,
                "cpu_core_hours": compute_cost.cpu_core_hours,
                "gpu_vram_gb_hours": compute_cost.gpu_vram_gb_hours,
                "estimated_kwh": compute_cost.estimated_kwh,
                "electricity_usd": compute_cost.electricity_usd,
                "total_cost_usd": compute_cost.total_cost_usd,
            }),
        );

        Response::json(
            if output.success { 200 } else { 502 },
            &json!({
                "ok": output.success,
                "harness": harness,
                "backend": gen_backend,
                "orchestrator": "hanzo-gen",
                "binary_path": gen_bin.display().to_string(),
                "credential_mode": "hanzo_cloud_metered",
                "tiers": tiers,
                "model": model,
                "pool": pool,
                "exit_code": exit_code,
                "duration_ms": duration_ms,
                "compute_cost": compute_cost,
                "report_sha256": report_sha256,
                "report": report,
                "stdout": stdout_text,
                "stderr": stderr_text,
                "stdout_truncated": output.stdout_truncated,
                "stderr_truncated": output.stderr_truncated,
                "scrub_verified": true,
            }),
        )
    }
}

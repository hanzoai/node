// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! HTTP & ZAP-HTTP subsystem (`/v1/si-at-home/*`) for Autonomous Research, AI Coin Mining
//! Scheduling, and Auto-Stake Mined `AI` -> Compound `SI` configuration.
//!
//! Routes:
//! - `GET  /v1/si-at-home/schedule`          — current schedule config, evaluation, auto-stake summary, and persisted PoUI accounting
//! - `PUT  /v1/si-at-home/schedule`          — validate & atomically persist [`AutopilotScheduleConfig`]
//! - `POST /v1/si-at-home/schedule/pause`    — persist manual pause override
//! - `POST /v1/si-at-home/schedule/resume`   — clear manual pause override
//! - `GET  /v1/si-at-home/market-rates`      — current market-rate oracle & schedule-derived earnings estimate
//! - `GET  /v1/si-at-home/pq/identity`       — node's FIPS 204 ML-DSA-65 + FIPS 203 ML-KEM-1024 public identity
//! - `POST /v1/si-at-home/pq/verify-receipt` — verify (and optionally settle) an ML-DSA-65 signed PoUI receipt
//! - `POST /v1/si-at-home/zap`               — JSON-over-ZAP RPC method dispatch (`si_at_home.get_schedule`, `si_at_home.verify_pq_receipt`, ...)

#![deny(warnings)]

use crate::si_at_home::{AutopilotScheduleConfig, ScheduleStoreError, SiAtHomeScheduleStore};
use crate::si_at_home_pq::{
    verify_pq_receipt_against_store, PqIdentity, SignedPouiReceipt, VerifyPqReceiptRequest,
};
use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use serde::Deserialize;
use std::io;
use std::sync::Arc;

#[derive(Debug, Default, Deserialize)]
struct PauseBody {
    #[serde(default)]
    reason: Option<String>,
}

/// Resident `/v1/si-at-home` subsystem served over both local ZAP socket and loopback HTTP.
pub struct SiAtHomeApi {
    store: SiAtHomeScheduleStore,
    ledger: Option<Arc<crate::ledger::Ledger>>,
}

impl SiAtHomeApi {
    /// Create a subsystem backed by `<data>/si-at-home-*.json`.
    pub fn local(ledger: Option<Arc<crate::ledger::Ledger>>) -> Self {
        Self {
            store: SiAtHomeScheduleStore::local(),
            ledger,
        }
    }

    /// Create a subsystem backed by a custom store (used by unit and integration tests).
    pub fn with_store(
        store: SiAtHomeScheduleStore,
        ledger: Option<Arc<crate::ledger::Ledger>>,
    ) -> Self {
        Self { store, ledger }
    }

    fn record_ledger(&self, who: &str, action: &str, detail: &str) {
        if let Some(ref ledger) = self.ledger {
            ledger.record(who, action, detail);
        }
    }

    /// Synchronously handle one `/v1/si-at-home/*` request.
    pub fn handle_request(&self, who: &str, req: &Request) -> Response {
        match req.path() {
            "/v1/si-at-home/schedule" => self.handle_schedule(who, req),
            "/v1/si-at-home/schedule/pause" => self.handle_pause(who, req),
            "/v1/si-at-home/schedule/resume" => self.handle_resume(who, req),
            "/v1/si-at-home/market-rates" => self.handle_market_rates(req),
            "/v1/si-at-home/pq/identity" => self.handle_pq_identity(req),
            "/v1/si-at-home/pq/verify-receipt" => self.handle_pq_verify_receipt(who, req),
            "/v1/si-at-home/zap" => self.handle_zap(who, req),
            _ => Response::error(404, "no such si-at-home route"),
        }
    }

    fn handle_schedule(&self, who: &str, req: &Request) -> Response {
        match req.method.as_str() {
            "GET" => {
                let snap = self.store.snapshot_now();
                let value = serde_json::to_value(&snap).unwrap_or_default();
                Response::json(200, &value)
            }
            "PUT" => {
                let cfg: AutopilotScheduleConfig = match serde_json::from_slice(&req.body) {
                    Ok(c) => c,
                    Err(e) => {
                        return Response::error(400, &format!("invalid schedule config JSON: {e}"));
                    }
                };
                match self.store.save_config(&cfg) {
                    Ok(()) => {
                        let summary = serde_json::to_string(&cfg).unwrap_or_default();
                        self.record_ledger(who, "si_at_home.schedule.set", &summary);
                        let snap = self.store.snapshot_now();
                        let value = serde_json::to_value(&snap).unwrap_or_default();
                        Response::json(200, &value)
                    }
                    Err(ScheduleStoreError::Validation(e)) => {
                        Response::error(400, &format!("invalid schedule config: {e}"))
                    }
                    Err(ScheduleStoreError::Io(e)) => {
                        Response::error(500, &format!("failed to persist schedule config: {e}"))
                    }
                }
            }
            _ => Response::error(405, "GET or PUT /v1/si-at-home/schedule"),
        }
    }

    fn handle_pause(&self, who: &str, req: &Request) -> Response {
        if req.method != "POST" {
            return Response::error(405, "POST /v1/si-at-home/schedule/pause");
        }
        let body: PauseBody = if req.body.is_empty() {
            PauseBody::default()
        } else {
            match serde_json::from_slice(&req.body) {
                Ok(b) => b,
                Err(e) => return Response::error(400, &format!("invalid pause payload: {e}")),
            }
        };
        let reason_log = body.reason.clone().unwrap_or_default();
        match self.store.pause(body.reason) {
            Ok(snap) => {
                self.record_ledger(who, "si_at_home.schedule.pause", &reason_log);
                let value = serde_json::to_value(&snap).unwrap_or_default();
                Response::json(200, &value)
            }
            Err(e) => Response::error(500, &format!("failed to persist pause state: {e}")),
        }
    }

    fn handle_resume(&self, who: &str, req: &Request) -> Response {
        if req.method != "POST" {
            return Response::error(405, "POST /v1/si-at-home/schedule/resume");
        }
        match self.store.resume() {
            Ok(snap) => {
                self.record_ledger(who, "si_at_home.schedule.resume", "");
                let value = serde_json::to_value(&snap).unwrap_or_default();
                Response::json(200, &value)
            }
            Err(e) => Response::error(500, &format!("failed to persist resume state: {e}")),
        }
    }

    fn handle_market_rates(&self, req: &Request) -> Response {
        if req.method != "GET" {
            return Response::error(405, "GET /v1/si-at-home/market-rates");
        }
        let snap = self.store.market_rates_snapshot();
        let value = serde_json::to_value(&snap).unwrap_or_default();
        Response::json(200, &value)
    }

    fn handle_pq_identity(&self, req: &Request) -> Response {
        if req.method != "GET" {
            return Response::error(405, "GET /v1/si-at-home/pq/identity");
        }
        match PqIdentity::load_or_create(&self.store.pq_identity_path(), "hanzod-local") {
            Ok(id) => {
                let pub_id = id.public_identity();
                let value = serde_json::to_value(&pub_id).unwrap_or_default();
                Response::json(200, &value)
            }
            Err(e) => Response::error(500, &format!("failed to load PQ identity: {e}")),
        }
    }

    fn handle_pq_verify_receipt(&self, who: &str, req: &Request) -> Response {
        if req.method != "POST" {
            return Response::error(405, "POST /v1/si-at-home/pq/verify-receipt");
        }
        let parsed = match serde_json::from_slice::<VerifyPqReceiptRequest>(&req.body) {
            Ok(r) => r,
            Err(_) => match serde_json::from_slice::<SignedPouiReceipt>(&req.body) {
                Ok(receipt) => VerifyPqReceiptRequest {
                    receipt,
                    settle: false,
                    storage_proof: None,
                    expected_merkle_root: None,
                    expected_challenge_nonce: None,
                },
                Err(e) => {
                    return Response::error(
                        400,
                        &format!("invalid PQ receipt verification payload: {e}"),
                    );
                }
            },
        };
        let res = verify_pq_receipt_against_store(&self.store, &parsed);
        if res.valid {
            self.record_ledger(who, "si_at_home.pq.verify_receipt", &res.receipt_id);
        }
        let status = if res.valid { 200 } else { 422 };
        let value = serde_json::to_value(&res).unwrap_or_default();
        Response::json(status, &value)
    }

    fn handle_zap(&self, who: &str, req: &Request) -> Response {
        if req.method != "POST" {
            return Response::error(405, "POST /v1/si-at-home/zap");
        }
        let (status, resp) = crate::si_at_home_zap::handle_zap_json(&self.store, &req.body);
        if resp.ok {
            if let Ok(parsed) =
                serde_json::from_slice::<crate::si_at_home_zap::ZapMethodRequest>(&req.body)
            {
                if parsed.method != crate::si_at_home_zap::METHOD_GET_SCHEDULE {
                    self.record_ledger(who, &parsed.method, "zap");
                }
            }
        }
        let value = serde_json::to_value(&resp).unwrap_or_default();
        Response::json(status, &value)
    }
}

impl Subsystem for SiAtHomeApi {
    fn name(&self) -> &'static str {
        "si-at-home"
    }

    fn prefix(&self) -> &'static str {
        "/v1/si-at-home"
    }

    fn resident(&self) -> bool {
        true
    }

    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { Ok(Reply::Whole(self.handle_request(who, &req))) })
    }

    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::si_at_home::{
        AutopilotMode, RewardMode, ScheduleTrigger, SiAtHomeScheduleResponse, SubspaceSharePolicy,
        TimeWindow,
    };

    fn make_api() -> (tempfile::TempDir, SiAtHomeApi) {
        let dir = tempfile::tempdir().unwrap();
        let store = SiAtHomeScheduleStore::in_dir(dir.path());
        (dir, SiAtHomeApi::with_store(store, None))
    }

    fn req(method: &str, target: &str, body: Vec<u8>) -> Request {
        Request {
            method: method.to_string(),
            target: target.to_string(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body,
        }
    }

    #[test]
    fn get_put_pause_resume_schedule_roundtrip() {
        let (_dir, api) = make_api();

        // 1. GET returns defaults & zeroed accounting (no fabricated balances).
        let r0 = api.handle_request("alice/mac", &req("GET", "/v1/si-at-home/schedule", vec![]));
        assert_eq!(r0.status, 200);
        let snap0: SiAtHomeScheduleResponse = serde_json::from_slice(&r0.body).unwrap();
        assert!(!snap0.config.enabled);
        assert_eq!(snap0.config.mode, AutopilotMode::PrivateLocalOnly);
        assert_eq!(snap0.config.max_gpu_vram_pct, 85);
        assert!(snap0.config.auto_stake_mined_ai);
        assert_eq!(snap0.config.auto_stake_pct, 100);
        assert!(snap0.config.compound_si_rewards);
        assert_eq!(snap0.config.staking_pool, "si-at-home-mainnet");
        assert_eq!(snap0.accounting.ai_mined_epoch, 0);
        assert_eq!(snap0.accounting.ai_auto_staked_total, 0);
        assert_eq!(snap0.accounting.si_mined_total, 0);
        assert_eq!(snap0.accounting.verified_deltas_accepted, 0);

        // 2. PUT updates schedule config atomically.
        let updated = AutopilotScheduleConfig {
            enabled: true,
            mode: AutopilotMode::HybridResearchAndMine,
            trigger: ScheduleTrigger::TimeWindows,
            windows: vec![TimeWindow {
                start: "23:00".into(),
                end: "07:00".into(),
                days: vec!["mon".into(), "tue".into(), "wed".into(), "thu".into(), "fri".into()],
                winddown_mins: 15,
            }],
            timezone: "America/Los_Angeles".into(),
            idle_trigger_mins: 10,
            pause_on_user_activity: true,
            pause_on_game_detected: true,
            max_gpu_vram_pct: 80,
            subspace_share_policy: SubspaceSharePolicy::PublicUniformSubspace,
            research_profile: "zen8".into(),
            payout_address: Some("hanzo1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh".into()),
            auto_stake_mined_ai: true,
            auto_stake_pct: 75,
            compound_si_rewards: true,
            staking_pool: "si-at-home-mainnet".into(),
            provide_compute: true,
            provide_storage: true,
            max_storage_gb: 200,
            reward_mode: RewardMode::SplitCreditsAndAi,
            oss_projects: vec!["zenlm".into(), "zoo-labs".into(), "hanzo-oss".into()],
            resources: crate::si_at_home::ResourceCommitConfig {
                max_gpu_vram_pct: 80,
                max_gpu_compute_pct: 75,
                max_cpu_cores: 8,
                max_ram_gb: 32,
                max_storage_gb: 200,
                max_upload_mbps: 50,
                max_download_mbps: 100,
                max_hours_per_day: 8.0,
                pause_on_battery: true,
            },
            share_anonymous_learnings: true,
            anonymous_dp_epsilon: 4.0,
        };
        let put_body = serde_json::to_vec(&updated).unwrap();
        let r1 = api.handle_request("alice/mac", &req("PUT", "/v1/si-at-home/schedule", put_body));
        assert_eq!(r1.status, 200);
        let snap1: SiAtHomeScheduleResponse = serde_json::from_slice(&r1.body).unwrap();
        assert_eq!(snap1.config, updated);
        assert_eq!(snap1.auto_stake.auto_stake_pct, 75);
        assert!(!snap1.manual_paused);

        // 3. POST /pause sets manual_paused and overrides evaluation.
        let pause_body = br#"{"reason":"benchmarking"}"#.to_vec();
        let r2 = api.handle_request(
            "alice/mac",
            &req("POST", "/v1/si-at-home/schedule/pause", pause_body),
        );
        assert_eq!(r2.status, 200);
        let snap2: SiAtHomeScheduleResponse = serde_json::from_slice(&r2.body).unwrap();
        assert!(snap2.manual_paused);
        assert_eq!(snap2.manual_pause_reason.as_deref(), Some("benchmarking"));
        assert!(!snap2.evaluation.active);
        assert_eq!(snap2.evaluation.reason, "manually_paused");

        // 4. POST /resume clears manual_paused.
        let r3 = api.handle_request(
            "alice/mac",
            &req("POST", "/v1/si-at-home/schedule/resume", vec![]),
        );
        assert_eq!(r3.status, 200);
        let snap3: SiAtHomeScheduleResponse = serde_json::from_slice(&r3.body).unwrap();
        assert!(!snap3.manual_paused);
        assert!(snap3.manual_pause_reason.is_none());
        assert_ne!(snap3.evaluation.reason, "manually_paused");
    }

    #[test]
    fn put_schedule_rejects_out_of_bounds_vram_and_auto_stake_pct() {
        let (_dir, api) = make_api();

        let bad_vram = AutopilotScheduleConfig {
            max_gpu_vram_pct: 99,
            ..AutopilotScheduleConfig::default()
        };
        let r1 = api.handle_request(
            "alice/mac",
            &req(
                "PUT",
                "/v1/si-at-home/schedule",
                serde_json::to_vec(&bad_vram).unwrap(),
            ),
        );
        assert_eq!(r1.status, 400);

        let bad_stake = AutopilotScheduleConfig {
            auto_stake_pct: 105,
            ..AutopilotScheduleConfig::default()
        };
        let r2 = api.handle_request(
            "alice/mac",
            &req(
                "PUT",
                "/v1/si-at-home/schedule",
                serde_json::to_vec(&bad_stake).unwrap(),
            ),
        );
        assert_eq!(r2.status, 400);
    }

    #[test]
    fn method_not_allowed_and_not_found_are_explicit() {
        let (_dir, api) = make_api();
        assert_eq!(
            api.handle_request("a", &req("DELETE", "/v1/si-at-home/schedule", vec![]))
                .status,
            405
        );
        assert_eq!(
            api.handle_request("a", &req("GET", "/v1/si-at-home/schedule/pause", vec![]))
                .status,
            405
        );
        assert_eq!(
            api.handle_request("a", &req("GET", "/v1/si-at-home/schedule/resume", vec![]))
                .status,
            405
        );
        assert_eq!(
            api.handle_request("a", &req("GET", "/v1/si-at-home/unknown", vec![]))
                .status,
            404
        );

        let mr = api.handle_request("a", &req("GET", "/v1/si-at-home/market-rates", vec![]));
        assert_eq!(mr.status, 200);
        let parsed: crate::si_at_home::MarketRatesResponse =
            serde_json::from_slice(&mr.body).unwrap();
        assert!(parsed.rates.requires_poui_and_merkle_proofs);
        assert!(parsed.rates.ai_coin_usd_rate > 0.0);
        assert_eq!(
            api.handle_request("a", &req("POST", "/v1/si-at-home/market-rates", vec![]))
                .status,
            405
        );
        assert_eq!(
            api.handle_request("a", &req("POST", "/v1/si-at-home/pq/identity", vec![]))
                .status,
            405
        );
        assert_eq!(
            api.handle_request("a", &req("GET", "/v1/si-at-home/pq/verify-receipt", vec![]))
                .status,
            405
        );
        assert_eq!(
            api.handle_request(
                "a",
                &req("POST", "/v1/si-at-home/pq/verify-receipt", b"{not-json".to_vec())
            )
            .status,
            400
        );
    }
}

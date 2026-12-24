// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! ZAP RPC method dispatch for SI @ Home scheduling (`si_at_home.get_schedule`,
//! `si_at_home.set_schedule`, `si_at_home.pause_schedule`, `si_at_home.resume_schedule`).
//!
//! Works identically over JSON-over-ZAP envelopes (`POST /v1/si-at-home/zap`) and raw binary
//! `zaphttp` frames on `<data>/hanzo/hanzod.zap.sock`.

#![deny(warnings)]

use crate::si_at_home::{
    AutopilotScheduleConfig, ScheduleStoreError, SiAtHomeScheduleStore,
};
use crate::si_at_home_pq::{
    verify_pq_receipt_against_store, PqIdentity, SignedPouiReceipt, VerifyPqReceiptRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io;

/// ZAP RPC method name for reading the schedule, live evaluation, auto-stake summary, and PoUI accounting.
pub const METHOD_GET_SCHEDULE: &str = "si_at_home.get_schedule";

/// ZAP RPC method name for validating and persisting [`AutopilotScheduleConfig`].
pub const METHOD_SET_SCHEDULE: &str = "si_at_home.set_schedule";

/// ZAP RPC method name for persisting a manual schedule pause.
pub const METHOD_PAUSE_SCHEDULE: &str = "si_at_home.pause_schedule";

/// ZAP RPC method name for clearing a manual schedule pause.
pub const METHOD_RESUME_SCHEDULE: &str = "si_at_home.resume_schedule";

/// ZAP RPC method name for reading configurable Open AI Protocol market rates and schedule estimates.
pub const METHOD_GET_MARKET_RATES: &str = "si_at_home.get_market_rates";

/// ZAP RPC method name for fetching this node's FIPS 204 ML-DSA-65 + FIPS 203 ML-KEM-1024 public identity.
pub const METHOD_GET_PQ_IDENTITY: &str = "si_at_home.get_pq_identity";

/// ZAP RPC method name for verifying (and optionally settling) an ML-DSA-65 signed PoUI receipt.
pub const METHOD_VERIFY_PQ_RECEIPT: &str = "si_at_home.verify_pq_receipt";

/// Structured ZAP RPC invocation envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZapMethodRequest {
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// Structured ZAP RPC error body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZapMethodError {
    pub code: u16,
    pub message: String,
}

/// Structured ZAP RPC response envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZapMethodResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ZapMethodError>,
}

impl ZapMethodResponse {
    fn success(value: Value) -> Self {
        Self {
            ok: true,
            result: Some(value),
            error: None,
        }
    }

    fn err(code: u16, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            result: None,
            error: Some(ZapMethodError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Dispatch a parsed ZAP method request against `store`.
pub fn dispatch_zap_method(
    store: &SiAtHomeScheduleStore,
    req: &ZapMethodRequest,
) -> (u16, ZapMethodResponse) {
    match req.method.as_str() {
        METHOD_GET_SCHEDULE => {
            let snap = store.snapshot_now();
            match serde_json::to_value(&snap) {
                Ok(v) => (200, ZapMethodResponse::success(v)),
                Err(e) => (500, ZapMethodResponse::err(500, format!("encode error: {e}"))),
            }
        }
        METHOD_SET_SCHEDULE => {
            // Accept either `{ "config": { ... } }` or the config object directly as `params`.
            let raw_cfg = req.params.get("config").unwrap_or(&req.params).clone();
            let cfg: AutopilotScheduleConfig = match serde_json::from_value(raw_cfg) {
                Ok(c) => c,
                Err(e) => {
                    return (
                        400,
                        ZapMethodResponse::err(400, format!("invalid schedule config: {e}")),
                    );
                }
            };
            match store.save_config(&cfg) {
                Ok(()) => {
                    let snap = store.snapshot_now();
                    match serde_json::to_value(&snap) {
                        Ok(v) => (200, ZapMethodResponse::success(v)),
                        Err(e) => (500, ZapMethodResponse::err(500, format!("encode error: {e}"))),
                    }
                }
                Err(ScheduleStoreError::Validation(e)) => (
                    400,
                    ZapMethodResponse::err(400, format!("invalid schedule config: {e}")),
                ),
                Err(ScheduleStoreError::Io(e)) => (
                    500,
                    ZapMethodResponse::err(500, format!("persistence failure: {e}")),
                ),
            }
        }
        METHOD_PAUSE_SCHEDULE => {
            let reason = req
                .params
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_string);
            match store.pause(reason) {
                Ok(snap) => match serde_json::to_value(&snap) {
                    Ok(v) => (200, ZapMethodResponse::success(v)),
                    Err(e) => (500, ZapMethodResponse::err(500, format!("encode error: {e}"))),
                },
                Err(e) => (
                    500,
                    ZapMethodResponse::err(500, format!("persistence failure: {e}")),
                ),
            }
        }
        METHOD_RESUME_SCHEDULE => match store.resume() {
            Ok(snap) => match serde_json::to_value(&snap) {
                Ok(v) => (200, ZapMethodResponse::success(v)),
                Err(e) => (500, ZapMethodResponse::err(500, format!("encode error: {e}"))),
            },
            Err(e) => (
                500,
                ZapMethodResponse::err(500, format!("persistence failure: {e}")),
            ),
        },
        METHOD_GET_MARKET_RATES => {
            let snap = store.market_rates_snapshot();
            match serde_json::to_value(&snap) {
                Ok(v) => (200, ZapMethodResponse::success(v)),
                Err(e) => (500, ZapMethodResponse::err(500, format!("encode error: {e}"))),
            }
        }
        METHOD_GET_PQ_IDENTITY => {
            match PqIdentity::load_or_create(&store.pq_identity_path(), "hanzod-local") {
                Ok(id) => match serde_json::to_value(&id.public_identity()) {
                    Ok(v) => (200, ZapMethodResponse::success(v)),
                    Err(e) => (500, ZapMethodResponse::err(500, format!("encode error: {e}"))),
                },
                Err(e) => (
                    500,
                    ZapMethodResponse::err(500, format!("failed to load PQ identity: {e}")),
                ),
            }
        }
        METHOD_VERIFY_PQ_RECEIPT => {
            let parsed = match serde_json::from_value::<VerifyPqReceiptRequest>(req.params.clone())
            {
                Ok(r) => r,
                Err(_) => match serde_json::from_value::<SignedPouiReceipt>(req.params.clone()) {
                    Ok(receipt) => VerifyPqReceiptRequest {
                        receipt,
                        settle: false,
                        storage_proof: None,
                        expected_merkle_root: None,
                        expected_challenge_nonce: None,
                    },
                    Err(e) => {
                        return (
                            400,
                            ZapMethodResponse::err(
                                400,
                                format!("invalid PQ receipt verification params: {e}"),
                            ),
                        );
                    }
                },
            };
            let res = verify_pq_receipt_against_store(store, &parsed);
            if res.valid {
                match serde_json::to_value(&res) {
                    Ok(v) => (200, ZapMethodResponse::success(v)),
                    Err(e) => (500, ZapMethodResponse::err(500, format!("encode error: {e}"))),
                }
            } else {
                let msg = res
                    .error
                    .unwrap_or_else(|| "PQ receipt verification failed".to_string());
                (422, ZapMethodResponse::err(422, msg))
            }
        }
        other => (
            404,
            ZapMethodResponse::err(404, format!("unknown ZAP method: {other}")),
        ),
    }
}

/// Decode and dispatch a JSON-encoded ZAP RPC request payload.
pub fn handle_zap_json(store: &SiAtHomeScheduleStore, body: &[u8]) -> (u16, ZapMethodResponse) {
    let req: ZapMethodRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => {
            return (
                400,
                ZapMethodResponse::err(400, format!("invalid ZAP RPC envelope: {e}")),
            );
        }
    };
    dispatch_zap_method(store, &req)
}

/// Encode a `si_at_home.get_schedule` ZAP-HTTP request frame for local socket clients.
pub fn encode_get_schedule_frame() -> Vec<u8> {
    let body = serde_json::to_vec(&ZapMethodRequest {
        method: METHOD_GET_SCHEDULE.to_string(),
        params: Value::Null,
    })
    .unwrap_or_default();
    zaphttp::encode_request(&zaphttp::Request {
        method: "POST".to_string(),
        target: "/v1/si-at-home/zap".to_string(),
        headers: vec![("Content-Type".into(), "application/json".into())],
        body,
    })
}

/// Encode a `si_at_home.set_schedule` ZAP-HTTP request frame for local socket clients.
pub fn encode_set_schedule_frame(cfg: &AutopilotScheduleConfig) -> io::Result<Vec<u8>> {
    let params = serde_json::to_value(cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let body = serde_json::to_vec(&ZapMethodRequest {
        method: METHOD_SET_SCHEDULE.to_string(),
        params,
    })
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    Ok(zaphttp::encode_request(&zaphttp::Request {
        method: "POST".to_string(),
        target: "/v1/si-at-home/zap".to_string(),
        headers: vec![("Content-Type".into(), "application/json".into())],
        body,
    }))
}

/// Decode a raw binary `zaphttp` request frame, dispatch the ZAP RPC method, and encode the
/// binary `zaphttp` response frame.
pub fn dispatch_zap_frame(store: &SiAtHomeScheduleStore, frame: &[u8]) -> io::Result<Vec<u8>> {
    let req = zaphttp::decode_request(frame)?;
    let (status, resp) = handle_zap_json(store, &req.body);
    let value = serde_json::to_value(&resp).unwrap_or_default();
    Ok(zaphttp::encode_response(&zaphttp::Response::json(status, &value)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::si_at_home::{
        AutopilotMode, RewardMode, ScheduleTrigger, SiAtHomeScheduleResponse, SubspaceSharePolicy,
    };

    fn make_store() -> (tempfile::TempDir, SiAtHomeScheduleStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = SiAtHomeScheduleStore::in_dir(dir.path());
        (dir, store)
    }

    #[test]
    fn zap_get_and_set_schedule_methods_roundtrip_and_persist() {
        let (_dir, store) = make_store();

        let (st0, resp0) = dispatch_zap_method(
            &store,
            &ZapMethodRequest {
                method: METHOD_GET_SCHEDULE.into(),
                params: Value::Null,
            },
        );
        assert_eq!(st0, 200);
        assert!(resp0.ok);
        let snap0: SiAtHomeScheduleResponse =
            serde_json::from_value(resp0.result.unwrap()).unwrap();
        assert!(!snap0.config.enabled);
        assert_eq!(snap0.auto_stake.auto_stake_pct, 100);

        let cfg = AutopilotScheduleConfig {
            enabled: true,
            mode: AutopilotMode::AutonomousResearch,
            trigger: ScheduleTrigger::WhenIdle,
            idle_trigger_mins: 20,
            max_gpu_vram_pct: 75,
            subspace_share_policy: SubspaceSharePolicy::OrgProject,
            research_profile: "zen8".into(),
            payout_address: Some("0x71C7656EC7ab88b098defB751B7401B5f6d8976F".into()),
            auto_stake_mined_ai: true,
            auto_stake_pct: 50,
            compound_si_rewards: false,
            staking_pool: "si-at-home-mainnet".into(),
            provide_compute: true,
            provide_storage: true,
            max_storage_gb: 128,
            reward_mode: RewardMode::FreePlanCredits,
            oss_projects: vec!["zenlm".into(), "hanzo-oss".into()],
            ..AutopilotScheduleConfig::default()
        };

        let (st1, resp1) = dispatch_zap_method(
            &store,
            &ZapMethodRequest {
                method: METHOD_SET_SCHEDULE.into(),
                params: serde_json::to_value(&cfg).unwrap(),
            },
        );
        assert_eq!(st1, 200);
        assert!(resp1.ok);
        let snap1: SiAtHomeScheduleResponse =
            serde_json::from_value(resp1.result.unwrap()).unwrap();
        assert_eq!(snap1.config, cfg);
        assert_eq!(snap1.auto_stake.auto_stake_pct, 50);
        assert!(!snap1.auto_stake.compound_si_rewards);

        // Fresh store handle on same directory reads persisted config via ZAP get_schedule.
        let fresh = SiAtHomeScheduleStore::in_dir(store.config_path().parent().unwrap());
        let (st2, resp2) = dispatch_zap_method(
            &fresh,
            &ZapMethodRequest {
                method: METHOD_GET_SCHEDULE.into(),
                params: Value::Null,
            },
        );
        assert_eq!(st2, 200);
        let snap2: SiAtHomeScheduleResponse =
            serde_json::from_value(resp2.result.unwrap()).unwrap();
        assert_eq!(snap2.config, cfg);
    }

    #[test]
    fn zap_binary_frame_roundtrip_get_and_set() {
        let (_dir, store) = make_store();
        let cfg = AutopilotScheduleConfig {
            enabled: true,
            mode: AutopilotMode::MineAiCoin,
            trigger: ScheduleTrigger::AlwaysOn,
            max_gpu_vram_pct: 90,
            auto_stake_mined_ai: true,
            auto_stake_pct: 100,
            compound_si_rewards: true,
            ..AutopilotScheduleConfig::default()
        };

        let set_frame = encode_set_schedule_frame(&cfg).unwrap();
        let set_resp_frame = dispatch_zap_frame(&store, &set_frame).unwrap();
        let set_resp = zaphttp::decode_response(&set_resp_frame).unwrap();
        assert_eq!(set_resp.status, 200);

        let get_frame = encode_get_schedule_frame();
        let get_resp_frame = dispatch_zap_frame(&store, &get_frame).unwrap();
        let get_resp = zaphttp::decode_response(&get_resp_frame).unwrap();
        assert_eq!(get_resp.status, 200);
        let env: ZapMethodResponse = serde_json::from_slice(&get_resp.body).unwrap();
        assert!(env.ok);
        let snap: SiAtHomeScheduleResponse = serde_json::from_value(env.result.unwrap()).unwrap();
        assert_eq!(snap.config, cfg);
    }

    #[test]
    fn zap_rejects_invalid_config_and_unknown_method() {
        let (_dir, store) = make_store();

        let bad = AutopilotScheduleConfig {
            auto_stake_pct: 101,
            ..AutopilotScheduleConfig::default()
        };
        let (st, resp) = dispatch_zap_method(
            &store,
            &ZapMethodRequest {
                method: METHOD_SET_SCHEDULE.into(),
                params: serde_json::to_value(&bad).unwrap(),
            },
        );
        assert_eq!(st, 400);
        assert!(!resp.ok);
        assert!(resp.error.unwrap().message.contains("auto_stake_pct"));

        let (st2, resp2) = dispatch_zap_method(
            &store,
            &ZapMethodRequest {
                method: "si_at_home.nonexistent".into(),
                params: Value::Null,
            },
        );
        assert_eq!(st2, 404);
        assert!(!resp2.ok);
    }
}

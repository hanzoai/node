// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native ZAP session loop and HTTP JSON helpers for `network_worker`.

use super::policy::rfc3339_now_utc;
use super::protocol::{
    execute_validated_typed_task, sign_community_receipt, validate_leased_task,
    verify_community_receipt, ComputeBackend, DeviceTier, ReceiptPayload, TaskLease,
};
use super::{NetworkWorker, COMMUNITY_SHARE_SCOPE, HANZO_L1_MAINNET_CHAIN_ID};
use serde_json::Value;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

impl NetworkWorker {
    /// Runs one persistent zero-JSON native bidirectional ZAP session
    /// (`ZapTransport`: QUIC WebTransport ML-KEM-1024 primary -> binary ZAP WS fallback)
    /// to `/v1/network/zap/<device_id>`.
    /// Zero HTTP polling loops, zero JSON serialization on the wire.
    pub async fn run_zap_session_once(&self) -> Result<(), String> {
        use crate::zap_ws::{
            decode_net_submit_ack_view, decode_net_task_push_bin, encode_net_attach_with_tee_bin,
            encode_net_state_with_tee_bin, encode_net_submit_bin, format_unix_nanos_rfc3339,
            now_unix_nanos, METHOD_NET_ATTACH, METHOD_NET_SETTLE_PUSH, METHOD_NET_STATE,
            METHOD_NET_SUBMIT, METHOD_NET_TASK_PUSH,
        };

        let policy = match self.load_active_policy() {
            Ok(p) => p,
            Err(why) => {
                self.metrics.dormant_skips.fetch_add(1, Ordering::Relaxed);
                let mut st = self.state.lock().unwrap();
                st.dormant = true;
                st.dormant_reason = Some(why.clone());
                st.registered = false;
                return Err(why);
            }
        };
        let Some(_tok) = self.active_token() else {
            return Err("network_worker: no active IAM token".to_string());
        };
        let kp = self.ensure_keypair()?;
        let profile = self.hardware_profile(&policy);
        let (device_id, _, _) = self.resolve_device_identity(&policy, &kp);
        let (busy_reason, gpu_util) = self.busy_status(&policy).await;
        let is_idle = busy_reason.is_none();
        let tee = self.active_tee_report();
        let advertised_wcs = self.advertised_workload_classes(Some(&policy));
        let attach_payload = encode_net_attach_with_tee_bin(
            &device_id,
            COMMUNITY_SHARE_SCOPE,
            &kp.public_key_b64(),
            profile.backend.as_str(),
            profile.memory_gb,
            HANZO_L1_MAINNET_CHAIN_ID,
            true,
            true,
            is_idle,
            now_unix_nanos(),
            tee.tier,
            tee.attestation_ready,
            &advertised_wcs,
        );

        let shared = self.shared_zap.lock().unwrap().clone();
        if let Some(zap_client) = shared {
            let Some(epoch) = zap_client.wait_connected().await else {
                return Ok(());
            };
            let (status, body) = zap_client
                .call_ack(METHOD_NET_ATTACH, &attach_payload, Duration::from_secs(10))
                .await
                .map_err(|e| format!("network_worker shared zap attach: {e}"))?;
            if status != 200 {
                return Err(format!(
                    "network_worker shared zap attach refused ({status}): {}",
                    String::from_utf8_lossy(&body)
                ));
            }
            self.metrics.registrations.fetch_add(1, Ordering::Relaxed);
            {
                let mut st = self.state.lock().unwrap();
                st.dormant = false;
                st.dormant_reason = None;
                st.registered = true;
                st.device_id = Some(device_id.clone());
                st.public_key_hex = Some(kp.public_key_hex());
                st.public_key_b64 = Some(kp.public_key_b64());
                st.backend = Some(profile.backend);
                st.tier = Some(profile.tier);
                st.memory_gb = profile.memory_gb;
                st.busy = !is_idle;
                st.busy_reason = busy_reason;
                st.gpu_util_pct = gpu_util;
                st.last_heartbeat = Some(rfc3339_now_utc());
                st.last_error = None;
            }
            let mut task_rx = zap_client.subscribe_opcode(METHOD_NET_TASK_PUSH);
            let mut settle_rx = zap_client.subscribe_opcode(METHOD_NET_SETTLE_PUSH);
            let state_notify = zap_client.state_notify();
            while !self.stopped.load(Ordering::Relaxed)
                && zap_client.is_connected()
                && zap_client.connect_epoch() == epoch
            {
                tokio::select! {
                    Some(payload_bytes) = task_rx.recv() => {
                        let Ok(dec) = decode_net_task_push_bin(&payload_bytes) else {
                            continue;
                        };
                        let parsed_tier = match dec.tier.as_str() {
                            "tier0_edge" => Some(DeviceTier::Tier0Edge),
                            "tier1_cpu" => Some(DeviceTier::Tier1Cpu),
                            "tier2_gpu" => Some(DeviceTier::Tier2Gpu),
                            "tier3_high_vram" => Some(DeviceTier::Tier3HighVram),
                            _ => None,
                        };
                        let parsed_backend = match dec.backend.as_str() {
                            "metal" => Some(ComputeBackend::Metal),
                            "cuda" => Some(ComputeBackend::Cuda),
                            "rocm" => Some(ComputeBackend::Rocm),
                            "wgpu" => Some(ComputeBackend::Wgpu),
                            "ios-metal" => Some(ComputeBackend::IosMetal),
                            "cpu" => Some(ComputeBackend::Cpu),
                            _ => None,
                        };
                        let lease = TaskLease {
                            lease_id: dec.lease_id,
                            task_id: dec.task_id,
                            task_kind: dec.task_kind,
                            device_id: dec.device_id,
                            epoch_date: dec.epoch_date,
                            tier: parsed_tier,
                            backend: parsed_backend,
                            model_id: dec.model_id,
                            model_params_b: dec.model_params_b,
                            required_memory_gb: None,
                            payload_hash: dec.payload_hash,
                            requires_full_precision: dec.requires_full_precision,
                            consolidation_shard: dec.consolidation_shard,
                            orthogonal_composition: dec.orthogonal_composition,
                            blind_holdout: false,
                            vm_image_digest: None,
                            vm_cpus: None,
                            vm_memory_mb: None,
                            vm_gpu_mode: None,
                            nonce: dec.nonce,
                            issued_at: dec.issued_at,
                            expires_at: dec.expires_at,
                            extra: std::collections::BTreeMap::new(),
                        };
                        self.metrics.tasks_leased.fetch_add(1, Ordering::Relaxed);
                        let kind = match validate_leased_task(&lease, &device_id, &profile) {
                            Ok(k) => k,
                            Err(err) => {
                                self.metrics.tasks_rejected_local.fetch_add(1, Ordering::Relaxed);
                                self.state.lock().unwrap().last_error = Some(err.to_string());
                                continue;
                            }
                        };
                        let output = execute_validated_typed_task(&lease, kind, &profile);
                        let issued_ns = now_unix_nanos();
                        let issued_at = format_unix_nanos_rfc3339(issued_ns);
                        let task_kind_norm = lease.task_kind.trim().to_ascii_lowercase();
                        let receipt_payload = ReceiptPayload {
                            lease_id: lease.lease_id.clone(),
                            task_id: lease.task_id.clone(),
                            task_kind: task_kind_norm.clone(),
                            device_id: device_id.clone(),
                            epoch_date: lease.epoch_date.clone(),
                            nonce: lease.nonce.clone(),
                            output_digest: output.output_digest.clone(),
                            verifier_passed: output.verifier_passed,
                            verifier_pass_rate: output.verifier_pass_rate,
                            frobenius_norm: output.frobenius_norm,
                            cosine_similarity: output.cosine_similarity,
                            issued_at,
                        };
                        let (receipt_id, signature) = sign_community_receipt(&kp, &receipt_payload)?;
                        verify_community_receipt(
                            &kp.public_key_b64(),
                            &receipt_id,
                            &receipt_payload,
                            &signature,
                        )?;
                        let submit_bytes = encode_net_submit_bin(
                            &receipt_id,
                            &lease.lease_id,
                            &lease.task_id,
                            &task_kind_norm,
                            &device_id,
                            &lease.epoch_date,
                            &lease.nonce,
                            &output.output_digest,
                            output.verifier_passed,
                            output.verifier_pass_rate,
                            output.frobenius_norm,
                            output.cosine_similarity,
                            issued_ns,
                            &signature,
                            HANZO_L1_MAINNET_CHAIN_ID,
                        );
                        let (ack_st, ack_body) = zap_client
                            .call_ack(METHOD_NET_SUBMIT, &submit_bytes, Duration::from_secs(15))
                            .await
                            .map_err(|e| format!("network_worker shared zap submit ack: {e}"))?;
                        if ack_st == 200 {
                            if let Ok((accepted, _, _, _, _, _)) = decode_net_submit_ack_view(&ack_body) {
                                self.metrics.receipts_submitted.fetch_add(1, Ordering::Relaxed);
                                if accepted {
                                    self.metrics.receipts_accepted.fetch_add(1, Ordering::Relaxed);
                                }
                                self.state.lock().unwrap().last_receipt_id = Some(receipt_id);
                            }
                        }
                    }
                    Some(_) = settle_rx.recv() => {
                        if let Some(ref sc) = self.settlement {
                            let sc_clone = Arc::clone(sc);
                            match tokio::task::spawn_blocking(move || sc_clone.poll_and_settle_once()).await {
                                Ok(Ok(_report)) => {}
                                Ok(Err(e)) => {
                                    eprintln!("[network_worker] settlement cycle failed on ZAP push: {e}");
                                    self.state.lock().unwrap().last_error =
                                        Some(format!("settlement: {e}"));
                                }
                                Err(join_err) => {
                                    eprintln!(
                                        "[network_worker] settlement task join error on ZAP push: {join_err}"
                                    );
                                    self.state.lock().unwrap().last_error =
                                        Some(format!("settlement task error: {join_err}"));
                                }
                            }
                        }
                    }
                    _ = self.idle_notify.notified() => {
                        let (b_reason, util) = self.busy_status(&policy).await;
                        let idle_now = b_reason.is_none();
                        {
                            let mut st = self.state.lock().unwrap();
                            st.busy = !idle_now;
                            st.busy_reason = b_reason;
                            st.gpu_util_pct = util;
                            st.last_heartbeat = Some(rfc3339_now_utc());
                        }
                        let tee_now = self.active_tee_report();
                        let advertised_wcs_now = self.advertised_workload_classes(Some(&policy));
                        let state_bytes = encode_net_state_with_tee_bin(
                            &device_id,
                            true,
                            idle_now,
                            true,
                            now_unix_nanos(),
                            tee_now.tier,
                            tee_now.attestation_ready,
                            &advertised_wcs_now,
                        );
                        zap_client
                            .call_ack(METHOD_NET_STATE, &state_bytes, Duration::from_secs(10))
                            .await
                            .map_err(|e| format!("network_worker shared zap state: {e}"))?;
                        self.metrics.heartbeats.fetch_add(1, Ordering::Relaxed);
                    }
                    _ = self.wake_notify.notified() => {
                        if self.load_active_policy().is_err() {
                            return Ok(());
                        }
                    }
                    _ = state_notify.notified() => {}
                }
            }
            return Ok(());
        }
        Err("network_worker: shared ZapClient not attached".to_string())
    }
}

pub(super) fn run_zap_unary_sync(
    zap: &Arc<crate::zap_client::ZapClient>,
    method: u32,
    payload: &[u8],
    timeout: Duration,
) -> Result<(u32, Vec<u8>), String> {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => match handle.runtime_flavor() {
            tokio::runtime::RuntimeFlavor::MultiThread => tokio::task::block_in_place(|| {
                handle.block_on(zap.call_unary(method, payload, timeout))
            })
            .map_err(|e| e.to_string()),
            _ => {
                let zap_c = Arc::clone(zap);
                let body = payload.to_vec();
                std::thread::spawn(move || {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .map_err(|e| format!("zap bridge runtime: {e}"))?;
                    rt.block_on(zap_c.call_unary(method, &body, timeout))
                        .map_err(|e| e.to_string())
                })
                .join()
                .map_err(|_| "zap bridge thread panicked".to_string())?
            }
        },
        Err(_) => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("zap bridge runtime: {e}"))?;
            rt.block_on(zap.call_unary(method, payload, timeout))
                .map_err(|e| e.to_string())
        }
    }
}

pub(super) fn http_get_json(api: &str, token: Option<&str>, path: &str) -> Result<Value, String> {
    let url = format!("{api}{path}");
    let mut req = crate::zap_client::shared_http_agent()
        .get(&url)
        .timeout(Duration::from_secs(12));
    if let Some(tok) = token {
        req = req.set("Authorization", &format!("Bearer {tok}"));
    }
    match req.call() {
        Ok(resp) => {
            if resp.status() == 204 {
                return Ok(Value::Null);
            }
            serde_json::from_reader(resp.into_reader()).map_err(|e| format!("decode {path}: {e}"))
        }
        Err(ureq::Error::Status(code, resp)) => {
            let txt = resp.into_string().unwrap_or_default();
            Err(format!("HTTP {code} on {path}: {txt}"))
        }
        Err(e) => Err(format!("{path}: {e}")),
    }
}

pub(super) fn http_post_json(
    api: &str,
    token: Option<&str>,
    path: &str,
    body: &Value,
    extra_headers: &[(&str, &str)],
) -> Result<Value, String> {
    let url = format!("{api}{path}");
    let mut req = crate::zap_client::shared_http_agent()
        .post(&url)
        .timeout(Duration::from_secs(12))
        .set("Content-Type", "application/json");
    if let Some(tok) = token {
        req = req.set("Authorization", &format!("Bearer {tok}"));
    }
    for (k, v) in extra_headers {
        req = req.set(k, v);
    }
    match req.send_string(&body.to_string()) {
        Ok(resp) => {
            if resp.status() == 204 {
                return Ok(Value::Null);
            }
            Ok(serde_json::from_reader(resp.into_reader()).unwrap_or(Value::Null))
        }
        Err(ureq::Error::Status(code, resp)) => {
            let txt = resp.into_string().unwrap_or_default();
            Err(format!("HTTP {code} on {path}: {txt}"))
        }
        Err(e) => Err(format!("{path}: {e}")),
    }
}

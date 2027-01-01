// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Worker presence & cloud queue reachability over `/v1/gpus/runs` + `/v1/zap`
//! (`METHOD_WF_READY`) for `TasksWorker`.
//!
//! Zero calls to retired `/v1/workflow/namespaces/*` (`410 Gone`).

use super::delivery::http_json_get;
use super::{is_device_id, rfc3339_now, TasksWorker, GPU_RUNS_API};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

/// Selects the canonical `/v1/gpus` reachability probe path for this host.
pub(super) fn presence_probe_path(device_id: Option<&str>) -> String {
    match device_id.filter(|id| is_device_id(id)) {
        Some(dev_id) => format!("{GPU_RUNS_API}?gpu={dev_id}&status=queued"),
        None => "/v1/gpus".to_string(),
    }
}

impl TasksWorker {
    /// Bytes a job could be admitted with now: what the machine has available,
    /// less what is already reserved.
    pub(super) fn memory_free(&self) -> Option<usize> {
        crate::memory_admission::measured_available_at(&self.ledger_path).ok()
    }

    async fn sync_presence_once(
        self: &Arc<Self>,
        token: &str,
        clear_idle_queue: bool,
        sync_zap: bool,
    ) -> Result<(), String> {
        let cfg = self.cfg.lock().unwrap().clone();
        let (busy_reason, gpu_busy, gpu_busy_reason, gpu_util) =
            self.telemetry_busy_status().await;
        let is_busy = busy_reason.is_some();
        {
            let mut st = self.state.lock().unwrap();
            if clear_idle_queue {
                st.idle_queue = None;
            }
            st.busy = is_busy;
            st.busy_reason = busy_reason;
            st.gpu_busy = gpu_busy;
            st.gpu_busy_reason = gpu_busy_reason;
            st.gpu_util_pct = gpu_util;
        }

        let api = cfg.cloud_api.clone();
        let tok = token.to_string();
        let linked = (self.device)();
        let path = presence_probe_path(linked.as_deref());

        let res = tokio::task::spawn_blocking(move || -> Result<String, String> {
            http_json_get(&api, &format!("Bearer {tok}"), &path)?;
            Ok(rfc3339_now())
        })
        .await
        .map_err(|e| e.to_string())?;

        match res {
            Ok(ts) => {
                // Sync live idle status with Cloud's binary ZAP wake hub over the
                // shared multiplexed ZapClient (zero extra connection).
                if sync_zap {
                    let shared = self.shared_zap.lock().unwrap().clone();
                    if let Some(zap_client) = shared {
                        if zap_client.is_connected() {
                            let ready_body =
                                crate::zap_ws::encode_wf_ready_bin(&self.claim_queues(), !is_busy);
                            let _ = zap_client
                                .call_ack(
                                    crate::zap_ws::METHOD_WF_READY,
                                    &ready_body,
                                    Duration::from_secs(5),
                                )
                                .await;
                        }
                    }
                }
                self.metrics.heartbeats.fetch_add(1, Ordering::Relaxed);
                let mut st = self.state.lock().unwrap();
                st.linked = true;
                st.last_heartbeat = Some(ts);
                st.last_error = None;
                drop(st);
                self.spawn_scientist_telemetry(token.to_string());
                Ok(())
            }
            Err(e) => {
                self.state.lock().unwrap().last_error = Some(e.clone());
                Err(e)
            }
        }
    }

    pub async fn register_and_heartbeat(self: &Arc<Self>, token: &str) -> Result<(), String> {
        self.sync_presence_once(token, true, false).await
    }

    pub async fn heartbeat_only(self: &Arc<Self>, token: &str) -> Result<(), String> {
        match self.sync_presence_once(token, false, true).await {
            Ok(()) => Ok(()),
            Err(e) => {
                let fresh = if crate::me::is_http_401(&e) {
                    self.refresh_active_token()
                        .or_else(|| self.active_token())
                        .unwrap_or_else(|| token.to_string())
                } else {
                    return Err(e);
                };
                if fresh == token {
                    return Err(e);
                }
                self.sync_presence_once(&fresh, false, true).await.or(Err(e))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presence_probe_targets_canonical_gpu_runs_without_workflow_namespaces() {
        let dev = "dev_0123456789abcdef0123456789abcdef";
        assert_eq!(
            presence_probe_path(Some(dev)),
            format!("/v1/gpus/runs?gpu={dev}&status=queued")
        );
        assert_eq!(presence_probe_path(None), "/v1/gpus");
        assert_eq!(presence_probe_path(Some("not-a-device-id")), "/v1/gpus");
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Status reporting, live config patching, scoped grant CRUD, and fleet registration
//! payload construction for `TasksWorker`.

use super::config::{
    normalize_trusted_grants, normalize_trusted_submitters, persist_worker_config,
};
use super::{
    gpu_lease, hardware, rfc3339_now, sanitize_hostname, GrantOpError, TasksWorker, TrustedGrant,
    WorkerConfigPatch, JOBS_NS,
};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

/// Why the worker takes no work: without a linked device id it claims nothing.
fn why(device: &Option<String>, last_error: &Option<String>) -> Option<String> {
    match device {
        None => crate::sync::unlinked().or_else(|| Some("this computer is not linked".to_string())),
        Some(_) => last_error.clone(),
    }
}

impl TasksWorker {
    pub fn status_json(&self) -> Value {
        let cfg = self.cfg.lock().unwrap().clone();
        let st = self.state.lock().unwrap().clone();
        let engine = json!({
            "running": self.engine.port().is_some(),
            "port": self.engine.port(),
            "active_model": self.engine.active_model_id(),
        });
        let device = (self.device)();
        let metrics = json!({
            "polls": self.metrics.polls.load(Ordering::Relaxed),
            "busy_skips": self.metrics.busy_skips.load(Ordering::Relaxed),
            "jobs_claimed": self.metrics.jobs_claimed.load(Ordering::Relaxed),
            "jobs_completed": self.metrics.jobs_completed.load(Ordering::Relaxed),
            "jobs_failed": self.metrics.jobs_failed.load(Ordering::Relaxed),
            "deferred_busy": self.metrics.deferred_busy.load(Ordering::Relaxed),
            "heartbeats": self.metrics.heartbeats.load(Ordering::Relaxed),
            "sse_events": self.metrics.sse_events.load(Ordering::Relaxed),
        });
        let mut out = json!({
            "ok": true,
            "enabled": cfg.enabled,
            "linked": st.linked && device.is_some(),
            "reason": why(&device, &st.last_error),
            "sse_connected": st.sse_connected,
            "worker_id": cfg.worker_id,
            "hostname": self.hw.hostname,
            "cloud_api": cfg.cloud_api,
            "namespace": JOBS_NS,
            "device": device,
            "queues": self.claim_queues(),
            "capabilities": self.capabilities(),
            "os": self.hw.os,
            "arch": self.hw.arch,
            "cpus": self.hw.cpus,
            "cpu_model": self.hw.cpu_model,
            "memory": self.hw.memory_bytes,
            "gpus": self.hw.gpus,
            "backends": self.hw.backends,
            "engine": engine,
            "busy": st.busy,
            "busy_reason": st.busy_reason,
            "gpu_util_pct": st.gpu_util_pct,
            "when_idle_only": cfg.when_idle_only,
            "accept_org_members": cfg.accept_org_members,
            "accept_others": cfg.accept_others,
            "trusted_submitters": cfg.trusted_submitters,
            "trusted_grants": cfg.trusted_grants,
            "max_gpu_util_pct": cfg.max_gpu_util_pct,
            "max_job_memory_gb": cfg.max_job_memory_gb,
            "min_free_memory_gb": cfg.min_free_memory_gb,
            "min_free_disk_gb": cfg.min_free_disk_gb,
            "p1_reserve_gb": cfg.p1_reserve_gb,
            "max_shared_readers_per_model": cfg.max_shared_readers_per_model,
            "gpu_lease": self.gpu_lease.snapshot_json(),
            "slots": self.slots.json(),
            "last_heartbeat": st.last_heartbeat,
            "last_error": st.last_error,
            "metrics": metrics,
        });
        out["worker_org"] = json!(cfg
            .worker_org
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| (self.org)()));
        out["zap_pq_endpoint"] = json!(cfg.zap_pq_endpoint);
        out["p1_reserve_gb"] = json!(cfg.p1_reserve_gb);
        out["active_dev_sessions"] = json!(self.dev.active_sessions_count());
        out["active_research_runs"] = json!(self.research.active_runs());
        let unreached = self
            .shared_zap
            .lock()
            .unwrap()
            .as_ref()
            .filter(|c| !c.is_connected())
            .and_then(|c| c.error());
        out["stream_error"] = json!(st.stream_error.clone().or(unreached));
        out["pq_zap_enforced"] = json!(cfg.zap_pq_configured());
        out["nic_link_gbps"] = json!(crate::disagg_router::detect_host_nic_link_gbps());
        out["disagg_routing"] = crate::disagg_router::disagg_routing_summary();
        out
    }

    pub fn summary_json(&self) -> Value {
        let cfg = self.cfg.lock().unwrap().clone();
        let st = self.state.lock().unwrap().clone();
        let device = (self.device)();
        json!({
            "enabled": cfg.enabled,
            "linked": st.linked && device.is_some(),
            "reason": why(&device, &st.last_error),
            "sse_connected": st.sse_connected,
            "worker_id": cfg.worker_id,
            "device": device,
            "queues": self.claim_queues(),
            "busy": st.busy,
            "busy_reason": st.busy_reason,
            "capabilities": self.capabilities(),
            "active_model": self.engine.active_model_id(),
            "gpu_lease": self.gpu_lease.snapshot_json(),
            "disagg_routing": crate::disagg_router::disagg_routing_summary(),
        })
    }

    pub fn apply_patch(&self, patch: WorkerConfigPatch, persist: bool) -> std::io::Result<Value> {
        {
            let mut cfg = self.cfg.lock().unwrap();
            if let Some(en) = patch.enabled {
                cfg.enabled = en;
            }
            if let Some(ep_opt) = patch.zap_pq_endpoint {
                let normalized = ep_opt
                    .map(|s| s.trim().trim_end_matches('/').to_string())
                    .filter(|s| !s.is_empty());
                if let Some(ref ep) = normalized {
                    super::delivery::validate_pq_zap_endpoint(ep)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                }
                cfg.zap_pq_endpoint = normalized;
            }
            if let Some(api) = patch.cloud_api.filter(|s| !s.trim().is_empty()) {
                let trimmed = api.trim().trim_end_matches('/').to_string();
                let require_pq = cfg.zap_pq_endpoint.is_some()
                    || crate::zap_ws::is_zap_scheme(&trimmed);
                super::delivery::validate_transport_endpoint(&trimmed, require_pq)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                cfg.cloud_api = trimmed;
            }
            if let Some(id) = patch.worker_id.filter(|s| !s.trim().is_empty()) {
                cfg.worker_id = sanitize_hostname(&id);
            }
            if let Some(idle) = patch.when_idle_only {
                cfg.when_idle_only = idle;
            }
            if let Some(org_members) = patch.accept_org_members {
                cfg.accept_org_members = org_members;
            }
            if let Some(others) = patch.accept_others {
                cfg.accept_others = others;
            }
            if let Some(worg) = patch.worker_org {
                cfg.worker_org = worg.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            }
            if let Some(trusted) = patch.trusted_submitters {
                cfg.trusted_submitters = normalize_trusted_submitters(trusted);
            }
            if let Some(grants) = patch.trusted_grants {
                cfg.trusted_grants = normalize_trusted_grants(grants);
            }
            if let Some(m) = patch.p1_reserve_gb {
                cfg.p1_reserve_gb = m;
            }
            if let Some(m) = patch.min_free_memory_gb {
                cfg.min_free_memory_gb = m;
            }
            if let Some(d) = patch.min_free_disk_gb {
                cfg.min_free_disk_gb = d;
            }
            if let Some(cap) = patch.max_job_memory_gb {
                cfg.max_job_memory_gb = cap;
            }
            if let Some(max_r) = patch.max_shared_readers_per_model {
                let clamped = max_r.clamp(1, gpu_lease::MAX_SHARED_READERS_CAP);
                cfg.max_shared_readers_per_model = clamped;
                self.gpu_lease.set_max_readers(clamped);
            }
            if let Some(max_u) = patch.max_gpu_util_pct {
                cfg.max_gpu_util_pct = max_u.clamp(1.0, 100.0);
            }
            if let Some(force) = patch.force_busy_reason {
                cfg.force_busy_reason = force;
            }
            if persist {
                persist_worker_config(&cfg)?;
            }
        }
        self.wake();
        self.stop_notify.notify_waiters();
        Ok(self.status_json())
    }

    pub fn list_grants(&self) -> Vec<TrustedGrant> {
        self.cfg.lock().unwrap().trusted_grants.clone()
    }

    pub fn upsert_grant(
        &self,
        grant: TrustedGrant,
        actor: &str,
        persist: bool,
    ) -> Result<(TrustedGrant, Vec<TrustedGrant>), GrantOpError> {
        grant.validate_for_upsert().map_err(GrantOpError::Invalid)?;
        let mut normalized = grant
            .normalized()
            .ok_or_else(|| GrantOpError::Invalid("grant sub is required".to_string()))?;
        if normalized.granted_by.is_none() {
            let trimmed_actor = actor.trim();
            if !trimmed_actor.is_empty() {
                normalized.granted_by = Some(trimmed_actor.to_owned());
            }
        }
        let (saved, all) = {
            let mut cfg = self.cfg.lock().unwrap();
            let existing_pos = cfg
                .trusted_grants
                .iter()
                .position(|g| g.sub == normalized.sub);
            if let Some(pos) = existing_pos {
                if normalized.created_at.is_none() {
                    normalized.created_at = cfg.trusted_grants[pos]
                        .created_at
                        .clone()
                        .or_else(|| Some(rfc3339_now()));
                }
                cfg.trusted_grants[pos] = normalized.clone();
                let sub = normalized.sub.clone();
                let mut idx = 0usize;
                cfg.trusted_grants.retain(|g| {
                    let keep = idx == pos || g.sub != sub;
                    idx += 1;
                    keep
                });
            } else {
                if normalized.created_at.is_none() {
                    normalized.created_at = Some(rfc3339_now());
                }
                cfg.trusted_grants.push(normalized.clone());
            }
            if persist {
                persist_worker_config(&cfg).map_err(GrantOpError::Io)?;
            }
            (normalized, cfg.trusted_grants.clone())
        };
        self.wake();
        Ok((saved, all))
    }

    pub fn revoke_grant(
        &self,
        sub: &str,
        persist: bool,
    ) -> Result<(TrustedGrant, Vec<TrustedGrant>), GrantOpError> {
        let target = sub.trim();
        if target.is_empty() {
            return Err(GrantOpError::Invalid("grant sub is required".to_string()));
        }
        let (revoked_entry, all) = {
            let mut cfg = self.cfg.lock().unwrap();
            let mut found: Option<TrustedGrant> = None;
            for g in &mut cfg.trusted_grants {
                if g.sub.trim() == target {
                    g.revoked = true;
                    if found.is_none() {
                        found = Some(g.clone());
                    }
                }
            }
            let Some(entry) = found else {
                return Err(GrantOpError::NotFound(format!(
                    "grant not found for sub: {target}"
                )));
            };
            if persist {
                persist_worker_config(&cfg).map_err(GrantOpError::Io)?;
            }
            (entry, cfg.trusted_grants.clone())
        };
        self.wake();
        Ok((revoked_entry, all))
    }

    pub(super) fn registration_payload(&self, worker_id: &str, loaded: &[Value]) -> Value {
        let cap = self.effective();
        let gpus: &[hardware::GpuInventory] = if cap.gpus == 0 { &[] } else { &self.hw.gpus };
        let mut reg = json!({
            "hostname": worker_id,
            "os": self.hw.os,
            "arch": self.hw.arch,
            "cpus": cap.cpus,
            "cpuModel": self.hw.cpu_model,
            "memory": cap.memory_bytes,
            "physical": self.physical(),
            "version": format!("hanzod/{}", env!("CARGO_PKG_VERSION")),
            "jobQueue": JOBS_NS,
            "gpus": gpus,
            "nicLinkGbps": crate::disagg_router::detect_host_nic_link_gbps(),
            "capabilities": self.capabilities(),
        });
        if !self.hw.cuda.is_empty() {
            reg["cuda"] = json!(self.hw.cuda);
        }
        if !self.hw.driver.is_empty() {
            reg["driver"] = json!(self.hw.driver);
        }
        if !self.hw.rocm.is_empty() {
            reg["rocm"] = json!(self.hw.rocm);
        }
        if let Some(link) = crate::sync::device_link_summary() {
            reg["deviceLink"] = link;
        }
        if let Some(port) = self.engine.port() {
            reg["engine"] = json!({
                "url": format!("http://127.0.0.1:{port}"),
                "apis": ["openai"],
                "status": "ready",
                "models": loaded.iter().map(|m| &m["id"]).collect::<Vec<_>>(),
                "loaded": loaded,
            });
        }
        reg
    }
}

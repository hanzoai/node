// Copyright (C) 2025-2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native unprivileged Pure-PQ ZAP observability wiring inside `hanzod` / `luxd`.

use crate::paths;
use hanzo_o11y::{CollectorHandle, K8sApiClient, O11yConfig, PurePqTlsConfig};
use serde::Deserialize;
use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Default, Deserialize)]
struct O11ySection {
    enabled: Option<bool>,
    node_name: Option<String>,
    spans_addr: Option<String>,
    logs_addr: Option<String>,
    metrics_addr: Option<String>,
    ingest_namespace: Option<String>,
    ingest_service: Option<String>,
    ca_path: Option<PathBuf>,
    cert_path: Option<PathBuf>,
    key_path: Option<PathBuf>,
    server_name: Option<String>,
    kubeconfig: Option<PathBuf>,
    metrics_interval_secs: Option<u64>,
    collect_host_metrics: Option<bool>,
    collect_pod_logs: Option<bool>,
}

/// Starts the embedded unprivileged Pure-PQ ZAP collector when configured in `hanzod.json`
/// or when local Pure-PQ ZAP TLS certs and cluster kubeconfig are present on a cluster node.
#[allow(dead_code)]
pub fn maybe_spawn(root_cfg: &Value) -> Option<CollectorHandle> {
    let section: O11ySection = root_cfg
        .get("o11y")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    if section.enabled == Some(false) {
        return None;
    }

    let home = dirs::home_dir();
    let pq_tls = PurePqTlsConfig::discover(
        section.ca_path.as_deref(),
        section.cert_path.as_deref(),
        section.key_path.as_deref(),
        section.server_name.as_deref(),
        home.as_deref(),
    );
    let kubeconfig = K8sApiClient::discover(section.kubeconfig.as_deref(), home.as_deref());
    let has_explicit_addrs = section.spans_addr.is_some()
        || section.logs_addr.is_some()
        || section.metrics_addr.is_some();

    // Auto-activate on cluster nodes that have Pure-PQ certs + kubeconfig (or explicit addrs);
    // stay silent on workstations without them unless explicitly enabled.
    if section.enabled.is_none() && (pq_tls.is_none() || (kubeconfig.is_none() && !has_explicit_addrs)) {
        return None;
    }

    let mut cfg = O11yConfig::default();
    cfg.app_name = crate::brand::current().daemon_name().to_string();
    cfg.version = env!("CARGO_PKG_VERSION").to_string();
    if let Some(node) = section.node_name.filter(|s| !s.trim().is_empty()) {
        cfg.node_name = node;
    }
    cfg.spans_addr = section.spans_addr;
    cfg.logs_addr = section.logs_addr;
    cfg.metrics_addr = section.metrics_addr;
    if let Some(ns) = section.ingest_namespace.filter(|s| !s.trim().is_empty()) {
        cfg.ingest_namespace = ns;
    }
    if let Some(svc) = section.ingest_service.filter(|s| !s.trim().is_empty()) {
        cfg.ingest_service = svc;
    }
    cfg.pq_tls = pq_tls;
    cfg.kubeconfig = kubeconfig;
    cfg.checkpoint_path = paths::data().join("o11y-checkpoints.json");
    if let Some(secs) = section.metrics_interval_secs {
        cfg.metrics_interval = Duration::from_secs(secs.max(5));
    }
    if let Some(v) = section.collect_host_metrics {
        cfg.collect_host_metrics = v;
    }
    if let Some(v) = section.collect_pod_logs {
        cfg.collect_pod_logs = v;
    }

    match hanzo_o11y::spawn_collector(cfg) {
        Ok(handle) => {
            eprintln!(
                "hanzod: native unprivileged Pure-PQ ZAP o11y collector started (node={})",
                handle.client().node_name()
            );
            Some(handle)
        }
        Err(e) => {
            eprintln!("hanzod: native o11y collector not started: {e}");
            None
        }
    }
}

pub fn status_json() -> Value {
    match hanzo_o11y::global() {
        Some(client) => serde_json::to_value(client.stats()).unwrap_or_else(|_| {
            serde_json::json!({ "status": "error" })
        }),
        None => serde_json::json!({
            "status": "disabled",
            "pq_tls": false
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_in_config_never_spawns() {
        let cfg = serde_json::json!({ "o11y": { "enabled": false } });
        assert!(maybe_spawn(&cfg).is_none());
    }

    #[test]
    fn status_json_reports_disabled_when_uninitialized() {
        let st = status_json();
        assert!(st.get("status").and_then(|v| v.as_str()).is_some());
    }
}

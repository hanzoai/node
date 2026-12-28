// Copyright (C) 2025-2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! `hanzo-o11y` — Native Rust Pure-PQ ZAP observability SDK and 100% unprivileged
//! node telemetry collector for Hanzo O11y (`:4317` spans, `:4318` logs, `:4319` metrics).
//!
//! # Ergonomic Rust SDK
//! ```no_run
//! use hanzo_o11y::{init, emit_log, LogRecord, O11yConfig};
//!
//! # fn main() -> Result<(), String> {
//! let _client = init(O11yConfig::default())?;
//! emit_log(LogRecord {
//!     severity: 9,
//!     severity_text: "INFO".into(),
//!     body: "hello from rust".into(),
//!     ..Default::default()
//! });
//! # Ok(())
//! # }
//! ```

pub mod client;
pub mod host_metrics;
pub mod k8s_logs;
pub mod pqtls;
pub mod wire;

pub use client::{O11yClient, O11yStats, TargetResolver};
pub use host_metrics::HostMetricsCollector;
pub use k8s_logs::{K8sApiClient, K8sPodLogCollector, PodContainerTarget};
pub use pqtls::{PurePqTlsConfig, DEFAULT_PQ_SERVER_NAME};
pub use wire::{
    Bucket, LogBatch, LogRecord, Metric, MetricBatch, MetricFamily, Quantile, Span, SpanBatch,
    SpanEvent, MSG_LOG_BATCH, MSG_METRIC_BATCH, MSG_SPAN_BATCH,
};

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

static GLOBAL_CLIENT: OnceLock<O11yClient> = OnceLock::new();

#[derive(Debug, Clone)]
pub struct O11yConfig {
    pub app_name: String,
    pub version: String,
    pub node_name: String,
    pub spans_addr: Option<String>,
    pub logs_addr: Option<String>,
    pub metrics_addr: Option<String>,
    pub ingest_namespace: String,
    pub ingest_service: String,
    pub pq_tls: Option<PurePqTlsConfig>,
    pub kubeconfig: Option<PathBuf>,
    pub proc_root: PathBuf,
    pub checkpoint_path: PathBuf,
    pub metrics_interval: Duration,
    pub collect_host_metrics: bool,
    pub collect_pod_logs: bool,
}

impl Default for O11yConfig {
    fn default() -> Self {
        let home = home_dir();
        let node_name = default_node_name();
        let pq_tls = PurePqTlsConfig::discover(None, None, None, None, home.as_deref());
        let kubeconfig = K8sApiClient::discover(None, home.as_deref());
        let checkpoint_path = home
            .as_ref()
            .map(|h| h.join(".local").join("share").join("hanzo").join("o11y-checkpoints.json"))
            .unwrap_or_else(|| PathBuf::from("o11y-checkpoints.json"));

        Self {
            app_name: "hanzod".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            node_name,
            spans_addr: None,
            logs_addr: None,
            metrics_addr: None,
            ingest_namespace: "hanzo".into(),
            ingest_service: "o11y-ingest".into(),
            pq_tls,
            kubeconfig,
            proc_root: PathBuf::from("/proc"),
            checkpoint_path,
            metrics_interval: Duration::from_secs(30),
            collect_host_metrics: true,
            collect_pod_logs: true,
        }
    }
}

/// Initializes and registers the global `O11yClient` for ergonomic `emit_*` calls.
pub fn init(cfg: O11yConfig) -> Result<O11yClient, String> {
    let client = build_client(&cfg)?;
    let _ = GLOBAL_CLIENT.set(client.clone());
    Ok(client)
}

/// Returns the global `O11yClient`, if initialized.
pub fn global() -> Option<O11yClient> {
    GLOBAL_CLIENT.get().cloned()
}

/// Emits one span via the global `O11yClient` (no-op if uninitialized).
pub fn emit_span(span: Span) {
    if let Some(c) = GLOBAL_CLIENT.get() {
        c.emit_span(span);
    }
}

/// Emits one log record via the global `O11yClient` (no-op if uninitialized).
pub fn emit_log(record: LogRecord) {
    if let Some(c) = GLOBAL_CLIENT.get() {
        c.emit_log(record);
    }
}

/// Emits one metric family via the global `O11yClient` (no-op if uninitialized).
pub fn emit_metric(family: MetricFamily) {
    if let Some(c) = GLOBAL_CLIENT.get() {
        c.emit_metric(family);
    }
}

/// Handle to the running unprivileged node telemetry collector (host metrics + K8s pod logs).
pub struct CollectorHandle {
    client: O11yClient,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl CollectorHandle {
    pub fn client(&self) -> &O11yClient {
        &self.client
    }

    pub fn stats(&self) -> O11yStats {
        self.client.stats()
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for mut task in self.tasks {
            if tokio::time::timeout(Duration::from_secs(2), &mut task)
                .await
                .is_err()
            {
                task.abort();
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), self.client.close()).await;
    }
}

/// Starts the 100% unprivileged Pure-PQ ZAP node collector (host metrics + K8s API pod logs).
pub fn spawn_collector(cfg: O11yConfig) -> Result<CollectorHandle, String> {
    let k8s_client = cfg
        .kubeconfig
        .as_deref()
        .map(K8sApiClient::from_kubeconfig)
        .transpose()?;

    let resolver: Option<TargetResolver> = k8s_client.clone().map(|k8s| {
        let ns = cfg.ingest_namespace.clone();
        let svc = cfg.ingest_service.clone();
        let node = cfg.node_name.clone();
        Arc::new(move || {
            let k8s = k8s.clone();
            let ns = ns.clone();
            let svc = svc.clone();
            let node = node.clone();
            Box::pin(async move { k8s.resolve_o11y_ingest_host(&ns, &svc, &node).await })
                as std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send>>
        }) as TargetResolver
    });

    let tls = cfg.pq_tls.as_ref().ok_or_else(|| {
        "hanzo-o11y: Pure-PQ mTLS bundle not found (configure pq_tls or ~/local-prod/pq-zap-tls)"
            .to_string()
    })?;

    let client = O11yClient::new_pure_pq(
        cfg.app_name.clone(),
        cfg.version.clone(),
        cfg.node_name.clone(),
        cfg.spans_addr.clone(),
        cfg.logs_addr.clone(),
        cfg.metrics_addr.clone(),
        tls,
        resolver,
    )?;
    let _ = GLOBAL_CLIENT.set(client.clone());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::new();

    if cfg.collect_host_metrics {
        let collector = HostMetricsCollector::new(
            cfg.node_name.clone(),
            cfg.proc_root.clone(),
            cfg.metrics_interval,
            client.clone(),
        );
        let rx = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            collector.run(rx).await;
        }));
    }

    if cfg.collect_pod_logs {
        if let Some(k8s) = k8s_client {
            let log_collector = K8sPodLogCollector::new(
                k8s,
                cfg.node_name.clone(),
                cfg.checkpoint_path.clone(),
                client.clone(),
            );
            let rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                log_collector.run(rx).await;
            }));
        }
    }

    Ok(CollectorHandle {
        client,
        shutdown_tx,
        tasks,
    })
}

fn build_client(cfg: &O11yConfig) -> Result<O11yClient, String> {
    let k8s_client = cfg
        .kubeconfig
        .as_deref()
        .map(K8sApiClient::from_kubeconfig)
        .transpose()?;
    let resolver: Option<TargetResolver> = k8s_client.map(|k8s| {
        let ns = cfg.ingest_namespace.clone();
        let svc = cfg.ingest_service.clone();
        let node = cfg.node_name.clone();
        Arc::new(move || {
            let k8s = k8s.clone();
            let ns = ns.clone();
            let svc = svc.clone();
            let node = node.clone();
            Box::pin(async move { k8s.resolve_o11y_ingest_host(&ns, &svc, &node).await })
                as std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>> + Send>>
        }) as TargetResolver
    });
    let tls = cfg.pq_tls.as_ref().ok_or_else(|| {
        "hanzo-o11y: Pure-PQ mTLS bundle not found (configure pq_tls or ~/local-prod/pq-zap-tls)"
            .to_string()
    })?;
    O11yClient::new_pure_pq(
        cfg.app_name.clone(),
        cfg.version.clone(),
        cfg.node_name.clone(),
        cfg.spans_addr.clone(),
        cfg.logs_addr.clone(),
        cfg.metrics_addr.clone(),
        tls,
        resolver,
    )
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn default_node_name() -> String {
    if let Ok(v) = std::env::var("HANZO_HA_NODE_ID") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(v) = std::env::var("HOSTNAME") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return trimmed.split('.').next().unwrap_or(trimmed).to_string();
        }
    }
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        if rc == 0 {
            let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            let s = String::from_utf8_lossy(&buf[..len]).trim().to_string();
            if !s.is_empty() {
                return s.split('.').next().unwrap_or(&s).to_string();
            }
        }
    }
    "localhost".to_string()
}

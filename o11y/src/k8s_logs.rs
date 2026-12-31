// Copyright (C) 2025-2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! 100% unprivileged Kubernetes API pod log streamer and `o11y-ingest` endpoint resolver.
//!
//! Streams container logs over standard kubeconfig HTTPS mTLS (`GET /api/v1/namespaces/<ns>/pods/<pod>/log`)
//! — zero root, zero `CAP_DAC_READ_SEARCH`, zero `/var/log/pods` hostPath mounts.

use crate::client::{now_unix_ns, O11yClient};
use crate::wire::{LogBatch, LogRecord};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_BATCH_RECORDS: usize = 128;
const MAX_BATCH_BYTES: usize = 256 * 1024;
const BATCH_FLUSH_INTERVAL: Duration = Duration::from_secs(1);
const POD_DISCOVER_INTERVAL: Duration = Duration::from_secs(15);
const CHECKPOINT_SAVE_INTERVAL: Duration = Duration::from_secs(15);
const K8S_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const K8S_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct K8sApiClient {
    host: String,
    port: u16,
    server_name: ServerName<'static>,
    tls: TlsConnector,
    bearer_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KubeConfig {
    #[serde(rename = "current-context", default)]
    current_context: String,
    #[serde(default)]
    contexts: Vec<KubeNamedContext>,
    #[serde(default)]
    clusters: Vec<KubeNamedCluster>,
    #[serde(default)]
    users: Vec<KubeNamedUser>,
}

#[derive(Debug, Deserialize)]
struct KubeNamedContext {
    name: String,
    context: KubeContext,
}

#[derive(Debug, Deserialize)]
struct KubeContext {
    cluster: String,
    user: String,
}

#[derive(Debug, Deserialize)]
struct KubeNamedCluster {
    name: String,
    cluster: KubeCluster,
}

#[derive(Debug, Deserialize)]
struct KubeCluster {
    server: String,
    #[serde(rename = "certificate-authority-data")]
    ca_data: Option<String>,
    #[serde(rename = "certificate-authority")]
    ca_file: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KubeNamedUser {
    name: String,
    user: KubeUser,
}

#[derive(Debug, Deserialize)]
struct KubeUser {
    #[serde(rename = "client-certificate-data")]
    cert_data: Option<String>,
    #[serde(rename = "client-certificate")]
    cert_file: Option<String>,
    #[serde(rename = "client-key-data")]
    key_data: Option<String>,
    #[serde(rename = "client-key")]
    key_file: Option<String>,
    token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PodContainerTarget {
    pub namespace: String,
    pub pod: String,
    pub container: String,
    pub service: String,
}

impl PodContainerTarget {
    pub fn key(&self) -> String {
        format!("{}/{}/{}", self.namespace, self.pod, self.container)
    }
}

/// Post-quantum TLS 1.3 provider for Kubernetes API log streaming: prefers Pure-PQ
/// `MLKEM1024` first and accepts NIST-approved `X25519MLKEM768` (for k3s Go apiserver),
/// refusing TLS <=1.2 and all classical-only key exchange groups (`X25519`, `P-256`, `P-384`).
fn k8s_pq_tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs;
    Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: vec![
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups: vec![
            aws_lc_rs::kx_group::MLKEM1024,
            aws_lc_rs::kx_group::X25519MLKEM768,
        ],
        ..aws_lc_rs::default_provider()
    })
}

impl K8sApiClient {
    /// Discovers a readable local kubeconfig without requiring root privileges.
    pub fn discover(explicit: Option<&Path>, home_dir: Option<&Path>) -> Option<PathBuf> {
        if let Some(p) = explicit {
            if p.is_file() {
                return Some(p.to_path_buf());
            }
        }
        if let Ok(env_kc) = std::env::var("KUBECONFIG") {
            for candidate in env_kc.split(':').filter(|s| !s.trim().is_empty()) {
                let p = PathBuf::from(candidate.trim());
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        if let Some(h) = home_dir {
            for rel in [".hanzo/kube.yml", ".kube/hanzo.yaml", ".kube/config"] {
                let p = h.join(rel);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        None
    }

    pub fn from_kubeconfig(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("read kubeconfig {}: {e}", path.display()))?;
        let kc: KubeConfig = serde_yaml::from_str(&raw)
            .map_err(|e| format!("parse kubeconfig {}: {e}", path.display()))?;

        let ctx = kc
            .contexts
            .iter()
            .find(|c| c.name == kc.current_context)
            .or_else(|| kc.contexts.first())
            .ok_or_else(|| "kubeconfig has no contexts".to_string())?;

        let cluster = kc
            .clusters
            .iter()
            .find(|c| c.name == ctx.context.cluster)
            .or_else(|| kc.clusters.first())
            .ok_or_else(|| format!("kubeconfig cluster {:?} not found", ctx.context.cluster))?;

        let user = kc
            .users
            .iter()
            .find(|u| u.name == ctx.context.user)
            .or_else(|| kc.users.first())
            .ok_or_else(|| format!("kubeconfig user {:?} not found", ctx.context.user))?;

        let (host, port) = parse_https_host_port(&cluster.cluster.server)?;
        let server_name = ServerName::try_from(host.clone())
            .map_err(|e| format!("invalid k8s server name {host:?}: {e}"))?;

        let ca_pem = load_kube_pem(
            cluster.cluster.ca_data.as_deref(),
            cluster.cluster.ca_file.as_deref(),
            "CA",
        )?;
        let mut roots = RootCertStore::empty();
        for item in CertificateDer::pem_slice_iter(&ca_pem) {
            let cert = item.map_err(|e| format!("parse k8s CA cert: {e}"))?;
            roots
                .add(cert)
                .map_err(|e| format!("add k8s CA cert: {e}"))?;
        }

        let provider = k8s_pq_tls_provider();
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("k8s TLS 1.3 protocol versions: {e}"))?
            .with_root_certificates(roots);

        let client_cfg = if user.user.cert_data.is_some() || user.user.cert_file.is_some() {
            let cert_pem = load_kube_pem(
                user.user.cert_data.as_deref(),
                user.user.cert_file.as_deref(),
                "client cert",
            )?;
            let key_pem = load_kube_pem(
                user.user.key_data.as_deref(),
                user.user.key_file.as_deref(),
                "client key",
            )?;
            let mut certs = Vec::new();
            for item in CertificateDer::pem_slice_iter(&cert_pem) {
                certs.push(item.map_err(|e| format!("parse k8s client cert: {e}"))?);
            }
            let key = PrivateKeyDer::from_pem_slice(&key_pem)
                .map_err(|e| format!("parse k8s client key: {e}"))?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| format!("k8s client cert rejected: {e}"))?
        } else {
            builder.with_no_client_auth()
        };

        Ok(Self {
            host,
            port,
            server_name,
            tls: TlsConnector::from(Arc::new(client_cfg)),
            bearer_token: user.user.token.clone().filter(|t| !t.trim().is_empty()),
        })
    }

    async fn connect(&self) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let addr = format!("{}:{}", self.host, self.port);
        let tcp = tokio::time::timeout(K8S_CONNECT_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("k8s connect {addr} timed out")))??;
        let _ = tcp.set_nodelay(true);
        tokio::time::timeout(
            K8S_CONNECT_TIMEOUT,
            self.tls.connect(self.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("k8s TLS handshake {addr} timed out")))?
    }

    fn build_get_request(&self, path: &str) -> String {
        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {}:{}\r\nAccept: application/json, text/plain\r\nConnection: close\r\n",
            self.host, self.port
        );
        if let Some(ref tok) = self.bearer_token {
            req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        req.push_str("\r\n");
        req
    }

    /// Performs an HTTPS GET request and parses the response body as JSON.
    pub async fn get_json(&self, path: &str) -> io::Result<serde_json::Value> {
        let mut stream = self.connect().await?;
        let req = self.build_get_request(path);
        tokio::time::timeout(K8S_REQUEST_TIMEOUT, stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "k8s write timed out"))??;

        let mut reader = BufReader::new(stream);
        let (status, headers) =
            tokio::time::timeout(K8S_REQUEST_TIMEOUT, read_http_response_head(&mut reader))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "k8s header read timed out"))??;
        if !(200..300).contains(&status) {
            return Err(io::Error::other(format!("k8s GET {path}: HTTP {status}")));
        }

        let body = tokio::time::timeout(
            K8S_REQUEST_TIMEOUT,
            read_http_body(&mut reader, &headers),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "k8s body read timed out"))??;

        serde_json::from_slice(&body)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("k8s JSON {path}: {e}")))
    }

    /// Resolves `o11y-ingest` dynamically from Kubernetes without hardcoded IPs:
    /// prefers a Ready pod IP on `node_name`, falling back to `Service/o11y-ingest` ClusterIP.
    pub async fn resolve_o11y_ingest_host(&self, namespace: &str, service: &str, node_name: &str) -> Option<String> {
        let ep_path = format!("/api/v1/namespaces/{namespace}/endpoints/{service}");
        if let Ok(ep) = self.get_json(&ep_path).await {
            let mut any_ip: Option<String> = None;
            if let Some(subsets) = ep.get("subsets").and_then(|v| v.as_array()) {
                for subset in subsets {
                    if let Some(addrs) = subset.get("addresses").and_then(|v| v.as_array()) {
                        for addr in addrs {
                            let Some(ip) = addr.get("ip").and_then(|v| v.as_str()) else {
                                continue;
                            };
                            if addr.get("nodeName").and_then(|v| v.as_str()) == Some(node_name) {
                                return Some(ip.to_string());
                            }
                            if any_ip.is_none() {
                                any_ip = Some(ip.to_string());
                            }
                        }
                    }
                }
            }
            if any_ip.is_some() {
                // Prefer Service ClusterIP over remote pod IP so kube-proxy load-balances cleanly.
                let svc_path = format!("/api/v1/namespaces/{namespace}/services/{service}");
                if let Ok(svc) = self.get_json(&svc_path).await {
                    if let Some(cip) = svc
                        .get("spec")
                        .and_then(|s| s.get("clusterIP"))
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty() && *s != "None")
                    {
                        return Some(cip.to_string());
                    }
                }
                return any_ip;
            }
        }

        let svc_path = format!("/api/v1/namespaces/{namespace}/services/{service}");
        if let Ok(svc) = self.get_json(&svc_path).await {
            if let Some(cip) = svc
                .get("spec")
                .and_then(|s| s.get("clusterIP"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty() && *s != "None")
            {
                return Some(cip.to_string());
            }
        }
        None
    }

    /// Lists all Running containers scheduled on `node_name` across all namespaces.
    pub async fn list_node_containers(&self, node_name: &str) -> io::Result<Vec<PodContainerTarget>> {
        let path = format!(
            "/api/v1/pods?fieldSelector=spec.nodeName%3D{},status.phase%3DRunning",
            percent_encode_query(node_name)
        );
        let val = self.get_json(&path).await?;
        let mut out = Vec::new();
        let Some(items) = val.get("items").and_then(|v| v.as_array()) else {
            return Ok(out);
        };
        for pod in items {
            let meta = match pod.get("metadata") {
                Some(m) => m,
                None => continue,
            };
            let ns = meta.get("namespace").and_then(|v| v.as_str()).unwrap_or("");
            let name = meta.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if ns.is_empty() || name.is_empty() {
                continue;
            }
            let Some(containers) = pod
                .get("spec")
                .and_then(|s| s.get("containers"))
                .and_then(|c| c.as_array())
            else {
                continue;
            };
            for c in containers {
                let cname = c.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if cname.is_empty() {
                    continue;
                }
                let service = derive_service_name(name, cname);
                let target = PodContainerTarget {
                    namespace: ns.to_string(),
                    pod: name.to_string(),
                    container: cname.to_string(),
                    service,
                };
                if !should_exclude_pod(&target) {
                    out.push(target);
                }
            }
        }
        Ok(out)
    }

    /// Opens a live streaming `pods/log?follow=true&timestamps=true` HTTP response reader.
    async fn open_log_stream(
        &self,
        target: &PodContainerTarget,
        since_time: &str,
    ) -> io::Result<(BufReader<tokio_rustls::client::TlsStream<TcpStream>>, bool)> {
        let path = format!(
            "/api/v1/namespaces/{}/pods/{}/log?container={}&follow=true&timestamps=true&sinceTime={}",
            percent_encode_query(&target.namespace),
            percent_encode_query(&target.pod),
            percent_encode_query(&target.container),
            percent_encode_query(since_time),
        );
        let mut stream = self.connect().await?;
        let req = self.build_get_request(&path);
        tokio::time::timeout(K8S_REQUEST_TIMEOUT, stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "k8s log stream write timed out"))??;

        let mut reader = BufReader::new(stream);
        let (status, headers) =
            tokio::time::timeout(K8S_REQUEST_TIMEOUT, read_http_response_head(&mut reader))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "k8s log stream header timed out"))??;
        if !(200..300).contains(&status) {
            return Err(io::Error::other(format!(
                "k8s log stream {}/{}/{}: HTTP {status}",
                target.namespace, target.pod, target.container
            )));
        }
        let chunked = headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        Ok((reader, chunked))
    }
}

/// Manages unprivileged Kubernetes API pod log streaming tasks for every pod on this node.
pub struct K8sPodLogCollector {
    k8s: K8sApiClient,
    node_name: String,
    checkpoint_path: PathBuf,
    client: O11yClient,
    checkpoints: Arc<StdMutex<HashMap<String, i64>>>,
}

impl K8sPodLogCollector {
    pub fn new(
        k8s: K8sApiClient,
        node_name: impl Into<String>,
        checkpoint_path: PathBuf,
        client: O11yClient,
    ) -> Self {
        let saved = load_checkpoints(&checkpoint_path);
        Self {
            k8s,
            node_name: node_name.into(),
            checkpoint_path,
            client,
            checkpoints: Arc::new(StdMutex::new(saved)),
        }
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        let mut active: HashMap<String, (watch::Sender<bool>, JoinHandle<()>)> = HashMap::new();
        let mut discover_tick = tokio::time::interval(POD_DISCOVER_INTERVAL);
        discover_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut save_tick = tokio::time::interval(CHECKPOINT_SAVE_INTERVAL);
        save_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                _ = save_tick.tick() => {
                    self.save_checkpoints();
                }
                _ = discover_tick.tick() => {
                    match self.k8s.list_node_containers(&self.node_name).await {
                        Ok(targets) => {
                            let wanted: HashSet<String> = targets.iter().map(PodContainerTarget::key).collect();

                            // Stop streams for pods no longer running on this node.
                            let gone: Vec<String> = active
                                .keys()
                                .filter(|k| !wanted.contains(*k))
                                .cloned()
                                .collect();
                            for k in gone {
                                if let Some((tx, handle)) = active.remove(&k) {
                                    let _ = tx.send(true);
                                    handle.abort();
                                }
                            }

                            // Reap finished tasks so they can be restarted if pod is still running.
                            let finished: Vec<String> = active
                                .iter()
                                .filter(|(_, (_, h))| h.is_finished())
                                .map(|(k, _)| k.clone())
                                .collect();
                            for k in finished {
                                active.remove(&k);
                            }

                            // Spawn streams for newly discovered containers.
                            for target in targets {
                                let key = target.key();
                                if active.contains_key(&key) {
                                    continue;
                                }
                                let (tx, rx) = watch::channel(false);
                                let k8s = self.k8s.clone();
                                let client = self.client.clone();
                                let node_name = self.node_name.clone();
                                let checkpoints = self.checkpoints.clone();
                                let handle = tokio::spawn(async move {
                                    stream_container_loop(k8s, target, node_name, client, checkpoints, rx).await;
                                });
                                active.insert(key, (tx, handle));
                            }
                            self.client.set_active_pod_streams(active.len());
                        }
                        Err(e) => {
                            eprintln!("hanzod-o11y: list node pods failed: {e}");
                        }
                    }
                }
            }
        }

        for (_, (tx, handle)) in active {
            let _ = tx.send(true);
            handle.abort();
        }
        self.client.set_active_pod_streams(0);
        self.save_checkpoints();
    }

    fn save_checkpoints(&self) {
        let snapshot: HashMap<String, i64> = match self.checkpoints.lock() {
            Ok(g) => g.clone(),
            Err(_) => return,
        };
        let Ok(raw) = serde_json::to_vec(&snapshot) else {
            return;
        };
        if let Some(dir) = self.checkpoint_path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let tmp = self.checkpoint_path.with_extension("json.tmp");
        if std::fs::write(&tmp, &raw).is_ok() {
            let _ = std::fs::rename(&tmp, &self.checkpoint_path);
        }
    }
}

async fn stream_container_loop(
    k8s: K8sApiClient,
    target: PodContainerTarget,
    node_name: String,
    client: O11yClient,
    checkpoints: Arc<StdMutex<HashMap<String, i64>>>,
    mut stop: watch::Receiver<bool>,
) {
    let key = target.key();
    let mut backoff = Duration::from_secs(1);

    loop {
        if *stop.borrow() {
            break;
        }

        let last_acked_ns = checkpoints
            .lock()
            .ok()
            .and_then(|g| g.get(&key).copied())
            .unwrap_or_else(|| now_unix_ns().saturating_sub(15_000_000_000));
        let since_rfc3339 = format_rfc3339_sec(last_acked_ns);

        match k8s.open_log_stream(&target, &since_rfc3339).await {
            Ok((reader, chunked)) => {
                backoff = Duration::from_secs(1);
                let _ = pump_log_stream(
                    reader,
                    chunked,
                    &target,
                    &node_name,
                    &client,
                    &checkpoints,
                    last_acked_ns,
                    &mut stop,
                )
                .await;
            }
            Err(_) => {
                // Container may still be starting or rotating; retry with bounded backoff.
            }
        }

        tokio::select! {
            _ = stop.changed() => {
                if *stop.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(backoff) => {
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

async fn pump_log_stream<R: AsyncBufReadExt + Unpin>(
    mut reader: R,
    chunked: bool,
    target: &PodContainerTarget,
    node_name: &str,
    client: &O11yClient,
    checkpoints: &Arc<StdMutex<HashMap<String, i64>>>,
    mut last_acked_ns: i64,
    stop: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    let mut stream_reader = ChunkedLineReader::new(&mut reader, chunked);
    let mut pending: Vec<LogRecord> = Vec::with_capacity(MAX_BATCH_RECORDS);
    let mut pending_bytes: usize = 0;
    let mut pending_max_ns: i64 = last_acked_ns;
    let mut flush_tick = tokio::time::interval(BATCH_FLUSH_INTERVAL);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = stop.changed() => {
                if *stop.borrow() {
                    break;
                }
            }
            _ = flush_tick.tick() => {
                if !pending.is_empty() {
                    if flush_records(target, node_name, client, &pending).await.is_ok() {
                        last_acked_ns = last_acked_ns.max(pending_max_ns);
                        if let Ok(mut g) = checkpoints.lock() {
                            g.insert(target.key(), last_acked_ns);
                        }
                        pending.clear();
                        pending_bytes = 0;
                    }
                }
            }
            line_res = stream_reader.next_line() => {
                match line_res? {
                    None => break,
                    Some(line) => {
                        let Some((ts_ns, mut body)) = parse_k8s_timestamp_line(&line) else {
                            continue;
                        };
                        if ts_ns <= last_acked_ns {
                            continue;
                        }
                        if body.len() > MAX_LINE_BYTES {
                            body.truncate(MAX_LINE_BYTES);
                        }
                        let (severity, sev_text, trace_id, span_id) = enrich_severity_and_trace(&body);
                        if should_drop_record(target, severity) {
                            pending_max_ns = pending_max_ns.max(ts_ns);
                            continue;
                        }
                        let mut attrs = BTreeMap::new();
                        attrs.insert("k8s.namespace.name".into(), serde_json::Value::String(target.namespace.clone()));
                        attrs.insert("k8s.pod.name".into(), serde_json::Value::String(target.pod.clone()));
                        attrs.insert("k8s.container.name".into(), serde_json::Value::String(target.container.clone()));
                        attrs.insert("k8s.node.name".into(), serde_json::Value::String(node_name.to_string()));

                        let rec_bytes = body.len() + trace_id.len() + span_id.len() + 256;
                        pending.push(LogRecord {
                            time_unix_ns: ts_ns,
                            observed_time_unix_ns: now_unix_ns(),
                            severity,
                            severity_text: sev_text,
                            body,
                            attributes: attrs,
                            trace_id,
                            span_id,
                            event_name: String::new(),
                        });
                        pending_bytes += rec_bytes;
                        pending_max_ns = pending_max_ns.max(ts_ns);

                        if pending.len() >= MAX_BATCH_RECORDS || pending_bytes >= MAX_BATCH_BYTES {
                            if flush_records(target, node_name, client, &pending).await.is_ok() {
                                last_acked_ns = last_acked_ns.max(pending_max_ns);
                                if let Ok(mut g) = checkpoints.lock() {
                                    g.insert(target.key(), last_acked_ns);
                                }
                                pending.clear();
                                pending_bytes = 0;
                            } else if pending_bytes > 2 * 1024 * 1024 {
                                // Bound memory strictly on prolonged ingest outage.
                                pending.clear();
                                pending_bytes = 0;
                            }
                        }
                    }
                }
            }
        }
    }

    if !pending.is_empty() && flush_records(target, node_name, client, &pending).await.is_ok() {
        last_acked_ns = last_acked_ns.max(pending_max_ns);
        if let Ok(mut g) = checkpoints.lock() {
            g.insert(target.key(), last_acked_ns);
        }
    }
    Ok(())
}

async fn flush_records(
    target: &PodContainerTarget,
    node_name: &str,
    client: &O11yClient,
    records: &[LogRecord],
) -> io::Result<()> {
    let batch = LogBatch {
        app_name: target.service.clone(),
        version: String::new(),
        resource: BTreeMap::from([
            ("service.name".into(), target.service.clone()),
            ("k8s.namespace.name".into(), target.namespace.clone()),
            ("k8s.pod.name".into(), target.pod.clone()),
            ("k8s.container.name".into(), target.container.clone()),
            ("k8s.node.name".into(), node_name.to_string()),
            ("deployment.environment".into(), "production".into()),
        ]),
        records: records.to_vec(),
    };
    client.send_logs(&batch).await
}

// ── Pod Filtering, Service Derivation, Severity & Trace Enrichment ───────────

pub fn should_exclude_pod(target: &PodContainerTarget) -> bool {
    matches!(target.service.as_str(), "o11y-agent" | "hanzo-cloud")
}

pub fn should_drop_record(target: &PodContainerTarget, severity: i32) -> bool {
    target.service == "datastore" && severity < 13
}

pub fn derive_service_name(pod: &str, container: &str) -> String {
    // Strip Deployment ReplicaSet + pod suffix: <name>-<8-10 hex/alnum>-<5 alnum>
    if let Some((rest, suffix)) = pod.rsplit_once('-') {
        if suffix.len() == 5 && suffix.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
            if let Some((base, rs)) = rest.rsplit_once('-') {
                if (8..=10).contains(&rs.len())
                    && rs.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                {
                    return base.to_string();
                }
            }
            // DaemonSet / Job suffix: <name>-<5 alnum>
            return rest.to_string();
        }
        // StatefulSet ordinal: <name>-<digits>
        if !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()) {
            return rest.to_string();
        }
    }
    if pod.is_empty() {
        container.to_string()
    } else {
        pod.to_string()
    }
}

pub fn enrich_severity_and_trace(body: &str) -> (i32, String, String, String) {
    let trimmed = body.trim();
    if trimmed.len() > 2 && trimmed.starts_with('{') && trimmed.ends_with('}') {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed) {
            let mut sev = (9, "INFO".to_string());
            for k in ["level", "severity", "lvl"] {
                if let Some(v) = map.get(k).and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    sev = normalize_level(v);
                    break;
                }
            }
            let mut trace_id = String::new();
            for k in ["trace_id", "traceId", "trace"] {
                if let Some(v) = map.get(k).and_then(|v| v.as_str()).filter(|s| s.len() >= 16) {
                    trace_id = v.to_string();
                    break;
                }
            }
            let mut span_id = String::new();
            for k in ["span_id", "spanId", "span"] {
                if let Some(v) = map.get(k).and_then(|v| v.as_str()).filter(|s| s.len() >= 8) {
                    span_id = v.to_string();
                    break;
                }
            }
            return (sev.0, sev.1, trace_id, span_id);
        }
    }

    let prefix_len = trimmed.len().min(160);
    // Walk to a valid UTF-8 boundary.
    let mut end = prefix_len;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let upper = trimmed[..end].to_ascii_uppercase();
    let (sev, text) = if upper.contains("FATAL") || upper.contains("PANIC") || upper.contains("<FATAL>") {
        (21, "FATAL")
    } else if upper.contains("ERROR") || upper.contains(" ERR ") || upper.contains("<ERROR>") {
        (17, "ERROR")
    } else if upper.contains("WARN") || upper.contains("<WARNING>") {
        (13, "WARN")
    } else if upper.contains("<INFORMATION>")
        || upper.contains(" INFO ")
        || upper.contains("LEVEL=INFO")
        || upper.contains("[INFO]")
    {
        (9, "INFO")
    } else if upper.contains("DEBUG") || upper.contains("<DEBUG>") {
        (5, "DEBUG")
    } else if upper.contains("<TRACE>") {
        (1, "TRACE")
    } else {
        (9, "INFO")
    };
    (sev, text.to_string(), String::new(), String::new())
}

fn normalize_level(raw: &str) -> (i32, String) {
    match raw.trim().to_ascii_lowercase().as_str() {
        "trace" => (1, "TRACE".into()),
        "debug" | "dbg" => (5, "DEBUG".into()),
        "info" | "inf" => (9, "INFO".into()),
        "warn" | "warning" | "wrn" => (13, "WARN".into()),
        "error" | "err" => (17, "ERROR".into()),
        "fatal" | "panic" | "crit" | "critical" | "dpanic" => (21, "FATAL".into()),
        _ => (9, "INFO".into()),
    }
}

// ── Minimal HTTP/1.1 + Chunked Reader & RFC3339 Helpers ──────────────────────

struct ChunkedLineReader<R> {
    reader: R,
    chunked: bool,
    chunk_remaining: usize,
    eof: bool,
    pending: Vec<u8>,
}

impl<R: AsyncBufReadExt + Unpin> ChunkedLineReader<R> {
    fn new(reader: R, chunked: bool) -> Self {
        Self {
            reader,
            chunked,
            chunk_remaining: 0,
            eof: false,
            pending: Vec::with_capacity(4096),
        }
    }

    async fn next_line(&mut self) -> io::Result<Option<String>> {
        loop {
            if let Some(nl) = self.pending.iter().position(|&b| b == b'\n') {
                let mut line_bytes: Vec<u8> = self.pending.drain(..=nl).collect();
                while matches!(line_bytes.last(), Some(b'\n' | b'\r')) {
                    line_bytes.pop();
                }
                return Ok(Some(String::from_utf8_lossy(&line_bytes).into_owned()));
            }
            if self.eof {
                if self.pending.is_empty() {
                    return Ok(None);
                }
                let rem = std::mem::take(&mut self.pending);
                return Ok(Some(String::from_utf8_lossy(&rem).into_owned()));
            }

            if !self.chunked {
                let mut line = String::new();
                let n = self.reader.read_line(&mut line).await?;
                if n == 0 {
                    self.eof = true;
                    continue;
                }
                while matches!(line.as_bytes().last(), Some(b'\n' | b'\r')) {
                    line.pop();
                }
                return Ok(Some(line));
            }

            // Chunked transfer encoding.
            if self.chunk_remaining == 0 {
                let mut size_line = String::new();
                let n = self.reader.read_line(&mut size_line).await?;
                if n == 0 {
                    self.eof = true;
                    continue;
                }
                let hex = size_line
                    .trim()
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim();
                let sz = usize::from_str_radix(hex, 16).map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("invalid chunk size {hex:?}: {e}"))
                })?;
                if sz == 0 {
                    // Drain trailing CRLF.
                    let mut trailer = String::new();
                    let _ = self.reader.read_line(&mut trailer).await;
                    self.eof = true;
                    continue;
                }
                self.chunk_remaining = sz;
            }

            let to_read = self.chunk_remaining.min(8192);
            let mut buf = vec![0u8; to_read];
            let n = self.reader.read(&mut buf).await?;
            if n == 0 {
                self.eof = true;
                continue;
            }
            self.chunk_remaining -= n;
            self.pending.extend_from_slice(&buf[..n]);
            if self.pending.len() > MAX_LINE_BYTES * 2 {
                // Prevent unbounded growth on lines without newlines.
                let chunk = std::mem::take(&mut self.pending);
                return Ok(Some(String::from_utf8_lossy(&chunk).into_owned()));
            }
            if self.chunk_remaining == 0 {
                let mut crlf = [0u8; 2];
                let _ = self.reader.read_exact(&mut crlf).await;
            }
        }
    }
}

async fn read_http_response_head<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
) -> io::Result<(u16, HashMap<String, String>)> {
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line).await?;
    if n == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty HTTP response"));
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("bad HTTP status: {status_line:?}")))?;

    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Ok((status, headers))
}

async fn read_http_body<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    headers: &HashMap<String, String>,
) -> io::Result<Vec<u8>> {
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        let mut out = Vec::new();
        loop {
            let mut size_line = String::new();
            let n = reader.read_line(&mut size_line).await?;
            if n == 0 {
                break;
            }
            let hex = size_line.trim().split(';').next().unwrap_or("").trim();
            let sz = usize::from_str_radix(hex, 16)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("chunk size: {e}")))?;
            if sz == 0 {
                break;
            }
            let mut chunk = vec![0u8; sz];
            reader.read_exact(&mut chunk).await?;
            out.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf).await;
        }
        return Ok(out);
    }

    if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        let mut out = vec![0u8; len];
        reader.read_exact(&mut out).await?;
        return Ok(out);
    }

    let mut out = Vec::new();
    reader.read_to_end(&mut out).await?;
    Ok(out)
}

fn load_kube_pem(b64_data: Option<&str>, file_path: Option<&str>, label: &str) -> Result<Vec<u8>, String> {
    if let Some(b64) = b64_data.filter(|s| !s.trim().is_empty()) {
        return B64
            .decode(b64.trim())
            .map_err(|e| format!("decode kubeconfig {label}: {e}"));
    }
    if let Some(p) = file_path.filter(|s| !s.trim().is_empty()) {
        return std::fs::read(p).map_err(|e| format!("read kubeconfig {label} {p}: {e}"));
    }
    Err(format!("kubeconfig missing {label}"))
}

fn parse_https_host_port(url: &str) -> Result<(String, u16), String> {
    let rest = url
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| format!("kubeconfig server must be https://, got {url:?}"))?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some(bracket_end) = authority.find(']') {
        let host = authority[1..bracket_end].to_string();
        let port = authority[bracket_end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(443);
        return Ok((host, port));
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("invalid port in server {url:?}"))?;
        Ok((h.to_string(), port))
    } else {
        Ok((authority.to_string(), 443))
    }
}

fn percent_encode_query(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn load_checkpoints(path: &Path) -> HashMap<String, i64> {
    std::fs::read(path)
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default()
}

/// Parses `<RFC3339Nano> <body>` returned by Kubernetes `pods/log?timestamps=true`.
pub fn parse_k8s_timestamp_line(line: &str) -> Option<(i64, String)> {
    let (ts_str, body) = line.split_once(' ')?;
    let ts_ns = parse_rfc3339_ns(ts_str).unwrap_or_else(now_unix_ns);
    Some((ts_ns, body.to_string()))
}

/// Parses an RFC3339 / RFC3339Nano UTC or offset timestamp into Unix nanoseconds.
pub fn parse_rfc3339_ns(s: &str) -> Option<i64> {
    // Expected: YYYY-MM-DDTHH:MM:SS[.fffffffff](Z|+HH:MM|-HH:MM)
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let min: i64 = s[14..16].parse().ok()?;
    let sec: i64 = s[17..19].parse().ok()?;

    let rest = &s[19..];
    let (frac_ns, tz_part) = if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot
            .bytes()
            .take_while(|c| c.is_ascii_digit())
            .count();
        let digits = &after_dot[..digits_len];
        let mut ns: i64 = 0;
        let mut scale = 100_000_000i64;
        for ch in digits.bytes().take(9) {
            ns += (ch - b'0') as i64 * scale;
            scale /= 10;
        }
        (ns, &after_dot[digits_len..])
    } else {
        (0, rest)
    };

    let tz_offset_secs: i64 = if tz_part == "Z" || tz_part == "z" {
        0
    } else if tz_part.len() == 6 && (tz_part.starts_with('+') || tz_part.starts_with('-')) && &tz_part[3..4] == ":" {
        let sign = if tz_part.starts_with('+') { 1 } else { -1 };
        let oh: i64 = tz_part[1..3].parse().ok()?;
        let om: i64 = tz_part[4..6].parse().ok()?;
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3600 + min * 60 + sec - tz_offset_secs;
    Some(secs.saturating_mul(1_000_000_000).saturating_add(frac_ns))
}

/// Formats Unix nanoseconds as an RFC3339 UTC second string (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339_sec(unix_ns: i64) -> String {
    let secs = (unix_ns / 1_000_000_000).max(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

// Howard Hinnant's civil-from-days / days-from-civil algorithms (proleptic Gregorian).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    (y, m as u32, d as u32)
}

#[allow(dead_code)]
fn _system_time_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_roundtrip_and_nanos() {
        let ns = parse_rfc3339_ns("2026-12-21T20:30:45.123456789Z").unwrap();
        assert_eq!(format_rfc3339_sec(ns), "2026-12-21T20:30:45Z");
        assert_eq!(ns % 1_000_000_000, 123_456_789);
        assert_eq!(parse_rfc3339_ns("1970-01-01T00:00:00Z"), Some(0));
    }

    #[test]
    fn service_name_and_filters() {
        assert_eq!(
            derive_service_name("hanzo-cloud-5fc55784f9-hm5sq", "cloud"),
            "hanzo-cloud"
        );
        assert_eq!(derive_service_name("datastore-0", "datastore"), "datastore");
        assert_eq!(derive_service_name("o11y-agent-2wwcg", "o11y-agent"), "o11y-agent");

        let ds = PodContainerTarget {
            namespace: "hanzo".into(),
            pod: "datastore-0".into(),
            container: "datastore".into(),
            service: "datastore".into(),
        };
        assert!(!should_exclude_pod(&ds));
        assert!(should_drop_record(&ds, 9));
        assert!(!should_drop_record(&ds, 13));

        let cloud = PodContainerTarget {
            namespace: "hanzo".into(),
            pod: "hanzo-cloud-5fc55784f9-hm5sq".into(),
            container: "cloud".into(),
            service: "hanzo-cloud".into(),
        };
        assert!(should_exclude_pod(&cloud));
    }

    #[test]
    fn json_and_plain_severity_enrichment() {
        let (sev, txt, tid, sid) = enrich_severity_and_trace(
            r#"{"level":"error","msg":"boom","trace_id":"0123456789abcdef0123456789abcdef","span_id":"0123456789abcdef"}"#,
        );
        assert_eq!(sev, 17);
        assert_eq!(txt, "ERROR");
        assert_eq!(tid, "0123456789abcdef0123456789abcdef");
        assert_eq!(sid, "0123456789abcdef");

        let (sev2, txt2, _, _) = enrich_severity_and_trace("2026.12.21 <Information> clickhouse ok");
        assert_eq!(sev2, 9);
        assert_eq!(txt2, "INFO");
    }

    #[tokio::test]
    async fn chunked_line_reader_reassembles_lines() {
        let c1 = b"2026-12-21T00:00:";
        let c2 = b"00Z hello\n2026-12-";
        let c3 = b"21T00:00:01Z ok\n";
        let mut raw = Vec::new();
        for c in [&c1[..], &c2[..], &c3[..]] {
            raw.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
            raw.extend_from_slice(c);
            raw.extend_from_slice(b"\r\n");
        }
        raw.extend_from_slice(b"0\r\n\r\n");
        let mut cursor = BufReader::new(&raw[..]);
        let mut r = ChunkedLineReader::new(&mut cursor, true);
        assert_eq!(r.next_line().await.unwrap().as_deref(), Some("2026-12-21T00:00:00Z hello"));
        assert_eq!(r.next_line().await.unwrap().as_deref(), Some("2026-12-21T00:00:01Z ok"));
        assert_eq!(r.next_line().await.unwrap(), None);
    }

    #[test]
    fn k8s_pq_tls_provider_prefers_mlkem1024_and_forbids_classical_curves() {
        let provider = k8s_pq_tls_provider();
        let groups: Vec<rustls::NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups,
            vec![
                rustls::NamedGroup::MLKEM1024,
                rustls::NamedGroup::X25519MLKEM768,
            ]
        );
        assert!(provider
            .cipher_suites
            .iter()
            .all(|s| s.version() == &rustls::version::TLS13));
    }
}

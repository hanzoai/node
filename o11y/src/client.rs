// Copyright (C) 2025-2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Auto-reconnecting Pure-PQ ZAP telemetry client (`:4317` spans, `:4318` logs, `:4319` metrics).

use crate::pqtls::{build_pure_pq_client_connector, verify_negotiated_client_tls, PurePqTlsConfig};
use crate::wire::{
    decode_node_id_handshake, encode_batch_frame, encode_node_id_handshake, read_le_frame,
    write_le_frame, write_le_frame_with_buf, LogBatch, LogRecord, MetricBatch, MetricFamily, Span,
    SpanBatch, MSG_LOG_BATCH, MSG_METRIC_BATCH, MSG_SPAN_BATCH,
};
use rustls_pki_types::ServerName;
use serde::Serialize;
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::TlsConnector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SEND_TIMEOUT: Duration = Duration::from_secs(5);

pub type TargetResolver = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = Option<String>> + Send>> + Send + Sync,
>;

#[derive(Debug, Clone, Serialize)]
pub struct O11yStats {
    pub status: &'static str,
    pub node: String,
    pub pq_tls: bool,
    pub ingest_host: Option<String>,
    pub spans_sent: u64,
    pub logs_sent: u64,
    pub metrics_sent: u64,
    pub send_errors: u64,
    pub active_pod_streams: usize,
    pub uptime_seconds: u64,
}

trait ZapStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ZapStream for T {}

enum Transport {
    PurePq {
        connector: TlsConnector,
        server_name: ServerName<'static>,
    },
    #[cfg(test)]
    PlaintextLoopback,
}

struct ZapSender {
    static_addr: Option<String>,
    port: u16,
    msg_type: u16,
    node_id: String,
    transport: Transport,
    resolver: Option<TargetResolver>,
    last_host: Arc<StdMutex<Option<String>>>,
    conn: AsyncMutex<Option<(String, Box<dyn ZapStream>, Vec<u8>)>>,
    sent: AtomicU64,
    errors: AtomicU64,
}

impl ZapSender {
    fn new(
        static_addr: Option<String>,
        port: u16,
        msg_type: u16,
        node_id: String,
        transport: Transport,
        resolver: Option<TargetResolver>,
        last_host: Arc<StdMutex<Option<String>>>,
    ) -> Self {
        Self {
            static_addr,
            port,
            msg_type,
            node_id,
            transport,
            resolver,
            last_host,
            conn: AsyncMutex::new(None),
            sent: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }

    async fn resolve_addr(&self) -> io::Result<String> {
        if let Some(ref addr) = self.static_addr {
            if !addr.trim().is_empty() {
                if let Ok(mut g) = self.last_host.lock() {
                    *g = Some(addr.clone());
                }
                return Ok(addr.clone());
            }
        }
        if let Some(ref resolver) = self.resolver {
            if let Some(host) = resolver().await {
                if let Ok(mut g) = self.last_host.lock() {
                    *g = Some(host.clone());
                }
                let addr = if host.contains(':') {
                    host
                } else {
                    format!("{host}:{}", self.port)
                };
                return Ok(addr);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            format!("o11y ingest address unavailable for port {}", self.port),
        ))
    }

    async fn connect(&self) -> io::Result<(String, Box<dyn ZapStream>)> {
        let addr = self.resolve_addr().await?;
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("connect {addr} timed out")))??;
        let _ = tcp.set_nodelay(true);

        let mut stream: Box<dyn ZapStream> = match &self.transport {
            Transport::PurePq {
                connector,
                server_name,
            } => {
                let tls = tokio::time::timeout(
                    CONNECT_TIMEOUT,
                    connector.connect(server_name.clone(), tcp),
                )
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, format!("PQ TLS handshake {addr} timed out"))
                })??;
                verify_negotiated_client_tls(tls.get_ref().1).map_err(|e| {
                    io::Error::new(io::ErrorKind::PermissionDenied, e)
                })?;
                Box::new(tls)
            }
            #[cfg(test)]
            Transport::PlaintextLoopback => Box::new(tcp),
        };

        // ZAP v2 NodeID handshake: client -> server, server -> client.
        let hs = encode_node_id_handshake(&self.node_id);
        tokio::time::timeout(CONNECT_TIMEOUT, write_le_frame(&mut stream, &hs))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "zap handshake write timed out"))??;

        let peer_hs = tokio::time::timeout(CONNECT_TIMEOUT, read_le_frame(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "zap handshake read timed out"))??
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "zap handshake EOF"))?;

        if decode_node_id_handshake(&peer_hs).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid ZAP peer handshake",
            ));
        }

        Ok((addr, stream))
    }

    async fn send_json<T: Serialize>(&self, value: &T, count: u64) -> io::Result<()> {
        let payload = serde_json::to_vec(value).map_err(|e| {
            self.errors.fetch_add(1, Ordering::Relaxed);
            io::Error::new(io::ErrorKind::InvalidData, e)
        })?;
        let frame = encode_batch_frame(self.msg_type, &payload);

        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            match self.connect().await {
                Ok((addr, stream)) => *guard = Some((addr, stream, Vec::with_capacity(4096))),
                Err(e) => {
                    self.errors.fetch_add(1, Ordering::Relaxed);
                    return Err(e);
                }
            }
        }

        let write_res = {
            let (_, stream, scratch) = guard.as_mut().expect("connected");
            tokio::time::timeout(
                SEND_TIMEOUT,
                write_le_frame_with_buf(stream, &frame, scratch),
            )
            .await
        };

        match write_res {
            Ok(Ok(())) => {
                self.sent.fetch_add(count, Ordering::Relaxed);
                Ok(())
            }
            first_err => {
                // One reconnect retry so rolling hanzo-cloud pods transition seamlessly.
                *guard = None;
                let (addr, stream) = match self.connect().await {
                    Ok(c) => c,
                    Err(ce) => {
                        self.errors.fetch_add(1, Ordering::Relaxed);
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            format!("send failed ({first_err:?}); reconnect failed: {ce}"),
                        ));
                    }
                };
                *guard = Some((addr, stream, Vec::with_capacity(4096)));
                let (_, stream, scratch) = guard.as_mut().expect("reconnected");
                match tokio::time::timeout(
                    SEND_TIMEOUT,
                    write_le_frame_with_buf(stream, &frame, scratch),
                )
                .await
                {
                    Ok(Ok(())) => {
                        self.sent.fetch_add(count, Ordering::Relaxed);
                        Ok(())
                    }
                    Ok(Err(e)) => {
                        *guard = None;
                        self.errors.fetch_add(1, Ordering::Relaxed);
                        Err(e)
                    }
                    Err(_) => {
                        *guard = None;
                        self.errors.fetch_add(1, Ordering::Relaxed);
                        Err(io::Error::new(io::ErrorKind::TimedOut, "zap retry send timed out"))
                    }
                }
            }
        }
    }

    async fn close(&self) {
        let mut guard = self.conn.lock().await;
        *guard = None;
    }
}

/// Cloneable native Rust Pure-PQ ZAP observability client.
#[derive(Clone)]
pub struct O11yClient {
    inner: Arc<O11yClientInner>,
}

struct O11yClientInner {
    app_name: String,
    version: String,
    node_name: String,
    pq_tls: bool,
    started_at: Instant,
    ingest_host: Arc<StdMutex<Option<String>>>,
    active_pod_streams: Arc<AtomicUsize>,
    spans: ZapSender,
    logs: ZapSender,
    metrics: ZapSender,
}

impl O11yClient {
    /// Creates a new fail-closed Pure-PQ mTLS 1.3 ZAP client (`ML-KEM-1024` + `ML-DSA`).
    pub fn new_pure_pq(
        app_name: impl Into<String>,
        version: impl Into<String>,
        node_name: impl Into<String>,
        spans_addr: Option<String>,
        logs_addr: Option<String>,
        metrics_addr: Option<String>,
        tls_cfg: &PurePqTlsConfig,
        resolver: Option<TargetResolver>,
    ) -> Result<Self, String> {
        let (connector, server_name) = build_pure_pq_client_connector(tls_cfg)?;
        let node = node_name.into();
        let ingest_host = Arc::new(StdMutex::new(None));

        let mk_transport = || Transport::PurePq {
            connector: connector.clone(),
            server_name: server_name.clone(),
        };

        Ok(Self {
            inner: Arc::new(O11yClientInner {
                app_name: app_name.into(),
                version: version.into(),
                node_name: node.clone(),
                pq_tls: true,
                started_at: Instant::now(),
                ingest_host: ingest_host.clone(),
                active_pod_streams: Arc::new(AtomicUsize::new(0)),
                spans: ZapSender::new(
                    spans_addr,
                    4317,
                    MSG_SPAN_BATCH,
                    format!("hanzod-o11y-spans-{node}"),
                    mk_transport(),
                    resolver.clone(),
                    ingest_host.clone(),
                ),
                logs: ZapSender::new(
                    logs_addr,
                    4318,
                    MSG_LOG_BATCH,
                    format!("hanzod-o11y-logs-{node}"),
                    mk_transport(),
                    resolver.clone(),
                    ingest_host.clone(),
                ),
                metrics: ZapSender::new(
                    metrics_addr,
                    4319,
                    MSG_METRIC_BATCH,
                    format!("hanzod-o11y-metrics-{node}"),
                    mk_transport(),
                    resolver,
                    ingest_host,
                ),
            }),
        })
    }

    #[cfg(test)]
    pub(crate) fn new_plaintext_loopback(
        node_name: impl Into<String>,
        spans_addr: String,
        logs_addr: String,
        metrics_addr: String,
    ) -> Self {
        let node = node_name.into();
        let ingest_host = Arc::new(StdMutex::new(Some("127.0.0.1".into())));
        Self {
            inner: Arc::new(O11yClientInner {
                app_name: "test".into(),
                version: "0.1.0".into(),
                node_name: node.clone(),
                pq_tls: false,
                started_at: Instant::now(),
                ingest_host: ingest_host.clone(),
                active_pod_streams: Arc::new(AtomicUsize::new(0)),
                spans: ZapSender::new(
                    Some(spans_addr),
                    4317,
                    MSG_SPAN_BATCH,
                    format!("test-spans-{node}"),
                    Transport::PlaintextLoopback,
                    None,
                    ingest_host.clone(),
                ),
                logs: ZapSender::new(
                    Some(logs_addr),
                    4318,
                    MSG_LOG_BATCH,
                    format!("test-logs-{node}"),
                    Transport::PlaintextLoopback,
                    None,
                    ingest_host.clone(),
                ),
                metrics: ZapSender::new(
                    Some(metrics_addr),
                    4319,
                    MSG_METRIC_BATCH,
                    format!("test-metrics-{node}"),
                    Transport::PlaintextLoopback,
                    None,
                    ingest_host,
                ),
            }),
        }
    }

    pub fn node_name(&self) -> &str {
        &self.inner.node_name
    }

    pub fn set_active_pod_streams(&self, count: usize) {
        self.inner.active_pod_streams.store(count, Ordering::Relaxed);
    }

    pub async fn send_spans(&self, batch: &SpanBatch) -> io::Result<()> {
        if batch.spans.is_empty() {
            return Ok(());
        }
        self.inner
            .spans
            .send_json(batch, batch.spans.len() as u64)
            .await
    }

    pub async fn send_logs(&self, batch: &LogBatch) -> io::Result<()> {
        if batch.records.is_empty() {
            return Ok(());
        }
        self.inner
            .logs
            .send_json(batch, batch.records.len() as u64)
            .await
    }

    pub async fn send_metrics(&self, batch: &MetricBatch) -> io::Result<()> {
        if batch.families.is_empty() {
            return Ok(());
        }
        let count: u64 = batch.families.iter().map(|f| f.metrics.len() as u64).sum();
        self.inner.metrics.send_json(batch, count).await
    }

    /// Ergonomic non-blocking span emit for Rust callers (`hanzod`, `hanzo-engine`, `hanzo-gen`).
    pub fn emit_span(&self, span: Span) {
        let client = self.clone();
        let batch = SpanBatch {
            app_name: self.inner.app_name.clone(),
            version: self.inner.version.clone(),
            resource: self.default_resource(),
            spans: vec![span],
        };
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = client.send_spans(&batch).await;
            });
        }
    }

    /// Ergonomic non-blocking log emit for Rust callers.
    pub fn emit_log(&self, mut record: LogRecord) {
        let now = now_unix_ns();
        if record.time_unix_ns == 0 {
            record.time_unix_ns = now;
        }
        if record.observed_time_unix_ns == 0 {
            record.observed_time_unix_ns = now;
        }
        let client = self.clone();
        let batch = LogBatch {
            app_name: self.inner.app_name.clone(),
            version: self.inner.version.clone(),
            resource: self.default_resource(),
            records: vec![record],
        };
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = client.send_logs(&batch).await;
            });
        }
    }

    /// Ergonomic non-blocking metric emit for Rust callers.
    pub fn emit_metric(&self, family: MetricFamily) {
        let client = self.clone();
        let batch = MetricBatch {
            app_name: self.inner.app_name.clone(),
            version: self.inner.version.clone(),
            resource: self.default_resource(),
            timestamp_ns: now_unix_ns(),
            families: vec![family],
        };
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = client.send_metrics(&batch).await;
            });
        }
    }

    pub fn stats(&self) -> O11yStats {
        let ingest_host = self
            .inner
            .ingest_host
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let errors = self.inner.spans.errors.load(Ordering::Relaxed)
            + self.inner.logs.errors.load(Ordering::Relaxed)
            + self.inner.metrics.errors.load(Ordering::Relaxed);
        O11yStats {
            status: "ok",
            node: self.inner.node_name.clone(),
            pq_tls: self.inner.pq_tls,
            ingest_host,
            spans_sent: self.inner.spans.sent.load(Ordering::Relaxed),
            logs_sent: self.inner.logs.sent.load(Ordering::Relaxed),
            metrics_sent: self.inner.metrics.sent.load(Ordering::Relaxed),
            send_errors: errors,
            active_pod_streams: self.inner.active_pod_streams.load(Ordering::Relaxed),
            uptime_seconds: self.inner.started_at.elapsed().as_secs(),
        }
    }

    pub async fn close(&self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                self.inner.spans.close(),
                self.inner.logs.close(),
                self.inner.metrics.close(),
            );
        })
        .await;
    }

    fn default_resource(&self) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("service.name".into(), self.inner.app_name.clone()),
            ("k8s.node.name".into(), self.inner.node_name.clone()),
            ("host.name".into(), self.inner.node_name.clone()),
            ("deployment.environment".into(), "production".into()),
        ])
    }
}

pub fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{decode_batch_frame, Metric};
    use tokio::net::TcpListener;

    async fn spawn_mock_zap_server() -> (String, tokio::sync::oneshot::Receiver<(u16, Vec<u8>)>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let hs = read_le_frame(&mut sock).await.unwrap().unwrap();
            assert!(decode_node_id_handshake(&hs).is_some());
            write_le_frame(&mut sock, &encode_node_id_handshake("mock-o11y"))
                .await
                .unwrap();
            let frame = read_le_frame(&mut sock).await.unwrap().unwrap();
            let decoded = decode_batch_frame(&frame).unwrap();
            let _ = tx.send(decoded);
        });
        (addr, rx)
    }

    #[tokio::test]
    async fn client_sends_logs_and_metrics_over_zap_wire() {
        let (spans_addr, _spans_rx) = spawn_mock_zap_server().await;
        let (logs_addr, logs_rx) = spawn_mock_zap_server().await;
        let (metrics_addr, metrics_rx) = spawn_mock_zap_server().await;

        let client = O11yClient::new_plaintext_loopback("test-node", spans_addr, logs_addr, metrics_addr);

        let log_batch = LogBatch {
            app_name: "hanzod".into(),
            records: vec![LogRecord {
                time_unix_ns: 42,
                severity: 9,
                severity_text: "INFO".into(),
                body: "native rust log".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        client.send_logs(&log_batch).await.unwrap();
        let (msg_type, raw) = logs_rx.await.unwrap();
        assert_eq!(msg_type, MSG_LOG_BATCH);
        let decoded: LogBatch = serde_json::from_slice(&raw).unwrap();
        assert_eq!(decoded, log_batch);

        let metric_batch = MetricBatch {
            app_name: "hanzod".into(),
            timestamp_ns: 99,
            families: vec![MetricFamily {
                name: "o11y_agent_up".into(),
                help: "up".into(),
                metric_type: "gauge".into(),
                metrics: vec![Metric {
                    labels: BTreeMap::from([("k8s.node.name".into(), "test-node".into())]),
                    value: Some(1.0),
                    ..Default::default()
                }],
            }],
            ..Default::default()
        };
        client.send_metrics(&metric_batch).await.unwrap();
        let (mtype, mraw) = metrics_rx.await.unwrap();
        assert_eq!(mtype, MSG_METRIC_BATCH);
        let mdecoded: MetricBatch = serde_json::from_slice(&mraw).unwrap();
        assert_eq!(mdecoded, metric_batch);

        let st = client.stats();
        assert_eq!(st.logs_sent, 1);
        assert_eq!(st.metrics_sent, 1);
        assert_eq!(st.send_errors, 0);
    }

    #[tokio::test]
    async fn client_close_is_bounded_when_lane_lock_is_held() {
        let client = O11yClient::new_plaintext_loopback(
            "test-node",
            "127.0.0.1:1".into(),
            "127.0.0.1:1".into(),
            "127.0.0.1:1".into(),
        );
        let _held = client.inner.spans.conn.lock().await;
        let started = std::time::Instant::now();
        client.close().await;
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "O11yClient::close must stay bounded when a lane lock is held"
        );
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Native HA Prometheus `/metrics`, `/healthz` and `/readyz` HTTP server (`:2381`) and
//! transport-agnostic [`HaServerHandle`] lifecycle manager.
//!
//! Pure-PQ Quasar ZAP native — zero `tonic`, zero `prost`, zero gRPC/etcd dependencies.

use crate::ha::backend::{BackendStatus, StorageBackend};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio::task::JoinHandle;

/// Binds a TCP listener with `SO_REUSEADDR=1` so rapid restarts never hit
/// `EADDRINUSE` on lingering `TIME_WAIT` connections from k3s or metrics scrapes.
pub async fn bind_reuseaddr(listen_addr: &str) -> Result<TcpListener, String> {
    let mut addrs = tokio::net::lookup_host(listen_addr)
        .await
        .map_err(|e| format!("resolve {listen_addr}: {e}"))?;
    let addr = addrs
        .next()
        .ok_or_else(|| format!("unresolvable bind address {listen_addr:?}"))?;
    let sock = if addr.is_ipv6() {
        TcpSocket::new_v6()
    } else {
        TcpSocket::new_v4()
    }
    .map_err(|e| format!("socket {listen_addr}: {e}"))?;
    sock.set_reuseaddr(true)
        .map_err(|e| format!("reuseaddr {listen_addr}: {e}"))?;
    sock.bind(addr)
        .map_err(|e| format!("bind {listen_addr}: {e}"))?;
    sock.listen(1024)
        .map_err(|e| format!("listen {listen_addr}: {e}"))
}

/// True when a metrics bind address explicitly disables the loopback HTTP listener
/// (empty string, `0`, `false`, `off`, `none`, or `disabled`).
pub(crate) fn is_metrics_addr_disabled(addr: &str) -> bool {
    let t = addr.trim();
    t.is_empty()
        || matches!(
            t.to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "none" | "disabled"
        )
}

pub struct HaServerHandle {
    pub metrics_addr: Option<SocketAddr>,
    metrics_task: Option<JoinHandle<()>>,
    #[cfg(unix)]
    pub(super) bootstrap: Option<super::bootstrap_zap::Server>,
}

impl HaServerHandle {
    pub(super) async fn metrics_only(
        backend: Arc<dyn StorageBackend>,
        metrics_addr: &str,
    ) -> Result<Self, String> {
        let (bound_metrics, metrics_task) = if !is_metrics_addr_disabled(metrics_addr) {
            let mln = bind_reuseaddr(metrics_addr)
                .await
                .map_err(|e| format!("ha metrics {e}"))?;
            let local = mln.local_addr().ok();
            let task = tokio::spawn(async move {
                serve_metrics_http(mln, backend).await;
            });
            (local, Some(task))
        } else {
            (None, None)
        };

        Ok(Self {
            metrics_addr: bound_metrics,
            metrics_task,
            #[cfg(unix)]
            bootstrap: None,
        })
    }

    pub async fn stop(mut self) {
        if let Some(mt) = self.metrics_task.take() {
            mt.abort();
        }
    }
}

impl Drop for HaServerHandle {
    fn drop(&mut self) {
        if let Some(task) = self.metrics_task.take() {
            task.abort();
        }
    }
}

// ── Metrics & Healthz HTTP Server (:2381) ────────────────────────────────────

async fn serve_metrics_http(ln: TcpListener, backend: Arc<dyn StorageBackend>) {
    loop {
        let Ok((mut stream, _)) = ln.accept().await else {
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        };
        let b = Arc::clone(&backend);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await
            else {
                return;
            };
            if n == 0 {
                return;
            }
            let req_line = std::str::from_utf8(&buf[..n])
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("");
            let path = req_line.split_whitespace().nth(1).unwrap_or("/");
            let Ok(st) = tokio::task::spawn_blocking(move || b.status()).await else {
                return;
            };
            let (status_line, content_type, body) = response(path, &st);
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });
    }
}

fn response(path: &str, st: &BackendStatus) -> (&'static str, &'static str, String) {
    match path {
        "/healthz" | "/readyz" => {
            let ok = if path == "/readyz" {
                st.ready()
            } else {
                st.has_quorum
            };
            let code = if ok {
                "200 OK"
            } else {
                "503 Service Unavailable"
            };
            let json = serde_json::json!({
                "ok": ok,
                "backend": st.backend,
                "storage_engine": if st.storage_engine.is_empty() { "zapdb-3" } else { st.storage_engine.as_str() },
                "node_id": st.node_id,
                "writer_id": st.writer_id,
                "has_quorum": st.has_quorum,
                "term": st.term,
                "current_revision": st.current_revision,
                "compact_revision": st.compact_revision,
                "alive_peers": st.alive_peers,
                "db_size": st.db_size,
                "last_sync_error": st.last_sync_error,
                "sync_failures": st.sync_failures,
            });
            (code, "application/json", json.to_string())
        }
        "/metrics" => {
            let body = format!(
                "# TYPE hanzo_ha_current_revision gauge\n\
hanzo_ha_current_revision {}\n\
# TYPE hanzo_ha_compact_revision gauge\n\
hanzo_ha_compact_revision {}\n\
# TYPE hanzo_ha_term gauge\n\
hanzo_ha_term {}\n\
# TYPE hanzo_ha_quorum gauge\n\
hanzo_ha_quorum {}\n\
# TYPE hanzo_ha_ready gauge\n\
hanzo_ha_ready {}\n\
# TYPE hanzo_ha_alive_peers gauge\n\
hanzo_ha_alive_peers {}\n\
# TYPE hanzo_ha_db_size_bytes gauge\n\
hanzo_ha_db_size_bytes {}\n\
# TYPE hanzo_ha_sync_failures_total counter\n\
hanzo_ha_sync_failures_total {}\n",
                st.current_revision,
                st.compact_revision,
                st.term,
                if st.has_quorum { 1 } else { 0 },
                u8::from(st.ready()),
                st.alive_peers.len(),
                st.db_size,
                st.sync_failures,
            );
            ("200 OK", "text/plain; version=0.0.4", body)
        }
        _ => ("404 Not Found", "text/plain", "not found\n".to_string()),
    }
}

#[test]
fn writer_sync_failure_with_quorum_blocks_readiness_until_recovery() {
    let mut st = BackendStatus {
        has_quorum: true,
        node_id: "a".into(),
        writer_id: "a".into(),
        last_sync_error: "term not persisted".into(),
        sync_failures: 1,
        ..BackendStatus::default()
    };

    let probe = |path, st: &BackendStatus| {
        let (code, _, body) = response(path, st);
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        (code, json["ok"].as_bool().unwrap())
    };
    assert_eq!(probe("/healthz", &st), ("200 OK", true));
    assert_eq!(probe("/readyz", &st), ("503 Service Unavailable", false));
    let metrics = response("/metrics", &st).2;
    assert!(metrics.contains("hanzo_ha_quorum 1\n"));
    assert!(metrics.contains("hanzo_ha_ready 0\n"));

    st.last_sync_error.clear();
    assert_eq!(probe("/readyz", &st), ("200 OK", true));
    assert!(response("/metrics", &st).2.contains("hanzo_ha_ready 1\n"));
}

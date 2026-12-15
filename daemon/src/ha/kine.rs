// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Pure native Rust etcd v3 gRPC adapter (`:2379` via `tonic`) + Prometheus
//! `/metrics` & `/healthz` HTTP server (`:2381`).
//! Wire-compatible with `kine/pkg/server/*.go` including K8s 1.35 WatchList /
//! ProgressNotify bookmarks.

use crate::ha::backend::{BackendError, Event as BackendEvent, KeyValue as BackendKv, StorageBackend};
use crate::ha::etcd_proto::{
    BoxStream, ClusterServer, ClusterService, CompactionRequest, CompactionResponse,
    DeleteRangeRequest, DeleteRangeResponse, Event, GrpcHealthServer, GrpcHealthService,
    HealthCheckRequest, HealthCheckResponse, KeyValue, KvServer, KvService, LeaseGrantRequest,
    LeaseGrantResponse, LeaseServer, LeaseService, MaintenanceServer, MaintenanceService, Member,
    MemberListRequest, MemberListResponse, PutRequest, PutResponse, RangeRequest, RangeResponse,
    RequestOpKind, ResponseHeader, ResponseOp, ResponseOpKind, StatusRequest, StatusResponse,
    TxnRequest, TxnResponse, WatchCreateRequest, WatchRequest, WatchRequestUnion, WatchResponse,
    WatchServer, WatchService, COMPARE_EQUAL, COMPARE_MOD, COMPARE_VERSION, EVENT_TYPE_DELETE,
    EVENT_TYPE_PUT, HEALTH_NOT_SERVING, HEALTH_SERVING,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tokio_stream::StreamExt;
use tonic::{Request, Response, Status, Streaming};

const COMPACT_REV_KEY: &[u8] = b"compact_rev_key";
const COMPACT_REV_API: &[u8] = b"compact_rev_key_apiserver";
const COMPACT_REV_API_STR: &str = "compact_rev_key_apiserver";
const INVALID_WATCH_ID: i64 = -1;
const EMULATED_ETCD_VERSION: &str = "3.5.13-kine";
const DEFAULT_NOTIFY_INTERVAL: Duration = Duration::from_secs(5);

static NEXT_WATCH_ID: AtomicI64 = AtomicI64::new(1);

pub struct KineAdapter {
    backend: Arc<dyn StorageBackend>,
    notify_interval: Duration,
    scheme: String,
}

/// Binds a TCP listener with `SO_REUSEADDR=1` so rapid restarts never hit
/// `EADDRINUSE` on lingering `TIME_WAIT` connections from k3s or metrics scrapes.
async fn bind_reuseaddr(listen_addr: &str) -> Result<TcpListener, String> {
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

/// A client that proved the read-only role may not change anything. A
/// plaintext connection (permissive rollout) carries no role and is not judged.
fn require_rw<T>(req: &Request<T>) -> Result<(), Status> {
    use crate::ha::tls::{ConnRole, Role};
    match req.extensions().get::<ConnRole>() {
        Some(ConnRole(Some(Role::Ro(_)))) => Err(Status::permission_denied("read-only client")),
        _ => Ok(()),
    }
}

/// Anti-amplification pacing for `Unavailable` (`etcdserver: no leader`) errors:
/// adds a jittered 75..150ms delay before returning Unavailable so etcd/k3s
/// retry loops cannot amplify a transient quorum loss into a host CPU storm.
/// Zero cost on healthy `Ok` responses or non-Unavailable statuses.
async fn pace_unavailable<T>(res: Result<T, Status>) -> Result<T, Status> {
    match res {
        Ok(v) => Ok(v),
        Err(st) => {
            if st.code() == tonic::Code::Unavailable {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos())
                    .unwrap_or(0);
                let delay_ms = 75 + (nanos % 76) as u64;
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            Err(st)
        }
    }
}

impl KineAdapter {
    pub fn new(backend: Arc<dyn StorageBackend>) -> Arc<Self> {
        Arc::new(Self {
            backend,
            notify_interval: DEFAULT_NOTIFY_INTERVAL,
            scheme: "http".to_string(),
        })
    }

    pub async fn serve(
        self: Arc<Self>,
        listen_addr: &str,
        metrics_addr: &str,
        tls: Option<Arc<crate::ha::tls::HaTls>>,
    ) -> Result<KineServerHandle, String> {
        let ln = bind_reuseaddr(listen_addr)
            .await
            .map_err(|e| format!("kine grpc {e}"))?;
        let grpc_addr = ln
            .local_addr()
            .map_err(|e| format!("kine grpc local_addr: {e}"))?;

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let router = tonic::transport::Server::builder()
            .tcp_nodelay(true)
            .http2_adaptive_window(Some(true))
            .http2_keepalive_interval(Some(Duration::from_secs(30)))
            .http2_keepalive_timeout(Some(Duration::from_secs(20)))
            .add_service(KvServer::new(Arc::clone(&self)))
            .add_service(WatchServer::new(Arc::clone(&self)))
            .add_service(LeaseServer::new(Arc::clone(&self)))
            .add_service(MaintenanceServer::new(Arc::clone(&self)))
            .add_service(ClusterServer::new(Arc::clone(&self)))
            .add_service(GrpcHealthServer::new(Arc::clone(&self)));

        let (grpc_task, accept_task) = match tls.clone() {
            None => {
                let incoming = TcpListenerStream::new(ln);
                let task = tokio::spawn(async move {
                    let _ = router
                        .serve_with_incoming_shutdown(incoming, async move {
                            let _ = shutdown_rx.await;
                        })
                        .await;
                });
                (task, None)
            }
            Some(tls) => {
                // Handshakes run per connection so a slow client cannot hold
                // up the accept loop; only a finished handshake with a known
                // role reaches the gRPC server.
                let (tx, rx) = mpsc::channel::<std::io::Result<crate::ha::tls::KineConn>>(64);
                let accept = tokio::spawn(async move {
                    loop {
                        let Ok((tcp, _)) = ln.accept().await else {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            continue;
                        };
                        let _ = tcp.set_nodelay(true);
                        let (tls, tx) = (Arc::clone(&tls), tx.clone());
                        tokio::spawn(async move {
                            if let Ok((stream, role)) = tls.accept_kine(tcp).await {
                                let _ = tx.send(Ok(crate::ha::tls::KineConn { stream, role })).await;
                            }
                        });
                    }
                });
                let task = tokio::spawn(async move {
                    let _ = router
                        .serve_with_incoming_shutdown(ReceiverStream::new(rx), async move {
                            let _ = shutdown_rx.await;
                        })
                        .await;
                });
                (task, Some(accept))
            }
        };

        let metrics_task = if !metrics_addr.is_empty() && metrics_addr != "0" {
            let mln = bind_reuseaddr(metrics_addr)
                .await
                .map_err(|e| format!("kine metrics {e}"))?;
            let backend = Arc::clone(&self.backend);
            let tls_metrics = tls.clone();
            Some(tokio::spawn(async move {
                serve_metrics_http(mln, backend, tls_metrics).await;
            }))
        } else {
            None
        };

        Ok(KineServerHandle {
            grpc_addr,
            shutdown_tx: StdMutex::new(Some(shutdown_tx)),
            grpc_task,
            accept_task,
            metrics_task,
        })
    }
}

pub struct KineServerHandle {
    pub grpc_addr: SocketAddr,
    shutdown_tx: StdMutex<Option<oneshot::Sender<()>>>,
    grpc_task: JoinHandle<()>,
    accept_task: Option<JoinHandle<()>>,
    metrics_task: Option<JoinHandle<()>>,
}

impl KineServerHandle {
    pub async fn stop(self) {
        if let Some(tx) = self.shutdown_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(at) = self.accept_task {
            at.abort();
        }
        if let Some(mt) = self.metrics_task {
            mt.abort();
        }
        let _ = tokio::time::timeout(Duration::from_secs(3), self.grpc_task).await;
    }
}

// ── Metrics & Healthz HTTP Server (:2381) ────────────────────────────────────

async fn serve_metrics_http(
    ln: TcpListener,
    backend: Arc<dyn StorageBackend>,
    tls: Option<Arc<crate::ha::tls::HaTls>>,
) {
    loop {
        let Ok((mut stream, _)) = ln.accept().await else {
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        };
        let b = Arc::clone(&backend);
        let tls = tls.clone();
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
            let b_status = Arc::clone(&b);
            let Ok(st) = tokio::task::spawn_blocking(move || b_status.status()).await else {
                return;
            };
            let (status_line, content_type, body) = match path {
                "/healthz" | "/readyz" => {
                    let code = if st.has_quorum {
                        "200 OK"
                    } else {
                        "503 Service Unavailable"
                    };
                    let json = serde_json::json!({
                        "ok": st.has_quorum,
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
                        "lagging": st.lagging,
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
# TYPE hanzo_ha_alive_peers gauge\n\
hanzo_ha_alive_peers {}\n\
# TYPE hanzo_ha_db_size_bytes gauge\n\
hanzo_ha_db_size_bytes {}\n\
# TYPE hanzo_ha_sync_failures_total counter\n\
hanzo_ha_sync_failures_total {}\n\
# TYPE hanzo_ha_lagging_members gauge\n\
hanzo_ha_lagging_members {}\n",
                        st.current_revision,
                        st.compact_revision,
                        st.term,
                        if st.has_quorum { 1 } else { 0 },
                        st.alive_peers.len(),
                        st.db_size,
                        st.sync_failures,
                        st.lagging.len(),
                    );
                    let body = match &tls {
                        Some(t) => format!("{body}{}", t.metrics()),
                        None => body,
                    };
                    ("200 OK", "text/plain; version=0.0.4", body)
                }
                _ => ("404 Not Found", "text/plain", "not found\n".to_string()),
            };
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });
    }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

fn header(rev: i64) -> Option<ResponseHeader> {
    Some(ResponseHeader {
        cluster_id: 0,
        member_id: 0,
        revision: rev,
        raft_term: 0,
    })
}

fn to_pb_kv(kv: &BackendKv) -> KeyValue {
    let mut key = kv.key.as_bytes().to_vec();
    let mut value = kv.value.clone();
    let mut version = kv.version;
    if key == COMPACT_REV_API {
        key = COMPACT_REV_KEY.to_vec();
        let (v, val) = decode_version(&value);
        version = v;
        value = val;
    }
    KeyValue {
        key,
        create_revision: kv.create_revision,
        mod_revision: kv.mod_revision,
        version,
        value,
        lease: kv.lease,
    }
}

fn to_pb_event(ev: &BackendEvent) -> Event {
    Event {
        r#type: if ev.delete {
            EVENT_TYPE_DELETE
        } else {
            EVENT_TYPE_PUT
        },
        kv: Some(to_pb_kv(&ev.kv)),
        prev_kv: if ev.create {
            None
        } else {
            ev.prev_kv.as_ref().map(to_pb_kv)
        },
    }
}

fn encode_version(version: i64, value: &[u8]) -> Vec<u8> {
    let mut out = format!("{version}|").into_bytes();
    out.extend_from_slice(value);
    out
}

fn decode_version(value: &[u8]) -> (i64, Vec<u8>) {
    if let Some(pos) = value.iter().position(|&b| b == b'|') {
        let ver = std::str::from_utf8(&value[..pos])
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        return (ver, value[pos + 1..].to_vec());
    }
    let ver = std::str::from_utf8(value)
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    (ver, b"0".to_vec())
}

fn unsupported(field: &str) -> Status {
    Status::invalid_argument(format!("{field} is not supported"))
}

fn validate_range_req(r: &RangeRequest) -> Result<(), Status> {
    if r.max_create_revision != 0 {
        return Err(unsupported("maxCreateRevision"));
    }
    if r.sort_order != 0 {
        return Err(unsupported("sortOrder"));
    }
    if r.sort_target != 0 {
        return Err(unsupported("sortTarget"));
    }
    if r.serializable {
        return Err(unsupported("serializable"));
    }
    if r.min_mod_revision != 0 {
        return Err(unsupported("minModRevision"));
    }
    if r.min_create_revision != 0 {
        return Err(unsupported("minCreateRevision"));
    }
    if r.max_mod_revision != 0 {
        return Err(unsupported("maxModRevision"));
    }
    Ok(())
}

// ── KV Service Implementation ────────────────────────────────────────────────

impl KineAdapter {
    async fn range_inner(&self, r: RangeRequest) -> Result<RangeResponse, Status> {
        validate_range_req(&r)?;
        if r.range_end.is_empty() {
            if r.limit > 1 {
                return Err(unsupported("limit"));
            }
            let key = if r.key == COMPACT_REV_KEY {
                COMPACT_REV_API_STR.to_string()
            } else {
                String::from_utf8_lossy(&r.key).into_owned()
            };
            let (rev, kv) = self
                .backend
                .get(&key, r.revision, r.keys_only)
                .await
                .map_err(|e| e.to_tonic_status())?;
            let (kvs, count) = match kv {
                Some(k) => (vec![to_pb_kv(&k)], 1),
                None => (Vec::new(), 0),
            };
            return Ok(RangeResponse {
                header: header(rev),
                kvs,
                more: false,
                count,
            });
        }

        let mut key = String::from_utf8_lossy(&r.key).into_owned();
        let mut end = String::from_utf8_lossy(&r.range_end).into_owned();
        if key == "\x00" && end == "\x00" {
            key.clear();
            end.clear();
        }
        let mut revision = r.revision.max(0);
        let limit = if r.limit > 0 { r.limit + 1 } else { 0 };

        let mut current_rev = 0i64;
        let mut kvs: Vec<BackendKv> = Vec::new();
        if !r.count_only {
            let (rev, list) = self
                .backend
                .list(&key, &end, limit, revision, r.keys_only)
                .await
                .map_err(|e| e.to_tonic_status())?;
            current_rev = rev;
            kvs = list;
        }

        let mut more = false;
        let mut count = kvs.len() as i64;
        if r.count_only || (limit > 0 && count > r.limit) {
            if kvs.len() > 1 {
                kvs.pop();
                more = true;
            }
            if revision == 0 {
                revision = current_rev;
            }
            let (count_rev, total) = self
                .backend
                .count(&key, &end, revision)
                .await
                .map_err(|e| e.to_tonic_status())?;
            count = total;
            if r.count_only {
                current_rev = count_rev;
            }
        }

        Ok(RangeResponse {
            header: header(current_rev),
            kvs: kvs.iter().map(to_pb_kv).collect(),
            more,
            count,
        })
    }

    async fn txn_create(&self, put: &PutRequest) -> Result<TxnResponse, Status> {
        if put.ignore_lease {
            return Err(unsupported("ignoreLease"));
        }
        if put.ignore_value {
            return Err(unsupported("ignoreValue"));
        }
        if put.prev_kv {
            return Err(unsupported("prevKv"));
        }
        let key = String::from_utf8_lossy(&put.key).into_owned();
        match self.backend.create(&key, put.value.clone(), put.lease).await {
            Ok(rev) => Ok(TxnResponse {
                header: header(rev),
                succeeded: true,
                responses: vec![ResponseOp {
                    response: Some(ResponseOpKind::ResponsePut(PutResponse {
                        header: header(rev),
                        prev_kv: None,
                    })),
                }],
            }),
            Err(BackendError::KeyExists) => {
                let rev = self.backend.current_revision().await.unwrap_or(0);
                Ok(TxnResponse {
                    header: header(rev),
                    succeeded: false,
                    responses: Vec::new(),
                })
            }
            Err(e) => Err(e.to_tonic_status()),
        }
    }

    async fn txn_update(
        &self,
        revision: i64,
        key: String,
        value: Vec<u8>,
        lease: i64,
    ) -> Result<TxnResponse, Status> {
        let (rev, kv, ok) = if revision == 0 {
            match self.backend.create(&key, value, lease).await {
                Ok(r) => (r, None, true),
                Err(BackendError::KeyExists) => {
                    let (r, existing) = self
                        .backend
                        .get(&key, 0, false)
                        .await
                        .map_err(|e| e.to_tonic_status())?;
                    (r, existing, false)
                }
                Err(e) => return Err(e.to_tonic_status()),
            }
        } else {
            self.backend
                .update(&key, value, revision, lease)
                .await
                .map_err(|e| e.to_tonic_status())?
        };

        let responses = if ok {
            vec![ResponseOp {
                response: Some(ResponseOpKind::ResponsePut(PutResponse {
                    header: header(rev),
                    prev_kv: None,
                })),
            }]
        } else {
            let kvs: Vec<KeyValue> = kv.iter().map(to_pb_kv).collect();
            let count = kvs.len() as i64;
            vec![ResponseOp {
                response: Some(ResponseOpKind::ResponseRange(RangeResponse {
                    header: header(rev),
                    kvs,
                    more: false,
                    count,
                })),
            }]
        };

        Ok(TxnResponse {
            header: header(rev),
            succeeded: ok,
            responses,
        })
    }

    async fn txn_delete(
        &self,
        key: String,
        revision: i64,
        prev_kv: bool,
    ) -> Result<TxnResponse, Status> {
        let (mut rev, kv, ok) = self
            .backend
            .delete(&key, revision)
            .await
            .map_err(|e| e.to_tonic_status())?;
        if !ok {
            let kvs: Vec<KeyValue> = kv.iter().map(to_pb_kv).collect();
            let count = kvs.len() as i64;
            return Ok(TxnResponse {
                header: header(rev),
                succeeded: false,
                responses: vec![ResponseOp {
                    response: Some(ResponseOpKind::ResponseRange(RangeResponse {
                        header: header(rev),
                        kvs,
                        more: false,
                        count,
                    })),
                }],
            });
        }

        let prev_kvs = if prev_kv {
            if let Some(deleted_kv) = kv {
                // `delete` returns the pre-deletion KV; match Kine's response.
                let (r, fetched) = self
                    .backend
                    .get(&deleted_kv.key, (deleted_kv.mod_revision).max(1), false)
                    .await
                    .unwrap_or((rev, Some(deleted_kv)));
                rev = rev.max(r);
                fetched.iter().map(to_pb_kv).collect()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        Ok(TxnResponse {
            header: header(rev),
            succeeded: true,
            responses: vec![ResponseOp {
                response: Some(ResponseOpKind::ResponseDeleteRange(
                    DeleteRangeResponse {
                        header: header(rev),
                        deleted: 1,
                        prev_kvs,
                    },
                )),
            }],
        })
    }

    async fn txn_compact(&self, compare_version: i64, value: Vec<u8>) -> Result<TxnResponse, Status> {
        let (mut rev, kv) = self
            .backend
            .get(COMPACT_REV_API_STR, 0, false)
            .await
            .map_err(|e| e.to_tonic_status())?;

        let (mod_rev, mut version, mut cur_value) = match kv {
            Some(k) => {
                let (v, val) = decode_version(&k.value);
                (k.mod_revision, v, val)
            }
            None => (0, 0, Vec::new()),
        };

        if compare_version == version {
            let encoded = encode_version(version + 1, &value);
            let write_res = if version == 0 {
                self.backend.create(COMPACT_REV_API_STR, encoded, 0).await
            } else {
                self.backend
                    .update(COMPACT_REV_API_STR, encoded, mod_rev, 0)
                    .await
                    .map(|(r, _, _)| r)
            };
            match write_res {
                Ok(new_rev) => {
                    return Ok(TxnResponse {
                        header: header(new_rev),
                        succeeded: true,
                        responses: Vec::new(),
                    });
                }
                Err(_) => {
                    let (r, existing) = self
                        .backend
                        .get(COMPACT_REV_API_STR, 0, false)
                        .await
                        .map_err(|e| e.to_tonic_status())?;
                    rev = r;
                    if let Some(k) = existing {
                        let (v, val) = decode_version(&k.value);
                        version = v;
                        cur_value = val;
                    }
                }
            }
        }

        Ok(TxnResponse {
            header: header(rev),
            succeeded: false,
            responses: vec![ResponseOp {
                response: Some(ResponseOpKind::ResponseRange(RangeResponse {
                    header: Some(ResponseHeader::default()),
                    kvs: vec![KeyValue {
                        key: COMPACT_REV_KEY.to_vec(),
                        value: cur_value,
                        version,
                        create_revision: 0,
                        mod_revision: 0,
                        lease: 0,
                    }],
                    more: false,
                    count: 1,
                })),
            }],
        })
    }
}

#[tonic::async_trait]
impl KvService for KineAdapter {
    async fn range(&self, req: Request<RangeRequest>) -> Result<Response<RangeResponse>, Status> {
        Ok(Response::new(
            pace_unavailable(self.range_inner(req.into_inner()).await).await?,
        ))
    }

    async fn range_stream(
        &self,
        req: Request<RangeRequest>,
    ) -> Result<Response<BoxStream<RangeResponse>>, Status> {
        let resp = pace_unavailable(self.range_inner(req.into_inner()).await).await?;
        let (tx, rx) = mpsc::channel(4);
        let _ = tx.send(Ok(resp)).await;
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn put(&self, req: Request<PutRequest>) -> Result<Response<PutResponse>, Status> {
        require_rw(&req)?;
        pace_unavailable(self.put_inner(req.into_inner()).await).await
    }

    async fn delete_range(
        &self,
        _req: Request<DeleteRangeRequest>,
    ) -> Result<Response<DeleteRangeResponse>, Status> {
        Err(unsupported("delete"))
    }

    async fn txn(&self, req: Request<TxnRequest>) -> Result<Response<TxnResponse>, Status> {
        require_rw(&req)?;
        pace_unavailable(self.txn_inner(req.into_inner()).await).await
    }

    async fn compact(
        &self,
        req: Request<CompactionRequest>,
    ) -> Result<Response<CompactionResponse>, Status> {
        require_rw(&req)?;
        let r = req.into_inner();
        let rev = pace_unavailable(
            self.backend
                .compact(r.revision)
                .await
                .map_err(|e| e.to_tonic_status()),
        )
        .await?;
        Ok(Response::new(CompactionResponse {
            header: header(rev),
        }))
    }
}

impl KineAdapter {
    async fn put_inner(&self, r: PutRequest) -> Result<Response<PutResponse>, Status> {
        if r.ignore_value {
            return Err(unsupported("ignoreValue"));
        }
        if r.ignore_lease {
            return Err(unsupported("ignoreLease"));
        }
        let key = if r.key == COMPACT_REV_KEY {
            COMPACT_REV_API_STR.to_string()
        } else {
            String::from_utf8_lossy(&r.key).into_owned()
        };

        let mut prev_kv = None;
        let rev = match self.backend.create(&key, r.value.clone(), r.lease).await {
            Ok(rev) => rev,
            Err(BackendError::KeyExists) => {
                let (_, existing) = self
                    .backend
                    .get(&key, 0, false)
                    .await
                    .map_err(|e| e.to_tonic_status())?;
                let existing = existing.ok_or_else(|| Status::internal("key vanished during put"))?;
                let (new_rev, _, _) = self
                    .backend
                    .update(&key, r.value, existing.mod_revision, r.lease)
                    .await
                    .map_err(|e| e.to_tonic_status())?;
                if r.prev_kv {
                    prev_kv = Some(to_pb_kv(&existing));
                }
                new_rev
            }
            Err(e) => return Err(e.to_tonic_status()),
        };

        Ok(Response::new(PutResponse {
            header: header(rev),
            prev_kv,
        }))
    }

    async fn txn_inner(&self, txn: TxnRequest) -> Result<Response<TxnResponse>, Status> {
        // 1. isCreate: Compare MOD == 0, 1 Put in success, 0 failure
        if txn.compare.len() == 1
            && txn.compare[0].target == COMPARE_MOD
            && txn.compare[0].result == COMPARE_EQUAL
            && txn.compare[0].mod_revision() == 0
            && txn.failure.is_empty()
            && txn.success.len() == 1
        {
            if let Some(RequestOpKind::RequestPut(put)) = &txn.success[0].request {
                return Ok(Response::new(self.txn_create(put).await?));
            }
        }

        // 2. isDelete: unconditional [Range, DeleteRange] or Compare MOD == rev + DeleteRange/Range
        if txn.compare.is_empty() && txn.failure.is_empty() && txn.success.len() == 2 {
            if matches!(txn.success[0].request, Some(RequestOpKind::RequestRange(_))) {
                if let Some(RequestOpKind::RequestDeleteRange(del)) = &txn.success[1].request {
                    let key = String::from_utf8_lossy(&del.key).into_owned();
                    return Ok(Response::new(self.txn_delete(key, 0, del.prev_kv).await?));
                }
            }
        }
        if txn.compare.len() == 1
            && txn.compare[0].target == COMPARE_MOD
            && txn.compare[0].result == COMPARE_EQUAL
            && txn.failure.len() == 1
            && matches!(txn.failure[0].request, Some(RequestOpKind::RequestRange(_)))
            && txn.success.len() == 1
        {
            if let Some(RequestOpKind::RequestDeleteRange(del)) = &txn.success[0].request {
                let key = String::from_utf8_lossy(&del.key).into_owned();
                let rev = txn.compare[0].mod_revision();
                return Ok(Response::new(
                    self.txn_delete(key, rev, del.prev_kv).await?,
                ));
            }
        }

        // 3. isUpdate: Compare MOD == rev, 1 Put in success, 1 Range in failure
        if txn.compare.len() == 1
            && txn.compare[0].target == COMPARE_MOD
            && txn.compare[0].result == COMPARE_EQUAL
            && txn.success.len() == 1
            && txn.failure.len() == 1
            && matches!(txn.failure[0].request, Some(RequestOpKind::RequestRange(_)))
        {
            if let Some(RequestOpKind::RequestPut(put)) = &txn.success[0].request {
                let rev = txn.compare[0].mod_revision();
                let key = String::from_utf8_lossy(&txn.compare[0].key).into_owned();
                return Ok(Response::new(
                    self.txn_update(rev, key, put.value.clone(), put.lease)
                        .await?,
                ));
            }
        }

        // 4. isCompact: Compare VERSION == v on compact_rev_key, 1 Put in success, 1 Range in failure
        if txn.compare.len() == 1
            && txn.compare[0].target == COMPARE_VERSION
            && txn.compare[0].result == COMPARE_EQUAL
            && txn.compare[0].key == COMPACT_REV_KEY
            && txn.success.len() == 1
            && txn.failure.len() == 1
            && matches!(txn.failure[0].request, Some(RequestOpKind::RequestRange(_)))
        {
            if let Some(RequestOpKind::RequestPut(put)) = &txn.success[0].request {
                let ver = txn.compare[0].version();
                return Ok(Response::new(
                    self.txn_compact(ver, put.value.clone()).await?,
                ));
            }
        }

        Err(Status::invalid_argument(
            "etcdserver: unsupported operations in txn request",
        ))
    }
}

// ── Watch Service Implementation (K8s 1.35 WatchList + ProgressNotify) ───────

struct RevAt {
    rev: i64,
    at: Instant,
}

struct WatchStreamSender {
    tx: mpsc::Sender<Result<WatchResponse, Status>>,
    max_rev: StdMutex<HashMap<i64, RevAt>>,
    interval: Duration,
}

impl WatchStreamSender {
    fn new(tx: mpsc::Sender<Result<WatchResponse, Status>>, interval: Duration) -> Arc<Self> {
        Arc::new(Self {
            tx,
            max_rev: StdMutex::new(HashMap::new()),
            interval,
        })
    }

    async fn send(
        &self,
        watch_id: i64,
        mut revision: i64,
        compact_revision: i64,
        events: Vec<Event>,
        created: bool,
        canceled: bool,
        force_progress: bool,
        cancel_reason: String,
    ) -> bool {
        let should_send = {
            let mut map = self.max_rev.lock().unwrap();
            let now = Instant::now();
            if watch_id != INVALID_WATCH_ID && created {
                map.insert(watch_id, RevAt { rev: 0, at: now });
                true
            } else if watch_id != INVALID_WATCH_ID && canceled {
                map.remove(&watch_id);
                true
            } else {
                let has_events = !events.is_empty();
                for (&id, entry) in map.iter_mut() {
                    if watch_id == INVALID_WATCH_ID || watch_id == id {
                        if revision > entry.rev {
                            entry.rev = revision;
                        } else if has_events {
                            // Never emit past-revision events.
                            return true;
                        }
                    }
                }
                if watch_id == INVALID_WATCH_ID {
                    for entry in map.values_mut() {
                        entry.at = now;
                    }
                    true
                } else if let Some(entry) = map.get_mut(&watch_id) {
                    if !has_events {
                        if revision < entry.rev {
                            revision = entry.rev;
                        }
                        if !force_progress && now.duration_since(entry.at) < self.interval {
                            return true;
                        }
                    }
                    entry.at = now;
                    true
                } else {
                    true
                }
            }
        };

        if !should_send {
            return true;
        }
        self.tx
            .send(Ok(WatchResponse {
                header: header(revision),
                watch_id,
                created,
                canceled,
                compact_revision,
                cancel_reason,
                fragment: false,
                events,
            }))
            .await
            .is_ok()
    }

    fn advance_revision(&self, watch_id: i64, revision: i64) {
        let mut map = self.max_rev.lock().unwrap();
        if let Some(entry) = map.get_mut(&watch_id) {
            if revision > entry.rev {
                entry.rev = revision;
            }
        }
    }

    fn max_revision(&self, watch_id: i64) -> i64 {
        let map = self.max_rev.lock().unwrap();
        map.get(&watch_id).map_or(0, |e| e.rev)
    }

    async fn send_progress(&self, progress_ids: &[i64], current_rev: i64) {
        let (broadcast_rev, directed) = {
            let mut map = self.max_rev.lock().unwrap();
            if map.is_empty() {
                return;
            }
            let mut min_rev = i64::MAX;
            let mut max_rev = 0i64;
            for entry in map.values() {
                min_rev = min_rev.min(entry.rev);
                max_rev = max_rev.max(entry.rev);
            }
            let now = Instant::now();
            if current_rev > 0 {
                // Advance every tracked watch to at least current_rev so k8s WatchProgressRequest
                // never receives a stale revision when writes happened on unrelated prefixes.
                let notify_rev = max_rev.max(current_rev);
                for entry in map.values_mut() {
                    if notify_rev > entry.rev {
                        entry.rev = notify_rev;
                    }
                    entry.at = now;
                }
                (Some(notify_rev), Vec::new())
            } else if min_rev > 0 && min_rev == max_rev {
                for entry in map.values_mut() {
                    entry.at = now;
                }
                (Some(min_rev), Vec::new())
            } else {
                let mut out = Vec::new();
                for &id in progress_ids {
                    if let Some(entry) = map.get_mut(&id) {
                        if entry.rev <= 0 {
                            continue;
                        }
                        entry.at = now;
                        out.push((id, entry.rev));
                    }
                }
                (None, out)
            }
        };

        if let Some(rev) = broadcast_rev {
            let _ = self
                .tx
                .send(Ok(WatchResponse {
                    header: header(rev),
                    watch_id: INVALID_WATCH_ID,
                    ..Default::default()
                }))
                .await;
            return;
        }
        for (id, rev) in directed {
            if self
                .tx
                .send(Ok(WatchResponse {
                    header: header(rev),
                    watch_id: id,
                    ..Default::default()
                }))
                .await
                .is_err()
            {
                return;
            }
        }
    }
}

struct ActiveWatch {
    cancel_tx: Option<oneshot::Sender<()>>,
    progress_tx: Option<mpsc::Sender<i64>>,
}

struct WatchSession {
    backend: Arc<dyn StorageBackend>,
    sender: Arc<WatchStreamSender>,
    create_lock: AsyncMutex<()>,
    watches: StdMutex<HashMap<i64, ActiveWatch>>,
    notify_in_flight: AtomicBool,
}

impl WatchSession {
    async fn handle_create(self: &Arc<Self>, req: WatchCreateRequest) {
        if req.watch_id != 0 {
            let rev = self.backend.current_revision().await.unwrap_or(0);
            self.sender
                .send(
                    INVALID_WATCH_ID,
                    rev,
                    0,
                    Vec::new(),
                    true,
                    true,
                    false,
                    "etcdserver: unsupported options in watch request".into(),
                )
                .await;
            return;
        }
        if req.start_revision < 0 {
            let rev = self.backend.current_revision().await.unwrap_or(0);
            self.sender
                .send(
                    INVALID_WATCH_ID,
                    rev,
                    0,
                    Vec::new(),
                    true,
                    true,
                    false,
                    BackendError::Compacted { compact_rev: 0 }.to_string(),
                )
                .await;
            return;
        }

        let _create_guard = self.create_lock.lock().await;
        let id = NEXT_WATCH_ID.fetch_add(1, Ordering::Relaxed);
        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();
        let (progress_tx, mut progress_rx) = if req.progress_notify {
            let (ptx, prx) = mpsc::channel::<i64>(1);
            (Some(ptx), Some(prx))
        } else {
            (None, None)
        };

        {
            let mut map = self.watches.lock().unwrap();
            map.insert(
                id,
                ActiveWatch {
                    cancel_tx: Some(cancel_tx),
                    progress_tx,
                },
            );
        }

        let mut key = if req.key == COMPACT_REV_KEY {
            COMPACT_REV_API_STR.to_string()
        } else {
            String::from_utf8_lossy(&req.key).into_owned()
        };
        let mut end = String::from_utf8_lossy(&req.range_end).into_owned();
        if key == "\x00" && end == "\x00" {
            key.clear();
            end.clear();
        }
        let start_rev = req.start_revision;
        let has_progress = req.progress_notify;

        let mut wr = self.backend.watch(start_rev).await;
        let ok = self
            .sender
            .send(
                id,
                wr.current_revision,
                0,
                Vec::new(),
                true,
                false,
                false,
                String::new(),
            )
            .await;
        drop(_create_guard);

        if !ok {
            self.cancel_watch(id, 0, 0, None).await;
            return;
        }
        if wr.compact_revision != 0 {
            self.cancel_watch(
                id,
                wr.current_revision,
                wr.compact_revision,
                Some(BackendError::Compacted {
                    compact_rev: wr.compact_revision,
                }),
            )
            .await;
            return;
        }
        if let Some(err) = wr.error.take() {
            self.cancel_watch(id, wr.current_revision, 0, Some(err))
                .await;
            return;
        }

        let sess = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => {
                        return;
                    }
                    maybe_batch = wr.events.recv() => {
                        let Some(mut batch) = maybe_batch else {
                            sess.cancel_watch(id, 0, 0, None).await;
                            return;
                        };
                        while let Ok(more) = wr.events.try_recv() {
                            batch.events.extend(more.events);
                            if more.current_rev > batch.current_rev {
                                batch.current_rev = more.current_rev;
                            }
                        }
                        let rev = batch.current_rev;
                        let events: Vec<Event> = batch
                            .events
                            .iter()
                            .filter(|e| e.in_range(&key, &end) && e.kv.mod_revision >= start_rev)
                            .map(to_pb_event)
                            .collect();
                        if has_progress || !events.is_empty() {
                            if !sess
                                .sender
                                .send(id, rev, 0, events, false, false, false, String::new())
                                .await
                            {
                                sess.cancel_watch(id, 0, 0, None).await;
                                return;
                            }
                        } else if rev > 0 {
                            sess.sender.advance_revision(id, rev);
                        }
                    }
                    maybe_prog = async {
                        match progress_rx.as_mut() {
                            Some(rx) => rx.recv().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        let Some(prog_rev) = maybe_prog else {
                            return;
                        };
                        if !sess
                            .sender
                            .send(id, prog_rev, 0, Vec::new(), false, false, true, String::new())
                            .await
                        {
                            sess.cancel_watch(id, 0, 0, None).await;
                            return;
                        }
                    }
                }
            }
        });
    }

    async fn cancel_watch(
        &self,
        watch_id: i64,
        revision: i64,
        compact_rev: i64,
        err: Option<BackendError>,
    ) {
        let removed = {
            let mut map = self.watches.lock().unwrap();
            map.remove(&watch_id)
        };
        let Some(mut w) = removed else {
            return;
        };
        if let Some(tx) = w.cancel_tx.take() {
            let _ = tx.send(());
        }
        let reason = err.map_or_else(String::new, |e| e.to_string());
        let _ = self
            .sender
            .send(
                watch_id,
                revision,
                compact_rev,
                Vec::new(),
                false,
                true,
                false,
                reason,
            )
            .await;
    }

    fn request_progress(self: &Arc<Self>) {
        if self
            .notify_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let sess = Arc::clone(self);
            tokio::spawn(async move {
                if let Ok(rev) = sess.backend.current_revision().await {
                    let progress_ids: Vec<i64> = {
                        let map = sess.watches.lock().unwrap();
                        map.iter()
                            .filter(|(_, w)| w.progress_tx.is_some())
                            .map(|(&id, _)| id)
                            .collect()
                    };
                    sess.sender.send_progress(&progress_ids, rev).await;
                }
                sess.notify_in_flight.store(false, Ordering::Release);
            });
        }
    }

    async fn progress_if_synced(&self) {
        if self.notify_in_flight.load(Ordering::Acquire) {
            return;
        }
        let Ok(rev) = self.backend.current_revision().await else {
            return;
        };
        let targets: Vec<(mpsc::Sender<i64>, i64)> = {
            let map = self.watches.lock().unwrap();
            let mut out = Vec::new();
            for (&id, w) in map.iter() {
                if let Some(ptx) = &w.progress_tx {
                    let max_r = self.sender.max_revision(id);
                    if max_r > 0 {
                        let notify_rev = if rev > 0 { max_r.min(rev) } else { max_r };
                        out.push((ptx.clone(), notify_rev));
                    }
                }
            }
            out
        };
        for (ptx, notify_rev) in targets {
            let _ = ptx.try_send(notify_rev);
        }
    }

    fn close_all(&self) {
        let mut map = self.watches.lock().unwrap();
        for (_, mut w) in map.drain() {
            if let Some(tx) = w.cancel_tx.take() {
                let _ = tx.send(());
            }
        }
    }
}

#[tonic::async_trait]
impl WatchService for KineAdapter {
    async fn watch(
        &self,
        req: Request<Streaming<WatchRequest>>,
    ) -> Result<Response<BoxStream<WatchResponse>>, Status> {
        let mut inbound = req.into_inner();
        let (tx, rx) = mpsc::channel::<Result<WatchResponse, Status>>(128);
        let sender = WatchStreamSender::new(tx, self.notify_interval);
        let session = Arc::new(WatchSession {
            backend: Arc::clone(&self.backend),
            sender,
            create_lock: AsyncMutex::new(()),
            watches: StdMutex::new(HashMap::new()),
            notify_in_flight: AtomicBool::new(false),
        });

        let notify_interval = self.notify_interval;
        let sess_timer = Arc::clone(&session);
        let (done_tx, mut done_rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(notify_interval);
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = &mut done_rx => return,
                    _ = tick.tick() => {
                        sess_timer.progress_if_synced().await;
                    }
                }
            }
        });

        let sess_in = Arc::clone(&session);
        tokio::spawn(async move {
            while let Some(item) = inbound.next().await {
                let Ok(msg) = item else {
                    break;
                };
                match msg.request_union {
                    Some(WatchRequestUnion::CreateRequest(cr)) => {
                        sess_in.handle_create(cr).await;
                    }
                    Some(WatchRequestUnion::CancelRequest(cr)) => {
                        sess_in.cancel_watch(cr.watch_id, 0, 0, None).await;
                    }
                    Some(WatchRequestUnion::ProgressRequest(_)) => {
                        sess_in.request_progress();
                    }
                    None => {}
                }
            }
            let _ = done_tx.send(());
            sess_in.close_all();
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

// ── Lease, Maintenance, Cluster, Health Services ─────────────────────────────

#[tonic::async_trait]
impl LeaseService for KineAdapter {
    async fn lease_grant(
        &self,
        req: Request<LeaseGrantRequest>,
    ) -> Result<Response<LeaseGrantResponse>, Status> {
        let r = req.into_inner();
        Ok(Response::new(LeaseGrantResponse {
            header: Some(ResponseHeader::default()),
            id: r.ttl,
            ttl: r.ttl,
            error: String::new(),
        }))
    }
}

#[tonic::async_trait]
impl MaintenanceService for KineAdapter {
    async fn status(&self, _req: Request<StatusRequest>) -> Result<Response<StatusResponse>, Status> {
        let db_size = self
            .backend
            .db_size()
            .await
            .map_err(|e| e.to_tonic_status())?;
        let rev = self.backend.current_revision().await.unwrap_or(0);
        let backend_status = Arc::clone(&self.backend);
        let st = tokio::task::spawn_blocking(move || backend_status.status())
            .await
            .map_err(|e| Status::internal(format!("quasar status join: {e}")))?;
        Ok(Response::new(StatusResponse {
            header: Some(ResponseHeader {
                cluster_id: 0,
                member_id: 0,
                revision: rev,
                raft_term: st.term,
            }),
            version: EMULATED_ETCD_VERSION.to_string(),
            db_size,
            leader: 1,
            raft_index: rev.max(0) as u64,
            raft_term: st.term,
            raft_applied_index: rev.max(0) as u64,
            errors: Vec::new(),
            db_size_in_use: db_size,
            is_learner: false,
        }))
    }
}

#[tonic::async_trait]
impl ClusterService for KineAdapter {
    async fn member_list(
        &self,
        req: Request<MemberListRequest>,
    ) -> Result<Response<MemberListResponse>, Status> {
        let authority = req
            .metadata()
            .get(":authority")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("127.0.0.1:2379");
        let listen_url = if let Some(inner) = authority
            .strip_prefix("#initially=[")
            .and_then(|s| s.strip_suffix(']'))
        {
            inner.replace(';', ",")
        } else {
            format!("{}://{}", self.scheme, authority)
        };
        Ok(Response::new(MemberListResponse {
            header: Some(ResponseHeader::default()),
            members: vec![Member {
                id: 1,
                name: "kine".to_string(),
                peer_urls: vec![listen_url.clone()],
                client_urls: vec![listen_url],
                is_learner: false,
            }],
        }))
    }
}

#[tonic::async_trait]
impl GrpcHealthService for KineAdapter {
    async fn check(
        &self,
        _req: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        let status = if self.backend.status().has_quorum {
            HEALTH_SERVING
        } else {
            HEALTH_NOT_SERVING
        };
        Ok(Response::new(HealthCheckResponse { status }))
    }
}

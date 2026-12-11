// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Hand-coded `prost` message structs and `tonic` gRPC service wiring for
//! etcd v3 (`etcdserverpb`, `mvccpb`) and `grpc.health.v1` — zero `protoc` required.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio_stream::Stream;
use tonic::body::BoxBody;
use tonic::codegen::{http, BoxFuture, Service};
use tonic::server::{
    StreamingService, Grpc, NamedService, ServerStreamingService, UnaryService,
};
use tonic::{Request, Response, Status, Streaming};

// ── mvccpb ───────────────────────────────────────────────────────────────────

#[derive(Clone, PartialEq, prost::Message)]
pub struct KeyValue {
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
    #[prost(int64, tag = "2")]
    pub create_revision: i64,
    #[prost(int64, tag = "3")]
    pub mod_revision: i64,
    #[prost(int64, tag = "4")]
    pub version: i64,
    #[prost(bytes = "vec", tag = "5")]
    pub value: Vec<u8>,
    #[prost(int64, tag = "6")]
    pub lease: i64,
}

pub const EVENT_TYPE_PUT: i32 = 0;
pub const EVENT_TYPE_DELETE: i32 = 1;

#[derive(Clone, PartialEq, prost::Message)]
pub struct Event {
    #[prost(int32, tag = "1")]
    pub r#type: i32,
    #[prost(message, optional, tag = "2")]
    pub kv: Option<KeyValue>,
    #[prost(message, optional, tag = "3")]
    pub prev_kv: Option<KeyValue>,
}

// ── etcdserverpb: Common ─────────────────────────────────────────────────────

#[derive(Clone, PartialEq, prost::Message)]
pub struct ResponseHeader {
    #[prost(uint64, tag = "1")]
    pub cluster_id: u64,
    #[prost(uint64, tag = "2")]
    pub member_id: u64,
    #[prost(int64, tag = "3")]
    pub revision: i64,
    #[prost(uint64, tag = "4")]
    pub raft_term: u64,
}

// ── etcdserverpb: KV ─────────────────────────────────────────────────────────

#[derive(Clone, PartialEq, prost::Message)]
pub struct RangeRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub range_end: Vec<u8>,
    #[prost(int64, tag = "3")]
    pub limit: i64,
    #[prost(int64, tag = "4")]
    pub revision: i64,
    #[prost(int32, tag = "5")]
    pub sort_order: i32,
    #[prost(int32, tag = "6")]
    pub sort_target: i32,
    #[prost(bool, tag = "7")]
    pub serializable: bool,
    #[prost(bool, tag = "8")]
    pub keys_only: bool,
    #[prost(bool, tag = "9")]
    pub count_only: bool,
    #[prost(int64, tag = "10")]
    pub min_mod_revision: i64,
    #[prost(int64, tag = "11")]
    pub max_mod_revision: i64,
    #[prost(int64, tag = "12")]
    pub min_create_revision: i64,
    #[prost(int64, tag = "13")]
    pub max_create_revision: i64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RangeResponse {
    #[prost(message, optional, tag = "1")]
    pub header: Option<ResponseHeader>,
    #[prost(message, repeated, tag = "2")]
    pub kvs: Vec<KeyValue>,
    #[prost(bool, tag = "3")]
    pub more: bool,
    #[prost(int64, tag = "4")]
    pub count: i64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PutRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
    #[prost(int64, tag = "3")]
    pub lease: i64,
    #[prost(bool, tag = "4")]
    pub prev_kv: bool,
    #[prost(bool, tag = "5")]
    pub ignore_value: bool,
    #[prost(bool, tag = "6")]
    pub ignore_lease: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PutResponse {
    #[prost(message, optional, tag = "1")]
    pub header: Option<ResponseHeader>,
    #[prost(message, optional, tag = "2")]
    pub prev_kv: Option<KeyValue>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DeleteRangeRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub range_end: Vec<u8>,
    #[prost(bool, tag = "3")]
    pub prev_kv: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DeleteRangeResponse {
    #[prost(message, optional, tag = "1")]
    pub header: Option<ResponseHeader>,
    #[prost(int64, tag = "2")]
    pub deleted: i64,
    #[prost(message, repeated, tag = "3")]
    pub prev_kvs: Vec<KeyValue>,
}

pub const COMPARE_EQUAL: i32 = 0;
pub const COMPARE_VERSION: i32 = 0;
pub const COMPARE_MOD: i32 = 2;

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum CompareTargetUnion {
    #[prost(int64, tag = "4")]
    Version(i64),
    #[prost(int64, tag = "5")]
    CreateRevision(i64),
    #[prost(int64, tag = "6")]
    ModRevision(i64),
    #[prost(bytes, tag = "7")]
    Value(Vec<u8>),
    #[prost(int64, tag = "8")]
    Lease(i64),
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Compare {
    #[prost(int32, tag = "1")]
    pub result: i32,
    #[prost(int32, tag = "2")]
    pub target: i32,
    #[prost(bytes = "vec", tag = "3")]
    pub key: Vec<u8>,
    #[prost(oneof = "CompareTargetUnion", tags = "4, 5, 6, 7, 8")]
    pub target_union: Option<CompareTargetUnion>,
    #[prost(bytes = "vec", tag = "64")]
    pub range_end: Vec<u8>,
}

impl Compare {
    pub fn mod_revision(&self) -> i64 {
        match self.target_union {
            Some(CompareTargetUnion::ModRevision(v)) => v,
            _ => 0,
        }
    }

    pub fn version(&self) -> i64 {
        match self.target_union {
            Some(CompareTargetUnion::Version(v)) => v,
            _ => 0,
        }
    }
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum RequestOpKind {
    #[prost(message, tag = "1")]
    RequestRange(RangeRequest),
    #[prost(message, tag = "2")]
    RequestPut(PutRequest),
    #[prost(message, tag = "3")]
    RequestDeleteRange(DeleteRangeRequest),
    #[prost(message, tag = "4")]
    RequestTxn(TxnRequest),
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RequestOp {
    #[prost(oneof = "RequestOpKind", tags = "1, 2, 3, 4")]
    pub request: Option<RequestOpKind>,
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum ResponseOpKind {
    #[prost(message, tag = "1")]
    ResponseRange(RangeResponse),
    #[prost(message, tag = "2")]
    ResponsePut(PutResponse),
    #[prost(message, tag = "3")]
    ResponseDeleteRange(DeleteRangeResponse),
    #[prost(message, tag = "4")]
    ResponseTxn(TxnResponse),
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ResponseOp {
    #[prost(oneof = "ResponseOpKind", tags = "1, 2, 3, 4")]
    pub response: Option<ResponseOpKind>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TxnRequest {
    #[prost(message, repeated, tag = "1")]
    pub compare: Vec<Compare>,
    #[prost(message, repeated, tag = "2")]
    pub success: Vec<RequestOp>,
    #[prost(message, repeated, tag = "3")]
    pub failure: Vec<RequestOp>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TxnResponse {
    #[prost(message, optional, tag = "1")]
    pub header: Option<ResponseHeader>,
    #[prost(bool, tag = "2")]
    pub succeeded: bool,
    #[prost(message, repeated, tag = "3")]
    pub responses: Vec<ResponseOp>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct CompactionRequest {
    #[prost(int64, tag = "1")]
    pub revision: i64,
    #[prost(bool, tag = "2")]
    pub physical: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct CompactionResponse {
    #[prost(message, optional, tag = "1")]
    pub header: Option<ResponseHeader>,
}

// ── etcdserverpb: Watch ──────────────────────────────────────────────────────

#[derive(Clone, PartialEq, prost::Message)]
pub struct WatchCreateRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub range_end: Vec<u8>,
    #[prost(int64, tag = "3")]
    pub start_revision: i64,
    #[prost(bool, tag = "4")]
    pub progress_notify: bool,
    #[prost(int32, repeated, tag = "5")]
    pub filters: Vec<i32>,
    #[prost(bool, tag = "6")]
    pub prev_kv: bool,
    #[prost(int64, tag = "7")]
    pub watch_id: i64,
    #[prost(bool, tag = "8")]
    pub fragment: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct WatchCancelRequest {
    #[prost(int64, tag = "1")]
    pub watch_id: i64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct WatchProgressRequest {}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum WatchRequestUnion {
    #[prost(message, tag = "1")]
    CreateRequest(WatchCreateRequest),
    #[prost(message, tag = "2")]
    CancelRequest(WatchCancelRequest),
    #[prost(message, tag = "3")]
    ProgressRequest(WatchProgressRequest),
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct WatchRequest {
    #[prost(oneof = "WatchRequestUnion", tags = "1, 2, 3")]
    pub request_union: Option<WatchRequestUnion>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct WatchResponse {
    #[prost(message, optional, tag = "1")]
    pub header: Option<ResponseHeader>,
    #[prost(int64, tag = "2")]
    pub watch_id: i64,
    #[prost(bool, tag = "3")]
    pub created: bool,
    #[prost(bool, tag = "4")]
    pub canceled: bool,
    #[prost(int64, tag = "5")]
    pub compact_revision: i64,
    #[prost(string, tag = "6")]
    pub cancel_reason: String,
    #[prost(bool, tag = "7")]
    pub fragment: bool,
    #[prost(message, repeated, tag = "11")]
    pub events: Vec<Event>,
}

// ── etcdserverpb: Lease ──────────────────────────────────────────────────────

#[derive(Clone, PartialEq, prost::Message)]
pub struct LeaseGrantRequest {
    #[prost(int64, tag = "1")]
    pub ttl: i64,
    #[prost(int64, tag = "2")]
    pub id: i64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct LeaseGrantResponse {
    #[prost(message, optional, tag = "1")]
    pub header: Option<ResponseHeader>,
    #[prost(int64, tag = "2")]
    pub id: i64,
    #[prost(int64, tag = "3")]
    pub ttl: i64,
    #[prost(string, tag = "4")]
    pub error: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct LeaseRevokeRequest {
    #[prost(int64, tag = "1")]
    pub id: i64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct LeaseRevokeResponse {
    #[prost(message, optional, tag = "1")]
    pub header: Option<ResponseHeader>,
}

// ── etcdserverpb: Maintenance ────────────────────────────────────────────────

#[derive(Clone, PartialEq, prost::Message)]
pub struct StatusRequest {}

#[derive(Clone, PartialEq, prost::Message)]
pub struct StatusResponse {
    #[prost(message, optional, tag = "1")]
    pub header: Option<ResponseHeader>,
    #[prost(string, tag = "2")]
    pub version: String,
    #[prost(int64, tag = "3")]
    pub db_size: i64,
    #[prost(uint64, tag = "4")]
    pub leader: u64,
    #[prost(uint64, tag = "5")]
    pub raft_index: u64,
    #[prost(uint64, tag = "6")]
    pub raft_term: u64,
    #[prost(uint64, tag = "7")]
    pub raft_applied_index: u64,
    #[prost(string, repeated, tag = "8")]
    pub errors: Vec<String>,
    #[prost(int64, tag = "9")]
    pub db_size_in_use: i64,
    #[prost(bool, tag = "10")]
    pub is_learner: bool,
}

// ── etcdserverpb: Cluster ────────────────────────────────────────────────────

#[derive(Clone, PartialEq, prost::Message)]
pub struct Member {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, repeated, tag = "3")]
    pub peer_urls: Vec<String>,
    #[prost(string, repeated, tag = "4")]
    pub client_urls: Vec<String>,
    #[prost(bool, tag = "5")]
    pub is_learner: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct MemberListRequest {
    #[prost(bool, tag = "1")]
    pub linearizable: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct MemberListResponse {
    #[prost(message, optional, tag = "1")]
    pub header: Option<ResponseHeader>,
    #[prost(message, repeated, tag = "2")]
    pub members: Vec<Member>,
}

// ── grpc.health.v1 ───────────────────────────────────────────────────────────

#[derive(Clone, PartialEq, prost::Message)]
pub struct HealthCheckRequest {
    #[prost(string, tag = "1")]
    pub service: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct HealthCheckResponse {
    #[prost(int32, tag = "1")]
    pub status: i32,
}

pub const HEALTH_SERVING: i32 = 1;
pub const HEALTH_NOT_SERVING: i32 = 2;

// ── Tonic Service Traits & Routers ───────────────────────────────────────────

pub type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

#[tonic::async_trait]
pub trait KvService: Send + Sync + 'static {
    async fn range(&self, req: Request<RangeRequest>) -> Result<Response<RangeResponse>, Status>;
    async fn range_stream(
        &self,
        req: Request<RangeRequest>,
    ) -> Result<Response<BoxStream<RangeResponse>>, Status>;
    async fn put(&self, req: Request<PutRequest>) -> Result<Response<PutResponse>, Status>;
    async fn delete_range(
        &self,
        req: Request<DeleteRangeRequest>,
    ) -> Result<Response<DeleteRangeResponse>, Status>;
    async fn txn(&self, req: Request<TxnRequest>) -> Result<Response<TxnResponse>, Status>;
    async fn compact(
        &self,
        req: Request<CompactionRequest>,
    ) -> Result<Response<CompactionResponse>, Status>;
}

#[tonic::async_trait]
pub trait WatchService: Send + Sync + 'static {
    async fn watch(
        &self,
        req: Request<Streaming<WatchRequest>>,
    ) -> Result<Response<BoxStream<WatchResponse>>, Status>;
}

#[tonic::async_trait]
pub trait LeaseService: Send + Sync + 'static {
    async fn lease_grant(
        &self,
        req: Request<LeaseGrantRequest>,
    ) -> Result<Response<LeaseGrantResponse>, Status>;
}

#[tonic::async_trait]
pub trait MaintenanceService: Send + Sync + 'static {
    async fn status(&self, req: Request<StatusRequest>) -> Result<Response<StatusResponse>, Status>;
}

#[tonic::async_trait]
pub trait ClusterService: Send + Sync + 'static {
    async fn member_list(
        &self,
        req: Request<MemberListRequest>,
    ) -> Result<Response<MemberListResponse>, Status>;
}

#[tonic::async_trait]
pub trait GrpcHealthService: Send + Sync + 'static {
    async fn check(
        &self,
        req: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status>;
}

fn unimplemented_response() -> http::Response<BoxBody> {
    let mut resp = http::Response::new(tonic::body::empty_body());
    let headers = resp.headers_mut();
    headers.insert(
        Status::GRPC_STATUS,
        (tonic::Code::Unimplemented as i32).into(),
    );
    headers.insert(
        http::header::CONTENT_TYPE,
        tonic::metadata::GRPC_CONTENT_TYPE,
    );
    resp
}

// ── KV Server Wrapper ────────────────────────────────────────────────────────

pub struct KvServer<T: KvService> {
    inner: Arc<T>,
}

impl<T: KvService> Clone for KvServer<T> {
    fn clone(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }
}

impl<T: KvService> KvServer<T> {
    pub fn new(inner: Arc<T>) -> Self {
        Self { inner }
    }
}

impl<T: KvService> NamedService for KvServer<T> {
    const NAME: &'static str = "etcdserverpb.KV";
}

impl<T: KvService> Service<http::Request<BoxBody>> for KvServer<T> {
    type Response = http::Response<BoxBody>;
    type Error = std::convert::Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        let inner = Arc::clone(&self.inner);
        match req.uri().path() {
            "/etcdserverpb.KV/Range" => {
                struct Svc<T>(Arc<T>);
                impl<T: KvService> UnaryService<RangeRequest> for Svc<T> {
                    type Response = RangeResponse;
                    type Future = BoxFuture<Response<Self::Response>, Status>;
                    fn call(&mut self, r: Request<RangeRequest>) -> Self::Future {
                        let inner = Arc::clone(&self.0);
                        Box::pin(async move { inner.range(r).await })
                    }
                }
                Box::pin(async move {
                    let mut grpc = Grpc::new(tonic::codec::ProstCodec::default());
                    Ok(grpc.unary(Svc(inner), req).await)
                })
            }
            "/etcdserverpb.KV/RangeStream" => {
                struct Svc<T>(Arc<T>);
                impl<T: KvService> ServerStreamingService<RangeRequest> for Svc<T> {
                    type Response = RangeResponse;
                    type ResponseStream = BoxStream<RangeResponse>;
                    type Future = BoxFuture<Response<Self::ResponseStream>, Status>;
                    fn call(&mut self, r: Request<RangeRequest>) -> Self::Future {
                        let inner = Arc::clone(&self.0);
                        Box::pin(async move { inner.range_stream(r).await })
                    }
                }
                Box::pin(async move {
                    let mut grpc = Grpc::new(tonic::codec::ProstCodec::default());
                    Ok(grpc.server_streaming(Svc(inner), req).await)
                })
            }
            "/etcdserverpb.KV/Put" => {
                struct Svc<T>(Arc<T>);
                impl<T: KvService> UnaryService<PutRequest> for Svc<T> {
                    type Response = PutResponse;
                    type Future = BoxFuture<Response<Self::Response>, Status>;
                    fn call(&mut self, r: Request<PutRequest>) -> Self::Future {
                        let inner = Arc::clone(&self.0);
                        Box::pin(async move { inner.put(r).await })
                    }
                }
                Box::pin(async move {
                    let mut grpc = Grpc::new(tonic::codec::ProstCodec::default());
                    Ok(grpc.unary(Svc(inner), req).await)
                })
            }
            "/etcdserverpb.KV/DeleteRange" => {
                struct Svc<T>(Arc<T>);
                impl<T: KvService> UnaryService<DeleteRangeRequest> for Svc<T> {
                    type Response = DeleteRangeResponse;
                    type Future = BoxFuture<Response<Self::Response>, Status>;
                    fn call(&mut self, r: Request<DeleteRangeRequest>) -> Self::Future {
                        let inner = Arc::clone(&self.0);
                        Box::pin(async move { inner.delete_range(r).await })
                    }
                }
                Box::pin(async move {
                    let mut grpc = Grpc::new(tonic::codec::ProstCodec::default());
                    Ok(grpc.unary(Svc(inner), req).await)
                })
            }
            "/etcdserverpb.KV/Txn" => {
                struct Svc<T>(Arc<T>);
                impl<T: KvService> UnaryService<TxnRequest> for Svc<T> {
                    type Response = TxnResponse;
                    type Future = BoxFuture<Response<Self::Response>, Status>;
                    fn call(&mut self, r: Request<TxnRequest>) -> Self::Future {
                        let inner = Arc::clone(&self.0);
                        Box::pin(async move { inner.txn(r).await })
                    }
                }
                Box::pin(async move {
                    let mut grpc = Grpc::new(tonic::codec::ProstCodec::default());
                    Ok(grpc.unary(Svc(inner), req).await)
                })
            }
            "/etcdserverpb.KV/Compact" => {
                struct Svc<T>(Arc<T>);
                impl<T: KvService> UnaryService<CompactionRequest> for Svc<T> {
                    type Response = CompactionResponse;
                    type Future = BoxFuture<Response<Self::Response>, Status>;
                    fn call(&mut self, r: Request<CompactionRequest>) -> Self::Future {
                        let inner = Arc::clone(&self.0);
                        Box::pin(async move { inner.compact(r).await })
                    }
                }
                Box::pin(async move {
                    let mut grpc = Grpc::new(tonic::codec::ProstCodec::default());
                    Ok(grpc.unary(Svc(inner), req).await)
                })
            }
            _ => Box::pin(async move { Ok(unimplemented_response()) }),
        }
    }
}

// ── Watch Server Wrapper ─────────────────────────────────────────────────────

pub struct WatchServer<T: WatchService> {
    inner: Arc<T>,
}

impl<T: WatchService> Clone for WatchServer<T> {
    fn clone(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }
}

impl<T: WatchService> WatchServer<T> {
    pub fn new(inner: Arc<T>) -> Self {
        Self { inner }
    }
}

impl<T: WatchService> NamedService for WatchServer<T> {
    const NAME: &'static str = "etcdserverpb.Watch";
}

impl<T: WatchService> Service<http::Request<BoxBody>> for WatchServer<T> {
    type Response = http::Response<BoxBody>;
    type Error = std::convert::Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        let inner = Arc::clone(&self.inner);
        match req.uri().path() {
            "/etcdserverpb.Watch/Watch" => {
                struct Svc<T>(Arc<T>);
                impl<T: WatchService> StreamingService<WatchRequest> for Svc<T> {
                    type Response = WatchResponse;
                    type ResponseStream = BoxStream<WatchResponse>;
                    type Future = BoxFuture<Response<Self::ResponseStream>, Status>;
                    fn call(&mut self, r: Request<Streaming<WatchRequest>>) -> Self::Future {
                        let inner = Arc::clone(&self.0);
                        Box::pin(async move { inner.watch(r).await })
                    }
                }
                Box::pin(async move {
                    let mut grpc = Grpc::new(tonic::codec::ProstCodec::default());
                    Ok(grpc.streaming(Svc(inner), req).await)
                })
            }
            _ => Box::pin(async move { Ok(unimplemented_response()) }),
        }
    }
}

// ── Lease Server Wrapper ─────────────────────────────────────────────────────

pub struct LeaseServer<T: LeaseService> {
    inner: Arc<T>,
}

impl<T: LeaseService> Clone for LeaseServer<T> {
    fn clone(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }
}

impl<T: LeaseService> LeaseServer<T> {
    pub fn new(inner: Arc<T>) -> Self {
        Self { inner }
    }
}

impl<T: LeaseService> NamedService for LeaseServer<T> {
    const NAME: &'static str = "etcdserverpb.Lease";
}

impl<T: LeaseService> Service<http::Request<BoxBody>> for LeaseServer<T> {
    type Response = http::Response<BoxBody>;
    type Error = std::convert::Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        let inner = Arc::clone(&self.inner);
        match req.uri().path() {
            "/etcdserverpb.Lease/LeaseGrant" => {
                struct Svc<T>(Arc<T>);
                impl<T: LeaseService> UnaryService<LeaseGrantRequest> for Svc<T> {
                    type Response = LeaseGrantResponse;
                    type Future = BoxFuture<Response<Self::Response>, Status>;
                    fn call(&mut self, r: Request<LeaseGrantRequest>) -> Self::Future {
                        let inner = Arc::clone(&self.0);
                        Box::pin(async move { inner.lease_grant(r).await })
                    }
                }
                Box::pin(async move {
                    let mut grpc = Grpc::new(tonic::codec::ProstCodec::default());
                    Ok(grpc.unary(Svc(inner), req).await)
                })
            }
            _ => Box::pin(async move { Ok(unimplemented_response()) }),
        }
    }
}

// ── Maintenance Server Wrapper ───────────────────────────────────────────────

pub struct MaintenanceServer<T: MaintenanceService> {
    inner: Arc<T>,
}

impl<T: MaintenanceService> Clone for MaintenanceServer<T> {
    fn clone(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }
}

impl<T: MaintenanceService> MaintenanceServer<T> {
    pub fn new(inner: Arc<T>) -> Self {
        Self { inner }
    }
}

impl<T: MaintenanceService> NamedService for MaintenanceServer<T> {
    const NAME: &'static str = "etcdserverpb.Maintenance";
}

impl<T: MaintenanceService> Service<http::Request<BoxBody>> for MaintenanceServer<T> {
    type Response = http::Response<BoxBody>;
    type Error = std::convert::Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        let inner = Arc::clone(&self.inner);
        match req.uri().path() {
            "/etcdserverpb.Maintenance/Status" => {
                struct Svc<T>(Arc<T>);
                impl<T: MaintenanceService> UnaryService<StatusRequest> for Svc<T> {
                    type Response = StatusResponse;
                    type Future = BoxFuture<Response<Self::Response>, Status>;
                    fn call(&mut self, r: Request<StatusRequest>) -> Self::Future {
                        let inner = Arc::clone(&self.0);
                        Box::pin(async move { inner.status(r).await })
                    }
                }
                Box::pin(async move {
                    let mut grpc = Grpc::new(tonic::codec::ProstCodec::default());
                    Ok(grpc.unary(Svc(inner), req).await)
                })
            }
            _ => Box::pin(async move { Ok(unimplemented_response()) }),
        }
    }
}

// ── Cluster Server Wrapper ───────────────────────────────────────────────────

pub struct ClusterServer<T: ClusterService> {
    inner: Arc<T>,
}

impl<T: ClusterService> Clone for ClusterServer<T> {
    fn clone(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }
}

impl<T: ClusterService> ClusterServer<T> {
    pub fn new(inner: Arc<T>) -> Self {
        Self { inner }
    }
}

impl<T: ClusterService> NamedService for ClusterServer<T> {
    const NAME: &'static str = "etcdserverpb.Cluster";
}

impl<T: ClusterService> Service<http::Request<BoxBody>> for ClusterServer<T> {
    type Response = http::Response<BoxBody>;
    type Error = std::convert::Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        let inner = Arc::clone(&self.inner);
        match req.uri().path() {
            "/etcdserverpb.Cluster/MemberList" => {
                struct Svc<T>(Arc<T>);
                impl<T: ClusterService> UnaryService<MemberListRequest> for Svc<T> {
                    type Response = MemberListResponse;
                    type Future = BoxFuture<Response<Self::Response>, Status>;
                    fn call(&mut self, r: Request<MemberListRequest>) -> Self::Future {
                        let inner = Arc::clone(&self.0);
                        Box::pin(async move { inner.member_list(r).await })
                    }
                }
                Box::pin(async move {
                    let mut grpc = Grpc::new(tonic::codec::ProstCodec::default());
                    Ok(grpc.unary(Svc(inner), req).await)
                })
            }
            _ => Box::pin(async move { Ok(unimplemented_response()) }),
        }
    }
}

// ── grpc.health.v1 Server Wrapper ────────────────────────────────────────────

pub struct GrpcHealthServer<T: GrpcHealthService> {
    inner: Arc<T>,
}

impl<T: GrpcHealthService> Clone for GrpcHealthServer<T> {
    fn clone(&self) -> Self {
        Self { inner: Arc::clone(&self.inner) }
    }
}

impl<T: GrpcHealthService> GrpcHealthServer<T> {
    pub fn new(inner: Arc<T>) -> Self {
        Self { inner }
    }
}

impl<T: GrpcHealthService> NamedService for GrpcHealthServer<T> {
    const NAME: &'static str = "grpc.health.v1.Health";
}

impl<T: GrpcHealthService> Service<http::Request<BoxBody>> for GrpcHealthServer<T> {
    type Response = http::Response<BoxBody>;
    type Error = std::convert::Infallible;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<BoxBody>) -> Self::Future {
        let inner = Arc::clone(&self.inner);
        match req.uri().path() {
            "/grpc.health.v1.Health/Check" => {
                struct Svc<T>(Arc<T>);
                impl<T: GrpcHealthService> UnaryService<HealthCheckRequest> for Svc<T> {
                    type Response = HealthCheckResponse;
                    type Future = BoxFuture<Response<Self::Response>, Status>;
                    fn call(&mut self, r: Request<HealthCheckRequest>) -> Self::Future {
                        let inner = Arc::clone(&self.0);
                        Box::pin(async move { inner.check(r).await })
                    }
                }
                Box::pin(async move {
                    let mut grpc = Grpc::new(tonic::codec::ProstCodec::default());
                    Ok(grpc.unary(Svc(inner), req).await)
                })
            }
            _ => Box::pin(async move { Ok(unimplemented_response()) }),
        }
    }
}

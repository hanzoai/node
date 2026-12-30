//! The canonical subsystems `hanzod` answers itself, with no process behind them:
//! - `/v1/platform` (`/v1/platform/health`, `/v1/platform/capabilities`)
//! - `/v1/node` (`/v1/node`, `/v1/node/health`, `/v1/node/capabilities`, `/v1/node/inventory`, `/v1/node/capacity`, `/v1/node/worker`, `/v1/node/worker/grants`, `/v1/node/upstream`, `/v1/node/tee`, `/v1/node/share-policy`)
//! - `/v1/iam` (`/v1/iam`, `/v1/iam/me`, `/v1/iam/list`, `/v1/iam/token`)
//! - `/v1/safe` (`/v1/safe/health`, `/v1/safe/chains`, `/v1/safe/chains/:chain_id/...`)
//! - `/v1/bridge` (`/v1/bridge/health`, `/v1/bridge/networks`, `/v1/bridge/tokens`, `/v1/bridge/routes`, `/v1/bridge/native-status`, `/v1/bridge/swaps/:tx_hash`)
//! - `/v1/explorer` (`/v1/explorer/health`, `/v1/explorer/chains`, `/v1/explorer/chains/:chain_id/...`)

pub use crate::bridge_plugin::BridgePlugin;
pub use crate::explorer_plugin::ExplorerPlugin;
pub use crate::safe_plugin::SafePlugin;

use crate::me;
use crate::table::{Fut, Reply, Subsystem, Table};
use crate::zap::{Request, Response};
use serde_json::json;
use std::io;
use std::sync::{Arc, OnceLock};

fn local_hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

fn percent_decode_segment(raw: &str) -> Result<String, &'static str> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent escape");
            }
            let hi = (bytes[i + 1] as char).to_digit(16).ok_or("invalid hex")?;
            let lo = (bytes[i + 2] as char).to_digit(16).ok_or("invalid hex")?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "invalid utf-8")
}

fn active_placement() -> String {
    std::env::var("HANZO_PLACEMENT")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "private" | "sovereign" | "hybrid" | "cloud"))
        .unwrap_or_else(|| "private".to_string())
}

fn is_air_gapped() -> bool {
    std::env::var("HANZO_AIRGAPPED").ok().as_deref() == Some("1")
        || std::env::var("HANZO_LOCAL_ONLY").ok().as_deref() == Some("1")
}

/// Build the HIP-0119 `GET /v1/platform/capabilities` payload without exposing
/// internal ports, hostnames, backend URLs, or credentials.
pub fn platform_capabilities(placement: &str, air_gapped: bool) -> serde_json::Value {
    let normalized = match placement.trim().to_ascii_lowercase().as_str() {
        "sovereign" => "sovereign",
        "hybrid" => "hybrid",
        "cloud" => "cloud",
        _ => "private",
    };
    let remote_billing = !air_gapped && matches!(normalized, "cloud" | "hybrid");
    json!({
        "api_version": "1",
        "placement": normalized,
        "crypto_suite": crate::node_capabilities::CANONICAL_CRYPTO_SUITE,
        "kem": crate::node_capabilities::CANONICAL_KEM,
        "sig": crate::node_capabilities::CANONICAL_SIG,
        "capabilities": {
            "chat": { "available": true, "streaming": true },
            "embeddings": { "available": true },
            "storage": { "available": true },
            "agents": { "available": true },
            "browser": { "available": true },
            "meet": { "available": false, "reason": "not_configured" },
            "billing": if remote_billing {
                json!({ "available": true })
            } else {
                json!({
                    "available": false,
                    "reason": if air_gapped { "air_gapped" } else { "offline" }
                })
            }
        }
    })
}

/// `GET /v1/platform/health` and `GET /v1/platform/capabilities`: unified
/// platform health and capability discovery shared across local, desktop,
/// self-hosted, and hosted deployments.
pub struct Platform {
    pub table: Arc<OnceLock<Arc<Table>>>,
    pub engine: Arc<crate::engine::Engine>,
    pub upstream: crate::cloud::Upstream,
}

impl Subsystem for Platform {
    fn name(&self) -> &'static str {
        "platform"
    }
    fn prefix(&self) -> &'static str {
        "/v1/platform"
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, _who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            if req.method != "GET" {
                return Ok(Reply::Whole(Response::error(
                    405,
                    "GET /v1/platform/health or GET /v1/platform/capabilities",
                )));
            }
            let placement = active_placement();
            if req.path() == "/v1/platform/capabilities" {
                return Ok(Reply::Whole(Response::json(
                    200,
                    &platform_capabilities(&placement, is_air_gapped()),
                )));
            }
            if !matches!(req.path(), "/v1/platform" | "/v1/platform/health") {
                return Ok(Reply::Whole(Response::error(404, "no such platform route")));
            }
            let engine_port = self.engine.port();
            let model = self.engine.model().map(|m| m.id);
            let upstream = self.upstream.lock().unwrap().map(|a| a.to_string());
            let routes: Vec<_> = self
                .table
                .get()
                .map(|t| t.prefixes())
                .unwrap_or_default()
                .into_iter()
                .map(|(prefix, name, running)| json!({ "prefix": prefix, "name": name, "running": running }))
                .collect();
            let host = local_hostname();
            let b = crate::brand::current();
            let chain_status = crate::chain::active_embedded().map(|e| e.status_json());
            Ok(Reply::Whole(Response::json(
                200,
                &json!({
                    "ok": true,
                    "api_version": "1",
                    "placement": placement,
                    "brand": b.id(),
                    "service": b.daemon_name(),
                    "version": env!("CARGO_PKG_VERSION"),
                    "crypto_suite": crate::node_capabilities::CANONICAL_CRYPTO_SUITE,
                    "kem": crate::node_capabilities::CANONICAL_KEM,
                    "sig": crate::node_capabilities::CANONICAL_SIG,
                    "node": {
                        "online": true,
                        "brand": b.id(),
                        "name": b.daemon_name(),
                        "version": env!("CARGO_PKG_VERSION"),
                        "hostname": host
                    },
                    "ai": {
                        "online": engine_port.is_some(),
                        "port": engine_port,
                        "model": model
                    },
                    "chain": chain_status,
                    "cloud": {
                        "upstream": upstream
                    },
                    "routes": routes
                }),
            )))
        })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

/// `GET /v1/node`: what this daemon is and which canonical prefixes it serves.
pub struct Hanzod {
    pub table: Arc<OnceLock<Arc<Table>>>,
    pub upstream: crate::cloud::Upstream,
    pub ledger: Arc<crate::ledger::Ledger>,
    pub tasks_worker: Arc<crate::tasks_worker::TasksWorker>,
    pub network_worker: Arc<crate::network_worker::NetworkWorker>,
    pub engine: Option<Arc<crate::engine::Engine>>,
    pub mesh: Arc<crate::mesh::MeshFabric>,
    pub sync: Arc<crate::sync::SyncCore>,
    pub ha: Option<Arc<crate::ha::Ha>>,
    pub research: Arc<crate::research::Research>,
}

impl Hanzod {
    /// `PUT /v1/node/upstream {"addr": "127.0.0.1:PORT"}` registers a cloud
    /// that something else serves; `DELETE` withdraws it. Loopback addresses
    /// only, and socket-only (the daemon refuses it on the HTTP view).
    fn register(&self, who: &str, req: &Request) -> Response {
        match req.method.as_str() {
            "PUT" => {
                let addr = serde_json::from_slice::<serde_json::Value>(&req.body)
                    .ok()
                    .and_then(|v| {
                        v.get("addr")?
                            .as_str()?
                            .parse::<std::net::SocketAddr>()
                            .ok()
                    });
                match addr {
                    Some(a) if a.ip().is_loopback() => {
                        self.ledger
                            .record(who, "register", &format!("cloud upstream {a}"));
                        *self.upstream.lock().unwrap() = Some(a);
                        Response::json(200, &json!({ "upstream": a.to_string() }))
                    }
                    _ => Response::error(
                        400,
                        "body must be {\"addr\": \"127.0.0.1:PORT\"}, a loopback address",
                    ),
                }
            }
            "DELETE" => {
                self.ledger.record(who, "withdraw", "cloud upstream");
                *self.upstream.lock().unwrap() = None;
                Response::json(200, &json!({ "upstream": null }))
            }
            _ => Response::error(405, "PUT or DELETE"),
        }
    }
}

impl Hanzod {
    /// `GET /v1/node/capacity` answers `{physical, policy, effective, active_window}`;
    /// `PUT` replaces the policy (`crate::capacity::Policy`) and persists it.
    fn capacity(&self, who: &str, req: &Request) -> Response {
        let physical = self.tasks_worker.physical();
        match req.method.as_str() {
            "GET" => Response::json(200, &crate::capacity::status(physical)),
            "PUT" => {
                let policy: crate::capacity::Policy = match serde_json::from_slice(&req.body) {
                    Ok(p) => p,
                    Err(e) => return Response::error(400, &format!("invalid policy: {e}")),
                };
                match crate::capacity::store(&policy) {
                    Ok(()) => {
                        let summary = serde_json::to_string(&policy).unwrap_or_default();
                        self.ledger.record(who, "capacity.set", &summary);
                        self.tasks_worker.wake();
                        Response::json(200, &crate::capacity::status(physical))
                    }
                    Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                        Response::error(400, &format!("invalid policy: {e}"))
                    }
                    Err(e) => Response::error(500, &e.to_string()),
                }
            }
            _ => Response::error(405, "GET or PUT /v1/node/capacity"),
        }
    }
}

impl Subsystem for Hanzod {
    fn name(&self) -> &'static str {
        "node"
    }
    fn prefix(&self) -> &'static str {
        "/v1/node"
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            if req.path() == "/v1/node/o11y" {
                return match req.method.as_str() {
                    "GET" => Ok(Reply::Whole(Response::json(
                        200,
                        &crate::o11y::status_json(),
                    ))),
                    _ => Ok(Reply::Whole(Response::error(405, "GET /v1/node/o11y"))),
                };
            }
            if req.path() == "/v1/node/zt" {
                return match req.method.as_str() {
                    "GET" => Ok(Reply::Whole(Response::json(200, &crate::zt::status_json()))),
                    "POST" => {
                        let action = if req.body.iter().all(|b| b.is_ascii_whitespace()) {
                            "toggle".to_string()
                        } else {
                            let parsed: serde_json::Value = match serde_json::from_slice(&req.body) {
                                Ok(v) => v,
                                Err(e) => {
                                    return Ok(Reply::Whole(Response::error(
                                        400,
                                        &format!("invalid JSON: {e}"),
                                    )))
                                }
                            };
                            parsed
                                .get("action")
                                .and_then(|v| v.as_str())
                                .map(|s| s.trim().to_ascii_lowercase())
                                .unwrap_or_else(|| "toggle".to_string())
                        };
                        match action.as_str() {
                            "connect" | "resume" | "start" => {
                                crate::zt::set_paused(false);
                                self.ledger.record(who, "zt.connect", "hanzo-link");
                            }
                            "disconnect" | "pause" | "stop" => {
                                crate::zt::set_paused(true);
                                self.ledger.record(who, "zt.disconnect", "hanzo-link");
                            }
                            "reconnect" | "restart" => {
                                crate::zt::reconnect();
                                self.ledger.record(who, "zt.reconnect", "hanzo-link");
                            }
                            "toggle" => {
                                let next_paused = !crate::zt::is_paused();
                                crate::zt::set_paused(next_paused);
                                self.ledger.record(
                                    who,
                                    if next_paused {
                                        "zt.disconnect"
                                    } else {
                                        "zt.connect"
                                    },
                                    "hanzo-link",
                                );
                            }
                            other => {
                                return Ok(Reply::Whole(Response::error(
                                    400,
                                    &format!(
                                        "unknown action {other:?}; expected connect, disconnect, reconnect, or toggle"
                                    ),
                                )))
                            }
                        }
                        Ok(Reply::Whole(Response::json(200, &crate::zt::status_json())))
                    }
                    _ => Ok(Reply::Whole(Response::error(
                        405,
                        "GET or POST /v1/node/zt",
                    ))),
                };
            }
            if req.path() == "/v1/node/capabilities" {
                return match req.method.as_str() {
                    "GET" => {
                        let hw = self.tasks_worker.hardware();
                        let device_id = self
                            .tasks_worker
                            .linked_device_id()
                            .or_else(|| self.network_worker.device_id());
                        let embedded_chain_slots = crate::chain::active_embedded().and_then(|e| {
                            let (running, count, _, _) = e.binary_counts();
                            running.then_some(count as usize)
                        });
                        let ctx = crate::node_capabilities::NodeRuntimeContext {
                            device_id,
                            air_gapped: is_air_gapped(),
                            placement: active_placement(),
                            embedded_chain_slots,
                            ha_active: self.ha.is_some(),
                            engine_running: self
                                .engine
                                .as_ref()
                                .is_some_and(|e| e.port().is_some()),
                            tasks_worker_enabled: self.tasks_worker.is_enabled(),
                            network_worker_active: self.network_worker.is_active(),
                            mesh_active: true,
                            storage_active: true,
                            research_active: true,
                            runtime_available: crate::research::discover_hanzo_vm().is_some(),
                            vm_gpu: Some(crate::vm_manager::detect_vm_gpu_profile()),
                        };
                        let caps = crate::node_capabilities::build_node_capabilities(hw, &ctx);
                        Ok(Reply::Whole(Response::json(200, &json!(caps))))
                    }
                    _ => Ok(Reply::Whole(Response::error(
                        405,
                        "GET /v1/node/capabilities",
                    ))),
                };
            }
            if req.path() == "/v1/node/health" {
                let b = crate::brand::current();
                return match req.method.as_str() {
                    "GET" => Ok(Reply::Whole(Response::json(
                        200,
                        &json!({
                            "ok": true,
                            "brand": b.id(),
                            "name": b.daemon_name(),
                            "version": env!("CARGO_PKG_VERSION"),
                            "hostname": local_hostname(),
                            "running": true,
                            "crypto_suite": crate::node_capabilities::CANONICAL_CRYPTO_SUITE,
                            "kem": crate::node_capabilities::CANONICAL_KEM,
                            "sig": crate::node_capabilities::CANONICAL_SIG,
                        }),
                    ))),
                    _ => Ok(Reply::Whole(Response::error(405, "GET /v1/node/health"))),
                };
            }
            if req.path() == "/v1/node/inventory" {
                return match req.method.as_str() {
                    "GET" => {
                        let cfg = crate::inventory::InventoryConfig::from_env();
                        let ha_status = self.ha.as_ref().map(|h| h.status());
                        let mut inv =
                            crate::inventory::collect_inventory(&cfg, &local_hostname(), ha_status)
                                .await;
                        let worker = self.tasks_worker.status_json();
                        inv["hardware"] = json!({
                            "cpus": worker.get("cpus"),
                            "cpu_model": worker.get("cpu_model"),
                            "memory_bytes": worker.get("memory"),
                            "gpus": worker.get("gpus"),
                            "backends": worker.get("backends"),
                            "gpu_util_pct": worker.get("gpu_util_pct"),
                        });
                        if let Some(ref eng) = self.engine {
                            let port = eng.refresh_liveness().await;
                            inv["engine"] = json!({
                                "managed_by": "hanzod",
                                "runtime": "hanzo-engine",
                                "running": port.is_some(),
                                "port": port,
                                "active_model": eng.active_model_id(),
                                "memory_admission": crate::memory_admission::snapshot().ok(),
                            });
                        }
                        Ok(Reply::Whole(Response::json(200, &inv)))
                    }
                    _ => Ok(Reply::Whole(Response::error(405, "GET /v1/node/inventory"))),
                };
            }
            if req.path() == "/v1/node/capacity" {
                return Ok(Reply::Whole(self.capacity(who, &req)));
            }
            if req.path() == "/v1/node/upstream" {
                return Ok(Reply::Whole(self.register(who, &req)));
            }
            if req.path() == "/v1/node/worker" {
                return match req.method.as_str() {
                    "GET" => Ok(Reply::Whole(Response::json(
                        200,
                        &self.tasks_worker.status_json(),
                    ))),
                    "PUT" | "PATCH" => {
                        let patch: crate::tasks_worker::WorkerConfigPatch =
                            match serde_json::from_slice(&req.body) {
                                Ok(p) => p,
                                Err(e) => {
                                    return Ok(Reply::Whole(Response::error(
                                        400,
                                        &format!("invalid JSON: {e}"),
                                    )))
                                }
                            };
                        self.ledger.record(who, "worker.configure", "tasks_worker");
                        match self.tasks_worker.apply_patch(patch, true) {
                            Ok(st) => Ok(Reply::Whole(Response::json(200, &st))),
                            Err(e) => Ok(Reply::Whole(Response::error(500, &e.to_string()))),
                        }
                    }
                    _ => Ok(Reply::Whole(Response::error(
                        405,
                        "GET or PUT /v1/node/worker",
                    ))),
                };
            }
            if req.path() == "/v1/node/worker/grants" {
                return match req.method.as_str() {
                    "GET" => Ok(Reply::Whole(Response::json(
                        200,
                        &json!({
                            "ok": true,
                            "grants": self.tasks_worker.list_grants(),
                        }),
                    ))),
                    "POST" => {
                        let grant: crate::tasks_worker::TrustedGrant =
                            match serde_json::from_slice(&req.body) {
                                Ok(g) => g,
                                Err(e) => {
                                    return Ok(Reply::Whole(Response::error(
                                        400,
                                        &format!("invalid JSON: {e}"),
                                    )))
                                }
                            };
                        match self.tasks_worker.upsert_grant(grant, who, true) {
                            Ok((saved, grants)) => {
                                self.ledger.record(who, "worker.grant.upsert", &saved.sub);
                                Ok(Reply::Whole(Response::json(
                                    200,
                                    &json!({
                                        "ok": true,
                                        "grant": saved,
                                        "grants": grants,
                                    }),
                                )))
                            }
                            Err(crate::tasks_worker::GrantOpError::Invalid(msg)) => {
                                Ok(Reply::Whole(Response::error(400, &msg)))
                            }
                            Err(crate::tasks_worker::GrantOpError::NotFound(msg)) => {
                                Ok(Reply::Whole(Response::error(404, &msg)))
                            }
                            Err(crate::tasks_worker::GrantOpError::Io(e)) => {
                                Ok(Reply::Whole(Response::error(500, &e.to_string())))
                            }
                        }
                    }
                    _ => Ok(Reply::Whole(Response::error(
                        405,
                        "GET or POST /v1/node/worker/grants",
                    ))),
                };
            }
            if let Some(raw_sub) = req.path().strip_prefix("/v1/node/worker/grants/") {
                if raw_sub.is_empty() || raw_sub.contains('/') {
                    return Ok(Reply::Whole(Response::error(
                        400,
                        "grant sub path segment is required",
                    )));
                }
                let sub = match percent_decode_segment(raw_sub) {
                    Ok(decoded) if !decoded.trim().is_empty() => decoded,
                    _ => {
                        return Ok(Reply::Whole(Response::error(
                            400,
                            "invalid grant sub path segment",
                        )))
                    }
                };
                return match req.method.as_str() {
                    // Marks matching grant(s) `revoked: true` (audit-preserving immediate
                    // revocation) and persists to `hanzod.json` without daemon restart.
                    "DELETE" => match self.tasks_worker.revoke_grant(&sub, true) {
                        Ok((revoked, grants)) => {
                            self.ledger.record(who, "worker.grant.revoke", &revoked.sub);
                            Ok(Reply::Whole(Response::json(
                                200,
                                &json!({
                                    "ok": true,
                                    "revoked": true,
                                    "sub": revoked.sub,
                                    "grant": revoked,
                                    "grants": grants,
                                }),
                            )))
                        }
                        Err(crate::tasks_worker::GrantOpError::Invalid(msg)) => {
                            Ok(Reply::Whole(Response::error(400, &msg)))
                        }
                        Err(crate::tasks_worker::GrantOpError::NotFound(msg)) => {
                            Ok(Reply::Whole(Response::error(404, &msg)))
                        }
                        Err(crate::tasks_worker::GrantOpError::Io(e)) => {
                            Ok(Reply::Whole(Response::error(500, &e.to_string())))
                        }
                    },
                    _ => Ok(Reply::Whole(Response::error(
                        405,
                        "DELETE /v1/node/worker/grants/{sub}",
                    ))),
                };
            }
            if req.path() == "/v1/node/network-worker" {
                return match req.method.as_str() {
                    "GET" => Ok(Reply::Whole(Response::json(
                        200,
                        &self.network_worker.status_json(),
                    ))),
                    _ => Ok(Reply::Whole(Response::error(
                        405,
                        "GET /v1/node/network-worker",
                    ))),
                };
            }
            if req.path() == "/v1/node/share-policy" {
                let resp = self.research.handle_share_policy(who, &req);
                if req.method == "PUT" && resp.status == 200 {
                    self.network_worker.wake();
                }
                return Ok(Reply::Whole(resp));
            }
            if req.path() == "/v1/node/mine" {
                let mine = crate::mine::Mine::local();
                return Ok(Reply::Whole(match req.method.as_str() {
                    "GET" => Response::json(200, &mine.status()),
                    "PUT" => match mine.register(&req.body) {
                        Ok(st) => {
                            let net = st["network"].as_str().unwrap_or("");
                            self.ledger.record(who, "mine.start", net);
                            Response::json(200, &st)
                        }
                        Err(e) => Response::error(400, &e),
                    },
                    "DELETE" => {
                        self.ledger.record(who, "mine.stop", "");
                        Response::json(200, &mine.withdraw())
                    }
                    _ => Response::error(405, "GET, PUT or DELETE /v1/node/mine"),
                }));
            }
            if req.path() == "/v1/node/tee" {
                return match req.method.as_str() {
                    "GET" => Ok(Reply::Whole(Response::json(
                        200,
                        &crate::tee::probe().to_json(),
                    ))),
                    _ => Ok(Reply::Whole(Response::error(405, "GET /v1/node/tee"))),
                };
            }
            if !matches!(req.path(), "/v1/node" | "/v1/node/") {
                return Ok(Reply::Whole(Response::error(404, "no such node route")));
            }
            if req.method != "GET" {
                return Ok(Reply::Whole(Response::error(405, "GET /v1/node")));
            }
            let tee = crate::tee::probe();
            let routes: Vec<_> = self
                .table
                .get()
                .map(|t| t.prefixes())
                .unwrap_or_default()
                .into_iter()
                .map(|(prefix, name, running)| json!({ "prefix": prefix, "name": name, "running": running }))
                .collect();
            let b = crate::brand::current();
            let chain_validator = crate::chain::active_embedded().map(|e| e.status_json());
            Ok(Reply::Whole(Response::json(
                200,
                &json!({
                    "brand": b.id(),
                    "name": b.daemon_name(),
                    "version": env!("CARGO_PKG_VERSION"),
                    "harness": crate::dev_native::HARNESS_NAME,
                    "harness_version": crate::dev_native::HARNESS_VERSION,
                    "sole_desktop_backend": true,
                    "surfaces": [
                        "platform",
                        "node",
                        "iam",
                        "ai",
                        "desktop",
                        "apps",
                        "mcp",
                        "bot",
                        "team",
                        "dev",
                        "coding",
                        "agent",
                        "research",
                        "tasks",
                        "lifecycle",
                        "mesh",
                        "storage",
                        "sync",
                        "reconcile",
                        "cluster",
                        "cloud",
                        "chain",
                        "safe"
                    ],
                    "capabilities": {
                        "dev": crate::dev_native::HARNESS_NAME,
                        "coding": crate::dev_native::HARNESS_NAME,
                        "research": "rust-native",
                        "bot": "rust-native",
                        "team": "rust-native",
                        "tasks": "linked-worker",
                        "lifecycle": "desired-state-reconciler",
                        "mesh": "p2p-gossip-fabric",
                        "storage": "s3-redundant-mesh",
                        "sync": "verified-release-reconciler",
                        "universe": "reconciler",
                        "operator": "native",
                        "cluster": "k3s-orchestrator",
                        "chain": "embedded",
                        "ai": "managed",
                        "confidential_compute": tee.tier,
                        "cloud": true,
                        "apps": "dir+zip+mcp",
                        "zap": true
                    },
                    "mesh_placement": self.mesh.placement_plan(),
                    "sync": self.sync.summary_json(),
                    "confidential_compute": tee.to_json(),
                    "vm_gpu": crate::vm_manager::detect_vm_gpu_profile(),
                    "tasks_worker": self.tasks_worker.summary_json(),
                    "network_worker": self.network_worker.summary_json(),
                    "share_policy": self.research.share_policy_summary(),
                    "chain_validator": chain_validator,
                    "routes": routes
                }),
            )))
        })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

/// `/v1/iam`: who this machine is. Reads only; tokens stay IAM's.
///
///   GET /v1/iam         the active identity (owner, name; email when the token has one)
///   GET /v1/iam/me      alias for `GET /v1/iam`
///   GET /v1/iam/list    every identity signed in here (metadata only)
///   GET /v1/iam/token   the active access token, if unexpired (socket only)
pub struct Iam;

impl Subsystem for Iam {
    fn name(&self) -> &'static str {
        "iam"
    }
    fn prefix(&self) -> &'static str {
        "/v1/iam"
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, _who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            let r = tokio::task::spawn_blocking(move || answer_iam(&req))
                .await
                .map_err(io::Error::other)?;
            Ok(Reply::Whole(r))
        })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

fn answer_iam(req: &Request) -> Response {
    if req.method != "GET" {
        return Response::error(405, "GET only; sign in and switch with `hanzo auth`");
    }
    match req.path() {
        "/v1/iam" | "/v1/iam/" | "/v1/iam/me" => match me::tokens() {
            Some((id, t)) => {
                let mut v = json!({ "owner": id.owner, "name": id.name, "active": true });
                if let Some(email) = hanzo_identity::identity::email(&t.access_token) {
                    v["email"] = json!(email);
                }
                Response::json(200, &v)
            }
            None => match me::active() {
                Some(id) => Response::json(
                    200,
                    &json!({ "owner": id.owner, "name": id.name, "active": true, "token": false }),
                ),
                None => Response::error(404, "nobody is signed in"),
            },
        },
        "/v1/iam/list" => {
            let text =
                std::fs::read_to_string(hanzo_identity::index::config_path()).unwrap_or_default();
            let doc: toml::Table = text.parse().unwrap_or_default();
            let held = doc.get("auth").and_then(|a| a.get("identities")).cloned();
            let v = serde_json::to_value(held.unwrap_or(toml::Value::Array(vec![])))
                .unwrap_or(json!([]));
            Response::json(200, &json!({ "identities": v }))
        }
        "/v1/iam/token" => match me::tokens() {
            Some((_, t)) => match me::expiry(&t.access_token) {
                Some(exp) if exp > now() + 30 => Response::json(
                    200,
                    &json!({ "access_token": t.access_token, "expires_at": exp }),
                ),
                _ => Response::error(401, "the stored token is spent; run `hanzo auth login`"),
            },
            None => Response::error(404, "nobody is signed in"),
        },
        _ => Response::error(404, "no such iam route"),
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;

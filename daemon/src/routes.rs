//! The canonical subsystems `hanzod` answers itself, with no process behind them:
//! - `/v1/platform` (`/v1/platform/health`, `/v1/platform/capabilities`)
//! - `/v1/node` (`/v1/node`, `/v1/node/health`, `/v1/node/inventory`, `/v1/node/capacity`, `/v1/node/worker`, `/v1/node/worker/grants`, `/v1/node/upstream`, `/v1/node/tee`, `/v1/node/share-policy`)
//! - `/v1/iam` (`/v1/iam`, `/v1/iam/me`, `/v1/iam/list`, `/v1/iam/token`)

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
                    .and_then(|v| v.get("addr")?.as_str()?.parse::<std::net::SocketAddr>().ok());
                match addr {
                    Some(a) if a.ip().is_loopback() => {
                        self.ledger.record(who, "register", &format!("cloud upstream {a}"));
                        *self.upstream.lock().unwrap() = Some(a);
                        Response::json(200, &json!({ "upstream": a.to_string() }))
                    }
                    _ => Response::error(400, "body must be {\"addr\": \"127.0.0.1:PORT\"}, a loopback address"),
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
                    "GET" => Ok(Reply::Whole(Response::json(200, &crate::o11y::status_json()))),
                    _ => Ok(Reply::Whole(Response::error(405, "GET /v1/node/o11y"))),
                };
            }
            if req.path() == "/v1/node/zt" {
                return match req.method.as_str() {
                    "GET" => Ok(Reply::Whole(Response::json(200, &crate::zt::status_json()))),
                    _ => Ok(Reply::Whole(Response::error(405, "GET /v1/node/zt"))),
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
                            "running": true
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
                        let mut inv = crate::inventory::collect_inventory(
                            &cfg,
                            &local_hostname(),
                            ha_status,
                        )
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
                    "GET" => Ok(Reply::Whole(Response::json(200, &self.tasks_worker.status_json()))),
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
                    _ => Ok(Reply::Whole(Response::error(405, "GET or PUT /v1/node/worker"))),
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
                    "GET" => Ok(Reply::Whole(Response::json(200, &crate::tee::probe().to_json()))),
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
                        "computer",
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
                        "chain"
                    ],
                    "capabilities": {
                        "dev": crate::dev_native::HARNESS_NAME,
                        "computer": "hanzo-mcp native",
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
            let r = tokio::task::spawn_blocking(move || answer_iam(&req)).await.map_err(io::Error::other)?;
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
                Some(id) => Response::json(200, &json!({ "owner": id.owner, "name": id.name, "active": true, "token": false })),
                None => Response::error(404, "nobody is signed in"),
            },
        },
        "/v1/iam/list" => {
            let text = std::fs::read_to_string(hanzo_identity::index::config_path()).unwrap_or_default();
            let doc: toml::Table = text.parse().unwrap_or_default();
            let held = doc.get("auth").and_then(|a| a.get("identities")).cloned();
            let v = serde_json::to_value(held.unwrap_or(toml::Value::Array(vec![]))).unwrap_or(json!([]));
            Response::json(200, &json!({ "identities": v }))
        }
        "/v1/iam/token" => match me::tokens() {
            Some((_, t)) => match me::expiry(&t.access_token) {
                Some(exp) if exp > now() + 30 => {
                    Response::json(200, &json!({ "access_token": t.access_token, "expires_at": exp }))
                }
                _ => Response::error(401, "the stored token is spent; run `hanzo auth login`"),
            },
            None => Response::error(404, "nobody is signed in"),
        },
        _ => Response::error(404, "no such iam route"),
    }
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bot::Bot;
    use crate::cluster::ClusterCore;
    use crate::dev::Dev;
    use crate::engine::Engine;
    use crate::ledger::Ledger;
    use crate::mesh::{MeshConfig, MeshFabric};
    use crate::pins::Pins;
    use crate::research::Research;
    use crate::sync::SyncCore;
    use crate::tasks_worker::TasksWorker;
    use crate::team::Team;
    use tokio::sync::Notify;

    #[test]
    fn platform_capabilities_honor_placement_and_hide_topology() {
        let priv_caps = platform_capabilities("private", false);
        assert_eq!(priv_caps["api_version"], "1");
        assert_eq!(priv_caps["placement"], "private");
        assert_eq!(priv_caps["capabilities"]["chat"]["available"], true);
        assert_eq!(priv_caps["capabilities"]["billing"]["available"], false);
        assert_eq!(priv_caps["capabilities"]["billing"]["reason"], "offline");

        let serialized = priv_caps.to_string();
        for forbidden in ["127.0.0.1", "localhost", "3690", "1234", "hostname", "upstream"] {
            assert!(
                !serialized.contains(forbidden),
                "capabilities must not leak internal topology token '{forbidden}': {serialized}"
            );
        }

        let cloud_caps = platform_capabilities("cloud", false);
        assert_eq!(cloud_caps["placement"], "cloud");
        assert_eq!(cloud_caps["capabilities"]["billing"]["available"], true);

        let airgapped_hybrid = platform_capabilities("hybrid", true);
        assert_eq!(airgapped_hybrid["placement"], "hybrid");
        assert_eq!(airgapped_hybrid["capabilities"]["billing"]["available"], false);
        assert_eq!(airgapped_hybrid["capabilities"]["billing"]["reason"], "air_gapped");

        let invalid = platform_capabilities("unknown", false);
        assert_eq!(invalid["placement"], "private");
    }

    #[tokio::test]
    async fn platform_subsystem_serves_capabilities_and_health_and_rejects_bad_methods() {
        let tmp = tempfile::tempdir().unwrap();
        let pins = Arc::new(crate::pins::Pins::load(&tmp.path().join("pins.json")));
        let platform = Platform {
            table: Arc::new(OnceLock::new()),
            engine: Arc::new(crate::engine::Engine::new(pins)),
            upstream: Arc::new(std::sync::Mutex::new(None)),
        };

        let make_req = |method: &str, target: &str| Request {
            method: method.into(),
            target: target.into(),
            headers: vec![],
            body: vec![],
        };

        let Reply::Whole(caps_resp) = platform
            .frame("http", make_req("GET", "/v1/platform/capabilities"))
            .await
            .unwrap()
        else {
            panic!("expected whole response");
        };
        assert_eq!(caps_resp.status, 200);
        let caps_json: serde_json::Value = serde_json::from_slice(&caps_resp.body).unwrap();
        assert_eq!(caps_json["api_version"], "1");
        assert!(caps_json["capabilities"]["chat"]["available"].is_boolean());

        let Reply::Whole(health_resp) = platform
            .frame("http", make_req("GET", "/v1/platform/health"))
            .await
            .unwrap()
        else {
            panic!("expected whole response");
        };
        assert_eq!(health_resp.status, 200);
        let health_json: serde_json::Value = serde_json::from_slice(&health_resp.body).unwrap();
        assert_eq!(health_json["ok"], true);
        assert_eq!(health_json["api_version"], "1");

        let Reply::Whole(post_resp) = platform
            .frame("http", make_req("POST", "/v1/platform/capabilities"))
            .await
            .unwrap()
        else {
            panic!("expected whole response");
        };
        assert_eq!(post_resp.status, 405);

        let Reply::Whole(unknown_resp) = platform
            .frame("http", make_req("GET", "/v1/platform/unknown"))
            .await
            .unwrap()
        else {
            panic!("expected whole response");
        };
        assert_eq!(unknown_resp.status, 404);
    }

    struct EnvVarGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, val: &std::path::Path) -> Self {
            let prev = std::env::var_os(key);
            unsafe { std::env::set_var(key, val) };
            Self { key, prev }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => unsafe { std::env::set_var(self.key, v) },
                None => unsafe { std::env::remove_var(self.key) },
            }
        }
    }

    fn build_routes(dir: &std::path::Path) -> (Arc<Hanzod>, Arc<Table>) {
        let ledger = Arc::new(Ledger::open(dir.join("ledger")));
        let pins = Arc::new(Pins::load(&dir.join("pins.json")));
        let engine = Arc::new(Engine::new(pins));
        let idle = Arc::new(Notify::new());
        let dev_sub = Arc::new(Dev::with_notify(ledger.clone(), Some(engine.clone()), idle.clone()));
        let research = Arc::new(Research::with_paths(
            dir.join("runs.sqlite"),
            dir.join("hanzod-share-policy.json"),
            ledger.clone(),
        ));
        let bot_sub = Arc::new(Bot::new(ledger.clone(), engine.clone()));
        let upstream = Arc::new(std::sync::Mutex::new(None));
        let team_sub = Arc::new(Team::new(ledger.clone(), upstream.clone()));
        let cluster_core = ClusterCore::new(ledger.clone(), upstream.clone());
        let tasks_worker = TasksWorker::new(
            dev_sub.clone(),
            research.clone(),
            bot_sub,
            team_sub,
            engine.clone(),
            cluster_core,
            idle.clone(),
        );
        let network_worker = crate::network_worker::NetworkWorker::new(
            dev_sub,
            research.clone(),
            idle,
        );
        let mesh = MeshFabric::new(MeshConfig::from_env_and_disk(), ledger.clone());
        let sync = SyncCore::new(mesh.clone(), ledger.clone(), engine.clone());
        let table_cell: Arc<OnceLock<Arc<Table>>> = Arc::new(OnceLock::new());
        let node = Arc::new(Hanzod {
            table: table_cell.clone(),
            upstream,
            ledger,
            tasks_worker,
            network_worker,
            engine: Some(engine),
            mesh,
            sync,
            ha: None,
            research: research.clone(),
        });
        let table = Arc::new(Table::new(vec![
            node.clone() as Arc<dyn Subsystem>,
            Arc::new(Iam) as Arc<dyn Subsystem>,
            research as Arc<dyn Subsystem>,
        ]));
        let _ = table_cell.set(table.clone());
        (node, table)
    }

    async fn call_sub(sub: &dyn Subsystem, method: &str, target: &str, body: Vec<u8>) -> Response {
        let Reply::Whole(r) = sub
            .frame(
                "alice",
                Request {
                    method: method.into(),
                    target: target.into(),
                    headers: vec![],
                    body,
                },
            )
            .await
            .unwrap()
        else {
            panic!("expected whole reply");
        };
        r
    }

    #[tokio::test]
    async fn node_subsystem_covers_status_upstream_worker_share_policy_and_retired_routes() {
        let dir = tempfile::tempdir().unwrap();
        let _env = EnvVarGuard::set("HANZO_DATA_DIR", dir.path());
        let (node, _table) = build_routes(dir.path());

        assert_eq!(node.name(), "node");
        assert_eq!(node.prefix(), "/v1/node");
        assert!(node.resident());
        node.start().await.unwrap();
        node.stop().await;

        // Status endpoints on /v1/node and /v1/node/
        for path in ["/v1/node", "/v1/node/"] {
            let r = call_sub(node.as_ref(), "GET", path, vec![]).await;
            assert_eq!(r.status, 200, "GET {path}");
            let doc: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(doc["name"], "hanzod");
            assert_eq!(doc["share_policy"]["enabled"], false);
            assert!(doc["routes"].as_array().unwrap().len() >= 3);
        }

        // Method guard and unknown route on /v1/node
        assert_eq!(call_sub(node.as_ref(), "POST", "/v1/node", vec![]).await.status, 405);
        assert_eq!(call_sub(node.as_ref(), "GET", "/v1/node/nope", vec![]).await.status, 404);

        // /v1/node/share-policy GET & PUT
        let sp_get = call_sub(node.as_ref(), "GET", "/v1/node/share-policy", vec![]).await;
        assert_eq!(sp_get.status, 200);
        let sp_put = call_sub(
            node.as_ref(),
            "PUT",
            "/v1/node/share-policy",
            serde_json::to_vec(&json!({
                "enabled": true,
                "user_confirmed": true,
                "pools": ["open-research"]
            }))
            .unwrap(),
        )
        .await;
        assert_eq!(sp_put.status, 200);

        // /v1/node/upstream: PUT valid loopback, PUT non-loopback -> 400, PUT bad JSON -> 400, DELETE -> 200, GET -> 405
        let up_ok = call_sub(
            node.as_ref(),
            "PUT",
            "/v1/node/upstream",
            br#"{"addr":"127.0.0.1:18080"}"#.to_vec(),
        )
        .await;
        assert_eq!(up_ok.status, 200);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&up_ok.body).unwrap()["upstream"],
            "127.0.0.1:18080"
        );

        let up_remote = call_sub(
            node.as_ref(),
            "PUT",
            "/v1/node/upstream",
            br#"{"addr":"8.8.8.8:80"}"#.to_vec(),
        )
        .await;
        assert_eq!(up_remote.status, 400);

        let up_bad = call_sub(node.as_ref(), "PUT", "/v1/node/upstream", b"{bad".to_vec()).await;
        assert_eq!(up_bad.status, 400);

        let up_del = call_sub(node.as_ref(), "DELETE", "/v1/node/upstream", vec![]).await;
        assert_eq!(up_del.status, 200);
        assert!(serde_json::from_slice::<serde_json::Value>(&up_del.body).unwrap()["upstream"].is_null());

        let up_405 = call_sub(node.as_ref(), "GET", "/v1/node/upstream", vec![]).await;
        assert_eq!(up_405.status, 405);

        // /v1/node/worker: GET, PUT invalid JSON, PUT valid patch (persisted to temp HANZO_DATA_DIR), DELETE -> 405
        let w_get = call_sub(node.as_ref(), "GET", "/v1/node/worker", vec![]).await;
        assert_eq!(w_get.status, 200);

        let w_bad = call_sub(node.as_ref(), "PUT", "/v1/node/worker", b"{bad".to_vec()).await;
        assert_eq!(w_bad.status, 400);

        let w_put = call_sub(
            node.as_ref(),
            "PUT",
            "/v1/node/worker",
            br#"{"enabled":false,"when_idle_only":true}"#.to_vec(),
        )
        .await;
        assert_eq!(w_put.status, 200);

        let w_405 = call_sub(node.as_ref(), "DELETE", "/v1/node/worker", vec![]).await;
        assert_eq!(w_405.status, 405);

        let nw_get = call_sub(node.as_ref(), "GET", "/v1/node/network-worker", vec![]).await;
        assert_eq!(nw_get.status, 200);
        let nw_doc: serde_json::Value = serde_json::from_slice(&nw_get.body).unwrap();
        assert_eq!(nw_doc["ok"], true);
        assert_eq!(nw_doc["dormant"], true);
        assert_eq!(
            call_sub(node.as_ref(), "POST", "/v1/node/network-worker", vec![])
                .await
                .status,
            405
        );

        // /v1/node/worker/grants: GET empty, POST invalid/malformed -> 400, POST valid upsert & persist,
        // GET lists grant, DELETE revokes immediately & persists, DELETE unknown -> 404, wrong methods -> 405
        let g_empty = call_sub(node.as_ref(), "GET", "/v1/node/worker/grants", vec![]).await;
        assert_eq!(g_empty.status, 200);
        let g0: serde_json::Value = serde_json::from_slice(&g_empty.body).unwrap();
        assert_eq!(g0["ok"], true);
        assert_eq!(g0["grants"], json!([]));

        let g_bad_json = call_sub(node.as_ref(), "POST", "/v1/node/worker/grants", b"{bad".to_vec()).await;
        assert_eq!(g_bad_json.status, 400);

        let g_blank_sub = call_sub(
            node.as_ref(),
            "POST",
            "/v1/node/worker/grants",
            br#"{"sub":"   ","queues":["gpu:dgx"]}"#.to_vec(),
        )
        .await;
        assert_eq!(g_blank_sub.status, 400);

        let g_bad_exp = call_sub(
            node.as_ref(),
            "POST",
            "/v1/node/worker/grants",
            br#"{"sub":"sub-a","queues":["gpu:dgx"],"expires_at":"not-rfc3339"}"#.to_vec(),
        )
        .await;
        assert_eq!(g_bad_exp.status, 400);

        let g_post = call_sub(
            node.as_ref(),
            "POST",
            "/v1/node/worker/grants",
            serde_json::to_vec(&json!({
                "sub": "b474eaa5-e000-474d-b317-c37bbd9a6945",
                "queues": ["gpu:dgx", "queue:dgx.*"],
                "act_types": ["hanzod.run", "research.bench", "fn.run"],
                "expires_at": "2099-12-31T23:59:59Z",
                "label": "a@hanzo.ai DGX GPU grant"
            }))
            .unwrap(),
        )
        .await;
        assert_eq!(g_post.status, 200);
        let g1: serde_json::Value = serde_json::from_slice(&g_post.body).unwrap();
        assert_eq!(g1["ok"], true);
        assert_eq!(g1["grant"]["sub"], "b474eaa5-e000-474d-b317-c37bbd9a6945");
        assert_eq!(g1["grant"]["queues"], json!(["gpu:dgx", "queue:dgx.*"]));
        assert_eq!(g1["grant"]["act_types"], json!(["hanzod.run", "research.bench", "fn.run"]));
        assert_eq!(g1["grant"]["revoked"], false);
        assert_eq!(g1["grant"]["granted_by"], "alice");
        assert!(g1["grant"]["created_at"].as_str().is_some());
        let persisted_after_post: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("hanzod.json")).unwrap()).unwrap();
        assert_eq!(
            persisted_after_post["tasks_worker"]["trusted_grants"][0]["sub"],
            "b474eaa5-e000-474d-b317-c37bbd9a6945"
        );

        let g_list = call_sub(node.as_ref(), "GET", "/v1/node/worker/grants", vec![]).await;
        assert_eq!(g_list.status, 200);
        let gl: serde_json::Value = serde_json::from_slice(&g_list.body).unwrap();
        assert_eq!(gl["grants"].as_array().unwrap().len(), 1);
        assert_eq!(gl["grants"][0]["revoked"], false);

        // DELETE /v1/node/worker/grants/{sub} marks revoked: true immediately and persists.
        let g_del = call_sub(
            node.as_ref(),
            "DELETE",
            "/v1/node/worker/grants/b474eaa5-e000-474d-b317-c37bbd9a6945",
            vec![],
        )
        .await;
        assert_eq!(g_del.status, 200);
        let gd: serde_json::Value = serde_json::from_slice(&g_del.body).unwrap();
        assert_eq!(gd["ok"], true);
        assert_eq!(gd["revoked"], true);
        assert_eq!(gd["grant"]["revoked"], true);
        let persisted_after_del: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("hanzod.json")).unwrap()).unwrap();
        assert_eq!(
            persisted_after_del["tasks_worker"]["trusted_grants"][0]["revoked"],
            true
        );

        let g_missing = call_sub(node.as_ref(), "DELETE", "/v1/node/worker/grants/unknown-sub", vec![]).await;
        assert_eq!(g_missing.status, 404);
        assert_eq!(call_sub(node.as_ref(), "DELETE", "/v1/node/worker/grants", vec![]).await.status, 405);
        assert_eq!(call_sub(node.as_ref(), "GET", "/v1/node/worker/grants/sub-a", vec![]).await.status, 405);

        // /v1/node/capacity: no policy means the machine as detected; PUT replaces
        // the policy, persists it under `node.capacity`, and GET reads it back.
        let c_get = call_sub(node.as_ref(), "GET", "/v1/node/capacity", vec![]).await;
        assert_eq!(c_get.status, 200);
        let c0: serde_json::Value = serde_json::from_slice(&c_get.body).unwrap();
        assert_eq!(c0["policy"], json!({}));
        assert_eq!(c0["effective"], c0["physical"]);
        assert!(c0["active_window"].is_null());

        let policy = json!({
            "gpu": false,
            "cpus": 1,
            "memory_gib": 1,
            "windows": [{ "days": "daily", "from": "00:00", "to": "00:00", "gpu": true }]
        });
        let c_put = call_sub(
            node.as_ref(),
            "PUT",
            "/v1/node/capacity",
            serde_json::to_vec(&policy).unwrap(),
        )
        .await;
        assert_eq!(c_put.status, 200);
        let c1: serde_json::Value = serde_json::from_slice(&c_put.body).unwrap();
        assert_eq!(c1["policy"], policy);
        assert_eq!(c1["active_window"], policy["windows"][0]);
        assert_eq!(c1["effective"]["cpus"], 1);
        assert_eq!(c1["effective"]["gpus"], c1["physical"]["gpus"]);
        let stored: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("hanzod.json")).unwrap()).unwrap();
        assert_eq!(stored["node"]["capacity"], policy);
        let c_back = call_sub(node.as_ref(), "GET", "/v1/node/capacity", vec![]).await;
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&c_back.body).unwrap(), c1);

        // Base only: the GPU is offline.
        let c_off = call_sub(node.as_ref(), "PUT", "/v1/node/capacity", br#"{"gpu":false}"#.to_vec()).await;
        let c2: serde_json::Value = serde_json::from_slice(&c_off.body).unwrap();
        assert_eq!(c2["effective"]["gpus"], 0);
        assert!(!crate::capacity::gpu_allowed());

        for bad in [
            &br#"{"windows":[{"days":"weekdays","from":"22:00","to":"07:00"}]}"#[..],
            br#"{"windows":[{"days":"daily","from":"25:00","to":"07:00"}]}"#,
            br#"{"memory_gb":8}"#,
            b"{bad",
        ] {
            let r = call_sub(node.as_ref(), "PUT", "/v1/node/capacity", bad.to_vec()).await;
            assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(bad));
        }
        // A refused PUT leaves the stored policy as it was.
        let c_kept = call_sub(node.as_ref(), "GET", "/v1/node/capacity", vec![]).await;
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&c_kept.body).unwrap()["policy"], json!({"gpu": false}));
        assert_eq!(call_sub(node.as_ref(), "DELETE", "/v1/node/capacity", vec![]).await.status, 405);

        // Non-canonical /v1/node/research/* and legacy /v1/hanzod/* return 404 directly on Node subsystem
        for retired in [
            "/v1/node/research/harnesses",
            "/v1/node/research/bench",
            "/v1/hanzod/share-policy",
            "/v1/hanzod/research/harnesses",
            "/v1/hanzod/research/bench",
        ] {
            assert_eq!(call_sub(node.as_ref(), "GET", retired, vec![]).await.status, 404);
        }
    }

    #[tokio::test]
    async fn iam_subsystem_handles_methods_and_routes() {
        let iam = Iam;
        assert_eq!(iam.name(), "iam");
        assert_eq!(iam.prefix(), "/v1/iam");
        assert!(iam.resident());
        iam.start().await.unwrap();
        iam.stop().await;
        assert!(now() > 0);

        assert_eq!(call_sub(&iam, "POST", "/v1/iam", vec![]).await.status, 405);
        assert_eq!(call_sub(&iam, "GET", "/v1/iam/unknown", vec![]).await.status, 404);

        let root = call_sub(&iam, "GET", "/v1/iam", vec![]).await;
        assert!(matches!(root.status, 200 | 404));

        let slash = call_sub(&iam, "GET", "/v1/iam/", vec![]).await;
        assert_eq!(slash.status, root.status);

        let me_resp = call_sub(&iam, "GET", "/v1/iam/me", vec![]).await;
        assert_eq!(me_resp.status, root.status);

        let list = call_sub(&iam, "GET", "/v1/iam/list", vec![]).await;
        assert_eq!(list.status, 200);
        let list_doc: serde_json::Value = serde_json::from_slice(&list.body).unwrap();
        assert!(list_doc["identities"].is_array());

        let tok = call_sub(&iam, "GET", "/v1/iam/token", vec![]).await;
        assert!(matches!(tok.status, 200 | 401 | 404));
    }
}

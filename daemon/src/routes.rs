//! The canonical subsystems `hanzod` answers itself, with no process behind them:
//! - `/v1/platform` (`/v1/platform/health`, `/v1/platform/capabilities`)
//! - `/v1/node` (`/v1/node`, `/v1/node/health`, `/v1/node/inventory`, `/v1/node/worker`, `/v1/node/upstream`, `/v1/node/tee`)
//! - `/v1/iam` (`/v1/iam`, `/v1/iam/list`, `/v1/iam/token`)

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
            Ok(Reply::Whole(Response::json(
                200,
                &json!({
                    "ok": true,
                    "api_version": "1",
                    "placement": placement,
                    "service": "hanzod",
                    "version": env!("CARGO_PKG_VERSION"),
                    "node": {
                        "online": true,
                        "name": "hanzod",
                        "version": env!("CARGO_PKG_VERSION"),
                        "hostname": host
                    },
                    "ai": {
                        "online": engine_port.is_some(),
                        "port": engine_port,
                        "model": model
                    },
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
    pub engine: Option<Arc<crate::engine::Engine>>,
    pub mesh: Arc<crate::mesh::MeshFabric>,
    pub sync: Arc<crate::sync::SyncCore>,
    pub ha: Option<Arc<crate::ha::Ha>>,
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
            if req.path() == "/v1/node/health" {
                return match req.method.as_str() {
                    "GET" => Ok(Reply::Whole(Response::json(
                        200,
                        &json!({
                            "ok": true,
                            "name": "hanzod",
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
            if req.path() == "/v1/node/mine/work" {
                if req.method != "POST" {
                    return Ok(Reply::Whole(Response::error(405, "POST /v1/node/mine/work")));
                }
                let Ok(attestor) = std::env::var("HANZOD_ATTESTOR_URL") else {
                    return Ok(Reply::Whole(Response::error(503, "no attestor is configured (HANZOD_ATTESTOR_URL)")));
                };
                return Ok(Reply::Whole(match crate::mine::Mine::local().forward(&req.body, &attestor) {
                    Ok(v) => {
                        self.ledger.record(who, "mine.work", "");
                        Response::json(200, &v)
                    }
                    Err((c, e)) => Response::error(c, &e),
                }));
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
            let tee = crate::tee::probe();
            let routes: Vec<_> = self
                .table
                .get()
                .map(|t| t.prefixes())
                .unwrap_or_default()
                .into_iter()
                .map(|(prefix, name, running)| json!({ "prefix": prefix, "name": name, "running": running }))
                .collect();
            Ok(Reply::Whole(Response::json(
                200,
                &json!({
                    "name": "hanzod",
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
                        "chain": if cfg!(feature = "embedded-chain") { "embedded" } else { "steward" },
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
            let r = tokio::task::spawn_blocking(move || answer(&req)).await.map_err(io::Error::other)?;
            Ok(Reply::Whole(r))
        })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

fn answer(req: &Request) -> Response {
    if req.method != "GET" {
        return Response::error(405, "GET only; sign in and switch with `hanzo auth`");
    }
    match req.path() {
        "/v1/iam" => match me::tokens() {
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
}

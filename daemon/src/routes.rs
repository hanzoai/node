//! The subsystems hanzod answers itself, with no process behind them.

use crate::me;
use crate::table::{Fut, Reply, Subsystem, Table};
use crate::zap::{Request, Response};
use serde_json::json;
use std::io;
use std::sync::{Arc, OnceLock};

/// `GET /v1/hanzod`: what this daemon is and which prefixes it serves.
pub struct Hanzod {
    pub table: Arc<OnceLock<Arc<Table>>>,
    pub upstream: crate::cloud::Upstream,
    pub ledger: Arc<crate::ledger::Ledger>,
    pub tasks_worker: Arc<crate::tasks_worker::TasksWorker>,
    pub research: Arc<crate::research::Research>,
}

impl Hanzod {
    /// `PUT /v1/hanzod/upstream {"addr": "127.0.0.1:PORT"}` registers a cloud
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

/// Shared daemon/node introspection payload for `GET /v1/hanzod` and `GET /v1/node`.
fn status_json(
    table: &OnceLock<Arc<Table>>,
    tasks_worker: &crate::tasks_worker::TasksWorker,
    research: &crate::research::Research,
) -> serde_json::Value {
    let routes: Vec<_> = table
        .get()
        .map(|t| t.prefixes())
        .unwrap_or_default()
        .into_iter()
        .map(|(prefix, name, running)| json!({ "prefix": prefix, "name": name, "running": running }))
        .collect();
    json!({
        "name": "hanzod",
        "version": env!("CARGO_PKG_VERSION"),
        "sole_desktop_backend": true,
        "surfaces": [
            "desktop",
            "bot",
            "team",
            "dev",
            "engine",
            "research",
            "tasks",
            "cluster",
            "cloud",
            "chain",
            "iam"
        ],
        "capabilities": {
            "dev": "rust-native",
            "research": "rust-native",
            "bot": "rust-native",
            "team": "rust-native",
            "tasks": "linked-worker",
            "cluster": "k3s-orchestrator",
            "chain": if cfg!(feature = "embedded-chain") { "embedded" } else { "steward" },
            "engine": "managed",
            "cloud": true,
            "zap": true
        },
        "tasks_worker": tasks_worker.summary_json(),
        "share_policy": research.share_policy_summary(),
        "routes": routes
    })
}

impl Subsystem for Hanzod {
    fn name(&self) -> &'static str {
        "hanzod"
    }
    fn prefix(&self) -> &'static str {
        "/v1/hanzod"
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            if req.path() == "/v1/hanzod/upstream" {
                return Ok(Reply::Whole(self.register(who, &req)));
            }
            if req.path() == "/v1/hanzod/worker" {
                return match req.method.as_str() {
                    "GET" => Ok(Reply::Whole(Response::json(200, &self.tasks_worker.status_json()))),
                    "PUT" => {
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
                    _ => Ok(Reply::Whole(Response::error(405, "GET or PUT /v1/hanzod/worker"))),
                };
            }
            if req.path() == "/v1/hanzod" || req.path() == "/v1/hanzod/" {
                return Ok(Reply::Whole(Response::json(
                    200,
                    &status_json(&self.table, &self.tasks_worker, &self.research),
                )));
            }
            Ok(Reply::Whole(Response::error(404, "no such hanzod route")))
        })
    }
    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

/// Canonical `/v1/node` surface:
///   GET /v1/node                 node status and registered subsystem prefixes
///   GET|PUT /v1/node/share-policy opt-in compute & research sharing policy (HIP-1475/1477)
pub struct Node {
    pub table: Arc<OnceLock<Arc<Table>>>,
    pub tasks_worker: Arc<crate::tasks_worker::TasksWorker>,
    pub research: Arc<crate::research::Research>,
}

impl Subsystem for Node {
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
            match req.path() {
                "/v1/node/share-policy" => {
                    Ok(Reply::Whole(self.research.handle_share_policy(who, &req)))
                }
                "/v1/node" | "/v1/node/" => {
                    if req.method != "GET" {
                        return Ok(Reply::Whole(Response::error(405, "GET /v1/node")));
                    }
                    Ok(Reply::Whole(Response::json(
                        200,
                        &status_json(&self.table, &self.tasks_worker, &self.research),
                    )))
                }
                _ => Ok(Reply::Whole(Response::error(404, "no such node route"))),
            }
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

/// Deprecated compat forwarder from `/v1/identity*` onto canonical `/v1/iam*`.
pub struct Identity;

impl Subsystem for Identity {
    fn name(&self) -> &'static str {
        "identity"
    }
    fn prefix(&self) -> &'static str {
        "/v1/identity"
    }
    fn resident(&self) -> bool {
        true
    }
    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn frame<'a>(&'a self, _who: &'a str, mut req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move {
            if let Some(rest) = req.target.strip_prefix("/v1/identity") {
                req.target = format!("/v1/iam{rest}");
            }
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
    use crate::pins::Pins;
    use crate::research::Research;
    use crate::tasks_worker::TasksWorker;
    use crate::team::Team;
    use tokio::sync::Notify;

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

    fn build_routes(dir: &std::path::Path) -> (Arc<Hanzod>, Arc<Node>, Arc<Table>) {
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
            dev_sub,
            research.clone(),
            bot_sub,
            team_sub,
            engine,
            cluster_core,
            idle,
        );
        let table_cell: Arc<OnceLock<Arc<Table>>> = Arc::new(OnceLock::new());
        let hanzod = Arc::new(Hanzod {
            table: table_cell.clone(),
            upstream,
            ledger,
            tasks_worker: tasks_worker.clone(),
            research: research.clone(),
        });
        let node = Arc::new(Node {
            table: table_cell.clone(),
            tasks_worker,
            research: research.clone(),
        });
        let table = Arc::new(Table::new(vec![
            hanzod.clone() as Arc<dyn Subsystem>,
            node.clone() as Arc<dyn Subsystem>,
            Arc::new(Iam) as Arc<dyn Subsystem>,
            Arc::new(Identity) as Arc<dyn Subsystem>,
            research as Arc<dyn Subsystem>,
        ]));
        let _ = table_cell.set(table.clone());
        (hanzod, node, table)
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
    async fn hanzod_and_node_subsystems_cover_status_upstream_worker_share_policy_and_retired_routes() {
        let dir = tempfile::tempdir().unwrap();
        let _env = EnvVarGuard::set("HANZO_DATA_DIR", dir.path());
        let (hanzod, node, _table) = build_routes(dir.path());

        assert_eq!(hanzod.name(), "hanzod");
        assert_eq!(hanzod.prefix(), "/v1/hanzod");
        assert!(hanzod.resident());
        hanzod.start().await.unwrap();
        hanzod.stop().await;

        assert_eq!(node.name(), "node");
        assert_eq!(node.prefix(), "/v1/node");
        assert!(node.resident());
        node.start().await.unwrap();
        node.stop().await;

        // Status endpoints on both /v1/hanzod(/) and /v1/node(/)
        for (sub, path) in [
            (hanzod.as_ref() as &dyn Subsystem, "/v1/hanzod"),
            (hanzod.as_ref() as &dyn Subsystem, "/v1/hanzod/"),
            (node.as_ref() as &dyn Subsystem, "/v1/node"),
            (node.as_ref() as &dyn Subsystem, "/v1/node/"),
        ] {
            let r = call_sub(sub, "GET", path, vec![]).await;
            assert_eq!(r.status, 200, "GET {path}");
            let doc: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(doc["name"], "hanzod");
            assert_eq!(doc["share_policy"]["enabled"], false);
            assert!(doc["routes"].as_array().unwrap().len() >= 4);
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

        // /v1/hanzod/upstream: PUT valid loopback, PUT non-loopback -> 400, PUT bad JSON -> 400, DELETE -> 200, GET -> 405
        let up_ok = call_sub(
            hanzod.as_ref(),
            "PUT",
            "/v1/hanzod/upstream",
            br#"{"addr":"127.0.0.1:18080"}"#.to_vec(),
        )
        .await;
        assert_eq!(up_ok.status, 200);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&up_ok.body).unwrap()["upstream"],
            "127.0.0.1:18080"
        );

        let up_remote = call_sub(
            hanzod.as_ref(),
            "PUT",
            "/v1/hanzod/upstream",
            br#"{"addr":"8.8.8.8:80"}"#.to_vec(),
        )
        .await;
        assert_eq!(up_remote.status, 400);

        let up_bad = call_sub(hanzod.as_ref(), "PUT", "/v1/hanzod/upstream", b"{bad".to_vec()).await;
        assert_eq!(up_bad.status, 400);

        let up_del = call_sub(hanzod.as_ref(), "DELETE", "/v1/hanzod/upstream", vec![]).await;
        assert_eq!(up_del.status, 200);
        assert!(serde_json::from_slice::<serde_json::Value>(&up_del.body).unwrap()["upstream"].is_null());

        let up_405 = call_sub(hanzod.as_ref(), "GET", "/v1/hanzod/upstream", vec![]).await;
        assert_eq!(up_405.status, 405);

        // /v1/hanzod/worker: GET, PUT invalid JSON, PUT valid patch (persisted to temp HANZO_DATA_DIR), DELETE -> 405
        let w_get = call_sub(hanzod.as_ref(), "GET", "/v1/hanzod/worker", vec![]).await;
        assert_eq!(w_get.status, 200);

        let w_bad = call_sub(hanzod.as_ref(), "PUT", "/v1/hanzod/worker", b"{bad".to_vec()).await;
        assert_eq!(w_bad.status, 400);

        let w_put = call_sub(
            hanzod.as_ref(),
            "PUT",
            "/v1/hanzod/worker",
            br#"{"enabled":false,"when_idle_only":true}"#.to_vec(),
        )
        .await;
        assert_eq!(w_put.status, 200);

        let w_405 = call_sub(hanzod.as_ref(), "DELETE", "/v1/hanzod/worker", vec![]).await;
        assert_eq!(w_405.status, 405);

        // Retired /v1/hanzod/{share-policy,research/*} routes return 404
        for retired in [
            "/v1/hanzod/share-policy",
            "/v1/hanzod/research/harnesses",
            "/v1/hanzod/research/bench",
        ] {
            assert_eq!(call_sub(hanzod.as_ref(), "GET", retired, vec![]).await.status, 404);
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

    #[tokio::test]
    async fn identity_subsystem_handles_methods_and_routes() {
        let id = Identity;
        assert_eq!(id.name(), "identity");
        assert_eq!(id.prefix(), "/v1/identity");
        assert!(id.resident());
        id.start().await.unwrap();
        id.stop().await;
        assert!(now() > 0);

        assert_eq!(call_sub(&id, "POST", "/v1/identity", vec![]).await.status, 405);
        assert_eq!(call_sub(&id, "GET", "/v1/identity/unknown", vec![]).await.status, 404);

        let root = call_sub(&id, "GET", "/v1/identity", vec![]).await;
        assert!(matches!(root.status, 200 | 404));

        let list = call_sub(&id, "GET", "/v1/identity/list", vec![]).await;
        assert_eq!(list.status, 200);
        let list_doc: serde_json::Value = serde_json::from_slice(&list.body).unwrap();
        assert!(list_doc["identities"].is_array());

        let tok = call_sub(&id, "GET", "/v1/identity/token", vec![]).await;
        assert!(matches!(tok.status, 200 | 401 | 404));
    }
}

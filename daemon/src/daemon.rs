//! The one decision point: every request, from the socket or from the loopback
//! view, passes through `Daemon::handle`. Who is calling is settled here, before
//! any subsystem sees the frame.
//!
//! * Operational routes (`/healthz`, `/readyz`, `/metrics`) are open.
//! * Forbidden legacy proxy / unregistered namespaces (`/__local/*`, `/__cloud/*`,
//!   `/api/*`, `/v1/secrets/*`) are rejected explicitly before routing.
//! * Wave 1 transitional aliases for live installed consumers (`/v1/hanzod/*` ->
//!   `/v1/node/*`, `/v1/identity/*` -> `/v1/iam/*`, `/v1/engine/*` -> `/v1/ai/*`)
//!   are rewritten onto their canonical `/v1/<svc>` route before auth and
//!   socket-only enforcement, and return `Deprecation` + `Link` successor headers
//!   until Wave 3 retires them with `410 Gone`.
//! * A bearer, when present, is verified against the issuer's published keys and
//!   must name the person this machine is signed in as.
//! * On the socket (mode 0600, peer uid checked) no bearer is needed for hanzod's
//!   own routes; cloud's own routes enforce IAM themselves.
//! * On the loopback port (reachable by any local process, and by a web page)
//!   every route needs a verified bearer, except `/v1/ai` (local inference),
//!   `/v1/computer` (the local desktop backend), and read-only health/status probes.
//! * The access token (`/v1/iam/token`) and cloud upstream (`/v1/node/upstream`)
//!   routes are socket-only.

use crate::auth::Verifier;
use crate::me;
use crate::table::{Busy, Reply, Table};
use crate::zap::{Request, Response};
use std::io;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Via {
    Socket,
    Http,
}

pub struct Daemon {
    pub table: Arc<Table>,
    pub verifier: Arc<Verifier>,
    pub engine: Arc<crate::engine::Engine>,
    pub apps: Arc<crate::app_services::AppServices>,
}

fn refuse(status: u16, why: &str) -> (Reply, Option<Busy>) {
    (Reply::Whole(Response::error(status, why)), None)
}

fn matches_prefix(path: &str, prefix: &str) -> bool {
    path == prefix || path.strip_prefix(prefix).is_some_and(|r| r.starts_with('/'))
}

/// Namespaces that are never valid on `hanzod` and are rejected with 404 before
/// subsystem routing (preventing fallback to the `/v1` cloud catch-all).
pub fn forbidden_namespace(path: &str) -> Option<(&'static str, &'static str)> {
    const FORBIDDEN: &[(&str, &str)] = &[
        ("/__local", "/v1/platform/health, /v1/platform/capabilities, /v1/node/*, or /v1/ai/*"),
        ("/__cloud", "/v1/<svc>/*"),
        ("/api", "/v1/<svc>/*"),
        ("/v1/secrets", "/v1/kms/*"),
        ("/v1/health", "/v1/platform/health"),
        ("/v1/capabilities", "/v1/platform/capabilities"),
    ];
    for &(prefix, replacement) in FORBIDDEN {
        if matches_prefix(path, prefix) {
            return Some((prefix, replacement));
        }
    }
    None
}

/// Wave 1 zero-downtime transitional rewrite for live installed consumers
/// (CLI / Desktop / Dev) prior to Wave 2 migration and Wave 3 `410 Gone` retirement.
/// Returns `(canonical_target, canonical_path)` when `target` used an obsolete prefix.
pub fn rewrite_wave1_alias(target: &str) -> Option<(String, String)> {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    const ALIASES: &[(&str, &str)] = &[
        ("/v1/hanzod", "/v1/node"),
        ("/v1/identity", "/v1/iam"),
        ("/v1/engine", "/v1/ai"),
    ];
    for &(old_prefix, new_prefix) in ALIASES {
        if let Some(rest) = path.strip_prefix(old_prefix) {
            if rest.is_empty() || rest.starts_with('/') {
                let canonical_path = format!("{new_prefix}{rest}");
                let canonical_target = match query {
                    Some(q) => format!("{canonical_path}?{q}"),
                    None => canonical_path.clone(),
                };
                return Some((canonical_target, canonical_path));
            }
        }
    }
    None
}

fn attach_deprecation_headers(reply: &mut Reply, successor: &str) {
    if let Reply::Whole(resp) = reply {
        resp.headers.push(("Deprecation".into(), "true".into()));
        resp.headers.push((
            "Link".into(),
            format!("<{successor}>; rel=\"successor-version\""),
        ));
    }
}

fn render_metrics(table: &Table) -> Response {
    let prefixes = table.prefixes();
    let total = prefixes.len();
    let running = prefixes.iter().filter(|(_, _, up)| *up).count();
    let mut body = String::new();
    body.push_str("# HELP hanzod_up Whether hanzod is running.\n");
    body.push_str("# TYPE hanzod_up gauge\n");
    body.push_str("hanzod_up 1\n");
    body.push_str("# HELP hanzod_subsystems_total Number of registered canonical subsystems.\n");
    body.push_str("# TYPE hanzod_subsystems_total gauge\n");
    body.push_str(&format!("hanzod_subsystems_total {total}\n"));
    body.push_str("# HELP hanzod_subsystems_running Number of currently active subsystems.\n");
    body.push_str("# TYPE hanzod_subsystems_running gauge\n");
    body.push_str(&format!("hanzod_subsystems_running {running}\n"));
    body.push_str("# HELP hanzod_subsystem_running Whether an individual subsystem is running.\n");
    body.push_str("# TYPE hanzod_subsystem_running gauge\n");
    for (prefix, name, up) in prefixes {
        body.push_str(&format!(
            "hanzod_subsystem_running{{name=\"{name}\",prefix=\"{prefix}\"}} {}\n",
            if up { 1 } else { 0 }
        ));
    }
    Response {
        status: 200,
        headers: vec![(
            "Content-Type".into(),
            "text/plain; version=0.0.4; charset=utf-8".into(),
        )],
        body: body.into_bytes(),
    }
}

impl Daemon {
    /// Verify `bearer` and check that it is the machine's own person. Returns the
    /// principal, `owner/name`.
    pub async fn who(&self, bearer: &str) -> Result<String, (u16, String)> {
        let v = self.verifier.clone();
        let bearer = bearer.to_string();
        let r = tokio::task::spawn_blocking(move || {
            let principal = v.verify(&bearer)?;
            match me::effective_identity() {
                Some(id) if me::label(&id) != principal => Err(format!("{principal} is not the person signed in on this machine")),
                Some(_) => Ok(principal),
                None => Err("nobody is signed in on this machine".to_string()),
            }
        })
        .await
        .map_err(|e| (500, e.to_string()))?;
        r.map_err(|e| (401, e))
    }

    pub async fn handle(&self, via: Via, mut req: Request) -> (Reply, Option<Busy>) {
        let raw_path = req.path().to_string();
        if raw_path == "/healthz" {
            return (Reply::Whole(Response::json(200, &serde_json::json!({ "ok": true }))), None);
        }
        if raw_path == "/readyz" {
            return (
                Reply::Whole(Response::json(
                    200,
                    &serde_json::json!({ "ok": true, "ready": true }),
                )),
                None,
            );
        }
        if raw_path == "/metrics" {
            return (Reply::Whole(render_metrics(&self.table)), None);
        }
        if req.method == "GET" && raw_path == "/.well-known/hanzo-standard.json" {
            let doc: serde_json::Value = serde_json::from_str(crate::research::STANDARD_JSON)
                .unwrap_or_else(|_| serde_json::json!({}));
            return (Reply::Whole(Response::json(200, &doc)), None);
        }
        if let Some((prefix, replacement)) = forbidden_namespace(&raw_path) {
            return refuse(
                404,
                &format!("forbidden legacy namespace '{prefix}'; use canonical {replacement}"),
            );
        }
        if raw_path == "/apps" || raw_path.starts_with("/apps/") {
            return (Reply::Whole(self.apps.handle_static(&req)), None);
        }

        // Normalize Wave-1 transitional aliases BEFORE auth & socket-only gates so
        // canonical routes and aliases share identical security enforcement.
        let aliased_successor = if let Some((canonical_target, canonical_path)) =
            rewrite_wave1_alias(&req.target)
        {
            req.target = canonical_target;
            Some(canonical_path)
        } else {
            None
        };

        let path = req.path().to_string();
        let local_inference = crate::engine::is_local_inference_path(&path);
        // Desktop control is local by definition: the app needs it without a
        // cloud sign-in. Reads are open; act ops carry their own approval and
        // audit trail inside the subsystem, which is the same on either door.
        let local_computer = path == "/v1/computer" || path.starts_with("/v1/computer/");
        // Local app catalog, static bundles, and native MCP app-control enforce their own
        // strict paid entitlement gate (402 Payment Required) and accept license bearers.
        let local_apps = path == "/v1/apps"
            || path.starts_with("/v1/apps/")
            || path == "/v1/mcp"
            || path.starts_with("/v1/mcp/");
        let local_probe = req.method == "GET"
            && matches!(
                path.as_str(),
                "/v1/platform/health"
                    | "/v1/platform/capabilities"
                    | "/v1/node"
                    | "/v1/node/health"
                    | "/v1/node/inventory"
                    | "/v1/node/worker"
                    | "/v1/node/tee"
                    | "/v1/dev/health"
                    | "/v1/agent/health"
                    | "/v1/agents/health"
                    | "/v1/research/health"
                    | "/v1/research/standard"
                    | "/v1/research/runs"
                    | "/v1/bot/health"
                    | "/v1/team/health"
                    | "/v1/ha"
                    | "/v1/ha/health"
                    | "/v1/cluster"
                    | "/v1/cluster/health"
                    | "/v1/k3s"
                    | "/v1/k3s/health"
                    | "/v1/lifecycle"
                    | "/v1/lifecycle/status"
                    | "/v1/lifecycle/ps"
                    | "/v1/lifecycle/doctor"
                    | "/v1/mesh"
                    | "/v1/mesh/health"
                    | "/v1/mesh/topology"
                    | "/v1/mesh/peers"
                    | "/v1/storage"
                    | "/v1/storage/health"
                    | "/v1/storage/plan"
                    | "/v1/sync"
                    | "/v1/sync/status"
                    | "/v1/sync/health"
            );
        let who = if local_apps {
            me::effective_identity().map(|id| me::label(&id)).unwrap_or_default()
        } else {
            match req.bearer() {
                Some(b) if via == Via::Socket && (b.starts_with("sk-") || b.starts_with("hk-")) => {
                    me::effective_identity()
                        .map(|id| me::label(&id))
                        .unwrap_or_else(|| "local/key".into())
                }
                Some(b) => match self.who(b).await {
                    Ok(p) => p,
                    Err((s, e)) => return refuse(s, &e),
                },
                None if via == Via::Http && !local_inference && !local_computer && !local_probe => {
                    return refuse(401, "a bearer is required")
                }
                None => me::effective_identity().map(|id| me::label(&id)).unwrap_or_default(),
            }
        };
        if via == Via::Http && (path == "/v1/iam/token" || path == "/v1/node/upstream") {
            return refuse(403, "this route is served on the socket only");
        }
        // Top-level OpenAI/Anthropic inference paths (/v1/models, /v1/chat/completions,
        // /v1/messages, ...) route directly to local Engine without adding unregistered
        // prefixes to the canonical `/v1/<svc>` subsystem table.
        if crate::engine::is_top_level_inference_path(&path) {
            return match self.engine.dispatch(req).await {
                Ok(r) => (r, None),
                Err(e) => refuse(502, &e.to_string()),
            };
        }
        let (sub, busy) = match self.table.route(&path).await {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return refuse(404, "no such route"),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return refuse(403, &e.to_string()),
            Err(e) => return refuse(502, &e.to_string()),
        };
        match sub.frame(&who, req).await {
            Ok(mut r) => {
                if let Some(successor) = aliased_successor {
                    attach_deprecation_headers(&mut r, &successor);
                }
                (r, Some(busy))
            }
            Err(e) => {
                self.table.down(sub.prefix());
                refuse(502, &e.to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::{Fut, Subsystem};

    struct StubSub {
        name: &'static str,
        prefix: &'static str,
    }

    impl Subsystem for StubSub {
        fn name(&self) -> &'static str {
            self.name
        }
        fn prefix(&self) -> &'static str {
            self.prefix
        }
        fn resident(&self) -> bool {
            true
        }
        fn start(&self) -> Fut<'_, io::Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn frame<'a>(&'a self, _who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
            Box::pin(async move {
                Ok(Reply::Whole(Response::json(
                    200,
                    &serde_json::json!({ "subsystem": self.name, "path": req.path() }),
                )))
            })
        }
        fn stop(&self) -> Fut<'_, ()> {
            Box::pin(async {})
        }
    }

    fn req(method: &str, target: &str) -> Request {
        Request {
            method: method.into(),
            target: target.into(),
            headers: vec![],
            body: vec![],
        }
    }

    fn test_daemon() -> Daemon {
        let table = Table::new(vec![
            Arc::new(StubSub { name: "platform", prefix: "/v1/platform" }),
            Arc::new(StubSub { name: "node", prefix: "/v1/node" }),
            Arc::new(StubSub { name: "iam", prefix: "/v1/iam" }),
            Arc::new(StubSub { name: "ai", prefix: "/v1/ai" }),
            Arc::new(StubSub { name: "ai-catalog", prefix: "/v1/ai/catalog" }),
            Arc::new(StubSub { name: "cloud", prefix: "/v1" }),
        ]);
        Daemon {
            table: Arc::new(table),
            verifier: Arc::new(Verifier::new("https://hanzo.ai".into())),
            engine: Arc::new(crate::engine::Engine::new(Arc::new(crate::pins::Pins::of("{}", "{}")))),
            apps: Arc::new(crate::app_services::AppServices::new()),
        }
    }

    #[tokio::test]
    async fn operational_endpoints_healthz_readyz_metrics_are_open() {
        let d = test_daemon();
        for (path, want_ct) in [
            ("/healthz", None),
            ("/readyz", None),
            ("/metrics", Some("text/plain; version=0.0.4; charset=utf-8")),
        ] {
            let (Reply::Whole(r), _) = d.handle(Via::Http, req("GET", path)).await else {
                panic!("expected whole response for {path}");
            };
            assert_eq!(r.status, 200, "{path} must answer 200");
            if let Some(ct) = want_ct {
                assert!(
                    r.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v == ct),
                    "expected content-type {ct} for {path}"
                );
                let text = String::from_utf8(r.body).unwrap();
                assert!(text.contains("hanzod_up 1"));
                assert!(text.contains("hanzod_subsystems_total 6"));
            }
        }
    }

    #[tokio::test]
    async fn route_conformance_guard_rejects_forbidden_namespaces_before_cloud_fallback() {
        let d = test_daemon();
        assert!(d.table.validate_canonical_prefixes().is_ok());

        for bad in [
            "/__local",
            "/__local/health",
            "/__local/hanzod/v1/health",
            "/__local/engine/v1/chat/completions",
            "/__cloud",
            "/__cloud/v1/models",
            "/api",
            "/api/v1/health",
            "/v1/secrets",
            "/v1/secrets/list",
            "/v1/health",
            "/v1/capabilities",
        ] {
            for via in [Via::Http, Via::Socket] {
                let (Reply::Whole(r), _) = d.handle(via, req("GET", bad)).await else {
                    panic!("expected rejection for {bad}");
                };
                assert_eq!(r.status, 404, "expected 404 for forbidden path {bad} via {via:?}");
            }
        }
    }

    #[tokio::test]
    async fn canonical_routes_and_security_gates_enforced() {
        let d = test_daemon();

        // Open probes over HTTP
        for open in ["/v1/platform/health", "/v1/platform/capabilities", "/v1/node", "/v1/node/health", "/v1/node/inventory", "/v1/node/worker", "/v1/ai/models"] {
            let (Reply::Whole(r), _) = d.handle(Via::Http, req("GET", open)).await else {
                panic!("expected response for {open}");
            };
            assert_eq!(r.status, 200, "{open} should be accessible on loopback HTTP");
        }

        // Auth gate: /v1/iam and /v1/ai/catalog require bearer over HTTP
        for protected in ["/v1/iam", "/v1/iam/list", "/v1/ai/catalog", "/v1/identity"] {
            let (Reply::Whole(r), _) = d.handle(Via::Http, req("GET", protected)).await else {
                panic!("expected 401 for {protected}");
            };
            assert_eq!(r.status, 401, "{protected} must require bearer over HTTP");
        }

        // Socket-only placement gate: /v1/iam/token and /v1/node/upstream (and Wave-1 aliases)
        for sock_only in [
            "/v1/iam/token",
            "/v1/node/upstream",
            "/v1/identity/token",
            "/v1/hanzod/upstream",
        ] {
            let (Reply::Whole(r_http), _) = d.handle(Via::Http, req("GET", sock_only)).await else {
                panic!();
            };
            assert!(
                r_http.status == 401 || r_http.status == 403,
                "{sock_only} must be refused over HTTP, got {}",
                r_http.status
            );
            let (Reply::Whole(r_sock), _) = d.handle(Via::Socket, req("GET", sock_only)).await else {
                panic!();
            };
            assert_eq!(r_sock.status, 200, "{sock_only} must succeed over Unix socket");
        }
    }

    #[tokio::test]
    async fn wave1_transitional_aliases_emit_deprecation_and_successor_headers() {
        let d = test_daemon();
        let cases = [
            ("/v1/hanzod", "/v1/node", "node"),
            ("/v1/hanzod/worker", "/v1/node/worker", "node"),
            ("/v1/identity", "/v1/iam", "iam"),
            ("/v1/engine/models", "/v1/ai/models", "ai"),
            ("/v1/engine/catalog", "/v1/ai/catalog", "ai-catalog"),
        ];
        for (legacy, successor, sub_name) in cases {
            let (Reply::Whole(r), _) = d.handle(Via::Socket, req("GET", legacy)).await else {
                panic!("expected whole reply for {legacy}");
            };
            assert_eq!(r.status, 200);
            let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(body["subsystem"], sub_name);
            assert_eq!(body["path"], successor);
            assert!(r.headers.iter().any(|(k, v)| k == "Deprecation" && v == "true"));
            assert!(
                r.headers
                    .iter()
                    .any(|(k, v)| k == "Link" && v == &format!("<{successor}>; rel=\"successor-version\"")),
                "missing successor Link header for {legacy}"
            );
        }
    }

    #[tokio::test]
    async fn engine_lifecycle_admin_routes_require_bearer_over_http() {
        let d = test_daemon();
        for target in [
            "/v1/ai/unload",
            "/v1/ai/reload",
            "/v1/ai/restart",
            "/v1/engine/unload",
            "/v1/engine/reload",
            "/v1/engine/restart",
        ] {
            let (Reply::Whole(r), _) = d.handle(Via::Http, req("POST", target)).await else {
                panic!("expected whole reply for {target}");
            };
            assert_eq!(
                r.status, 401,
                "unauthenticated HTTP POST {target} must require bearer auth"
            );
        }
    }
}

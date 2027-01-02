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
//!   every route needs a verified bearer, except `/v1/ai` (local inference)
//!   and read-only health/status probes.
//! * The access token (`/v1/iam/token`) and cloud upstream (`/v1/node/upstream`)
//!   routes are socket-only.

use crate::auth::{Principal, Verifier};
use crate::me;
use crate::table::{Busy, Reply, Standing, Table};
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
    pub events: Arc<crate::events::StateBus>,
    pub si_at_home: Option<Arc<crate::si_at_home_api::SiAtHomeService>>,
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

/// Reads the cloud API names that this daemon answers itself: the same read on the route that
/// owns it, so none of them waits on a local cloud host or on the pin of its image.
pub fn read_door(method: &str, target: &str) -> Option<String> {
    if !method.eq_ignore_ascii_case("GET") {
        return None;
    }
    const DOORS: &[(&str, &str)] = &[
        ("/v1/inventory", "/v1/node/inventory"),
        ("/v1/cloud/state", "/v1/ha/public-state"),
        ("/v1/learning/identity", "/v1/ai/learning/identity"),
    ];
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let &(_, owner) = DOORS.iter().find(|(door, _)| *door == path)?;
    Some(match query {
        Some(q) => format!("{owner}?{q}"),
        None => owner.to_string(),
    })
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
    body.push_str("# HELP hanzod_http_accept_errors_total Connections not accepted.\n");
    body.push_str("# TYPE hanzod_http_accept_errors_total counter\n");
    body.push_str(&format!(
        "hanzod_http_accept_errors_total {}\n",
        crate::http::ACCEPT_ERRORS.load(std::sync::atomic::Ordering::Relaxed)
    ));
    Response {
        status: 200,
        headers: vec![(
            "Content-Type".into(),
            "text/plain; version=0.0.4; charset=utf-8".into(),
        )],
        body: body.into_bytes(),
    }
}

fn readiness_response(ready: bool) -> Response {
    Response::json(
        if ready { 200 } else { 503 },
        &serde_json::json!({ "ok": ready, "ready": ready }),
    )
}

impl Daemon {
    /// Direct pure binary ZAP dispatch for SI @ Home opcodes (`0x50..=0x5A`, even opcodes).
    /// Bypasses `hanzo_zap` RPC, `http.rs`, and `serde_json` completely.
    pub fn handle_si_at_home_zap(&self, raw_frame: &[u8]) -> Option<Vec<u8>> {
        let resp = crate::si_at_home_zap::dispatch(self.si_at_home.as_deref(), raw_frame)?;
        if let Some(op) = crate::si_at_home_zap::peek_op(raw_frame) {
            if op != crate::si_at_home_zap::ZAP_OP_SI_STATUS {
                self.events.notify();
            }
        }
        Some(resp)
    }

    /// Verify `bearer` and check that it is the machine's own person. Returns the
    /// verified principal.
    pub async fn who(&self, bearer: &str) -> Result<Principal, (u16, String)> {
        let v = self.verifier.clone();
        let bearer = bearer.to_string();
        let r = tokio::task::spawn_blocking(move || {
            let principal = v.verify(&bearer)?;
            me::admits(&principal.label(), me::effective_identity().as_ref(), me::holds)?;
            Ok(principal)
        })
        .await
        .map_err(|e| (500, e.to_string()))?;
        r.map_err(|e| (401, e))
    }

    /// Cryptographically verify a bearer JWT without requiring the principal to be
    /// the local interactive sign-in (used by `/v1/sandbox` for verified Cloud machine
    /// credentials; `SandboxManager` enforces its own strict machine/service allowlist).
    pub async fn verify_bearer_only(&self, bearer: &str) -> Result<Principal, (u16, String)> {
        let v = self.verifier.clone();
        let bearer = bearer.to_string();
        let r = tokio::task::spawn_blocking(move || v.verify(&bearer))
            .await
            .map_err(|e| (500, e.to_string()))?;
        r.map_err(|e| (401, e))
    }

    pub async fn handle(&self, via: Via, mut req: Request) -> (Reply, Option<Busy>) {
        let raw_path = req.path().to_string();
        if raw_path == "/healthz" || raw_path == "/health" {
            let b = crate::brand::current();
            let (engine_mode, engine_port) = self.engine.health_engine_summary().await;
            let mut body = serde_json::json!({
                "ok": true,
                "brand": b.id(),
                "service": b.daemon_name(),
                "impl_lang": "rust",
                "version": env!("CARGO_PKG_VERSION"),
                "engine_mode": engine_mode,
                "engine_port": engine_port,
            });
            if let Some(emb) = crate::chain::active_embedded() {
                body["chain"] = emb.status_json();
            }
            return (Reply::Whole(Response::json(200, &body)), None);
        }
        if raw_path == "/readyz" {
            return (Reply::Whole(readiness_response(crate::chain::embedded_ready())), None);
        }
        if raw_path == "/metrics" {
            return (Reply::Whole(render_metrics(&self.table)), None);
        }
        if req.method == "GET" && raw_path == "/v1/events/snapshot" {
            let snap = self.events.snapshot();
            let v = serde_json::to_value(snap.as_ref()).unwrap_or_else(|_| serde_json::json!({}));
            return (Reply::Whole(Response::json(200, &v)), None);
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

        if let Some(owner) = read_door(&req.method, &req.target) {
            req.target = owner;
        }

        let path = req.path().to_string();
        let local_inference = crate::engine::is_local_inference_path(&path)
            && !crate::engine::is_engine_mutating_admin_request(&req.method, &path);
        // Local app catalog, static bundles, and native MCP app-control enforce their own
        // strict paid entitlement gate (402 Payment Required) and accept license bearers.
        let local_apps = path == "/v1/apps"
            || path.starts_with("/v1/apps/")
            || path == "/v1/mcp"
            || path.starts_with("/v1/mcp/");
        // Stateless, permissionless, DB-free chain plugins (`/v1/safe/*`, `/v1/bridge/*`, `/v1/explorer/*`).
        let local_chain_plugin = matches_prefix(&path, "/v1/safe")
            || matches_prefix(&path, "/v1/bridge")
            || matches_prefix(&path, "/v1/explorer");
        let local_probe = req.method == "GET"
            && matches!(
                path.as_str(),
                "/v1/platform/health"
                    | "/v1/platform/capabilities"
                    | "/v1/node"
                    | "/v1/node/health"
                    | "/v1/node/capabilities"
                    | "/v1/node/inventory"
                    | "/v1/node/capacity"
                    | "/v1/node/worker"
                    | "/v1/node/network-worker"
                    | "/v1/node/share-policy"
                    | "/v1/node/tee"
                    | "/v1/node/zt"
                    | "/v1/dev/health"
                    | "/v1/agent/health"
                    | "/v1/agents/health"
                    | "/v1/research/health"
                    | "/v1/research/standard"
                    | "/v1/research/runs"
                    | "/v1/research/harnesses"
                    | "/v1/bot/health"
                    | "/v1/team/health"
                    | "/v1/ha"
                    | "/v1/ha/health"
                    | "/v1/ha/ledger"
                    | "/v1/ha/ledger/verify"
                    | "/v1/ha/state"
                    | "/v1/ha/public-state"
                    | "/v1/ha/leases"
                    | "/v1/ha/upgrade"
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
                    | "/v1/vm/health"
                    | "/v1/si-at-home"
                    | "/v1/si-at-home/status"
            );
        let sandbox_route = path == "/v1/sandbox" || path.starts_with("/v1/sandbox/");
        let mut token: Option<Principal> = None;
        let who = if local_chain_plugin {
            String::new()
        } else if local_apps {
            me::effective_identity().map(|id| me::label(&id)).unwrap_or_default()
        } else if sandbox_route {
            match req.bearer() {
                Some(b) if file_token_matches("HANZO_SANDBOX_TOKEN_FILE", b) => {
                    let p = crate::sandbox_vm::service_principal();
                    let label = p.label();
                    token = Some(p);
                    label
                }
                Some(b) => match self.verify_bearer_only(b).await {
                    Ok(p) => {
                        let label = p.label();
                        token = Some(p);
                        label
                    }
                    Err((s, e)) => return refuse(s, &e),
                },
                None if via == Via::Http => return refuse(401, "a bearer is required"),
                None => me::effective_identity().map(|id| me::label(&id)).unwrap_or_default(),
            }
        } else {
            match req.bearer() {
                Some(b)
                    if via == Via::Http
                        && (path == "/v1/ha/leases"
                            || path.starts_with("/v1/ha/leases/")
                            || path == "/v1/ha/config"
                            || path.starts_with("/v1/ha/config/")
                            || path == "/v1/ha/upgrade"
                            || path.starts_with("/v1/ha/upgrade/"))
                        && ha_lease_token_matches(b) =>
                {
                    "ha/lease-client".into()
                }
                Some(b) => match self.verify_bearer_only(b).await {
                    Ok(p) => {
                        if let Err(e) = me::admits(&p.label(), me::effective_identity().as_ref(), me::holds) {
                            return refuse(401, &e);
                        }
                        let label = p.label();
                        token = Some(p);
                        label
                    }
                    // The socket admits only the user hanzod runs as, so the kernel has
                    // already named this caller. A bearer that cannot be verified (an
                    // opaque key, a lapsed token, no network to read keys) adds nothing
                    // to that: the call is answered as one that sent none.
                    Err(_) if via == Via::Socket => {
                        me::effective_identity().map(|id| me::label(&id)).unwrap_or_default()
                    }
                    Err((s, e)) => return refuse(s, &e),
                },
                None if via == Via::Http && !local_inference && !local_probe => {
                    return refuse(401, "a bearer is required")
                }
                None if via == Via::Http && local_probe => String::new(),
                None => me::effective_identity().map(|id| me::label(&id)).unwrap_or_default(),
            }
        };
        if via == Via::Http
            && (path == "/v1/iam/token"
                || path == "/v1/node/upstream"
                || path == "/v1/computer"
                || path.starts_with("/v1/computer/"))
        {
            return refuse(403, "this route is served on the socket only");
        }
        // Top-level OpenAI/Anthropic inference paths (/v1/models, /v1/chat/completions,
        // /v1/messages, ...) route directly to local Engine without adding unregistered
        // prefixes to the canonical `/v1/<svc>` subsystem table.
        if crate::engine::is_top_level_inference_path(&path) {
            let mutating = !req.method.eq_ignore_ascii_case("GET")
                && !req.method.eq_ignore_ascii_case("HEAD");
            return match self.engine.dispatch(req).await {
                Ok(r) => {
                    if mutating {
                        self.events.notify();
                    }
                    (r, None)
                }
                Err(e) => refuse(502, &e.to_string()),
            };
        }
        let mutating_state = !req.method.eq_ignore_ascii_case("GET")
            && !req.method.eq_ignore_ascii_case("HEAD")
            && (path.starts_with("/v1/engine")
                || path.starts_with("/v1/models")
                || path.starts_with("/v1/pulls")
                || path.starts_with("/v1/mesh")
                || path.starts_with("/v1/ha/config")
                || path.starts_with("/v1/ha/upgrade")
                || path == "/v1/node/capacity"
                || path == "/v1/node/worker"
                || path.starts_with("/v1/node/worker/")
                || path == "/v1/node/zt"
                || path.starts_with("/v1/si-at-home/"));
        let (sub, busy) = match self.table.route(&path).await {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return refuse(404, "no such route"),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return refuse(403, &e.to_string()),
            Err(e) => return refuse(502, &e.to_string()),
        };
        let standing = match &token {
            Some(p) => Standing::Token(p),
            None if via == Via::Socket => Standing::Socket,
            None => Standing::Open,
        };
        match sub.frame_for(&who, standing, req).await {
            Ok(mut r) => {
                if mutating_state {
                    self.events.notify();
                }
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

/// Constant-time comparison against a token file env var (read on each
/// request so rotated tokens take effect without restarting `hanzod`).
pub(crate) fn file_token_matches(env_key: &str, bearer: &str) -> bool {
    let Ok(path) = std::env::var(env_key) else {
        return false;
    };
    let path = path.trim();
    if path.is_empty() {
        return false;
    }
    let Ok(expected) = std::fs::read_to_string(path) else {
        return false;
    };
    let expected = expected.trim().as_bytes();
    let got = bearer.trim().as_bytes();
    if expected.is_empty() || expected.len() != got.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in expected.iter().zip(got.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn ha_lease_token_matches(bearer: &str) -> bool {
    file_token_matches("HANZO_HA_LEASE_TOKEN_FILE", bearer)
}



#[cfg(test)]
pub(crate) mod test_oidc {
    use base64::Engine as _;
    use ml_dsa::{MlDsa65, Seed, SigningKey};
    use ring::rand::{SecureRandom, SystemRandom};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    pub const PQ_KID: &str = "test-ml-dsa-65-k1";

    /// A fresh ML-DSA-65 key: the 32-byte FIPS 204 seed is the private key.
    pub fn random_seed() -> [u8; 32] {
        let mut seed = [0u8; 32];
        SystemRandom::new().fill(&mut seed).unwrap();
        seed
    }

    /// The published form of `seed`'s verification key.
    pub fn public_jwk(kid: &str, seed: &[u8; 32]) -> serde_json::Value {
        let pk = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed))
            .expanded_key()
            .verifying_key()
            .encode();
        serde_json::json!({
            "kty": "MLDSA", "alg": "MLDSA65", "use": "sig", "kid": kid,
            "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pk.as_slice()),
        })
    }

    /// A compact JWS over `header` and `claims` signed with `seed` under `ctx`. The
    /// header is signed as given, so a test can sign what a verifier must refuse.
    pub fn compact(
        header: &serde_json::Value,
        claims: &serde_json::Value,
        seed: &[u8; 32],
        ctx: &[u8],
    ) -> String {
        let b64 = &base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let input = format!(
            "{}.{}",
            b64.encode(header.to_string()),
            b64.encode(claims.to_string())
        );
        let sig = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed))
            .expanded_key()
            .sign_deterministic(input.as_bytes(), ctx)
            .unwrap();
        format!("{input}.{}", b64.encode(sig.encode().as_slice()))
    }

    /// An in-process OIDC issuer: discovery and a JWKS publishing one ML-DSA-65 key.
    pub struct MockOidc {
        pub origin: String,
        pub pq_seed: [u8; 32],
        handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockOidc {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    impl MockOidc {
        pub async fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let origin = format!("http://{addr}");
            let origin_clone = origin.clone();
            let pq_seed = random_seed();
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((mut s, _)) = listener.accept().await else { continue };
                    let origin_req = origin_clone.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).await.unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let path = req_str
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("");
                        let body = if path == "/.well-known/openid-configuration" {
                            serde_json::json!({
                                "issuer": origin_req,
                                "jwks_uri": format!("{origin_req}/jwks.json"),
                            })
                            .to_string()
                        } else if path == "/jwks.json" {
                            serde_json::json!({ "keys": [public_jwk(PQ_KID, &pq_seed)] }).to_string()
                        } else {
                            "{}".to_string()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    });
                }
            });
            Self { origin, pq_seed, handle }
        }

        pub fn sign(&self, owner: &str, name: &str) -> String {
            self.sign_claims(serde_json::json!({ "owner": owner, "name": name }))
        }

        /// Sign `claims` with `iss` and a one-hour `exp` added.
        pub fn sign_claims(&self, mut claims: serde_json::Value) -> String {
            let exp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 3600;
            claims["iss"] = self.origin.clone().into();
            claims["exp"] = exp.into();
            let header = serde_json::json!({ "alg": "MLDSA65", "kid": PQ_KID, "typ": "JWT" });
            compact(&header, &claims, &self.pq_seed, &[])
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn validator_ready_response_fails_closed_without_internal_details() {
        for (ready, code) in [(false, 503), (true, 200)] {
            let r = super::readiness_response(ready);
            assert_eq!(r.status, code);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&r.body).unwrap(),
                serde_json::json!({ "ok": ready, "ready": ready })
            );
        }
    }

    use super::*;
    use crate::table::{Fut, Subsystem};

    struct StubSub {
        name: &'static str,
        prefix: &'static str,
        start_err: Option<io::ErrorKind>,
        frame_err: bool,
    }

    impl StubSub {
        fn ok(name: &'static str, prefix: &'static str) -> Self {
            Self {
                name,
                prefix,
                start_err: None,
                frame_err: false,
            }
        }
    }

    impl Subsystem for StubSub {
        fn name(&self) -> &'static str {
            self.name
        }
        fn prefix(&self) -> &'static str {
            self.prefix
        }
        fn resident(&self) -> bool {
            self.start_err.is_none()
        }
        fn start(&self) -> Fut<'_, io::Result<()>> {
            let err = self.start_err;
            Box::pin(async move {
                match err {
                    Some(k) => Err(io::Error::new(k, "start refused")),
                    None => Ok(()),
                }
            })
        }
        fn frame<'a>(&'a self, who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
            let fail = self.frame_err;
            Box::pin(async move {
                if fail {
                    Err(io::Error::other("subsystem crashed"))
                } else {
                    Ok(Reply::Whole(Response::json(
                        200,
                        &serde_json::json!({ "subsystem": self.name, "path": req.path(), "who": who }),
                    )))
                }
            })
        }
        fn stop(&self) -> Fut<'_, ()> {
            Box::pin(async {})
        }
    }

    fn req(method: &str, target: &str) -> Request {
        req_with_bearer(method, target, None)
    }

    fn req_with_bearer(method: &str, target: &str, bearer: Option<&str>) -> Request {
        let mut headers = Vec::new();
        if let Some(b) = bearer {
            headers.push(("Authorization".into(), format!("Bearer {b}")));
        }
        Request {
            method: method.into(),
            target: target.into(),
            headers,
            body: vec![],
        }
    }

    pub(crate) fn test_daemon() -> Daemon {
        let table = Table::new(vec![
            Arc::new(StubSub::ok("platform", "/v1/platform")),
            Arc::new(StubSub::ok("node", "/v1/node")),
            Arc::new(StubSub::ok("iam", "/v1/iam")),
            Arc::new(StubSub::ok("ai", "/v1/ai")),
            Arc::new(StubSub::ok("ai-catalog", "/v1/ai/catalog")),
            Arc::new(StubSub::ok("ha", "/v1/ha")),
            Arc::new(StubSub::ok("cloud", "/v1")),
        ]);
        Daemon {
            table: Arc::new(table),
            verifier: Arc::new(Verifier::new("https://hanzo.ai".into())),
            engine: Arc::new(crate::engine::Engine::new(Arc::new(crate::pins::Pins::of("{}", "{}")))),
            apps: Arc::new(crate::app_services::AppServices::new()),
            events: crate::events::StateBus::detached(),
            si_at_home: None,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_socket_owner_is_served_when_the_issuer_cannot_be_reached() {
        let mut d = test_daemon();
        // Nothing listens on port 1: every read of the issuer is refused.
        d.verifier = Arc::new(Verifier::new("http://127.0.0.1:1".into()));
        let seed = test_oidc::random_seed();
        let token = test_oidc::compact(
            &serde_json::json!({ "alg": "MLDSA65", "kid": test_oidc::PQ_KID }),
            &serde_json::json!({ "owner": "hanzo", "name": "alice", "exp": 0 }),
            &seed,
            &[],
        );
        for bearer in [token.as_str(), "not.a.jwt", "hk-opaque"] {
            let call = |via| d.handle(via, req_with_bearer("POST", "/v1/ai/load", Some(bearer)));
            let (Reply::Whole(socket), _) = call(Via::Socket).await else { panic!() };
            assert_eq!(socket.status, 200, "{bearer}");
            let (Reply::Whole(http), _) = call(Via::Http).await else { panic!() };
            assert_eq!(http.status, 401, "{bearer}");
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
                assert!(text.contains("hanzod_subsystems_total 7"));
            }
        }
    }

    #[tokio::test]
    async fn the_cloud_reads_this_daemon_answers_never_reach_the_cloud_host() {
        let d = test_daemon();
        for (asked, owner, served) in [
            ("/v1/inventory", "node", "/v1/node/inventory"),
            ("/v1/cloud/state", "ha", "/v1/ha/public-state"),
            ("/v1/learning/identity", "ai", "/v1/ai/learning/identity"),
            ("/v1/learning/identity?model=zen7", "ai", "/v1/ai/learning/identity"),
        ] {
            for via in [Via::Http, Via::Socket] {
                let (Reply::Whole(r), _) = d.handle(via, req("GET", asked)).await else {
                    panic!("expected a whole reply for {asked}");
                };
                assert_eq!(r.status, 200, "{asked} via {via:?}");
                let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
                assert_eq!((v["subsystem"].as_str(), v["path"].as_str()), (Some(owner), Some(served)), "{asked}");
            }
        }
        // Only the read: a write to the same name is the cloud's.
        let (Reply::Whole(r), _) = d.handle(Via::Socket, req("POST", "/v1/inventory")).await else {
            panic!("expected a whole reply");
        };
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(v["subsystem"], "cloud");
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
        for open in [
            "/v1/platform/health",
            "/v1/platform/capabilities",
            "/v1/node",
            "/v1/node/health",
            "/v1/node/capabilities",
            "/v1/node/inventory",
            "/v1/node/capacity",
            "/v1/node/worker",
            "/v1/node/share-policy",
            "/v1/ai/models",
        ] {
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

        // Socket-only placement gate: the token, the upstream (and their Wave-1 aliases)
        // and desktop control.
        for sock_only in [
            "/v1/iam/token",
            "/v1/node/upstream",
            "/v1/identity/token",
            "/v1/hanzod/upstream",
            "/v1/computer",
            "/v1/computer/screenshot",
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
            "/v1/ai/load",
            "/v1/ai/unload",
            "/v1/ai/reload",
            "/v1/ai/restart",
            "/v1/ai/spec",
            "/v1/ai/swap",
            "/v1/engine/load",
            "/v1/engine/unload",
            "/v1/engine/reload",
            "/v1/engine/restart",
            "/v1/engine/spec",
            "/v1/engine/swap",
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

    #[tokio::test]
    async fn realtime_audio_prefill_and_vision_routes_pass_loopback_inference_gate() {
        let d = test_daemon();
        for (method, target, want_sub) in [
            ("GET", "/v1/ai/realtime", "ai"),
            ("GET", "/v1/ai/voice", "ai"),
            ("POST", "/v1/ai/audio/speech", "ai"),
            ("GET", "/v1/ai/audio/catalog", "ai"),
            ("GET", "/v1/ai/audio/voices", "ai"),
            ("POST", "/v1/ai/audio/voices/clone", "ai"),
            ("DELETE", "/v1/ai/audio/voices/v1", "ai"),
            ("POST", "/v1/ai/chat/prefill", "ai"),
            ("GET", "/v1/ai/chat/prefill/pf_1", "ai"),
            ("POST", "/v1/ai/vision/sessions", "ai"),
            ("DELETE", "/v1/ai/vision/sessions/vs_1", "ai"),
            ("GET", "/v1/engine/realtime", "ai"),
            ("POST", "/v1/engine/audio/speech", "ai"),
            ("POST", "/v1/engine/chat/prefill", "ai"),
            ("POST", "/v1/engine/vision/sessions", "ai"),
        ] {
            let (Reply::Whole(r), _) = d.handle(Via::Http, req(method, target)).await else {
                panic!("expected whole reply for {method} {target}");
            };
            assert_eq!(
                r.status, 200,
                "loopback HTTP {method} {target} must bypass bearer auth and hit {want_sub}, got {}",
                r.status
            );
            let doc: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(doc["subsystem"], want_sub);
        }

        // Top-level inference routes bypass bearer auth on loopback and dispatch directly to
        // local `hanzo-engine` (never falling through to cloud /v1).
        let mock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock.local_addr().unwrap().port();
        let mock_srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut s, _)) = mock.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    let first = head.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("");
                    let body = serde_json::json!({
                        "upstream": "mock-hanzo-engine",
                        "method": method,
                        "target": target,
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        d.engine.set_port_for_test(Some(mock_port));

        for (method, top) in [
            ("GET", "/v1/realtime"),
            ("GET", "/v1/voice"),
            ("GET", "/v1/audio/catalog"),
            ("GET", "/v1/audio/voices"),
            ("POST", "/v1/audio/voices/clone"),
            ("DELETE", "/v1/audio/voices/v1"),
            ("POST", "/v1/audio/transcriptions"),
            ("POST", "/v1/chat/prefill"),
            ("GET", "/v1/chat/prefill/pf_1"),
            ("POST", "/v1/vision/sessions"),
            ("DELETE", "/v1/vision/sessions/vs_1"),
        ] {
            let (Reply::Whole(r), _) = d.handle(Via::Http, req(method, top)).await else {
                panic!("expected whole reply for {method} {top}");
            };
            assert_eq!(
                r.status, 200,
                "top-level loopback {method} {top} must dispatch directly to hanzo-engine, got {}",
                r.status
            );
            let doc: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(doc["upstream"], "mock-hanzo-engine");
            assert_eq!(doc["method"], method);
            assert_eq!(doc["target"], top);
        }
        mock_srv.abort();
    }

    #[tokio::test]
    async fn the_cluster_read_needs_a_bearer_over_http_and_is_not_a_probe() {
        let d = test_daemon();
        for target in [
            "/v1/cluster/resources?kind=configmaps&namespace=hanzo",
            "/v1/k3s/resources?kind=secrets&namespace=hanzo",
        ] {
            let (Reply::Whole(r), _) = d.handle(Via::Http, req("GET", target)).await else {
                panic!("expected whole reply for {target}");
            };
            assert_eq!(r.status, 401, "unauthenticated HTTP GET {target} must require a bearer");
        }
    }

    #[tokio::test]
    async fn worker_grants_endpoints_share_patch_worker_auth_guard() {
        let d = test_daemon();
        for (method, target) in [
            ("PATCH", "/v1/node/worker"),
            ("GET", "/v1/node/worker/grants"),
            ("POST", "/v1/node/worker/grants"),
            ("DELETE", "/v1/node/worker/grants/b474eaa5-e000-474d-b317-c37bbd9a6945"),
        ] {
            let (Reply::Whole(r_http), _) = d.handle(Via::Http, req(method, target)).await else {
                panic!("expected whole reply for {method} {target}");
            };
            assert_eq!(
                r_http.status, 401,
                "unauthenticated HTTP {method} {target} must require bearer auth"
            );
            let (Reply::Whole(r_sock), _) = d.handle(Via::Socket, req(method, target)).await else {
                panic!("expected whole reply over socket for {method} {target}");
            };
            assert_eq!(
                r_sock.status, 200,
                "local Unix socket {method} {target} must be permitted"
            );
        }
    }

    #[tokio::test]
    async fn daemon_handle_covers_healthz_standard_auth_socket_only_and_errors() {
        let oidc = test_oidc::MockOidc::start().await;
        let table = Arc::new(Table::new(vec![
            Arc::new(StubSub::ok("ok", "/v1/ok")),
            Arc::new(StubSub { name: "denied", prefix: "/v1/denied", start_err: Some(io::ErrorKind::PermissionDenied), frame_err: false }),
            Arc::new(StubSub { name: "startfail", prefix: "/v1/startfail", start_err: Some(io::ErrorKind::ConnectionRefused), frame_err: false }),
            Arc::new(StubSub { name: "crash", prefix: "/v1/crash", start_err: None, frame_err: true }),
        ]));
        let d = Daemon {
            table,
            verifier: Arc::new(Verifier::new(oidc.origin.clone())),
            engine: Arc::new(crate::engine::Engine::new(Arc::new(crate::pins::Pins::of("{}", "{}")))),
            apps: Arc::new(crate::app_services::AppServices::new()),
            events: crate::events::StateBus::detached(),
            si_at_home: None,
        };

        // /healthz & /.well-known/hanzo-standard.json
        let (Reply::Whole(hz), _) = d.handle(Via::Http, req("GET", "/healthz")).await else { panic!() };
        assert_eq!(hz.status, 200);
        let (Reply::Whole(std_doc), _) =
            d.handle(Via::Http, req("GET", "/.well-known/hanzo-standard.json")).await
        else {
            panic!()
        };
        assert_eq!(std_doc.status, 200);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&std_doc.body).unwrap()["spec_version"], "1.0.0");

        // HTTP without bearer -> 401; bad bearer -> 401
        let (Reply::Whole(no_auth), _) = d.handle(Via::Http, req("POST", "/v1/ok")).await else { panic!() };
        assert_eq!(no_auth.status, 401);
        let (Reply::Whole(bad_auth), _) = d.handle(Via::Http, req_with_bearer("POST", "/v1/ok", Some("not.a.jwt"))).await else { panic!() };
        assert_eq!(bad_auth.status, 401);

        // Wrong-principal signed JWT -> 401
        let wrong_tok = oidc.sign("wrong-org", "wrong-user");
        let (Reply::Whole(wrong_auth), _) =
            d.handle(Via::Http, req_with_bearer("POST", "/v1/ok", Some(&wrong_tok))).await
        else {
            panic!()
        };
        assert_eq!(wrong_auth.status, 401);

        // Valid signed JWT matching active machine identity (if signed in on host) -> 200, and socket-only routes -> 403
        if let Some(active) = me::effective_identity() {
            let valid_tok = oidc.sign(&active.owner, &active.name);
            let (Reply::Whole(ok_r), _) =
                d.handle(Via::Http, req_with_bearer("POST", "/v1/ok", Some(&valid_tok))).await
            else {
                panic!()
            };
            assert_eq!(ok_r.status, 200);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&ok_r.body).unwrap()["who"],
                me::label(&active)
            );

            for sock_only in [
                "/v1/iam/token",
                "/v1/identity/token",
                "/v1/node/upstream",
                "/v1/hanzod/upstream",
            ] {
                let (Reply::Whole(r403), _) =
                    d.handle(Via::Http, req_with_bearer("GET", sock_only, Some(&valid_tok))).await
                else {
                    panic!()
                };
                assert_eq!(r403.status, 403, "{sock_only} must be 403 over HTTP");
            }
        }

        // Socket route errors: 404 NotFound, 403 PermissionDenied, 502 start error, 502 frame crash
        let (Reply::Whole(r404), _) = d.handle(Via::Socket, req("GET", "/v1/missing")).await else { panic!() };
        assert_eq!(r404.status, 404);
        let (Reply::Whole(r403), _) = d.handle(Via::Socket, req("GET", "/v1/denied")).await else { panic!() };
        assert_eq!(r403.status, 403);
        let (Reply::Whole(r502_start), _) = d.handle(Via::Socket, req("GET", "/v1/startfail")).await else { panic!() };
        assert_eq!(r502_start.status, 502);
        let (Reply::Whole(r502_crash), _) = d.handle(Via::Socket, req("GET", "/v1/crash")).await else { panic!() };
        assert_eq!(r502_crash.status, 502);
    }

    #[tokio::test]
    async fn decisions_go_to_the_cloud_host_not_the_engine() {
        // Kai and Enso are served through Hanzo AI (hanzoai/ai), so hanzod keeps no
        // decisions route of its own: `/v1/decisions` falls through to the cloud host.
        let d = test_daemon();
        let (Reply::Whole(r), _) = d.handle(Via::Socket, req("POST", "/v1/decisions")).await else {
            panic!()
        };
        assert_eq!(r.status, 200);
        let doc: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(doc["subsystem"], "cloud");
    }

    #[tokio::test]
    async fn ha_lease_token_authenticates_get_leases_and_config_over_http() {
        let dir = tempfile::tempdir().unwrap();
        let tok_path = dir.path().join("ha-lease.token");
        let secret = "test-ha-lease-token-64hex-0123456789abcdef0123456789abcdef";
        std::fs::write(&tok_path, format!("{secret}\n")).unwrap();
        std::env::set_var("HANZO_HA_LEASE_TOKEN_FILE", &tok_path);

        let d = test_daemon();
        for (method, target) in [
            ("GET", "/v1/ha/leases"),
            ("GET", "/v1/ha/leases?key=/hanzo/ha/pubsub/leader"),
            ("POST", "/v1/ha/leases/create"),
            ("POST", "/v1/ha/leases/cas"),
            ("GET", "/v1/ha/config"),
            ("PUT", "/v1/ha/config/pubsub"),
        ] {
            let (Reply::Whole(r), _) = d
                .handle(Via::Http, req_with_bearer(method, target, Some(secret)))
                .await
            else {
                panic!("expected whole reply for {method} {target}")
            };
            assert_eq!(r.status, 200, "{method} {target} with valid HA lease token must return 200, got {}", r.status);
            let doc: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            assert_eq!(doc["who"], "ha/lease-client", "{method} {target} who mismatch");
        }

        // Wrong token must still be rejected with 401.
        let (Reply::Whole(bad), _) = d
            .handle(Via::Http, req_with_bearer("GET", "/v1/ha/leases", Some("wrong-token")))
            .await
        else {
            panic!()
        };
        assert_eq!(bad.status, 401);

        std::env::remove_var("HANZO_HA_LEASE_TOKEN_FILE");
    }

    #[tokio::test]
    async fn engine_mutating_management_routes_require_bearer_over_http() {
        let d = test_daemon();
        for (method, target) in [
            ("POST", "/v1/engine/pull"),
            ("POST", "/v1/engine/pulls"),
            ("POST", "/v1/engine/pull/cancel"),
            ("DELETE", "/v1/engine/pulls/org%2Fmodel"),
            ("POST", "/v1/engine/runtimes"),
            ("PUT", "/v1/engine/runtimes"),
            ("POST", "/v1/engine/bench"),
            ("POST", "/v1/ai/pull"),
            ("POST", "/v1/ai/runtimes"),
            ("POST", "/v1/ai/bench"),
        ] {
            let (Reply::Whole(r), _) = d.handle(Via::Http, req(method, target)).await else {
                panic!("expected whole reply for {method} {target}");
            };
            assert_eq!(
                r.status, 401,
                "unauthenticated HTTP {method} {target} must be rejected with 401"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sandbox_route_is_fail_closed_and_accepts_verified_cloud_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let tok_path = dir.path().join("sandbox.token");
        let secret = "test-sandbox-service-token-abcdef0123456789abcdef0123456789";
        std::fs::write(&tok_path, format!("{secret}\n")).unwrap();
        std::env::set_var("HANZO_SANDBOX_TOKEN_FILE", &tok_path);

        let oidc = test_oidc::MockOidc::start().await;
        let d = Daemon {
            table: Arc::new(Table::new(vec![
                Arc::new(StubSub::ok("sandbox", "/v1/sandbox")),
                Arc::new(StubSub::ok("cloud", "/v1")),
            ])),
            verifier: Arc::new(Verifier::new(oidc.origin.clone())),
            engine: Arc::new(crate::engine::Engine::new(Arc::new(crate::pins::Pins::of("{}", "{}")))),
            apps: Arc::new(crate::app_services::AppServices::new()),
            events: crate::events::StateBus::detached(),
            si_at_home: None,
        };
        let status = |r: (Reply, Option<Busy>)| match r.0 { Reply::Whole(w) => w.status, _ => panic!() };
        assert_eq!(status(d.handle(Via::Http, req("GET", "/v1/sandbox")).await), 401);
        assert_eq!(status(d.handle(Via::Http, req_with_bearer("POST", "/v1/sandbox/create", Some("wrong"))).await), 401);
        let (Reply::Whole(ok), _) = d.handle(Via::Http, req_with_bearer("GET", "/v1/sandbox", Some(secret))).await else { panic!() };
        assert_eq!(ok.status, 200);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&ok.body).unwrap()["who"], "hanzo/hanzo-cloud");
        let jwt = oidc.sign_claims(serde_json::json!({
            "owner": "hanzo", "name": "hanzo-cloud", "sub": "app-cloud-1",
            "aud": ["hanzo-cloud"], "azp": "hanzo-cloud", "tokenType": "access-token", "type": "application",
        }));
        assert_eq!(status(d.handle(Via::Http, req_with_bearer("POST", "/v1/sandbox/create", Some(&jwt))).await), 200);
        std::env::remove_var("HANZO_SANDBOX_TOKEN_FILE");
    }
}

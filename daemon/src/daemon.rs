//! The one decision point: every request, from the socket or from the loopback
//! view, passes through `Daemon::handle`. Who is calling is settled here, before
//! any subsystem sees the frame.
//!
//! * `/healthz` is open.
//! * A bearer, when present, is verified against the issuer's published keys and
//!   must name the person this machine is signed in as.
//! * On the socket (mode 0600, peer uid checked) no bearer is needed for hanzod's
//!   own routes; cloud's own routes enforce IAM themselves.
//! * On the loopback port (reachable by any local process, and by a web page)
//!   every route needs a verified bearer, except `/v1/engine`, which is local
//!   inference and is guarded by Host and Origin checks in `http`.
//! * The access token route is socket-only.

use crate::me;
use crate::table::{Busy, Reply, Table};
use crate::auth::Verifier;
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
}

fn refuse(status: u16, why: &str) -> (Reply, Option<Busy>) {
    (Reply::Whole(Response::error(status, why)), None)
}

fn check_active_principal(
    principal: String,
    active: Option<hanzo_identity::identity::Identity>,
) -> Result<String, String> {
    match active {
        Some(id) if me::label(&id) != principal => {
            Err(format!("{principal} is not the person signed in on this machine"))
        }
        Some(_) => Ok(principal),
        None => Err("nobody is signed in on this machine".to_string()),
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
            check_active_principal(principal, me::active())
        })
        .await
        .map_err(|e| (500, e.to_string()))?;
        r.map_err(|e| (401, e))
    }

    pub async fn handle(&self, via: Via, req: Request) -> (Reply, Option<Busy>) {
        let path = req.path().to_string();
        if path == "/healthz" {
            return (Reply::Whole(Response::json(200, &serde_json::json!({ "ok": true }))), None);
        }
        if req.method == "GET" && path == "/.well-known/hanzo-standard.json" {
            let doc: serde_json::Value = serde_json::from_str(crate::research::STANDARD_JSON)
                .unwrap_or_else(|_| serde_json::json!({}));
            return (Reply::Whole(Response::json(200, &doc)), None);
        }
        let local_inference = path == "/v1/engine" || path.starts_with("/v1/engine/");
        let local_probe = req.method == "GET"
            && matches!(
                path.as_str(),
                "/v1/hanzod"
                    | "/v1/hanzod/worker"
                    | "/v1/node"
                    | "/v1/node/share-policy"
                    | "/v1/dev/health"
                    | "/v1/research/health"
                    | "/v1/research/standard"
                    | "/v1/research/harnesses"
                    | "/v1/bot/health"
                    | "/v1/team/health"
                    | "/v1/cluster"
                    | "/v1/cluster/health"
                    | "/v1/k3s"
                    | "/v1/k3s/health"
            );
        let who = match req.bearer() {
            Some(b) => match self.who(b).await {
                Ok(p) => p,
                Err((s, e)) => return refuse(s, &e),
            },
            None if via == Via::Http && !local_inference && !local_probe => return refuse(401, "a bearer is required"),
            None => me::active().map(|id| me::label(&id)).unwrap_or_default(),
        };
        if via == Via::Http
            && (path == "/v1/iam/token"
                || path == "/v1/identity/token"
                || path == "/v1/hanzod/upstream")
        {
            return refuse(403, "this route is served on the socket only");
        }
        let (sub, busy) = match self.table.route(&path).await {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return refuse(404, "no such route"),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return refuse(403, &e.to_string()),
            Err(e) => return refuse(502, &e.to_string()),
        };
        match sub.frame(&who, req).await {
            Ok(r) => (r, Some(busy)),
            Err(e) => {
                self.table.down(sub.prefix());
                refuse(502, &e.to_string())
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod test_oidc {
    use base64::Engine as _;
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    use serde::Serialize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Public IETF RFC 8037 Appendix A.1 Ed25519 test vector (not a real secret).
    const RFC8037_D_B64: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
    const RFC8037_X_B64: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    const KID: &str = "test-ed25519-k1";

    #[derive(Serialize)]
    struct TestClaims<'a> {
        iss: &'a str,
        exp: usize,
        owner: &'a str,
        name: &'a str,
    }

    pub struct MockOidc {
        pub origin: String,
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
                            serde_json::json!({
                                "keys": [{
                                    "kty": "OKP",
                                    "crv": "Ed25519",
                                    "kid": KID,
                                    "use": "sig",
                                    "alg": "EdDSA",
                                    "x": RFC8037_X_B64,
                                }]
                            })
                            .to_string()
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
            Self { origin, handle }
        }

        pub fn sign(&self, owner: &str, name: &str) -> String {
            let d = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(RFC8037_D_B64)
                .unwrap();
            let x = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(RFC8037_X_B64)
                .unwrap();
            let mut pkcs8_v2 = Vec::with_capacity(83);
            pkcs8_v2.extend_from_slice(&[
                0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
                0x04, 0x20,
            ]);
            pkcs8_v2.extend_from_slice(&d);
            pkcs8_v2.extend_from_slice(&[0x81, 0x21, 0x00]);
            pkcs8_v2.extend_from_slice(&x);

            let key = EncodingKey::from_ed_der(&pkcs8_v2);
            let mut header = Header::new(Algorithm::EdDSA);
            header.kid = Some(KID.to_string());
            let exp = (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 3600) as usize;
            jsonwebtoken::encode(
                &header,
                &TestClaims {
                    iss: &self.origin,
                    exp,
                    owner,
                    name,
                },
                &key,
            )
            .unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::{Fut, Subsystem};

    struct StubSub {
        prefix: &'static str,
        start_err: Option<io::ErrorKind>,
        frame_err: bool,
    }

    impl Subsystem for StubSub {
        fn name(&self) -> &'static str {
            "stub"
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
        fn frame<'a>(&'a self, who: &'a str, _req: Request) -> Fut<'a, io::Result<Reply>> {
            let fail = self.frame_err;
            Box::pin(async move {
                if fail {
                    Err(io::Error::other("subsystem crashed"))
                } else {
                    Ok(Reply::Whole(Response::json(200, &serde_json::json!({ "who": who }))))
                }
            })
        }
        fn stop(&self) -> Fut<'_, ()> {
            Box::pin(async {})
        }
    }

    fn req(method: &str, target: &str, bearer: Option<&str>) -> Request {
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

    #[test]
    fn check_active_principal_enforces_exact_match() {
        let id = hanzo_identity::identity::Identity {
            owner: "hanzo".into(),
            name: "alice".into(),
        };
        assert_eq!(check_active_principal("hanzo/alice".into(), Some(id.clone())).unwrap(), "hanzo/alice");
        assert!(check_active_principal("hanzo/bob".into(), Some(id))
            .unwrap_err()
            .contains("is not the person signed in"));
        assert!(check_active_principal("hanzo/alice".into(), None)
            .unwrap_err()
            .contains("nobody is signed in"));
    }

    #[tokio::test]
    async fn daemon_handle_covers_healthz_standard_auth_socket_only_and_errors() {
        let oidc = test_oidc::MockOidc::start().await;
        let table = Arc::new(Table::new(vec![
            Arc::new(StubSub { prefix: "/v1/ok", start_err: None, frame_err: false }),
            Arc::new(StubSub { prefix: "/v1/denied", start_err: Some(io::ErrorKind::PermissionDenied), frame_err: false }),
            Arc::new(StubSub { prefix: "/v1/startfail", start_err: Some(io::ErrorKind::ConnectionRefused), frame_err: false }),
            Arc::new(StubSub { prefix: "/v1/crash", start_err: None, frame_err: true }),
        ]));
        let d = Daemon {
            table,
            verifier: Arc::new(Verifier::new(oidc.origin.clone())),
        };

        // /healthz & /.well-known/hanzo-standard.json
        let (Reply::Whole(hz), _) = d.handle(Via::Http, req("GET", "/healthz", None)).await else { panic!() };
        assert_eq!(hz.status, 200);
        let (Reply::Whole(std_doc), _) =
            d.handle(Via::Http, req("GET", "/.well-known/hanzo-standard.json", None)).await
        else {
            panic!()
        };
        assert_eq!(std_doc.status, 200);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&std_doc.body).unwrap()["spec_version"], "1.0.0");

        // HTTP without bearer -> 401; bad bearer -> 401
        let (Reply::Whole(no_auth), _) = d.handle(Via::Http, req("POST", "/v1/ok", None)).await else { panic!() };
        assert_eq!(no_auth.status, 401);
        let (Reply::Whole(bad_auth), _) = d.handle(Via::Http, req("POST", "/v1/ok", Some("not.a.jwt"))).await else { panic!() };
        assert_eq!(bad_auth.status, 401);

        // Wrong-principal signed JWT -> 401
        let wrong_tok = oidc.sign("wrong-org", "wrong-user");
        let (Reply::Whole(wrong_auth), _) =
            d.handle(Via::Http, req("POST", "/v1/ok", Some(&wrong_tok))).await
        else {
            panic!()
        };
        assert_eq!(wrong_auth.status, 401);

        // Valid signed JWT matching active machine identity (if signed in on host) -> 200, and socket-only routes -> 403
        if let Some(active) = me::active() {
            let valid_tok = oidc.sign(&active.owner, &active.name);
            let (Reply::Whole(ok_r), _) =
                d.handle(Via::Http, req("POST", "/v1/ok", Some(&valid_tok))).await
            else {
                panic!()
            };
            assert_eq!(ok_r.status, 200);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&ok_r.body).unwrap()["who"],
                me::label(&active)
            );

            for sock_only in ["/v1/iam/token", "/v1/identity/token", "/v1/hanzod/upstream"] {
                let (Reply::Whole(r403), _) =
                    d.handle(Via::Http, req("GET", sock_only, Some(&valid_tok))).await
                else {
                    panic!()
                };
                assert_eq!(r403.status, 403, "{sock_only} must be 403 over HTTP");
            }
        }

        // Socket route errors: 404 NotFound, 403 PermissionDenied, 502 start error, 502 frame crash
        let (Reply::Whole(r404), _) = d.handle(Via::Socket, req("GET", "/v1/missing", None)).await else { panic!() };
        assert_eq!(r404.status, 404);
        let (Reply::Whole(r403), _) = d.handle(Via::Socket, req("GET", "/v1/denied", None)).await else { panic!() };
        assert_eq!(r403.status, 403);
        let (Reply::Whole(r502_start), _) = d.handle(Via::Socket, req("GET", "/v1/startfail", None)).await else { panic!() };
        assert_eq!(r502_start.status, 502);
        let (Reply::Whole(r502_crash), _) = d.handle(Via::Socket, req("GET", "/v1/crash", None)).await else { panic!() };
        assert_eq!(r502_crash.status, 502);
    }
}

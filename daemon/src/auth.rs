//! Bearer verification. A caller's IAM access token is checked against the
//! issuer's published keys before anything is routed for it.
//!
//! The issuer and key set come from OIDC discovery, never from a compiled
//! issuer: discovery is read at `<origin>/.well-known/openid-configuration`
//! where the origin is the sign-in origin (`signin_origin` in
//! `<data>/hanzo/hanzod.json`, `https://hanzo.ai` when unset). Whatever issuer
//! discovery advertises is the issuer tokens must carry. Redirects are never
//! followed, and the key set is cached for ten minutes.

use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(600);

/// `aud` is one string or a list (RFC 7519 §4.1.3).
#[derive(Deserialize)]
#[serde(untagged)]
enum Aud {
    One(String),
    Many(Vec<String>),
}

/// One membership the token carries: an org and the role held in it. The first
/// entry is the person's home org (IAM `store.MemberOrgRefs`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OrgRef {
    pub org: String,
    #[serde(default)]
    pub role: String,
}

#[derive(Deserialize)]
struct Claims {
    owner: Option<String>,
    name: Option<String>,
    #[serde(default)]
    sub: String,
    aud: Option<Aud>,
    /// The client the token was issued to.
    #[serde(default)]
    azp: String,
    #[serde(default, rename = "tokenType")]
    token_type: String,
    #[serde(default, rename = "type")]
    class: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    imp: bool,
    /// RFC 8693 actor: set when somebody acted for the subject.
    act: Option<serde_json::Value>,
    #[serde(default)]
    orgs: Vec<OrgRef>,
}

/// A caller whose token the issuer's keys verified. `owner` is the org of the app
/// the token was minted through, not the person's home org, so `owner/name` is a
/// label and two people can share one; `sub` is the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub owner: String,
    pub name: String,
    pub sub: String,
    pub aud: Vec<String>,
    /// The IAM client the token was issued to; empty when it names none.
    pub azp: String,
    /// `access-token` or `id-token`.
    pub token_type: String,
    /// The identity class: empty for a person, `application` for a machine.
    pub class: String,
    pub scope: String,
    /// An operator impersonating the subject.
    pub imp: bool,
    /// The token was minted for an actor (an org key, an operator) acting for the
    /// subject; the subject is the person, the bearer is not.
    pub acted: bool,
    /// Memberships, home org first.
    pub orgs: Vec<OrgRef>,
}

impl Principal {
    /// The `owner/name` address every other route names a caller by.
    pub fn label(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }

    /// The person's home org: the first membership the token carries.
    pub fn home_org(&self) -> Option<&OrgRef> {
        self.orgs.first().filter(|o| !o.org.is_empty())
    }
}

/// Discoveries can include keys for other consumers (for example, MLDSA65).
/// Select by identity before handing one key to the JWT library. Never guess
/// which key an ambiguous token intended, or retry with a different key.
#[derive(Clone, Deserialize)]
struct SigningKeys {
    keys: Vec<serde_json::Value>,
}

impl SigningKeys {
    fn select(&self, kid: Option<&str>, alg: Algorithm) -> Result<DecodingKey, String> {
        let (name, kty, curve) = match alg {
            Algorithm::RS256 => ("RS256", "RSA", None),
            Algorithm::ES256 => ("ES256", "EC", Some("P-256")),
            Algorithm::EdDSA => ("EdDSA", "OKP", Some("Ed25519")),
            _ => return Err("algorithm not accepted".into()),
        };
        let mut candidates = self.keys.iter().filter(|key| match kid {
            Some(id) => !id.is_empty() && key.get("kid").and_then(|v| v.as_str()) == Some(id),
            None => true,
        });
        let key = candidates.next().ok_or("no such signing key")?;
        if candidates.next().is_some() {
            return Err("ambiguous signing key".into());
        }
        if key.get("kty").and_then(|v| v.as_str()) != Some(kty)
            || curve.is_some_and(|crv| key.get("crv").and_then(|v| v.as_str()) != Some(crv))
            || key.get("alg").is_some_and(|v| v.as_str() != Some(name))
            || key.get("use").is_some_and(|v| v.as_str() != Some("sig"))
            || key.get("key_ops").is_some_and(|v| {
                !v.as_array()
                    .is_some_and(|ops| ops.iter().any(|value| value.as_str() == Some("verify")))
            })
        {
            return Err("incompatible signing key".into());
        }
        let jwk = serde_json::from_value(key.clone()).map_err(|_| "invalid signing key")?;
        DecodingKey::from_jwk(&jwk).map_err(|_| "unusable signing key".into())
    }
}

struct Cached {
    at: Instant,
    origin: String,
    issuer: String,
    keys: SigningKeys,
}

pub struct Verifier {
    origin: String,
    cache: Mutex<Option<Cached>>,
}

fn get_json(url: &str) -> Result<serde_json::Value, String> {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(5))
        .build();
    let r = agent.get(url).call().map_err(|e| format!("{url}: {e}"))?;
    r.into_json().map_err(|e| format!("{url}: {e}"))
}

fn secure(url: &str) -> bool {
    url.starts_with("https://")
        || url.starts_with("http://127.0.0.1")
        || url.starts_with("http://localhost")
}

impl Verifier {
    pub fn new(origin: String) -> Verifier {
        Verifier {
            origin,
            cache: Mutex::new(None),
        }
    }

    fn keys(&self, origin: &str) -> Result<(String, SigningKeys), String> {
        if let Some(c) = self.cache.lock().unwrap().as_ref() {
            if c.origin == origin && c.at.elapsed() < TTL {
                return Ok((c.issuer.clone(), c.keys.clone()));
            }
        }
        if !secure(origin) {
            return Err("the sign-in origin is not https".into());
        }
        let disco = get_json(&format!(
            "{}/.well-known/openid-configuration",
            origin.trim_end_matches('/')
        ))?;
        let issuer = disco
            .get("issuer")
            .and_then(|v| v.as_str())
            .ok_or("discovery names no issuer")?
            .to_string();
        let jwks_uri = disco
            .get("jwks_uri")
            .and_then(|v| v.as_str())
            .ok_or("discovery names no jwks_uri")?;
        if !secure(jwks_uri) {
            return Err("jwks_uri is not https".into());
        }
        let keys: SigningKeys =
            serde_json::from_value(get_json(jwks_uri)?).map_err(|e| e.to_string())?;
        *self.cache.lock().unwrap() = Some(Cached {
            at: Instant::now(),
            origin: origin.to_string(),
            issuer: issuer.clone(),
            keys: keys.clone(),
        });
        Ok((issuer, keys))
    }

    /// Verify `bearer` and return its principal. Blocking: call it from
    /// `spawn_blocking`.
    pub fn verify(&self, bearer: &str) -> Result<Principal, String> {
        let origin = self.origin.clone();
        let header = decode_header(bearer).map_err(|_| "malformed token")?;
        if !matches!(
            header.alg,
            Algorithm::RS256 | Algorithm::ES256 | Algorithm::EdDSA
        ) {
            return Err("algorithm not accepted".into());
        }
        let (issuer, keys) = self.keys(&origin)?;
        let key = keys.select(header.kid.as_deref(), header.alg)?;
        let mut v = Validation::new(header.alg);
        v.set_issuer(&[issuer]);
        v.validate_aud = false;
        v.leeway = 30;
        v.set_required_spec_claims(&["exp", "iss"]);
        let claims = decode::<Claims>(bearer, &key, &v)
            .map_err(|e| format!("token refused: {e}"))?
            .claims;
        principal(claims)
    }
}

fn principal(c: Claims) -> Result<Principal, String> {
    let (owner, name) = match (c.owner, c.name) {
        (Some(o), Some(n)) if !o.is_empty() && !n.is_empty() => (o, n),
        _ => return Err("token names no principal".into()),
    };
    let aud = match c.aud {
        Some(Aud::One(a)) => vec![a],
        Some(Aud::Many(a)) => a,
        None => Vec::new(),
    };
    Ok(Principal {
        owner,
        name,
        sub: c.sub,
        aud,
        azp: c.azp,
        token_type: c.token_type,
        class: c.class,
        scope: c.scope,
        imp: c.imp,
        acted: c.act.is_some_and(|a| !a.is_null()),
        orgs: c.orgs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_malformed_bearer_is_refused_before_any_fetch() {
        let v = Verifier::new("https://iam.invalid".into());
        assert!(v.verify("a.b.c").unwrap_err().contains("malformed"));
    }

    #[test]
    fn a_non_https_origin_is_refused_before_any_fetch() {
        let v = Verifier::new("http://iam.example".into());
        // header decodes (alg none-ish garbage fails first), so use a real header
        let h = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.e30.c2ln";
        assert!(v.verify(h).unwrap_err().contains("not https"));
    }

    fn signing_key() -> serde_json::Value {
        serde_json::json!({
            "kty": "OKP", "crv": "Ed25519", "kid": "local", "use": "sig",
            "alg": "EdDSA", "key_ops": ["verify"],
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
        })
    }

    #[test]
    fn mixed_issuer_does_not_break_a_supported_key() {
        let other = serde_json::json!({"kid":"pqc","alg":"MLDSA65","kty":"MLDSA"});
        let keys = SigningKeys {
            keys: vec![other, signing_key()],
        };
        assert!(keys.select(Some("local"), Algorithm::EdDSA).is_ok());
        for kid in [Some("pqc"), Some("unknown"), Some(""), None] {
            assert!(keys.select(kid, Algorithm::EdDSA).is_err());
        }
        assert!(SigningKeys {
            keys: vec![signing_key()]
        }
        .select(None, Algorithm::EdDSA)
        .is_ok());
    }

    #[test]
    fn duplicate_or_incompatible_keys_are_refused() {
        let dup = SigningKeys {
            keys: vec![signing_key(), signing_key()],
        };
        assert!(dup.select(Some("local"), Algorithm::EdDSA).is_err());
        for (field, value) in [
            ("alg", serde_json::json!("ES256")),
            ("crv", serde_json::json!("P-256")),
            ("use", serde_json::json!("enc")),
            ("key_ops", serde_json::json!(["sign"])),
            ("key_ops", serde_json::json!(null)),
        ] {
            let mut key = signing_key();
            key[field] = value;
            assert!(SigningKeys { keys: vec![key] }
                .select(Some("local"), Algorithm::EdDSA)
                .is_err());
        }
        let keys = SigningKeys {
            keys: vec![signing_key()],
        };
        for alg in [Algorithm::HS256, Algorithm::RS256, Algorithm::ES256] {
            assert!(keys.select(Some("local"), alg).is_err());
        }
    }

    fn claims(json: &str) -> Claims {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn a_token_must_name_its_principal() {
        let p = principal(claims(r#"{"owner":"hanzo","name":"z"}"#)).unwrap();
        assert_eq!(p.label(), "hanzo/z");
        assert!(principal(claims(r#"{"owner":"hanzo"}"#)).is_err());
        assert!(principal(claims(r#"{"owner":"","name":"z"}"#)).is_err());
    }

    #[test]
    fn a_token_states_who_the_person_is_and_what_it_is() {
        let p = principal(claims(
            r#"{"owner":"lux","name":"alice","sub":"u-1","aud":["hanzo-cli"],"azp":"hanzo-cli","tokenType":"access-token",
                "scope":"openid","orgs":[{"org":"acme","role":"admin"},{"org":"zoo"}]}"#,
        ))
        .unwrap();
        assert_eq!(p.label(), "lux/alice");
        assert_eq!(p.sub, "u-1");
        assert_eq!(p.aud, ["hanzo-cli"]);
        assert_eq!(p.azp, "hanzo-cli");
        assert_eq!(p.token_type, "access-token");
        assert_eq!(p.class, "");
        assert!(!p.imp && !p.acted);
        assert_eq!(p.home_org().unwrap().org, "acme");
        assert_eq!(p.home_org().unwrap().role, "admin");
        assert_eq!(p.orgs[1].role, "");
    }

    #[test]
    fn a_machine_token_carries_its_class_and_a_single_audience() {
        let p = principal(claims(
            r#"{"owner":"acme","name":"ci","sub":"m-1","aud":"acme-ci","tokenType":"access-token","type":"application","imp":true}"#,
        ))
        .unwrap();
        assert_eq!(p.class, "application");
        assert_eq!(p.aud, ["acme-ci"]);
        assert!(p.imp);
        assert!(p.home_org().is_none());
    }

    #[test]
    fn a_token_minted_for_an_actor_says_so() {
        let acted = |extra: &str| {
            principal(claims(&format!(
                r#"{{"owner":"acme","name":"z","sub":"u-1"{extra}}}"#
            )))
            .unwrap()
            .acted
        };
        assert!(acted(r#","act":{"sub":"key-1","owner":"acme"}"#));
        assert!(!acted(""));
        assert!(!acted(r#","act":null"#));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_signed_token_verifies_to_the_claims_it_carries() {
        let oidc = crate::daemon::test_oidc::MockOidc::start().await;
        let person = oidc.sign_claims(serde_json::json!({
            "owner": "lux", "name": "alice", "sub": "user-1", "aud": ["hanzo-cli"],
            "tokenType": "access-token", "orgs": [{"org": "acme", "role": "owner"}],
        }));
        let machine = oidc.sign_claims(serde_json::json!({
            "owner": "acme", "name": "ci", "sub": "app-1", "aud": ["acme-ci"],
            "tokenType": "access-token", "type": "application",
        }));
        let v = Verifier::new(oidc.origin.clone());
        let (p, m) = tokio::task::spawn_blocking(move || (v.verify(&person), v.verify(&machine)))
            .await
            .unwrap();
        let (p, m) = (p.unwrap(), m.unwrap());
        assert_eq!(
            (p.label().as_str(), p.sub.as_str(), p.aud.as_slice()),
            ("lux/alice", "user-1", ["hanzo-cli".to_string()].as_slice())
        );
        assert_eq!(p.home_org().unwrap().org, "acme");
        assert_eq!(p.class, "");
        assert_eq!(m.class, "application");
    }
}

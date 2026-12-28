//! Bearer verification. A caller's IAM access token is checked against the
//! issuer's published keys before anything is routed for it.
//!
//! A token IAM issues is a compact JWS signed ML-DSA-65:
//! header `{"alg":"MLDSA65","kid":...}`, FIPS 204 signature over the ASCII
//! `b64url(header).b64url(payload)` with the empty context, verified against the
//! issuer's `kty: MLDSA` JWK whose `kid` the header names.
//!
//! The issuer and key set come from OIDC discovery, never from a compiled
//! issuer: discovery is read at `<origin>/.well-known/openid-configuration`
//! where the origin is the sign-in origin (`signin_origin` in
//! `<data>/hanzo/hanzod.json`, `https://hanzo.ai` when unset). Whatever issuer
//! discovery advertises is the issuer tokens must carry. Redirects are never
//! followed. The last good issuer and key set are kept on disk and stay good
//! when the network does not: after ten minutes a call for a key they hold is
//! answered from them at once while they are read again in the background.

use crate::ha::quasar_zap::verify_mldsa65_signature;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TTL: Duration = Duration::from_secs(600);

/// Hanzo IAM pkg/schema.AlgMLDSA65 and the key type it publishes at jwks_uri.
const ALG: &str = "MLDSA65";
const KTY: &str = "MLDSA";
/// Clock skew tolerated on `exp`, in seconds.
const LEEWAY: u64 = 30;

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

    /// SuperAdmin: the token's owner is the reserved `admin` org. One predicate, here, for
    /// every route that is the platform's and not an org's; an org admin is not one.
    pub fn is_superadmin(&self) -> bool {
        self.owner == "admin"
    }

    /// The person's home org: the first membership the token carries.
    pub fn home_org(&self) -> Option<&OrgRef> {
        self.orgs.first().filter(|o| !o.org.is_empty())
    }
}

/// The issuer's published key set. Discovery can list keys for other consumers;
/// only ML-DSA-65 signing keys are verification keys here. Select by identity, never
/// guess which key an ambiguous token intended, never retry with a different key.
#[derive(Clone, Serialize, Deserialize)]
struct SigningKeys {
    keys: Vec<serde_json::Value>,
}

/// The verification key a JWKS entry publishes: an IAM key whose `alg` is exactly
/// `MLDSA65`, whose `use` is `sig` or unset, and whose `x` is a base64url
/// (unpadded) FIPS 204 public key. Any other entry is no key.
fn iam_public_key(entry: &serde_json::Value) -> Option<Vec<u8>> {
    let text = |name: &str| entry.get(name).and_then(|v| v.as_str());
    if text("kty") != Some(KTY) || text("alg") != Some(ALG) {
        return None;
    }
    match entry.get("use") {
        None => {}
        Some(serde_json::Value::String(u)) if u == "sig" => {}
        Some(_) => return None,
    }
    if entry.get("key_ops").is_some_and(|ops| {
        !ops.as_array()
            .is_some_and(|ops| ops.iter().any(|op| op.as_str() == Some("verify")))
    }) {
        return None;
    }
    let raw = B64.decode(text("x")?).ok()?;
    EncodedVerifyingKey::<MlDsa65>::try_from(raw.as_slice()).ok()?;
    Some(raw)
}

impl SigningKeys {
    /// Require exactly one named key before checking its type and use.
    fn select(&self, kid: &str) -> Result<Vec<u8>, String> {
        let mut found = self
            .keys
            .iter()
            .filter(|key| key.get("kid").and_then(|v| v.as_str()) == Some(kid));
        let key = found.next().ok_or("no such signing key")?;
        if found.next().is_some() {
            return Err("ambiguous signing key".into());
        }
        iam_public_key(key).ok_or_else(|| "incompatible signing key".to_owned())
    }
}

/// The last discovery and key set read for an origin.
#[derive(Clone, Serialize, Deserialize)]
struct Known {
    origin: String,
    issuer: String,
    keys: SigningKeys,
    /// When it was read; none for what came off disk, which is due a read.
    #[serde(skip)]
    at: Option<Instant>,
}

#[derive(Default)]
struct Held {
    known: Mutex<Option<Known>>,
    reading: AtomicBool,
    file: Option<PathBuf>,
}

pub struct Verifier {
    origin: String,
    held: Arc<Held>,
}

fn get_json(url: &str) -> Result<serde_json::Value, String> {
    let r = crate::zap_client::shared_http_agent_no_redirects()
        .get(url)
        .timeout(Duration::from_secs(5))
        .call()
        .map_err(|e| format!("{url}: {e}"))?;
    r.into_json().map_err(|e| format!("{url}: {e}"))
}

fn secure(url: &str) -> bool {
    url.starts_with("https://")
        || url.starts_with("http://127.0.0.1")
        || url.starts_with("http://localhost")
}

impl Held {
    fn known(&self, origin: &str) -> Option<Known> {
        let mut known = self.known.lock().unwrap();
        if known.is_none() {
            *known = self
                .file
                .as_ref()
                .and_then(|file| std::fs::read(file).ok())
                .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        }
        known.clone().filter(|k| k.origin == origin)
    }

    /// Read discovery and its key set from `origin`, and keep them.
    fn read(&self, origin: &str) -> Result<Known, String> {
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
        let fresh = Known {
            origin: origin.to_string(),
            issuer,
            keys,
            at: Some(Instant::now()),
        };
        *self.known.lock().unwrap() = Some(fresh.clone());
        if let Some(file) = &self.file {
            let kept = serde_json::to_vec(&fresh)
                .map_err(std::io::Error::other)
                .and_then(|bytes| crate::lifecycle::state::write_atomic_0600(file, &bytes));
            if let Err(e) = kept {
                eprintln!("sign-in keys were not kept at {}: {e}", file.display());
            }
        }
        Ok(fresh)
    }
}

impl Verifier {
    pub fn new(origin: String) -> Verifier {
        Verifier {
            origin,
            held: Arc::default(),
        }
    }

    /// Keep the last good discovery and keys in `file`, so a restart with no
    /// network still verifies.
    pub fn kept_at(mut self, file: PathBuf) -> Verifier {
        self.held = Arc::new(Held {
            file: Some(file),
            ..Held::default()
        });
        self
    }

    /// The issuer and keys to judge a token naming `kid`. A held set that has the
    /// key answers at once, and is read again in the background when it is due; a
    /// key it lacks is read for while the caller waits.
    fn keys(&self, kid: &str) -> Result<(String, SigningKeys), String> {
        if !secure(&self.origin) {
            return Err("the sign-in origin is not https".into());
        }
        if let Some(k) = self.held.known(&self.origin) {
            if k.at.is_some_and(|at| at.elapsed() < TTL) {
                return Ok((k.issuer, k.keys));
            }
            if k.keys.select(kid).is_ok() {
                if !self.held.reading.swap(true, Ordering::SeqCst) {
                    let (held, origin) = (self.held.clone(), self.origin.clone());
                    std::thread::spawn(move || {
                        // A failed read leaves the held set in place.
                        let _ = held.read(&origin);
                        held.reading.store(false, Ordering::SeqCst);
                    });
                }
                return Ok((k.issuer, k.keys));
            }
        }
        self.held.read(&self.origin).map(|k| (k.issuer, k.keys))
    }

    /// Verify `bearer` and return its principal. Blocking: call it from
    /// `spawn_blocking`.
    pub fn verify(&self, bearer: &str) -> Result<Principal, String> {
        let jws = Jws::parse(bearer)?;
        let (issuer, keys) = self.keys(&jws.kid)?;
        let key = keys.select(&jws.kid)?;
        if !verify_mldsa65_signature(&key, jws.signing_input.as_bytes(), &jws.signature, &[]) {
            return Err("token refused: signature does not verify".into());
        }
        principal(claims_of(&jws.payload, &issuer)?)
    }
}

fn segment(text: &str) -> Result<Vec<u8>, String> {
    B64.decode(text)
        .ok()
        .filter(|raw| !raw.is_empty())
        .ok_or_else(|| "malformed token".to_string())
}

/// A compact JWS whose header names ML-DSA-65 and a key id and whose signature has
/// the FIPS 204 length. Nothing in it is trusted until the signature verifies.
struct Jws<'a> {
    kid: String,
    signing_input: &'a str,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

impl<'a> Jws<'a> {
    fn parse(bearer: &'a str) -> Result<Jws<'a>, String> {
        let mut parts = bearer.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("malformed token".into());
        };
        let header: serde_json::Value =
            serde_json::from_slice(&segment(h)?).map_err(|_| "malformed token")?;
        let header = header.as_object().ok_or("malformed token")?;
        if header.get("alg").and_then(|v| v.as_str()) != Some(ALG) {
            return Err("algorithm not accepted".into());
        }
        if header.contains_key("crit") {
            return Err("token names a critical header this verifier does not know".into());
        }
        let kid = header
            .get("kid")
            .and_then(|v| v.as_str())
            .filter(|kid| !kid.is_empty())
            .ok_or("token names no key id")?
            .to_string();
        let signature = segment(s)?;
        EncodedSignature::<MlDsa65>::try_from(signature.as_slice())
            .map_err(|_| "malformed token")?;
        Ok(Jws {
            kid,
            signing_input: &bearer[..h.len() + 1 + p.len()],
            payload: segment(p)?,
            signature,
        })
    }
}

/// The claims of a verified payload: `iss` is the discovered issuer, `exp` is
/// required, and an optional `nbf` bounds the start of the validity window.
fn claims_of(payload: &[u8], issuer: &str) -> Result<Claims, String> {
    let value: serde_json::Value =
        serde_json::from_slice(payload).map_err(|_| "token refused: payload is not JSON")?;
    let exp = value
        .get("exp")
        .and_then(serde_json::Value::as_u64)
        .ok_or("token refused: no exp")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "the clock is before the epoch")?
        .as_secs();
    if exp < now.saturating_sub(LEEWAY) {
        return Err("token refused: expired".into());
    }
    if let Some(nbf) = value.get("nbf") {
        let start = nbf.as_u64().ok_or("token refused: invalid nbf")?;
        if start > now.saturating_add(LEEWAY) || start >= exp {
            return Err("token refused: not yet valid".into());
        }
    }
    match value.get("iss").and_then(|v| v.as_str()) {
        Some(iss) if iss == issuer => {}
        Some(_) => return Err("token refused: issuer is not the sign-in issuer".into()),
        None => return Err("token refused: no iss".into()),
    }
    serde_json::from_value(value).map_err(|e| format!("token refused: {e}"))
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
        assert!(v
            .verify(&sized_token(&random_seed()))
            .unwrap_err()
            .contains("not https"));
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
            "owner": "hanzo", "name": "alice", "sub": "user-1", "aud": ["hanzo-cli"], "azp": "hanzo-cli",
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
            (
                "hanzo/alice",
                "user-1",
                ["hanzo-cli".to_string()].as_slice()
            )
        );
        assert_eq!(p.home_org().unwrap().org, "acme");
        assert_eq!(p.azp, "hanzo-cli");
        assert_eq!(p.class, "");
        assert_eq!(m.class, "application");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn kept_keys_verify_a_token_after_the_issuer_stops_answering() {
        let oidc = crate::daemon::test_oidc::MockOidc::start().await;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("signin.json");
        let origin = oidc.origin.clone();
        let token = oidc.sign("hanzo", "alice");
        let stranger = compact(
            &serde_json::json!({ "alg": ALG, "kid": "another" }),
            &serde_json::json!({}),
            &random_seed(),
            &[],
        );
        let (o, f, t) = (origin.clone(), file.clone(), token.clone());
        tokio::task::spawn_blocking(move || Verifier::new(o).kept_at(f).verify(&t))
            .await
            .unwrap()
            .unwrap();
        drop(oidc);
        tokio::time::sleep(Duration::from_millis(100)).await;

        tokio::task::spawn_blocking(move || {
            // A new process, nothing in memory, the issuer refusing connections.
            let restarted = Verifier::new(origin.clone()).kept_at(file.clone());
            for _ in 0..2 {
                assert_eq!(restarted.verify(&token).unwrap().label(), "hanzo/alice");
            }
            assert!(restarted.verify(&stranger).is_err());
            assert!(Verifier::new(origin).verify(&token).is_err());
            // Keys kept for one origin answer for no other.
            let elsewhere = Verifier::new("http://127.0.0.1:1".into()).kept_at(file);
            assert!(elsewhere.verify(&token).is_err());
        })
        .await
        .unwrap();
    }

    // ML-DSA-65 ---------------------------------------------------------------

    use crate::daemon::test_oidc::{compact, public_jwk, random_seed, PQ_KID};

    const IAM: &str = "http://iam.example";

    fn header(alg: &str) -> serde_json::Value {
        serde_json::json!({ "alg": alg, "kid": PQ_KID, "typ": "JWT" })
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn payload(exp: u64) -> serde_json::Value {
        serde_json::json!({ "iss": IAM, "exp": exp, "owner": "lux", "name": "alice" })
    }

    fn refusal(token: &str) -> String {
        Verifier::new(IAM.into()).verify(token).unwrap_err()
    }

    fn sized_token(seed: &[u8; 32]) -> String {
        compact(&header(ALG), &payload(now() + 3600), seed, &[])
    }

    #[test]
    fn an_ml_dsa_token_and_its_key_have_the_fips_204_sizes() {
        let seed = random_seed();
        let token = sized_token(&seed);
        let signature = B64.decode(token.rsplit('.').next().unwrap()).unwrap();
        assert_eq!(signature.len(), 3309);
        let key = iam_public_key(&public_jwk("k", &seed)).unwrap();
        assert_eq!(key.len(), 1952);
    }

    #[test]
    fn a_signature_of_the_wrong_length_is_refused_before_any_fetch() {
        let token = sized_token(&random_seed());
        let (input, sig) = token.rsplit_once('.').unwrap();
        let raw = B64.decode(sig).unwrap();
        let longer = [raw.clone(), vec![0]].concat();
        for bad in [raw[..raw.len() - 1].to_vec(), longer, Vec::new()] {
            let token = format!("{input}.{}", B64.encode(&bad));
            assert!(refusal(&token).contains("malformed"), "{}", bad.len());
        }
    }

    #[test]
    fn a_header_other_than_ml_dsa_65_with_a_key_id_is_refused_before_any_fetch() {
        let seed = random_seed();
        let claims = payload(now() + 3600);
        let refused = |header: serde_json::Value| {
            let e = refusal(&compact(&header, &claims, &seed, &[]));
            assert!(!e.contains("not https"), "{header}: {e}");
        };
        for alg in [
            "none",
            "HS256",
            "ML-DSA-65",
            "ml-dsa-65",
            "ML-DSA-44",
            "ML-DSA-87",
            "",
        ] {
            refused(header(alg));
        }
        refused(serde_json::json!({ "alg": ALG, "typ": "JWT" }));
        refused(serde_json::json!({ "alg": ALG, "kid": "" }));
        refused(serde_json::json!({ "alg": ALG, "kid": 7 }));
        refused(serde_json::json!({ "alg": ALG, "kid": "k", "crit": ["exp"] }));
        refused(serde_json::json!(["ML-DSA-65"]));
    }

    #[test]
    fn a_compact_jws_must_be_three_unpadded_base64url_segments() {
        let token = sized_token(&random_seed());
        for bad in [
            format!("{token}.AAAA"),
            token.replacen('.', "", 1),
            format!("{}=", token),
            token.replace('-', "+"),
            format!(" {token}"),
            String::new(),
            "..".into(),
        ] {
            assert!(Jws::parse(&bad).is_err(), "{}", &bad[..bad.len().min(40)]);
        }
        assert!(Jws::parse(&token).is_ok());
    }

    #[test]
    fn a_key_set_resolves_only_iam_ml_dsa_65_keys() {
        let seed = random_seed();
        let ok = |key: serde_json::Value| iam_public_key(&key).is_some();
        let key = public_jwk("k", &seed);
        assert!(ok(key.clone()));
        let mut no_use = key.clone();
        no_use.as_object_mut().unwrap().remove("use");
        assert!(ok(no_use));
        let mut empty_use = key.clone();
        empty_use["use"] = "".into();
        assert!(!ok(empty_use));

        let pubkey = key["x"].as_str().unwrap().to_string();
        let mutations: Vec<(&str, Option<serde_json::Value>)> = vec![
            ("kty", Some("RSA".into())),
            ("kty", Some("OKP".into())),
            ("kty", Some("AKP".into())),
            ("kty", None),
            ("alg", Some("ML-DSA-65".into())),
            ("alg", Some("ML-DSA-87".into())),
            ("alg", Some("RS256".into())),
            ("alg", None),
            ("use", Some("enc".into())),
            ("use", Some(5.into())),
            ("key_ops", Some(serde_json::json!(["sign"]))),
            ("key_ops", Some(serde_json::Value::Null)),
            ("x", None),
            ("x", Some(7.into())),
            ("x", Some(pubkey[..pubkey.len() - 4].into())),
            ("x", Some(format!("{pubkey}AAAA").into())),
            ("x", Some(format!("{pubkey}=").into())),
            ("x", Some(pubkey.replace('-', "+").replace('_', "/").into())),
            ("x", Some("".into())),
        ];
        for (field, value) in mutations {
            let mut key = key.clone();
            match value {
                Some(v) => key[field] = v,
                None => {
                    key.as_object_mut().unwrap().remove(field);
                }
            }
            assert!(!ok(key.clone()), "{field} = {:?}", key.get(field));
        }
        let mut other_format = key.clone();
        let raw = other_format.as_object_mut().unwrap().remove("x").unwrap();
        other_format["pub"] = raw;
        assert!(!ok(other_format));
    }

    #[test]
    fn a_key_is_chosen_by_kid_never_guessed() {
        let (a, b) = (random_seed(), random_seed());
        let other_format = serde_json::json!({"kid":"other","alg":"ML-DSA-65","kty":"AKP"});
        let keys = |entries: Vec<serde_json::Value>| SigningKeys { keys: entries };
        let mut one = classical_jwks("unrelated");
        one.extend([other_format, public_jwk("k", &a)]);
        let one = keys(one);
        assert_eq!(
            one.select("k").unwrap(),
            iam_public_key(&public_jwk("k", &a)).unwrap()
        );
        for kid in ["unknown", "", "K"] {
            assert!(one.select(kid).is_err());
        }
        let mixed = keys(vec![public_jwk("k", &a), classical_jwks("k").remove(0)]);
        assert_eq!(mixed.select("k").unwrap_err(), "ambiguous signing key");
        let two = keys(vec![public_jwk("k", &a), public_jwk("k", &b)]);
        assert_eq!(two.select("k").unwrap_err(), "ambiguous signing key");
    }

    #[test]
    fn claims_are_read_only_after_exp_and_issuer_hold() {
        let read = |v: serde_json::Value| claims_of(v.to_string().as_bytes(), IAM);
        let refused = |v: serde_json::Value| read(v).err().unwrap();
        assert!(read(payload(now() + 3600)).is_ok());
        assert!(read(payload(now() - 10)).is_ok(), "inside the leeway");
        assert!(refused(payload(now() - 3600)).contains("expired"));
        let mut window = payload(now() + 3600);
        window["nbf"] = (now() - 60).into();
        assert!(read(window.clone()).is_ok());
        window["nbf"] = (now() + 600).into();
        assert!(refused(window.clone()).contains("not yet valid"));
        window["nbf"] = "tomorrow".into();
        assert!(refused(window).contains("invalid nbf"));
        let mut other = payload(now() + 3600);
        other["iss"] = "https://other.example".into();
        assert!(refused(other).contains("issuer"));
        let mut no_iss = payload(now() + 3600);
        no_iss.as_object_mut().unwrap().remove("iss");
        assert!(refused(no_iss).contains("no iss"));
        let mut no_exp = payload(0);
        no_exp.as_object_mut().unwrap().remove("exp");
        assert!(refused(no_exp).contains("no exp"));
        assert!(claims_of(b"[]", IAM).is_err());
        assert!(claims_of(b"not json", IAM).is_err());
    }

    /// What an issuer that still published its old keys would list: an RSA, an EC
    /// and an OKP key, every one under `kid`.
    fn classical_jwks(kid: &str) -> Vec<serde_json::Value> {
        vec![
            serde_json::json!({"kty":"RSA","alg":"RS256","use":"sig","kid":kid,"n":"AQAB","e":"AQAB"}),
            serde_json::json!({"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","kid":kid,"x":"AQAB","y":"AQAB"}),
            serde_json::json!({"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":kid,"key_ops":["verify"],
                "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}),
        ]
    }

    #[test]
    fn a_classical_key_is_no_key_and_a_classical_alg_is_not_accepted() {
        for jwk in classical_jwks("k") {
            assert_eq!(
                SigningKeys { keys: vec![jwk] }.select("k").unwrap_err(),
                "incompatible signing key"
            );
        }
        let (a, seed) = (public_jwk("a", &random_seed()), random_seed());
        let mixed = SigningKeys {
            keys: [classical_jwks("k"), vec![a]].concat(),
        };
        assert!(mixed.select("k").is_err());
        assert!(mixed.select("a").is_ok());

        // Signed with a valid ML-DSA-65 key, a header that names any other alg is
        // refused before a key is read: refusal never reaches the https check.
        let claims = payload(now() + 3600);
        for alg in [
            "RS256", "RS384", "RS512", "ES256", "ES384", "PS256", "EdDSA", "HS256", "none",
        ] {
            let token = compact(&header(alg), &claims, &seed, &[]);
            assert_eq!(refusal(&token), "algorithm not accepted", "{alg}");
        }
        let rs256 = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsifQ.e30.c2ln";
        assert_eq!(refusal(rs256), "algorithm not accepted");
    }

    async fn through_discovery(
        oidc: &crate::daemon::test_oidc::MockOidc,
        token: String,
    ) -> Result<Principal, String> {
        let v = Verifier::new(oidc.origin.clone());
        tokio::task::spawn_blocking(move || v.verify(&token))
            .await
            .unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_ml_dsa_token_verifies_through_the_published_key_and_nothing_else_does() {
        let oidc = crate::daemon::test_oidc::MockOidc::start().await;
        let claims = serde_json::json!({ "owner": "lux", "name": "alice", "sub": "u-1", "aud": ["hanzo-cli"] });

        let good = oidc.sign_claims(claims.clone());
        let p = through_discovery(&oidc, good.clone()).await.unwrap();
        assert_eq!(
            (p.label().as_str(), p.sub.as_str(), p.aud.as_slice()),
            ("lux/alice", "u-1", ["hanzo-cli".to_string()].as_slice())
        );

        let mut stamped = claims.clone();
        stamped["iss"] = oidc.origin.clone().into();
        stamped["exp"] = (now() + 3600).into();

        // Another key under the published kid.
        let forged = compact(&header(ALG), &stamped, &random_seed(), &[]);
        assert!(through_discovery(&oidc, forged)
            .await
            .unwrap_err()
            .contains("signature"));

        // A signature over a different context.
        let bound = compact(&header(ALG), &stamped, &oidc.pq_seed, b"ctx");
        assert!(through_discovery(&oidc, bound)
            .await
            .unwrap_err()
            .contains("signature"));

        // A payload changed after signing.
        let (head, rest) = good.split_once('.').unwrap();
        let (_, sig) = rest.split_once('.').unwrap();
        let mut forged_claims = stamped.clone();
        forged_claims["owner"] = "admin".into();
        let swapped = format!("{head}.{}.{sig}", B64.encode(forged_claims.to_string()));
        assert!(through_discovery(&oidc, swapped)
            .await
            .unwrap_err()
            .contains("signature"));

        // A kid the issuer never published.
        let mut unknown = header(ALG);
        unknown["kid"] = "nobody".into();
        let unknown = compact(&unknown, &stamped, &oidc.pq_seed, &[]);
        assert!(through_discovery(&oidc, unknown)
            .await
            .unwrap_err()
            .contains("no such signing key"));

        // A different algorithm name cannot select the IAM key.
        let other_format = compact(&header("ML-DSA-65"), &stamped, &oidc.pq_seed, &[]);
        assert!(through_discovery(&oidc, other_format).await.is_err());
    }
}

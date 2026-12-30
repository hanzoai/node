//! Compute attestation (HIP-1479): the facts hanzod binds to one generation.
//!
//! The engine measures and reports; it holds no key and signs nothing. After every
//! generation hanzod reads what the engine measured of the loaded model
//! (`GET /v1/learning/identity`: SHA-256 of every file the loader opened, the effective
//! chat template, the in-situ quantization) and what it ran (`timings.run`:
//! SHA-256 over the token ids prefilled and generated, the sampler, the tool rounds), and
//! appends one record to the action ledger, a hash chain (`ledger.rs`) fsynced before the
//! record id is returned. The record holds exactly the fields the A-chain already takes:
//!
//! - `weights_root`, `tokenizer_root`, `config_root`, `quant_root`: the measured
//!   preimage fields of `AIModelRegistry.computeModelSpecHash`.
//! - `prompt_hash`: `PromptHash`, derived as gen's `spec/fixtures/preimage.json` defines it from
//!   the request's nonce, the engine's digest of the token ids it read, and `item_sha256` and
//!   `request_sha256`, which hanzod computes from the request body it received. The caller sends
//!   the nonce and nothing else that enters the hash; a nonce is spent by the one record that
//!   carries it. A request without a nonce has no prompt hash; a nonce on a request with no
//!   message cannot be bound and is refused.
//! - `input_ids_sha256`, `output_ids_sha256`, `sampling_sha256`: what the engine measured of the
//!   token ids it prefilled and produced and of the sampler.
//! - `item_sha256`, `request_sha256`: the digests of the request body as received, before the
//!   model name is resolved to the served one.
//! - `config_hash`: hanzod's own field, derived from the sampler digest and the four roots.
//! - `declared_tier`: the hardware tier `tee` reports, the class `Attestation.Kind` takes. The
//!   probe reads `nvidia-smi` and `/dev/sev-guest`, so the tier is what the host says of itself.
//!   `hardware_attested` is true only for a TEE quote collected and verified; no code does that,
//!   so it is false and `tee_quote` is null.
//!
//! Only hashes leave the host.
//!
//! The ledger line says `recorded`, not `attested`: it records what the engine measured and the
//! host declared, it does not vouch for either.
//!
//! An answer that cannot be recorded is still answered, with the reason in the reply header and
//! a line in the ledger: an unmeasured model, a reply without a run record, image/audio/video
//! input the digests do not cover, an engine that did not answer the identity call, a nonce
//! that is spent or has no message to bind, a ledger that cannot be written or whose chain is
//! broken. Such an answer carries no record id.

use crate::ledger::{self, Ledger};
use crate::zap::Request;
use serde_json::{json, Value};
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

pub type Hash = [u8; 32];

const ROOT_DOMAIN: &[u8] = b"hanzo/attest/root/v1";
/// The tag of gen's prompt-hash preimage (`spec/fixtures/preimage.json`).
const PROMPT_TAG: &[u8] = b"hanzo/attest/prompt/v1";
const REQUEST_TAG: &[u8] = b"hanzo/attest/request/v1";
const CONFIG_TAG: &[u8] = b"hanzo/attest/config/v1";
const ACTION: &str = "engine.attest";
const RECORD_DOMAIN: &[u8] = b"hanzo/attest/record/v1";
/// The effective chat template, as the loaded tokenizer renders prompts with it.
const TEMPLATE: &str = "chat_template.effective";
/// The in-situ quantization the engine serves with, hashed as the string it reports.
const QUANTIZATION: &str = "quantization.in_situ";
/// The last bytes of a streamed reply kept to find the final `timings` event.
pub const TAIL: usize = 64 * 1024;

/// The nonce of a planned request's prompt hash, 64 lowercase hex digits (`X-Hanzo-Request-Nonce`
/// of gen's spec). It is the one value of the hash that the caller sends.
pub const NONCE_HEADER: &str = "x-hanzo-request-nonce";
pub const RECORD_HEADER: &str = "x-hanzo-run-record";
pub const REFUSED_HEADER: &str = "x-hanzo-run-refused";

/// Why a generation is recorded without attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The loaded model has no per-file measurement: not loaded from a checkpoint directory.
    Unmeasured,
    /// The reply carries no run record.
    NoRun,
    /// Image, audio or video bytes were input; the digests do not cover them.
    Unhashed,
    /// A digest is not 64 lowercase hex digits, a nonce has no message to bind, or the engine
    /// named a file this module does not place, or run counters are incomplete.
    Malformed(String),
    /// The engine did not answer the identity call.
    Engine(String),
    /// The nonce is spent: an earlier record carries it.
    Reused,
    /// The line could not be made durable, or the file's chain is broken.
    Ledger(String),
}

impl Refusal {
    /// The short tag a reply header carries.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unmeasured => "unmeasured-model",
            Self::NoRun => "no-run-record",
            Self::Unhashed => "unhashed-input",
            Self::Malformed(_) => "malformed",
            Self::Engine(_) => "engine",
            Self::Reused => "reused-nonce",
            Self::Ledger(_) => "ledger",
        }
    }

    /// The reason the ledger keeps.
    pub fn reason(&self) -> String {
        match self {
            Self::Unmeasured => "unmeasured-model".into(),
            Self::NoRun => "no-run-record".into(),
            Self::Unhashed => "unhashed-input".into(),
            Self::Malformed(m) => format!("malformed: {m}"),
            Self::Engine(m) => format!("engine: {m}"),
            Self::Reused => "reused-nonce".into(),
            Self::Ledger(m) => format!("ledger: {m}"),
        }
    }
}

fn keccak(parts: &[&[u8]]) -> Hash {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// 64 lowercase hex digits as their 32 bytes, nothing else.
fn digest(hex_str: &str) -> Result<Hash, Refusal> {
    let mut out = [0u8; 32];
    let lower = hex_str.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !lower || hex::decode_to_slice(hex_str, &mut out).is_err() {
        return Err(Refusal::Malformed(format!("digest `{hex_str}`")));
    }
    Ok(out)
}

/// How long hanzod waits for the engine to answer an identity read.
pub const IDENTITY_TIMEOUT: Duration = Duration::from_secs(5);

/// The engine's identity reply (`GET /v1/learning/identity`) for `model`, or for the loaded
/// model when none is named. The one read both a record and `GET /v1/engine/identity` make, and
/// bounded: an engine that does not answer in `IDENTITY_TIMEOUT` is a refusal, not a wait.
pub async fn engine_identity(port: u16, auth: Option<&str>, model: Option<&str>) -> Result<Value, Refusal> {
    let target = match model {
        Some(m) => format!("/v1/learning/identity?model={}", query_escape(m)),
        None => "/v1/learning/identity".to_string(),
    };
    let req = Request { method: "GET".into(), target, headers: vec![], body: vec![] };
    let read = crate::engine::fetch_with_auth(([127, 0, 0, 1], port).into(), &req, auth);
    let resp = tokio::time::timeout(IDENTITY_TIMEOUT, read)
        .await
        .map_err(|_| Refusal::Engine(format!("identity: no answer in {}s", IDENTITY_TIMEOUT.as_secs())))?
        .map_err(|e| Refusal::Engine(e.to_string()))?;
    match resp.status {
        200 => serde_json::from_slice(&resp.body).map_err(|e| Refusal::Engine(format!("identity: {e}"))),
        409 => Err(Refusal::Unmeasured),
        status => Err(Refusal::Engine(format!("identity answered {status}"))),
    }
}

/// What `GET /v1/engine/identity` serves: the digests the engine measured of the model it
/// loaded, and the generation of the engine they were read under.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Identity {
    pub model_id: String,
    pub generation: u64,
    pub identity_sha256: String,
    pub base_model_sha256: String,
    pub binary_sha256: Option<String>,
    /// What serves beside the model and no digest covers (`unmeasured:<label>`).
    pub runtime_state: Vec<String>,
}

impl Identity {
    /// The fields of the engine's identity reply. A reply without `identity_sha256` or
    /// `base_model_sha256` measured nothing, and no digest is declared in its place.
    pub fn read(identity: &Value, generation: u64) -> Result<Self, Refusal> {
        let text = |k: &str| identity.get(k).and_then(Value::as_str);
        let pinned = |k: &str| -> Result<String, Refusal> {
            let d = text(k).ok_or_else(|| Refusal::Malformed(format!("identity without {k}")))?;
            digest(d).map(|_| d.to_string())
        };
        let binary_sha256 = match identity.get("binary_sha256") {
            None | Some(Value::Null) => None,
            Some(_) => Some(pinned("binary_sha256")?),
        };
        let runtime_state = match identity.get("runtime_state") {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => serde_json::from_value(v.clone())
                .map_err(|_| Refusal::Malformed("runtime_state is not a list of strings".into()))?,
        };
        Ok(Self {
            model_id: text("model_id").unwrap_or_default().to_string(),
            generation,
            identity_sha256: pinned("identity_sha256")?,
            base_model_sha256: pinned("base_model_sha256")?,
            binary_sha256,
            runtime_state,
        })
    }
}

/// What the engine measured of the loaded model, as the roots the model registry folds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measured {
    pub weights: Hash,
    pub tokenizer: Hash,
    pub config: Hash,
    pub quant: Hash,
    pub base_model_sha256: String,
    pub identity_sha256: Option<String>,
    pub weights_sha256: Option<String>,
    pub binary_sha256: Option<String>,
    pub engine_version: String,
    /// The revision the engine was built from, and whether tracked files differed: null when
    /// the build knew neither.
    pub git_rev: Option<String>,
    pub git_dirty: Option<bool>,
    pub model: String,
}

#[derive(Clone, Copy)]
enum Group {
    Weights,
    Tokenizer,
    Config,
    Quant,
}

/// Where the engine's role for a file puts it among the registry's roots: weights and adapters
/// in `weightsRoot`, the tokenizer and every template in `tokenizerRoot`, the config files in
/// `configRoot`, the quantization recipe and the in-situ quantization in `quantRoot`.
fn group_of(role: &str, name: &str) -> Option<Group> {
    match (role, name) {
        (_, "hf_quant_config.json" | "quantize_config.json") | (_, QUANTIZATION) => {
            Some(Group::Quant)
        }
        ("weights" | "adapter", _) => Some(Group::Weights),
        ("tokenizer" | "template", _) | (_, TEMPLATE) => Some(Group::Tokenizer),
        ("config" | "processor", _) => Some(Group::Config),
        _ => None,
    }
}

/// `keccak(domain || group || 0 || (name || 0 || sha256)...)`, files sorted by name. A group
/// with no file is a root too: measured, and empty.
fn root(group: &str, mut files: Vec<(&str, Hash)>) -> Hash {
    files.sort_by(|a, b| a.0.cmp(b.0));
    let mut h = Keccak256::new();
    h.update(ROOT_DOMAIN);
    h.update(group.as_bytes());
    h.update([0u8]);
    for (name, d) in files {
        h.update(name.as_bytes());
        h.update([0u8]);
        h.update(d);
    }
    h.finalize().into()
}

/// Read the engine's identity reply. A model without per-file digests, or without weights,
/// was not measured by its loader and is refused.
pub fn measure(identity: &Value) -> Result<Measured, Refusal> {
    let artifacts = identity
        .get("artifacts")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or(Refusal::Unmeasured)?;
    let mut named: Vec<(&str, String, Hash)> = Vec::new();
    for a in artifacts {
        let field = |k: &str| {
            a.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| Refusal::Malformed(format!("artifact without {k}")))
        };
        named.push((field("role")?, field("name")?.to_string(), digest(field("sha256")?)?));
    }
    if let Some(t) = identity.get("chat_template_sha256").and_then(Value::as_str) {
        named.push(("template", TEMPLATE.to_string(), digest(t)?));
    }
    if let Some(q) = identity.get("quantization").and_then(Value::as_str) {
        named.push(("quant", QUANTIZATION.to_string(), keccak(&[q.as_bytes()])));
    }
    let (mut weights, mut tokenizer, mut config, mut quant) = (vec![], vec![], vec![], vec![]);
    for (role, name, d) in &named {
        match group_of(role, name) {
            Some(Group::Weights) => weights.push((name.as_str(), *d)),
            Some(Group::Tokenizer) => tokenizer.push((name.as_str(), *d)),
            Some(Group::Config) => config.push((name.as_str(), *d)),
            Some(Group::Quant) => quant.push((name.as_str(), *d)),
            None => return Err(Refusal::Malformed(format!("{role} `{name}`"))),
        }
    }
    if weights.is_empty() {
        return Err(Refusal::Unmeasured);
    }
    let text = |k: &str| identity.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    Ok(Measured {
        weights: root("weights", weights),
        tokenizer: root("tokenizer", tokenizer),
        config: root("config", config),
        quant: root("quant", quant),
        base_model_sha256: text("base_model_sha256"),
        identity_sha256: identity["identity_sha256"].as_str().map(str::to_owned),
        weights_sha256: identity["weights_sha256"].as_str().map(str::to_owned),
        binary_sha256: identity["binary_sha256"].as_str().map(str::to_owned),
        engine_version: text("engine_version"),
        git_rev: identity.get("git_rev").and_then(Value::as_str).map(str::to_owned),
        git_dirty: identity.get("git_dirty").and_then(Value::as_bool),
        model: text("model_id"),
    })
}

/// What the engine measured it ran, from the `run` object of a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub input_ids: Hash,
    pub output_ids: Hash,
    pub sampling: Hash,
    pub prompt_tokens: u64,
    pub output_tokens: u64,
    pub rounds: u64,
}

// Engine RunRecord and the local ledger line have the same required counters.
pub(crate) fn run_counters(run: &Value) -> Result<(u64, u64, u64), Refusal> {
    let count = |k: &str| {
        run.get(k)
            .and_then(Value::as_u64)
            .ok_or_else(|| Refusal::Malformed(format!("run without valid {k}")))
    };
    Ok((
        count("prompt_tokens")?,
        count("output_tokens")?,
        count("rounds")?,
    ))
}

pub fn parse_run(run: &Value) -> Result<Run, Refusal> {
    if run.get("unhashed_input").and_then(Value::as_bool) != Some(false) {
        return Err(Refusal::Unhashed);
    }
    let field = |k: &str| -> Result<Hash, Refusal> {
        digest(run.get(k).and_then(Value::as_str).ok_or_else(|| Refusal::Malformed(format!("run without {k}")))?)
    };
    let (prompt_tokens, output_tokens, rounds) = run_counters(run)?;
    Ok(Run {
        input_ids: field("input_ids_sha256")?,
        output_ids: field("output_ids_sha256")?,
        sampling: field("sampling_sha256")?,
        prompt_tokens,
        output_tokens,
        rounds,
    })
}

#[test]
fn run_counter_absence_never_means_zero() {
    let counts = json!({"prompt_tokens": 0, "output_tokens": 0, "rounds": 0});
    assert_eq!(run_counters(&counts), Ok((0, 0, 0)));
    for field in ["prompt_tokens", "output_tokens", "rounds"] {
        let mut incomplete = counts.clone();
        incomplete.as_object_mut().unwrap().remove(field);
        assert!(matches!(
            run_counters(&incomplete),
            Err(Refusal::Malformed(_))
        ));
        for invalid in [Value::Null, json!(-1), json!(0.5), json!("0"), json!(false)] {
            incomplete[field] = invalid;
            assert!(matches!(
                run_counters(&incomplete),
                Err(Refusal::Malformed(_))
            ));
        }
    }
}

/// The `run` object of a reply: a JSON body (`timings.run`, `usage.run`, or `run` for a
/// training sample) or a server-sent stream, whose last event that carries one wins. Lines
/// that do not parse (the cut at the start of a tail) are skipped.
pub fn run_of(body: &[u8]) -> Option<Value> {
    let pick = |v: &Value| {
        ["/timings/run", "/usage/run", "/run"]
            .iter()
            .find_map(|p| v.pointer(p))
            .filter(|r| r.is_object())
            .cloned()
    };
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        return pick(&v);
    }
    String::from_utf8_lossy(body)
        .lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok())
        .filter_map(|v| pick(&v))
        .last()
}

/// Preserve measured counters, digests and the development probe. Never put a prompt,
/// an answer or an arbitrary nested engine object in the permanent record.
fn session_evidence(s: &Value) -> Option<Value> {
    let mode = s["mode"].as_str()?;
    if !matches!(mode, "off" | "fast" | "hmem" | "gate" | "combined" | "probe") {
        return None;
    }
    let mut out = json!({"mode":mode});
    if mode == "probe" {
        let p = s["probe_ppm"].as_array()?;
        if p.len() != 3
            || !p.iter().all(|v| v.as_u64().is_some_and(|n| n <= 1_000_000))
            || !s["fit_sha256"].is_null()
            || !s["weights_sha256"].is_null()
        {
            return None;
        }
        out["probe_ppm"] = Value::Array(p.clone());
    } else if !s["probe_ppm"].is_null() {
        return None;
    }
    for name in [
        "history_bytes",
        "first_token",
        "past_last_token",
        "updates",
        "bank_rows",
        "steps",
        "reads",
        "skips",
        "changed",
    ] {
        out[name] = s[name].as_u64()?.into();
    }
    for name in [
        "history_sha256",
        "controller_sha256",
        "history_ids_sha256",
        "trace_sha256",
        "weights_sha256",
        "fit_sha256",
    ] {
        if s[name].is_null() && matches!(name, "weights_sha256" | "fit_sha256") {
            continue;
        }
        let hash = s[name].as_str()?;
        digest(hash).ok()?;
        out[name] = hash.into();
    }
    Some(out)
}

/// Derived from one non-streaming engine response. A stream has no complete answer here.
fn generation_evidence(body: &[u8]) -> Value {
    let Ok(reply) = serde_json::from_slice::<Value>(body) else {
        return Value::Null;
    };
    let request = reply["id"].as_str().filter(|s| {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
    });
    let hash = reply
        .pointer("/choices/0/message/content")
        .and_then(Value::as_str)
        .map(|content| hex::encode(Sha256::digest(content.as_bytes())));
    let exec = &reply["timings"]["execution"];
    json!({
        "request_id": request,
        "completion_sha256": hash,
        "first_token_us": exec["first_token_us"].as_u64(),
        "token_span_us": exec["token_span_us"].as_u64(),
        "backend": exec["backend"].as_str().filter(|s| matches!(*s, "cuda" | "metal" | "rocm" | "cpu")),
        "passes_requested": exec["passes_requested"].as_u64(),
        "passes_executed": exec["passes_executed"].as_u64(),
        "fell_back_to_baseline": exec["fell_back_to_baseline"].as_bool(),
    })
}

/// What a request says of itself: its nonce, from the header, and `item_sha256` and
/// `request_sha256`, hanzod's digests of the body it received; each absent when the request has
/// none (a body with no message has neither).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Plan {
    pub nonce: Option<Hash>,
    pub item: Option<Hash>,
    pub request: Option<Hash>,
}

/// The plan of a request: a refusal when the nonce header is not a digest.
pub fn plan_of<'a>(header: impl Fn(&str) -> Option<&'a str>, body: &[u8]) -> Result<Plan, Refusal> {
    let nonce = header(NONCE_HEADER).map(|v| digest(v.trim())).transpose()?;
    let (item, request) = request_digests(body).unzip();
    Ok(Plan { nonce, item, request })
}

/// Whether a request header is the nonce, which is not forwarded to the engine.
pub fn is_nonce_header(name: &str) -> bool {
    name.eq_ignore_ascii_case(NONCE_HEADER)
}

/// `canon`: JSON with keys sorted, no whitespace, strings as serde_json writes them (non-ASCII
/// unescaped) and numbers as serde_json writes them, `-0.0` as `0.0`: gen's `canonical_json`.
fn canon(v: &Value, out: &mut String) {
    match v {
        Value::Number(n) if n.as_f64().is_some_and(|f| f == 0.0 && f.is_sign_negative()) => out.push_str("0.0"),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canon(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                canon(v, out);
            }
            out.push('}');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// `item_sha256` and `request_sha256` of a request body (gen `spec/fixtures/preimage.json`,
/// `request`). The item is the SHA-256 of the last message's content: a string's bytes, else its
/// canonical JSON. The request is `SHA-256("hanzo/attest/request/v1" || 0x00 || canon(body))`
/// of the body without that message and without `stream`, `stream_options` and `user`. None for
/// a body with no message.
pub fn request_digests(body: &[u8]) -> Option<(Hash, Hash)> {
    let mut rest: Value = serde_json::from_slice(body).ok()?;
    let fields = rest.as_object_mut()?;
    for k in ["stream", "stream_options", "user"] {
        fields.remove(k);
    }
    let last = fields.get_mut("messages")?.as_array_mut()?.pop()?;
    let item = match last.get("content") {
        Some(Value::String(s)) => Sha256::digest(s.as_bytes()),
        other => {
            let mut text = String::new();
            canon(other.unwrap_or(&Value::Null), &mut text);
            Sha256::digest(text.as_bytes())
        }
    };
    let mut text = String::new();
    canon(&rest, &mut text);
    let mut h = Sha256::new();
    h.update(REQUEST_TAG);
    h.update([0u8]);
    h.update(text.as_bytes());
    Some((item.into(), h.finalize().into()))
}

/// `PromptHash` of a request: `SHA-256("hanzo/attest/prompt/v1" || 0x00 || nonce || input_ids ||
/// item || request)`, each digest as its 32 bytes (gen `spec/fixtures/preimage.json`).
/// `input_ids` is the engine's digest of the ids it read; `item` and `request` are hanzod's
/// digests of the body; the caller sends only the nonce.
pub fn prompt_hash(nonce: &Hash, input_ids: &Hash, item: &Hash, request: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update(PROMPT_TAG);
    h.update([0u8]);
    for part in [nonce, input_ids, item, request] {
        h.update(part);
    }
    h.finalize().into()
}

/// The arm a generation ran under, as hanzod derives it for its own ledger line:
/// `SHA-256("hanzo/attest/config/v1" || 0x00 || sampling_sha256 || weights_root ||
/// tokenizer_root || config_root || quant_root)`. It is not part of the A-chain's `PromptHash`.
pub fn config_hash(m: &Measured, run: &Run) -> Hash {
    let mut h = Sha256::new();
    h.update(CONFIG_TAG);
    h.update([0u8]);
    for part in [&run.sampling, &m.weights, &m.tokenizer, &m.config, &m.quant] {
        h.update(part);
    }
    h.finalize().into()
}

/// The handle of one record: the measured model, what ran, and the plan's prompt hash.
pub fn record_id(m: &Measured, run: &Run, prompt: Option<&Hash>) -> Hash {
    keccak(&[
        RECORD_DOMAIN,
        &m.weights,
        &m.tokenizer,
        &m.config,
        &m.quant,
        &run.input_ids,
        &run.output_ids,
        &run.sampling,
        prompt.map(|p| p.as_slice()).unwrap_or(&[]),
    ])
}

/// Whether a request is a generation lane: every route on which the engine decodes tokens.
pub fn lane(method: &str, path: &str) -> bool {
    crate::engine::is_streamed_inference(method, path)
        || (method == "POST" && path.contains("/train/clients/") && path.ends_with("/sample"))
}

/// Where one generation ran.
pub struct Origin<'a> {
    pub who: &'a str,
    pub model: Option<&'a str>,
    pub port: u16,
    pub auth: Option<&'a str>,
    /// Bumped on every engine spawn: a new generation probes the hardware again.
    pub generation: u64,
}

/// Appends one record per generation.
pub struct Attestor {
    ledger: Ledger,
    /// The hardware tier and the engine generation it was probed under.
    tier: Mutex<Option<(u64, String)>>,
    /// The nonces of the records in the file. A nonce is spent by the line that carries it, so
    /// the set is held across the write.
    used: Mutex<HashSet<Hash>>,
    /// The first line whose link to the one before it is broken, read at boot: a chain that
    /// does not hold is not extended.
    broken: Option<u64>,
}

impl Attestor {
    pub fn new(path: PathBuf) -> Self {
        let used = std::fs::read_to_string(&path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter_map(|v| v.get("nonce").and_then(Value::as_str).and_then(|n| digest(n).ok()))
            .collect();
        let broken = ledger::verify(&path).err();
        Self { ledger: Ledger::open(path), tier: Mutex::new(None), used: Mutex::new(used), broken }
    }

    /// The engine's identity of the model that answered, read now: the digests are measured at
    /// load, so the read is cheap, and `/v1/re_isq` moves the quantization without a respawn.
    async fn measured(&self, o: &Origin<'_>) -> Result<Measured, Refusal> {
        measure(&engine_identity(o.port, o.auth, o.model).await?)
    }

    /// What the engine measures of the model that answers `o` now: the identity a job pins.
    pub async fn identity(&self, o: &Origin<'_>) -> Result<Measured, Refusal> {
        self.measured(o).await
    }

    /// The ledger line written for the generation whose record handle is `record` (64
    /// lowercase hex digits), when it is among the newest lines of the file.
    pub fn line(&self, record: &str) -> Option<Value> {
        self.ledger.find_recent("record", record)
    }

    async fn tier(&self, generation: u64) -> Result<String, Refusal> {
        if let Some((g, t)) = self.tier.lock().unwrap().as_ref() {
            if *g == generation {
                return Ok(t.clone());
            }
        }
        let t = tokio::task::spawn_blocking(|| crate::tee::probe().tier.to_string())
            .await
            .map_err(|e| Refusal::Engine(e.to_string()))?;
        *self.tier.lock().unwrap() = Some((generation, t.clone()));
        Ok(t)
    }

    /// Record the generation whose reply is `body` (a whole body or the tail of a stream).
    /// Returns the record handle only when the line is durably written, else the reason it is
    /// not; a refusal is recorded too, best effort.
    pub async fn record(
        &self,
        o: &Origin<'_>,
        plan: &Result<Plan, Refusal>,
        body: &[u8],
    ) -> Result<Hash, Refusal> {
        let outcome = match self.attest(o, plan, body).await {
            Ok((id, nonce, detail)) => self.append(o, id, nonce, detail),
            Err(r) => Err(r),
        };
        if let Err(r) = &outcome {
            let detail = json!({ "recorded": false, "reason": r.reason(), "generation": o.generation });
            let _ = self.ledger.try_record_with(o.who, ACTION, o.model.unwrap_or("engine"), detail);
        }
        outcome
    }

    /// Write the line and spend its nonce, or do neither.
    fn append(&self, o: &Origin<'_>, id: Hash, nonce: Option<Hash>, detail: Value) -> Result<Hash, Refusal> {
        let mut used = self.used.lock().unwrap();
        if nonce.is_some_and(|n| used.contains(&n)) {
            return Err(Refusal::Reused);
        }
        self.ledger
            .try_record_with(o.who, ACTION, o.model.unwrap_or("engine"), detail)
            .map_err(|e| Refusal::Ledger(e.to_string()))?;
        used.extend(nonce);
        Ok(id)
    }

    /// The record of one generation: its handle, the nonce it spends and the line's fields.
    async fn attest(
        &self,
        o: &Origin<'_>,
        plan: &Result<Plan, Refusal>,
        body: &[u8],
    ) -> Result<(Hash, Option<Hash>, Value), Refusal> {
        if let Some(line) = self.broken {
            return Err(Refusal::Ledger(format!("the chain breaks at line {line}")));
        }
        let plan = plan.clone()?;
        let evidence = run_of(body).ok_or(Refusal::NoRun)?;
        let run = parse_run(&evidence)?;
        let identity = engine_identity(o.port, o.auth, o.model).await?;
        let m = measure(&identity)?;
        let measured = identity["runtime_state"]
            .as_array()
            .is_some_and(Vec::is_empty)
            && evidence
                .get("runtime_state")
                .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
            && evidence["identity_sha256"]
                .as_str()
                .is_some_and(|id| digest(id).is_ok() && Some(id) == m.identity_sha256.as_deref());
        let config = config_hash(&m, &run);
        let prompt = match plan.nonce {
            None => None,
            Some(n) => {
                let (item, request) = plan.item.zip(plan.request).ok_or_else(|| {
                    Refusal::Malformed("a nonce needs a request with a message".into())
                })?;
                Some(prompt_hash(&n, &run.input_ids, &item, &request))
            }
        };
        let tier = self.tier(o.generation).await?;
        let id = record_id(&m, &run, prompt.as_ref());
        let detail = json!({
            "recorded": true,
            "record": hex::encode(id),
            "model": m.model,
            "base_model_sha256": m.base_model_sha256,
            "identity_sha256": m.identity_sha256,
            "binary_sha256": m.binary_sha256,
            "weights_sha256": identity["weights_sha256"].as_str().filter(|s| digest(s).is_ok()),
            "runtime_measured": measured,
            "session_memory": session_evidence(&evidence["session_memory"]),
            "execution": generation_evidence(body),
            "engine_version": m.engine_version,
            "git_rev": m.git_rev,
            "git_dirty": m.git_dirty,
            "weights_root": hex::encode(m.weights),
            "tokenizer_root": hex::encode(m.tokenizer),
            "config_root": hex::encode(m.config),
            "quant_root": hex::encode(m.quant),
            "item_sha256": plan.item.map(hex::encode),
            "request_sha256": plan.request.map(hex::encode),
            "config_hash": hex::encode(config),
            "nonce": plan.nonce.map(hex::encode),
            "prompt_hash": prompt.map(hex::encode),
            "input_ids_sha256": hex::encode(run.input_ids),
            "output_ids_sha256": hex::encode(run.output_ids),
            "sampling_sha256": hex::encode(run.sampling),
            "prompt_tokens": run.prompt_tokens,
            "output_tokens": run.output_tokens,
            "rounds": run.rounds,
            "declared_tier": tier,
            "hardware_attested": false,
            "tee_quote": null,
            "generation": o.generation,
        });
        Ok((id, plan.nonce, detail))
    }
}

fn query_escape(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[cfg(test)]
mod tests;

//! Compute attestation (HIP-1479): the facts hanzod binds to one generation.
//!
//! The engine measures and reports; it holds no key and signs nothing. After every
//! generation hanzod reads what the engine measured of the loaded model
//! (`GET /v1/learning/identity`: SHA-256 of every file the loader opened, the effective
//! chat template, the in-situ quantization) and what it ran (`timings.run`:
//! SHA-256 over the token ids prefilled and generated, the sampler, the tool rounds), and
//! appends one record to the action ledger. The record holds exactly the fields the
//! A-chain already takes:
//!
//! - `weights_root`, `tokenizer_root`, `config_root`, `quant_root`: the measured
//!   preimage fields of `AIModelRegistry.computeModelSpecHash`.
//! - `prompt_hash`: `PromptHash` of a planned request, derived as gen's
//!   `spec/fixtures/preimage.json` defines it, from the item, the arm's config and the request's
//!   nonce that the caller sends. A request without a plan has none.
//! - `input_ids_sha256`, `output_ids_sha256`, `sampling_sha256`: what the engine measured of the
//!   token ids it prefilled and produced and of the sampler.
//! - `tier`: the hardware tier of `tee`, the class `Attestation.Kind` takes.
//!
//! Only hashes leave the host.
//!
//! An answer that cannot be attested is still answered and still recorded, with the reason:
//! an unmeasured model, a reply without a run record, image/audio/video input the digests do
//! not cover, an engine that did not answer the identity call.

use crate::ledger::Ledger;
use crate::zap::Request;
use serde_json::{json, Value};
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use std::path::PathBuf;
use std::sync::Mutex;

pub type Hash = [u8; 32];

const ROOT_DOMAIN: &[u8] = b"hanzo/attest/root/v1";
/// The tag of gen's prompt-hash preimage (`spec/fixtures/preimage.json`).
const PROMPT_TAG: &[u8] = b"hanzo-prompt-v1";
const RECORD_DOMAIN: &[u8] = b"hanzo/attest/record/v1";
/// The effective chat template, as the loaded tokenizer renders prompts with it.
const TEMPLATE: &str = "chat_template.effective";
/// The in-situ quantization the engine serves with, hashed as the string it reports.
const QUANTIZATION: &str = "quantization.in_situ";
/// The last bytes of a streamed reply kept to find the final `timings` event.
pub const TAIL: usize = 64 * 1024;

/// The three digests of a planned request: the item's `item_input_sha256`, the arm's
/// `config_hash` and the request's `nonce`, 64 lowercase hex digits each.
pub const ITEM_HEADER: &str = "x-hanzo-item-input-sha256";
pub const CONFIG_HEADER: &str = "x-hanzo-config-hash";
pub const NONCE_HEADER: &str = "x-hanzo-nonce";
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
    /// A digest is not 64 lowercase hex digits, the plan is partial, or the engine named a file
    /// this module does not place.
    Malformed(String),
    /// The engine did not answer the identity call.
    Engine(String),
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

/// What the engine measured of the loaded model, as the roots the model registry folds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measured {
    pub weights: Hash,
    pub tokenizer: Hash,
    pub config: Hash,
    pub quant: Hash,
    pub base_model_sha256: String,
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

pub fn parse_run(run: &Value) -> Result<Run, Refusal> {
    if run.get("unhashed_input").and_then(Value::as_bool) != Some(false) {
        return Err(Refusal::Unhashed);
    }
    let field = |k: &str| -> Result<Hash, Refusal> {
        digest(run.get(k).and_then(Value::as_str).ok_or_else(|| Refusal::Malformed(format!("run without {k}")))?)
    };
    let count = |k: &str| run.get(k).and_then(Value::as_u64).unwrap_or(0);
    Ok(Run {
        input_ids: field("input_ids_sha256")?,
        output_ids: field("output_ids_sha256")?,
        sampling: field("sampling_sha256")?,
        prompt_tokens: count("prompt_tokens"),
        output_tokens: count("output_tokens"),
        rounds: count("rounds"),
    })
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

/// A planned request: the digests the harness registered before the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    pub item: Hash,
    pub config: Hash,
    pub nonce: Hash,
}

/// The plan a request carries in its headers: none when it carries none of the three, a refusal
/// when it carries some or a value that is not a digest.
pub fn plan_of<'a>(header: impl Fn(&str) -> Option<&'a str>) -> Result<Option<Plan>, Refusal> {
    let get = |k: &str| header(k).map(str::trim);
    match (get(ITEM_HEADER), get(CONFIG_HEADER), get(NONCE_HEADER)) {
        (None, None, None) => Ok(None),
        (Some(item), Some(config), Some(nonce)) => Ok(Some(Plan {
            item: digest(item)?,
            config: digest(config)?,
            nonce: digest(nonce)?,
        })),
        _ => Err(Refusal::Malformed("a plan needs the item, config and nonce headers".into())),
    }
}

/// Whether a request header is one of the plan's three.
pub fn is_plan_header(name: &str) -> bool {
    [ITEM_HEADER, CONFIG_HEADER, NONCE_HEADER].iter().any(|h| name.eq_ignore_ascii_case(h))
}

/// `PromptHash` of a planned request: `SHA-256("hanzo-prompt-v1" || 0x00 || item || config ||
/// nonce)`, each digest as its 32 bytes (gen `spec/fixtures/preimage.json`).
pub fn prompt_hash(plan: &Plan) -> Hash {
    let mut h = Sha256::new();
    h.update(PROMPT_TAG);
    h.update([0u8]);
    h.update(plan.item);
    h.update(plan.config);
    h.update(plan.nonce);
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

/// The hardware tier names that carry a TEE; any other tier is recorded as it is.
fn confidential(tier: &str) -> bool {
    matches!(tier, "confidential-tee-io" | "confidential-cc" | "confidential-cpu")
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
}

impl Attestor {
    pub fn new(path: PathBuf) -> Self {
        Self { ledger: Ledger::open(path), tier: Mutex::new(None) }
    }

    /// The engine's identity of the model that answered, read now: the digests are measured at
    /// load, so the read is cheap, and `/v1/re_isq` moves the quantization without a respawn.
    async fn measured(&self, o: &Origin<'_>) -> Result<Measured, Refusal> {
        let target = match o.model {
            Some(m) => format!("/v1/learning/identity?model={}", query_escape(m)),
            None => "/v1/learning/identity".to_string(),
        };
        let req = Request { method: "GET".into(), target, headers: vec![], body: vec![] };
        let resp = crate::engine::fetch_with_auth(([127, 0, 0, 1], o.port).into(), &req, o.auth)
            .await
            .map_err(|e| Refusal::Engine(e.to_string()))?;
        if resp.status != 200 {
            return Err(Refusal::Engine(format!("identity answered {}", resp.status)));
        }
        let identity: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| Refusal::Engine(format!("identity: {e}")))?;
        measure(&identity)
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
    /// Returns the record handle when it attests, else the reason it does not.
    pub async fn record(
        &self,
        o: &Origin<'_>,
        plan: &Result<Option<Plan>, Refusal>,
        body: &[u8],
    ) -> Result<Hash, Refusal> {
        let outcome = self.attest(o, plan, body).await;
        let what = o.model.unwrap_or("engine");
        match &outcome {
            Ok((id, m, tier, run, prompt)) => {
                self.ledger.record_with(
                    o.who,
                    "engine.attest",
                    what,
                    json!({
                        "attested": true,
                        "record": hex::encode(id),
                        "model": m.model,
                        "base_model_sha256": m.base_model_sha256,
                        "engine_version": m.engine_version,
                        "git_rev": m.git_rev,
                        "git_dirty": m.git_dirty,
                        "weights_root": hex::encode(m.weights),
                        "tokenizer_root": hex::encode(m.tokenizer),
                        "config_root": hex::encode(m.config),
                        "quant_root": hex::encode(m.quant),
                        "prompt_hash": prompt.map(hex::encode),
                        "input_ids_sha256": hex::encode(run.input_ids),
                        "output_ids_sha256": hex::encode(run.output_ids),
                        "sampling_sha256": hex::encode(run.sampling),
                        "prompt_tokens": run.prompt_tokens,
                        "output_tokens": run.output_tokens,
                        "rounds": run.rounds,
                        "tier": tier,
                        "hardware_attested": confidential(tier),
                        "tee_quote": null,
                        "generation": o.generation,
                    }),
                );
                Ok(*id)
            }
            Err(r) => {
                self.ledger.record_with(
                    o.who,
                    "engine.attest",
                    what,
                    json!({ "attested": false, "reason": r.reason(), "generation": o.generation }),
                );
                Err(r.clone())
            }
        }
    }

    async fn attest(
        &self,
        o: &Origin<'_>,
        plan: &Result<Option<Plan>, Refusal>,
        body: &[u8],
    ) -> Result<(Hash, Measured, String, Run, Option<Hash>), Refusal> {
        let plan = plan.clone()?;
        let run = parse_run(&run_of(body).ok_or(Refusal::NoRun)?)?;
        let m = self.measured(o).await?;
        let tier = self.tier(o.generation).await?;
        let prompt = plan.as_ref().map(prompt_hash);
        Ok((record_id(&m, &run, prompt.as_ref()), m, tier, run, prompt))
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
mod tests {
    use super::*;

    fn hex32(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    fn identity() -> Value {
        json!({
            "model_id": "zen7",
            "base_model_sha256": hex32(9),
            "engine_version": "0.9.9",
            "git_rev": "54067edc0",
            "git_dirty": false,
            "chat_template_sha256": hex32(5),
            "quantization": null,
            "artifacts": [
                {"role": "weights", "name": "model-00001.safetensors", "sha256": hex32(1)},
                {"role": "weights", "name": "model-00002.safetensors", "sha256": hex32(2)},
                {"role": "config", "name": "config.json", "sha256": hex32(3)},
                {"role": "tokenizer", "name": "tokenizer.json", "sha256": hex32(4)},
                {"role": "config", "name": "hf_quant_config.json", "sha256": hex32(6)},
            ],
        })
    }

    fn run_json(prompt: u8, output: u8) -> Value {
        json!({
            "input_ids_sha256": hex32(prompt), "output_ids_sha256": hex32(output),
            "sampling_sha256": hex32(7), "prompt_tokens": 12, "output_tokens": 3,
            "rounds": 1, "unhashed_input": false, "temperature": 0.0,
        })
    }

    #[test]
    fn keccak_is_keccak_not_sha3() {
        assert_eq!(
            hex::encode(keccak(&[b""])),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }

    #[test]
    fn a_measured_model_has_four_roots_and_each_moves_alone() {
        let base = measure(&identity()).unwrap();
        assert_eq!(base.model, "zen7");
        assert_eq!((base.git_rev.as_deref(), base.git_dirty), (Some("54067edc0"), Some(false)));

        let mut v = identity();
        v["artifacts"][0]["sha256"] = json!(hex32(11));
        let m = measure(&v).unwrap();
        assert_ne!(m.weights, base.weights);
        assert_eq!((m.tokenizer, m.config, m.quant), (base.tokenizer, base.config, base.quant));

        let mut v = identity();
        v["chat_template_sha256"] = json!(hex32(12));
        let m = measure(&v).unwrap();
        assert_ne!(m.tokenizer, base.tokenizer);
        assert_eq!((m.weights, m.config, m.quant), (base.weights, base.config, base.quant));

        let mut v = identity();
        v["artifacts"][4]["sha256"] = json!(hex32(13));
        let m = measure(&v).unwrap();
        assert_ne!(m.quant, base.quant);
        assert_eq!((m.weights, m.tokenizer, m.config), (base.weights, base.tokenizer, base.config));
    }

    #[test]
    fn a_requantized_model_moves_the_quant_root_and_nothing_else() {
        let base = measure(&identity()).unwrap();
        let mut v = identity();
        v["quantization"] = json!("Q4K");
        let q4 = measure(&v).unwrap();
        v["quantization"] = json!("Q8_0");
        let q8 = measure(&v).unwrap();
        assert_ne!(q4.quant, base.quant);
        assert_ne!(q4.quant, q8.quant);
        for m in [&q4, &q8] {
            assert_eq!((m.weights, m.tokenizer, m.config), (base.weights, base.tokenizer, base.config));
        }
    }

    #[test]
    fn the_order_the_engine_lists_files_does_not_matter() {
        let mut v = identity();
        v["artifacts"].as_array_mut().unwrap().reverse();
        assert_eq!(measure(&v).unwrap(), measure(&identity()).unwrap());
    }

    #[test]
    fn no_quant_file_is_a_measured_empty_root() {
        let mut v = identity();
        v["artifacts"].as_array_mut().unwrap().pop();
        let m = measure(&v).unwrap();
        assert_eq!(m.quant, root("quant", vec![]));
        assert_ne!(m.quant, [0u8; 32]);
    }

    #[test]
    fn a_model_that_was_not_measured_is_refused() {
        let mut v = identity();
        v["artifacts"] = json!([]);
        assert_eq!(measure(&v), Err(Refusal::Unmeasured));
        v.as_object_mut().unwrap().remove("artifacts");
        assert_eq!(measure(&v), Err(Refusal::Unmeasured));

        let mut v = identity();
        v["artifacts"] = json!([{"role": "config", "name": "config.json", "sha256": hex32(3)}]);
        assert_eq!(measure(&v), Err(Refusal::Unmeasured), "no weights");
    }

    #[test]
    fn a_file_no_group_places_or_a_bad_digest_is_refused() {
        let mut v = identity();
        v["artifacts"].as_array_mut().unwrap().push(json!({"role": "weights", "name": "x.safetensors"}));
        assert!(matches!(measure(&v), Err(Refusal::Malformed(_))), "no digest");

        let mut v = identity();
        v["artifacts"].as_array_mut().unwrap().push(json!({"role": "sidecar", "name": "x", "sha256": hex32(8)}));
        assert!(matches!(measure(&v), Err(Refusal::Malformed(_))), "a role no group places");

        let mut v = identity();
        v["artifacts"][1]["sha256"] = json!("abc");
        assert!(matches!(measure(&v), Err(Refusal::Malformed(_))));
    }

    #[test]
    fn media_input_is_refused_and_a_missing_flag_is_not_trusted() {
        let mut r = run_json(1, 2);
        assert!(parse_run(&r).is_ok());
        r["unhashed_input"] = json!(true);
        assert_eq!(parse_run(&r), Err(Refusal::Unhashed));
        r.as_object_mut().unwrap().remove("unhashed_input");
        assert_eq!(parse_run(&r), Err(Refusal::Unhashed));
    }

    /// The cases of gen `spec/fixtures/preimage.json`: item, config, nonce, prompt hash.
    const FIXTURE: [(&str, &str, &str, Option<&str>); 7] = [
        (
            "4a33eacd5fa65f2b2e2871cd131286b53c415b131666d71173bb6e3fe59361b3",
            "b79606fb3afea5bd1609ed40b622142f1c98125abcfe89a76a661b0e8e343910",
            "a8f5132cc64d5b484e02bbd9278204ad223ead27a02d5a1bbc53801317e94d75",
            Some("73c9b6807dfa496512fd85bfcde210f8542e8405294cc8ddd760967836de79e6"),
        ),
        (
            "4a33eacd5fa65f2b2e2871cd131286b53c415b131666d71173bb6e3fe59361b3",
            "b79606fb3afea5bd1609ed40b622142f1c98125abcfe89a76a661b0e8e343910",
            "9e3f156324d42f0ea4b6f4fce81d56fbd64a2143a3fdd60a130d9c90e5b4d688",
            Some("6fb01a970b3c5b55e6419c934e0299b9d09cc39aeb56deb21765278adc4b888e"),
        ),
        (
            "77ef1951f02f9226505a221e159a2aaf6ca86d961e273ea34bf3f3da801c9b98",
            "b79606fb3afea5bd1609ed40b622142f1c98125abcfe89a76a661b0e8e343910",
            "a8f5132cc64d5b484e02bbd9278204ad223ead27a02d5a1bbc53801317e94d75",
            Some("686cb912879913b10ee2193b5c827d861f276f4fe40e583947c2af0edbaa61b3"),
        ),
        (
            "4A33EACD5FA65F2B2E2871CD131286B53C415B131666D71173BB6E3FE59361B3",
            "b79606fb3afea5bd1609ed40b622142f1c98125abcfe89a76a661b0e8e343910",
            "a8f5132cc64d5b484e02bbd9278204ad223ead27a02d5a1bbc53801317e94d75",
            None,
        ),
        (
            "4a33eacd5fa65f2b2e2871cd131286b53c415b131666d71173bb6e3fe59361b3",
            "b79606fb3afea5bd1609ed40b622142f1c98125abcfe89a76a661b0e8e3439",
            "a8f5132cc64d5b484e02bbd9278204ad223ead27a02d5a1bbc53801317e94d75",
            None,
        ),
        (
            "4a33eacd5fa65f2b2e2871cd131286b53c415b131666d71173bb6e3fe59361b3",
            "b79606fb3afea5bd1609ed40b622142f1c98125abcfe89a76a661b0e8e343910",
            "0xa8f5132cc64d5b484e02bbd9278204ad223ead27a02d5a1bbc53801317e94d",
            None,
        ),
        (
            "4a33eacd5fa65f2b2e2871cd131286b53c415b131666d71173bb6e3fe59361b3",
            "b79606fb3afea5bd1609ed40b622142f1c98125abcfe89a76a661b0e8e343910",
            "",
            None,
        ),
    ];

    fn plan_headers<'a>(item: &'a str, config: &'a str, nonce: &'a str) -> impl Fn(&str) -> Option<&'a str> {
        move |k| match k {
            ITEM_HEADER => Some(item),
            CONFIG_HEADER => Some(config),
            NONCE_HEADER => Some(nonce),
            _ => None,
        }
    }

    #[test]
    fn the_prompt_hash_is_the_one_gen_defines() {
        for (item, config, nonce, want) in FIXTURE {
            let got = plan_of(plan_headers(item, config, nonce)).map(|p| p.map(|p| hex::encode(prompt_hash(&p))));
            match want {
                Some(w) => assert_eq!(got, Ok(Some(w.to_string())), "{item} {nonce}"),
                None => assert!(matches!(got, Err(Refusal::Malformed(_))), "{item} {config} {nonce}"),
            }
        }
    }

    #[test]
    fn a_request_without_a_plan_has_none_and_a_partial_plan_is_refused() {
        assert_eq!(plan_of(|_| None), Ok(None));
        let (item, config, _, _) = FIXTURE[0];
        let partial = |k: &str| match k {
            ITEM_HEADER => Some(item),
            CONFIG_HEADER => Some(config),
            _ => None,
        };
        assert!(matches!(plan_of(partial), Err(Refusal::Malformed(_))));
    }

    #[test]
    fn the_nonce_and_the_arm_each_make_a_different_prompt() {
        let (item, config, nonce, _) = FIXTURE[0];
        let base = plan_of(plan_headers(item, config, nonce)).unwrap().unwrap();
        let other_nonce = Plan { nonce: [1u8; 32], ..base };
        let other_arm = Plan { config: [2u8; 32], ..base };
        assert_ne!(prompt_hash(&base), prompt_hash(&other_nonce));
        assert_ne!(prompt_hash(&base), prompt_hash(&other_arm));
    }

    #[test]
    fn the_run_is_found_in_every_reply_shape() {
        let timings = json!({"timings": {"run": run_json(1, 2)}}).to_string();
        assert_eq!(run_of(timings.as_bytes()).unwrap(), run_json(1, 2));
        let usage = json!({"usage": {"run": run_json(1, 2)}}).to_string();
        assert_eq!(run_of(usage.as_bytes()).unwrap(), run_json(1, 2));
        let sample = json!({"run": run_json(1, 2)}).to_string();
        assert_eq!(run_of(sample.as_bytes()).unwrap(), run_json(1, 2));
        assert!(run_of(b"{\"choices\":[]}").is_none());
    }

    #[test]
    fn a_stream_tail_with_a_cut_first_line_gives_the_last_run() {
        let early = json!({"timings": {"run": run_json(1, 1)}});
        let last = json!({"timings": {"run": run_json(1, 2)}});
        let tail = format!("ta: {{\"cut\n\ndata: {early}\n\ndata: {last}\n\ndata: [DONE]\n\n");
        assert_eq!(run_of(tail.as_bytes()).unwrap(), run_json(1, 2));
    }

    #[test]
    fn the_generation_lanes_are_every_route_that_decodes() {
        for p in [
            "/v1/chat/completions",
            "/v1/completions",
            "/v1/messages",
            "/v1/responses",
            "/v1/engine/chat/completions",
            "/v1/ai/messages",
        ] {
            assert!(lane("POST", p), "{p}");
        }
        assert!(lane("POST", "/v1/ai/train/clients/c1/sample"));
        assert!(!lane("GET", "/v1/chat/completions"));
        assert!(!lane("POST", "/v1/embeddings"));
        assert!(!lane("POST", "/v1/messages/count_tokens"));
        assert!(!lane("GET", "/v1/ai/models"));
    }

    /// An engine that answers each connection with `body`.
    async fn engine_serving(body: String) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let r = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(r.as_bytes()).await;
            }
        });
        port
    }

    fn ledger_lines(path: &std::path::Path) -> Vec<Value> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn planned() -> (Result<Option<Plan>, Refusal>, Plan) {
        let (item, config, nonce, _) = FIXTURE[0];
        let plan = plan_of(plan_headers(item, config, nonce)).unwrap().unwrap();
        (Ok(Some(plan)), plan)
    }

    #[tokio::test]
    async fn a_planned_generation_is_recorded_with_hashes_and_no_text() {
        let port = engine_serving(identity().to_string()).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("attest");
        let a = Attestor::new(path.clone());
        let origin = Origin { who: "hanzo/ada", model: Some("zen7"), port, auth: None, generation: 1 };
        let reply = json!({"choices": [{"message": {"content": "secret answer"}}], "timings": {"run": run_json(1, 2)}});
        let (plan, _) = planned();

        let id = a.record(&origin, &plan, reply.to_string().as_bytes()).await.unwrap();

        let lines = ledger_lines(&path);
        assert_eq!(lines.len(), 1);
        let e = &lines[0];
        assert_eq!(e["action"], "engine.attest");
        assert_eq!(e["who"], "hanzo/ada");
        assert_eq!(e["attested"], true);
        assert_eq!((e["git_rev"].as_str(), e["git_dirty"].as_bool()), (Some("54067edc0"), Some(false)));
        assert_eq!(e["record"], hex::encode(id));
        assert_eq!(e["prompt_hash"], FIXTURE[0].3.unwrap());
        assert_eq!(e["input_ids_sha256"], hex32(1));
        assert_eq!(e["output_ids_sha256"], hex32(2));
        assert_eq!(e["sampling_sha256"], hex32(7));
        assert!(e["tier"].is_string());
        assert!(e["tee_quote"].is_null());
        assert!(!std::fs::read_to_string(&path).unwrap().contains("secret answer"));
    }

    #[tokio::test]
    async fn a_generation_without_a_plan_is_recorded_with_no_prompt_hash() {
        let port = engine_serving(identity().to_string()).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("attest");
        let a = Attestor::new(path.clone());
        let origin = Origin { who: "w", model: None, port, auth: None, generation: 1 };
        let body = json!({"timings": {"run": run_json(1, 2)}}).to_string();

        a.record(&origin, &Ok(None), body.as_bytes()).await.unwrap();
        let bad = Err(Refusal::Malformed("a plan needs the item, config and nonce headers".into()));
        assert!(matches!(a.record(&origin, &bad, body.as_bytes()).await, Err(Refusal::Malformed(_))));

        let lines = ledger_lines(&path);
        assert_eq!(lines[0]["attested"], true);
        assert!(lines[0]["prompt_hash"].is_null());
        assert_eq!(lines[1]["attested"], false);
    }

    #[tokio::test]
    async fn the_identity_is_read_for_each_generation_so_a_requantized_model_is_seen() {
        let q4 = {
            let mut v = identity();
            v["quantization"] = json!("Q4K");
            v
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("attest");
        let a = Attestor::new(path.clone());
        let body = json!({"timings": {"run": run_json(1, 2)}}).to_string();

        let port = engine_serving(identity().to_string()).await;
        let origin = Origin { who: "w", model: None, port, auth: None, generation: 1 };
        a.record(&origin, &Ok(None), body.as_bytes()).await.unwrap();

        // Same engine generation, new quantization: the record moves with it.
        let port = engine_serving(q4.to_string()).await;
        let origin = Origin { port, ..origin };
        a.record(&origin, &Ok(None), body.as_bytes()).await.unwrap();

        let lines = ledger_lines(&path);
        assert_ne!(lines[0]["quant_root"], lines[1]["quant_root"]);
        assert_eq!(lines[0]["weights_root"], lines[1]["weights_root"]);

        // An engine that does not answer cannot be measured.
        let dead = Origin { port: 1, ..origin };
        assert!(matches!(a.record(&dead, &Ok(None), body.as_bytes()).await, Err(Refusal::Engine(_))));
    }

    #[tokio::test]
    async fn an_answer_that_cannot_be_attested_is_still_recorded_with_the_reason() {
        let mut unmeasured = identity();
        unmeasured["artifacts"] = json!([]);
        let port = engine_serving(unmeasured.to_string()).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("attest");
        let a = Attestor::new(path.clone());
        let origin = Origin { who: "w", model: None, port, auth: None, generation: 1 };
        let with_run = json!({"timings": {"run": run_json(1, 2)}}).to_string();

        assert_eq!(a.record(&origin, &Ok(None), with_run.as_bytes()).await, Err(Refusal::Unmeasured));
        assert_eq!(a.record(&origin, &Ok(None), b"{\"choices\":[]}").await, Err(Refusal::NoRun));
        let mut media = run_json(1, 2);
        media["unhashed_input"] = json!(true);
        let media = json!({"timings": {"run": media}}).to_string();
        assert_eq!(a.record(&origin, &Ok(None), media.as_bytes()).await, Err(Refusal::Unhashed));

        let lines = ledger_lines(&path);
        let reasons: Vec<&str> = lines.iter().map(|l| l["reason"].as_str().unwrap()).collect();
        assert_eq!(reasons, ["unmeasured-model", "no-run-record", "unhashed-input"]);
        assert!(lines.iter().all(|l| l["attested"] == false));
    }
}

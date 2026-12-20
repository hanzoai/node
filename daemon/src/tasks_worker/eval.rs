// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `eval.run`: the completions of one shard of a sealed benchmark, and nothing else.
//!
//! Cloud builds the job: the items it chose, a nonce per item, and the exact request body to
//! send for each. This worker sends each body byte for byte to the local engine, with the
//! item's nonce in `X-Hanzo-Request-Nonce`, and returns what came back: the completion, the
//! finish reason, the usage, and the ledger line hanzod wrote for that generation, signed
//! with this host's device key (`attest`). It never grades, never computes a score, and holds
//! no gold answer: a job that carries a field it does not know is refused, so a gold answer
//! cannot ride along.
//!
//! The route is pinned to a checkpoint. Before the first item the engine's measured
//! `base_model_sha256` must equal the job's `checkpoint_sha256`, every reply's
//! `served_identity` must name that checkpoint, and after the last item the whole measured
//! identity must be what it was at the start; any mismatch fails the job and returns no
//! sample, so a result never mixes models. A route of any other kind is not served here:
//! cloud calls providers itself, so every item comes back as an error sample and nothing runs.
//!
//! Who served a sample is the `served_identity` of the reply that produced it, returned
//! verbatim: `{"engine": {...}}`. A reply with no valid one is an error sample with no
//! completion: an identity is never inferred from `model`.
//!
//! A sample's `attest` is the ledger line verbatim plus `output_ids_sha256`,
//! `completion_sha256` and the device key's signature over them (`attest::sign`). The output
//! ids are the token ids the engine reports it generated in the reply's `run`, and they must
//! hash to the digest the engine measured and the ledger line holds; the completion hashed is
//! the completion returned. A sample that cannot be signed has `error` set and no `attest`:
//! nothing unsigned is returned as an attestation.
//!
//! A job runs only from this machine's own pinned lane (`gpu:<worker id>`): cloud names the
//! device that may see the prompts, and another lane's job is released for its own device.

use super::TasksWorker;
use crate::attest::sign::{engine_output_ids_sha256, Signer};
use crate::attest::{run_of, Measured, NONCE_HEADER, RECORD_HEADER, REFUSED_HEADER};
use crate::table::{Fut, Reply};
use crate::zap::{Request, Response};
use serde_json::{json, Map, Value};
use std::sync::Arc;
use std::time::Duration;

/// The activity type cloud's eval service enqueues.
pub(super) const TYPE: &str = "eval.run";
/// The most items one shard carries.
pub(super) const MAX_ITEMS: usize = 25;
/// The largest request body of one item.
const MAX_BODY: usize = 256 * 1024;
/// The largest completion returned for one item; a longer one is an error, not a cut.
const MAX_COMPLETION: usize = 256 * 1024;
/// The most generated token ids one reply may report.
const MAX_IDS: usize = 1 << 20;
/// How long one item may take before it is reported as timed out.
pub(super) const ITEM_TIMEOUT: Duration = Duration::from_secs(900);
/// The identity attest lines carry for a generation this worker asked for.
const WHO: &str = "tasks-worker/eval";
/// The fields of a job. A key outside these that does not start with `_` is refused: cloud
/// stamps `_`-prefixed keys itself, and nothing else may ride along.
const JOB_KEYS: [&str; 6] = ["v", "eval", "arm", "shard", "route", "items"];

/// Where a job's items run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Route {
    /// The local engine, pinned to the checkpoint whose measured digest is `checkpoint`.
    Engine { model: String, checkpoint: String },
    /// Any other kind: not served here.
    Unserved,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Item {
    pub handle: String,
    pub nonce: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Job {
    pub eval: String,
    pub arm: String,
    pub shard: u64,
    pub route: Route,
    pub items: Vec<Item>,
}

fn bad(why: impl std::fmt::Display) -> String {
    format!("InvalidConfig: {why}")
}

fn token(v: &Value, what: &str, max: usize) -> Result<String, String> {
    let s = v.as_str().ok_or_else(|| bad(format!("{what} must be a string")))?;
    let ok = !s.is_empty()
        && s.len() <= max
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-.:/".contains(&b))
        && !s.contains("..");
    if ok {
        Ok(s.to_owned())
    } else {
        Err(bad(format!("{what} is not a plain identifier")))
    }
}

fn hex64(v: &Value, what: &str) -> Result<String, String> {
    let s = v.as_str().ok_or_else(|| bad(format!("{what} must be a string")))?;
    if s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(s.to_owned())
    } else {
        Err(bad(format!("{what} must be 64 lowercase hex digits")))
    }
}

fn exact(obj: &Map<String, Value>, keys: &[&str], what: &str) -> Result<(), String> {
    for k in obj.keys() {
        if !keys.contains(&k.as_str()) {
            return Err(bad(format!("{what} has a field this worker does not take: {k}")));
        }
    }
    for k in keys {
        if !obj.contains_key(*k) {
            return Err(bad(format!("{what} is missing {k}")));
        }
    }
    Ok(())
}

/// Read a job's input, refusing anything the contract does not name.
pub(super) fn parse(input: &Value) -> Result<Job, String> {
    let obj = input.as_object().ok_or_else(|| bad("input must be an object"))?;
    for k in obj.keys() {
        if !JOB_KEYS.contains(&k.as_str()) && !k.starts_with('_') {
            return Err(bad(format!("a field this worker does not take: {k}")));
        }
    }
    if obj.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(bad("v must be 1"));
    }
    let field = |k: &str| obj.get(k).ok_or_else(|| bad(format!("missing {k}")));
    let eval = token(field("eval")?, "eval", 64)?;
    let arm = token(field("arm")?, "arm", 32)?;
    let shard = field("shard")?.as_u64().filter(|s| *s < 1_000_000).ok_or_else(|| bad("shard must be a small integer"))?;

    let r = field("route")?.as_object().ok_or_else(|| bad("route must be an object"))?;
    let route = match r.get("kind").and_then(Value::as_str) {
        Some("engine") => {
            exact(r, &["kind", "model", "checkpoint_sha256"], "route")?;
            Route::Engine {
                model: token(&r["model"], "route.model", 128)?,
                checkpoint: hex64(&r["checkpoint_sha256"], "route.checkpoint_sha256")?,
            }
        }
        Some(_) => Route::Unserved,
        None => return Err(bad("route.kind must be a string")),
    };

    let raw = field("items")?.as_array().ok_or_else(|| bad("items must be an array"))?;
    if raw.is_empty() || raw.len() > MAX_ITEMS {
        return Err(bad(format!("a shard carries 1 to {MAX_ITEMS} items")));
    }
    let mut items: Vec<Item> = Vec::with_capacity(raw.len());
    for v in raw {
        let o = v.as_object().ok_or_else(|| bad("an item must be an object"))?;
        exact(o, &["item", "nonce", "body"], "item")?;
        let handle = token(&o["item"], "item", 64)?;
        let nonce = hex64(&o["nonce"], "nonce")?;
        let body = o["body"].as_str().ok_or_else(|| bad("body must be a string"))?;
        if body.len() > MAX_BODY {
            return Err(bad("body is too large"));
        }
        let parsed: Value = serde_json::from_str(body).map_err(|_| bad("body is not valid JSON"))?;
        let Some(fields) = parsed.as_object() else {
            return Err(bad("body must be a JSON object"));
        };
        if let Route::Engine { model, .. } = &route {
            if fields.get("model").and_then(Value::as_str) != Some(model.as_str()) {
                return Err(bad("body names a model other than the route's"));
            }
        }
        if fields.get("stream").and_then(Value::as_bool) == Some(true) {
            return Err(bad("body must not stream"));
        }
        if items.iter().any(|i| i.handle == handle || i.nonce == nonce) {
            return Err(bad("an item or nonce repeats"));
        }
        items.push(Item { handle, nonce, body: body.to_owned() });
    }
    Ok(Job { eval, arm, shard, route, items })
}

/// Why this machine does not take an `eval.run` job from `queue`, or None: only its own
/// pinned lane (`gpu:<worker id>` or `gpu:<hostname>`, at any tier), never a shared one.
pub(super) fn refusal(queue: &str, worker_id: &str, hostname: &str) -> Option<&'static str> {
    let own = [worker_id, hostname].iter().any(|b| {
        ["", ".high", ".low"].iter().any(|t| queue == format!("gpu:{b}{t}"))
    });
    (!own).then_some("eval_needs_pinned_lane")
}

/// What the worker needs of the machine it runs on: the engine's identity and generations,
/// the ledger line of a generation, and the device key that signs it.
pub(super) trait Local: Send + Sync {
    /// What the engine measures of the model it serves for `model`.
    fn identity<'a>(&'a self, model: &'a str) -> Fut<'a, Result<Measured, String>>;
    /// One generation: `body` as the request body, with `nonce`.
    fn chat<'a>(&'a self, body: &'a [u8], nonce: &'a str) -> Fut<'a, Result<Response, String>>;
    /// The ledger line for the record handle `record`.
    fn line(&self, record: &str) -> Option<Value>;
    /// The device key and id this host signs with, or why it has none.
    fn signer(&self) -> Result<Arc<Signer>, String>;
}

/// The machine this worker runs on.
pub(super) struct Live {
    worker: Arc<TasksWorker>,
}

impl Live {
    pub(super) fn new(worker: Arc<TasksWorker>) -> Self {
        Self { worker }
    }
}

impl Local for Live {
    fn identity<'a>(&'a self, model: &'a str) -> Fut<'a, Result<Measured, String>> {
        Box::pin(async move {
            self.worker.engine.measured(WHO, Some(model)).await.map_err(|r| r.reason())
        })
    }

    fn chat<'a>(&'a self, body: &'a [u8], nonce: &'a str) -> Fut<'a, Result<Response, String>> {
        Box::pin(async move {
            let req = Request {
                method: "POST".into(),
                target: "/v1/chat/completions".into(),
                headers: vec![
                    ("Content-Type".into(), "application/json".into()),
                    (NONCE_HEADER.into(), nonce.into()),
                ],
                body: body.to_vec(),
            };
            match self.worker.engine.dispatch_as(WHO, req).await {
                Ok(Reply::Whole(r)) => Ok(r),
                Ok(Reply::Frames(_)) => Err("the engine streamed a reply".into()),
                Err(e) => Err(e.to_string()),
            }
        })
    }

    fn line(&self, record: &str) -> Option<Value> {
        self.worker.engine.attested_line(record)
    }

    fn signer(&self) -> Result<Arc<Signer>, String> {
        Signer::load().map(Arc::new)
    }
}

fn failed(handle: &str, why: impl std::fmt::Display) -> Value {
    json!({ "item": handle, "completion": "", "finish": "", "usage": {"prompt_tokens": 0, "completion_tokens": 0},
            "served_identity": null, "attest": null, "error": why.to_string() })
}

/// The reply's `served_identity` when it is a valid one, else None. The rules are gen's
/// (`identity.rs`): exactly one `engine` object (`checkpoint_sha256`, optional `adapter_sha256`
/// and `binary_sha256`, all 64 lowercase hex) and no other field. The value is returned as the
/// reply wrote it; its digest is cloud's to compute.
fn served_identity(reply: &Value) -> Option<Value> {
    let hex = |v: &Value| v.as_str().is_some_and(|s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    let served = reply.get("served_identity")?;
    let one = served.as_object().filter(|o| o.len() == 1)?;
    let fields = one.get("engine")?.as_object()?;
    let known = fields.keys().all(|k| ["checkpoint_sha256", "adapter_sha256", "binary_sha256"].contains(&k.as_str()));
    (known && fields.contains_key("checkpoint_sha256") && fields.values().all(hex)).then(|| served.clone())
}

/// The token ids the engine reports it generated, from the `run` of the reply: at most
/// [`MAX_IDS`] integers that fit a u32.
fn generated_ids(body: &[u8]) -> Option<Vec<u32>> {
    let ids = run_of(body)?.get("output_ids")?.as_array()?.clone();
    if ids.len() > MAX_IDS {
        return None;
    }
    ids.iter().map(|v| v.as_u64().and_then(|n| u32::try_from(n).ok())).collect()
}

/// `line` signed over the ids the engine reported and the `completion` this sample returns. The
/// ids must be the ones the engine measured: they hash to the ledger line's own digest and are
/// as many as it counted.
fn signed(signer: &Signer, line: &Value, body: &[u8], completion: &str) -> Result<Value, String> {
    let ids = generated_ids(body).ok_or("the engine did not report the generated token ids")?;
    if line["output_tokens"].as_u64() != Some(ids.len() as u64) {
        return Err("the reported token ids are not as many as the ledger line counts".into());
    }
    if line["output_ids_sha256"] != hex::encode(engine_output_ids_sha256(&ids)).as_str() {
        return Err("the reported token ids are not the ones the ledger line measured".into());
    }
    signer.sign(line, &ids, completion).map_err(|e| format!("not signed: {e}"))
}

/// One item's answer from the reply the engine gave.
fn answer(l: &impl Local, checkpoint: &str, item: &Item, resp: &Response, pinned: &Measured, signer: &Signer) -> Result<Value, String> {
    if resp.status >= 400 {
        return Ok(failed(&item.handle, format!("status {}", resp.status)));
    }
    let Ok(reply) = serde_json::from_slice::<Value>(&resp.body) else {
        return Ok(failed(&item.handle, "the reply is not JSON"));
    };
    let Some(completion) = reply.pointer("/choices/0/message/content").and_then(Value::as_str) else {
        return Ok(failed(&item.handle, "the reply has no completion"));
    };
    if completion.len() > MAX_COMPLETION {
        return Ok(failed(&item.handle, "the completion is too large"));
    }
    let Some(served) = served_identity(&reply) else {
        return Ok(failed(&item.handle, "no served_identity"));
    };
    let count = |k: &str| reply.pointer(&format!("/usage/{k}")).and_then(Value::as_u64).unwrap_or(0);
    let mut out = json!({
        "item": item.handle,
        "completion": completion,
        "finish": reply.pointer("/choices/0/finish_reason").and_then(Value::as_str).unwrap_or(""),
        "usage": { "prompt_tokens": count("prompt_tokens"), "completion_tokens": count("completion_tokens") },
        "served_identity": served,
        "attest": null,
        "error": "",
    });
    if out["served_identity"]["engine"]["checkpoint_sha256"] != checkpoint {
        return Err("IdentityMismatch: a generation was served by a different checkpoint than the job pins".into());
    }
    let header = |name: &str| resp.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str());
    if let Some(code) = header(REFUSED_HEADER) {
        out["error"] = format!("attest refused: {code}").into();
    } else if let Some(record) = header(RECORD_HEADER) {
        match l.line(record) {
            None => out["error"] = "the ledger line for the record was not found".into(),
            Some(line) if line["nonce"] != item.nonce.as_str() || line["record"] != record => {
                out["error"] = "the ledger line is not this generation's".into();
            }
            Some(line) => {
                if line["base_model_sha256"] != pinned.base_model_sha256.as_str() {
                    return Err("IdentityMismatch: a generation ran on a different checkpoint than the job pins".into());
                }
                match signed(signer, &line, &resp.body, completion) {
                    Ok(attest) => out["attest"] = attest,
                    Err(why) => out["error"] = why.into(),
                }
            }
        }
    } else {
        out["error"] = "the generation was not recorded".into();
    }
    Ok(out)
}

/// Run one `eval.run` job: the whole result, or an error and no sample.
pub(super) async fn run(l: &impl Local, input: &Value, per_item: Duration) -> Result<Value, String> {
    let job = parse(input)?;
    let done = |samples: Vec<Value>| json!({ "v": 1, "eval": job.eval, "arm": job.arm, "shard": job.shard, "samples": samples });
    let Route::Engine { model, checkpoint } = &job.route else {
        return Ok(done(job.items.iter().map(|i| failed(&i.handle, "route not served")).collect()));
    };
    let start = l.identity(model).await.map_err(|e| format!("EngineIdentity: {e}"))?;
    if start.base_model_sha256.to_ascii_lowercase() != *checkpoint {
        return Err("IdentityMismatch: the engine serves a different checkpoint than the job pins".into());
    }
    // Without a key nothing is generated: a generation spends its nonce, and a line this host
    // cannot sign is of no use to anyone.
    let signer = match l.signer() {
        Ok(s) => s,
        Err(e) => return Ok(done(job.items.iter().map(|i| failed(&i.handle, format!("no device key: {e}"))).collect())),
    };

    let mut samples = Vec::with_capacity(job.items.len());
    for item in &job.items {
        let got = tokio::time::timeout(per_item, l.chat(item.body.as_bytes(), &item.nonce)).await;
        samples.push(match got {
            Err(_) => failed(&item.handle, "timed out"),
            Ok(Err(e)) => failed(&item.handle, e),
            Ok(Ok(resp)) => answer(l, checkpoint, item, &resp, &start, &signer)?,
        });
    }

    let end = l.identity(model).await.map_err(|e| format!("EngineIdentity: {e}"))?;
    if end != start {
        return Err("IdentityMismatch: the engine's measured model changed during the job".into());
    }
    Ok(done(samples))
}

#[cfg(test)]
#[path = "eval_tests.rs"]
mod tests;

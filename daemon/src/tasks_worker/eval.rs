// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `eval.run`: the completions of one shard of a sealed benchmark, and nothing else.
//!
//! Cloud builds the job: the items it chose, a nonce per item, and the exact request body to
//! send for each. This worker sends each body byte for byte to the model the job names, with
//! the item's nonce in `X-Hanzo-Request-Nonce`, and returns what came back: the completion,
//! the finish reason, the usage, and the ledger line hanzod wrote for that generation
//! (`attest`). It never grades, never computes a score, and holds no gold answer: a job that
//! carries a field it does not know is refused, so a gold answer cannot ride along.
//!
//! An engine route is pinned to a checkpoint. Before the first item the engine's measured
//! `base_model_sha256` must equal the job's `checkpoint_sha256`, every reply's
//! `served_identity` must name that checkpoint, and after the last item the whole measured
//! identity must be what it was at the start; any mismatch fails the job and returns no
//! sample, so a result never mixes models. A provider route calls the cloud gateway with the
//! worker's own credential for the lease.
//!
//! Who served a sample is the `served_identity` of the reply that produced it, returned
//! verbatim: `{"engine": {...}}` or `{"provider": {...}}`. A reply with no valid one for the
//! route is an error sample with no completion: an identity is never inferred from `model`.
//!
//! A job runs only from this machine's own pinned lane (`gpu:<device id>`): cloud names the
//! device that may see the prompts, and another lane's job is released for its own device.

use super::TasksWorker;
use crate::attest::{Measured, NONCE_HEADER, RECORD_HEADER, REFUSED_HEADER};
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
/// How long one item may take before it is reported as timed out.
pub(super) const ITEM_TIMEOUT: Duration = Duration::from_secs(900);
/// The identity attest lines carry for a generation this worker asked for.
const WHO: &str = "tasks-worker/eval";
/// The fields of a job. A key outside these that does not start with `_` is refused: cloud
/// stamps `_`-prefixed keys itself, and nothing else may ride along.
const JOB_KEYS: [&str; 10] = [
    "expected",
    "deadline",
    "v",
    "eval",
    "arm",
    "shard",
    "route",
    "items",
    "memory_gb",
    "required_backend",
];

/// Where a job's items run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Route {
    /// The local engine, pinned to the checkpoint whose measured digest is `checkpoint`.
    Engine { model: String, checkpoint: String },
    /// A model behind the cloud gateway.
    Provider { provider: String, model: String },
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
    expected: Option<Expected>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Expected {
    identity: String,
    binary: String,
    weights: String,
    revision: String,
    deadline: u64,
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
        Some("provider") => {
            exact(r, &["kind", "provider", "model"], "route")?;
            Route::Provider {
                provider: token(&r["provider"], "route.provider", 128)?,
                model: token(&r["model"], "route.model", 128)?,
            }
        }
        _ => return Err(bad("route.kind must be engine or provider")),
    };
    let model = match &route {
        Route::Engine { model, .. } | Route::Provider { model, .. } => model,
    };

    if obj.contains_key("memory_gb") || obj.contains_key("required_backend") {
        if !matches!(route, Route::Engine { .. })
            || !matches!(
                field("required_backend")?.as_str(),
                Some("CUDA" | "ROCm" | "Metal" | "CPU")
            )
            || !matches!(field("memory_gb")?.as_u64(), Some(1..=1024))
        {
            return Err(bad("invalid engine reservation"));
        }
    }
    let expected = if obj.contains_key("deadline") || obj.contains_key("expected") {
        let p = field("expected")?
            .as_object()
            .ok_or_else(|| bad("expected engine pins"))?;
        exact(
            p,
            &[
                "identity_sha256",
                "binary_sha256",
                "weights_sha256",
                "git_rev",
            ],
            "expected",
        )?;
        let revision = token(&p["git_rev"], "revision", 40)?;
        if revision.len() != 40
            || !revision
                .bytes()
                .all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
            || input["required_backend"] != "CUDA"
            || input["memory_gb"] != 8
        {
            return Err(bad("expected pinned CUDA lane and engine revision"));
        }
        Some(Expected {
            identity: hex64(&p["identity_sha256"], "identity")?,
            binary: hex64(&p["binary_sha256"], "binary")?,
            weights: hex64(&p["weights_sha256"], "weights")?,
            revision,
            deadline: field("deadline")?
                .as_u64()
                .ok_or_else(|| bad("deadline must be Unix seconds"))?,
        })
    } else {
        None
    };
    let raw = field("items")?
        .as_array()
        .ok_or_else(|| bad("items must be an array"))?;
    if raw.is_empty() || raw.len() > MAX_ITEMS {
        return Err(bad(format!("a shard carries 1 to {MAX_ITEMS} items")));
    }
    let mut items: Vec<Item> = Vec::with_capacity(raw.len());
    for v in raw {
        let o = v
            .as_object()
            .ok_or_else(|| bad("an item must be an object"))?;
        exact(o, &["item", "nonce", "body"], "item")?;
        let handle = token(&o["item"], "item", 64)?;
        let nonce = hex64(&o["nonce"], "nonce")?;
        let body = o["body"]
            .as_str()
            .ok_or_else(|| bad("body must be a string"))?;
        if body.len() > MAX_BODY {
            return Err(bad("body is too large"));
        }
        let parsed: Value =
            serde_json::from_str(body).map_err(|_| bad("body is not valid JSON"))?;
        let Some(fields) = parsed.as_object() else {
            return Err(bad("body must be a JSON object"));
        };
        if fields.get("model").and_then(Value::as_str) != Some(model.as_str()) {
            return Err(bad("body names a model other than the route's"));
        }
        if fields.contains_key("session_memory") != expected.is_some() {
            return Err(bad("session memory needs the reserved CUDA lane"));
        }
        if fields.contains_key("stream") && fields["stream"] != false {
            return Err(bad("body must not stream"));
        }
        if items.iter().any(|i| i.handle == handle || i.nonce == nonce) {
            return Err(bad("an item or nonce repeats"));
        }
        items.push(Item {
            handle,
            nonce,
            body: body.to_owned(),
        });
    }
    Ok(Job {
        eval,
        arm,
        shard,
        route,
        items,
        expected,
    })
}

/// Why this machine does not take an `eval.run` job from `queue`, or None: only its own
/// pinned lane, never an unlinked worker name or a shared queue.
pub(super) fn refusal(queue: &str, device: Option<&str>) -> Option<&'static str> {
    let own = device
        .filter(|id| super::is_device_id(id))
        .is_some_and(|id| {
            let base = queue
                .strip_suffix(".high")
                .or_else(|| queue.strip_suffix(".low"))
                .unwrap_or(queue);
            base == format!("gpu:{id}")
                || base
                    .strip_prefix("gpu:")
                    .and_then(super::parse_gpu_id)
                    .is_some_and(|(dev, _)| dev == id)
        });
    (!own).then_some("eval_needs_pinned_lane")
}

/// What the worker needs of the machine it runs on: the engine's identity and generations,
/// the ledger line of a generation, and the gateway for a provider route.
pub(super) trait Local: Send + Sync {
    /// What the engine measures of the model it serves for `model`.
    fn identity<'a>(&'a self, model: &'a str) -> Fut<'a, Result<Measured, String>>;
    /// One generation: `body` as the request body, with `nonce` for an engine route.
    fn chat<'a>(
        &'a self,
        route: &'a Route,
        body: &'a [u8],
        nonce: &'a str,
    ) -> Fut<'a, Result<Response, String>>;
    /// An unavailable reading cannot establish an idle CUDA lane.
    fn utilization(&self) -> Fut<'_, Option<f64>> {
        Box::pin(async { None })
    }
    /// The ledger line for the record handle `record`.
    fn line(&self, record: &str) -> Option<Value>;
}

/// The machine this worker runs on.
pub(super) struct Live {
    worker: Arc<TasksWorker>,
    api: String,
    claimed: String,
    port: Option<u16>,
    generation: u64,
}

impl Live {
    pub(super) fn new(worker: Arc<TasksWorker>, api: String, claimed: String) -> Self {
        let generation = worker.engine.generation();
        let port = worker.engine.port();
        Self {
            worker,
            api,
            claimed,
            port,
            generation,
        }
    }
}

impl Local for Live {
    fn utilization(&self) -> Fut<'_, Option<f64>> {
        Box::pin(async move {
            let cfg = self.worker.cfg.lock().unwrap().clone();
            if !cfg.when_idle_only
                || !cfg.probe_gpu_util
                || self.worker.gpu_withheld()
                || self.worker.dev.active_sessions_count() > 0
                || self.worker.research.active_runs() > 0
            {
                return None;
            }
            self.worker
                .probe_gpu_util()
                .await
                .filter(|u| (0.0..=cfg.max_gpu_util_pct.min(5.0)).contains(u))
        })
    }

    fn identity<'a>(&'a self, model: &'a str) -> Fut<'a, Result<Measured, String>> {
        Box::pin(async move {
            let raw = self
                .worker
                .live_identity()
                .await
                .ok_or("no measured resident engine")?;
            if raw["model_id"] != model
                || self.worker.engine.generation() != self.generation
                || self.worker.engine.port() != self.port
            {
                return Err("resident engine changed or serves a different model".into());
            }
            crate::attest::measure(&raw).map_err(|r| r.reason())
        })
    }

    fn chat<'a>(
        &'a self,
        route: &'a Route,
        body: &'a [u8],
        nonce: &'a str,
    ) -> Fut<'a, Result<Response, String>> {
        Box::pin(async move {
            match route {
                Route::Engine { .. } => {
                    let req = Request {
                        method: "POST".into(),
                        target: "/v1/chat/completions".into(),
                        headers: vec![
                            ("Content-Type".into(), "application/json".into()),
                            (NONCE_HEADER.into(), nonce.into()),
                        ],
                        body: body.to_vec(),
                    };
                    let port = self.port.ok_or("no resident engine")?;
                    match self
                        .worker
                        .engine
                        .generate_resident(WHO, req, port, self.generation)
                        .await
                    {
                        Ok(Reply::Whole(r)) => Ok(r),
                        Ok(Reply::Frames(_)) => Err("the engine streamed a reply".into()),
                        Err(e) => Err(e.to_string()),
                    }
                }
                Route::Provider { .. } => {
                    let credential = self
                        .worker
                        .lease_credential(&self.claimed)
                        .await
                        .ok_or_else(|| "no worker credential for this lease".to_string())?;
                    let (api, body) = (self.api.clone(), body.to_vec());
                    tokio::task::spawn_blocking(move || gateway(&api, &credential, &body))
                        .await
                        .map_err(|e| e.to_string())?
                }
            }
        })
    }

    fn line(&self, record: &str) -> Option<Value> {
        self.worker.engine.attested_line(record)
    }
}

/// POST `body` to the cloud gateway's chat route as this worker, without following a
/// redirect that would carry the credential elsewhere.
fn gateway(api: &str, credential: &str, body: &[u8]) -> Result<Response, String> {
    use std::io::Read;
    let sent = crate::zap_client::shared_http_agent_no_redirects()
        .post(&format!("{api}/v1/chat/completions"))
        .timeout(ITEM_TIMEOUT)
        .set("Authorization", &format!("Bearer {credential}"))
        .set("Content-Type", "application/json")
        .send_bytes(body);
    let resp = match sent {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(e.to_string()),
    };
    let status = resp.status();
    let mut out = Vec::new();
    resp.into_reader()
        .take(MAX_COMPLETION as u64 * 4)
        .read_to_end(&mut out)
        .map_err(|e| e.to_string())?;
    Ok(Response { status, headers: vec![], body: out })
}

// Keep the v1 keys. Null means unreported or invalid, distinct from a measured zero.
// A partial pair preserves the observed counter but cannot yield a scorable completion.
fn set_usage(sample: &mut Value, reported: &Value) {
    let prompt = reported["prompt_tokens"].as_u64();
    let completion = reported["completion_tokens"].as_u64();
    sample["usage"] = json!({"prompt_tokens": prompt, "completion_tokens": completion});
    if prompt.is_none() || completion.is_none() {
        sample["completion"] = "".into();
        sample["finish"] = "".into();
        if sample["error"].as_str().unwrap_or("").is_empty() {
            sample["error"] = "missing or invalid token usage".into();
        }
    }
}

fn failed(handle: &str, why: impl std::fmt::Display) -> Value {
    let mut sample = json!({
        "item": handle, "served_identity": null, "attest": null, "error": why.to_string()
    });
    set_usage(&mut sample, &Value::Null);
    sample
}

/// The reply's `served_identity` when it is a valid one for the route, else None. The rules are
/// gen's (`identity.rs`): exactly one of `engine` (`checkpoint_sha256`, optional `adapter_sha256`
/// and `binary_sha256`, all 64 lowercase hex) or `provider` (`provider` and `model`, optional
/// `fingerprint`, all non-empty), and no other field. The value is returned as the reply wrote
/// it; its digest is cloud's to compute.
fn served_identity(reply: &Value, engine: bool) -> Option<Value> {
    let hex = |v: &Value| v.as_str().is_some_and(|s| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    let text = |v: &Value| v.as_str().is_some_and(|s| !s.is_empty());
    let served = reply.get("served_identity")?;
    let one = served.as_object().filter(|o| o.len() == 1)?;
    let (kind, body) = one.iter().next()?;
    let fields = body.as_object()?;
    let (required, optional, ok): (&[&str], &[&str], &dyn Fn(&Value) -> bool) = match (kind.as_str(), engine) {
        ("engine", true) => (&["checkpoint_sha256"], &["adapter_sha256", "binary_sha256"], &hex),
        ("provider", false) => (&["provider", "model"], &["fingerprint"], &text),
        _ => return None,
    };
    let known = fields.keys().all(|k| required.contains(&k.as_str()) || optional.contains(&k.as_str()));
    let whole = required.iter().all(|k| fields.contains_key(*k));
    (known && whole && fields.values().all(ok)).then(|| served.clone())
}

/// One item's answer from the reply the model gave.
fn answer(l: &impl Local, job: &Job, item: &Item, resp: &Response, pinned: Option<&Measured>) -> Result<Value, String> {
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
    let Some(served) = served_identity(&reply, matches!(job.route, Route::Engine { .. })) else {
        return Ok(failed(&item.handle, "no served_identity"));
    };
    let mut out = json!({
        "item": item.handle,
        "completion": completion,
        "finish": reply.pointer("/choices/0/finish_reason").and_then(Value::as_str).unwrap_or(""),
        "served_identity": served,
        "attest": null,
        "error": "",
    });
    match &job.route {
        Route::Provider { .. } => {}
        Route::Engine { checkpoint, .. } => {
            if out["served_identity"]["engine"]["checkpoint_sha256"] != checkpoint.as_str() {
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
                        if let Some(p) = pinned {
                            if line["base_model_sha256"] != p.base_model_sha256.as_str() {
                                return Err("IdentityMismatch: a generation ran on a different checkpoint than the job pins".into());
                            }
                        }
                        out["attest"] = line;
                    }
                }
            } else {
                out["error"] = "the generation was not recorded".into();
            }
        }
    }
    // Validate the pinned model and nonce even if the response lacks usage.
    set_usage(&mut out, &reply["usage"]);
    Ok(out)
}

/// Run one `eval.run` job: the whole result, or an error and no sample.
pub(super) async fn run(
    l: &impl Local,
    input: &Value,
    per_item: Duration,
) -> Result<Value, String> {
    let job = parse(input)?;
    let pinned = match &job.route {
        Route::Engine { model, checkpoint } => {
            let m = l
                .identity(model)
                .await
                .map_err(|e| format!("EngineIdentity: {e}"))?;
            if m.base_model_sha256.to_ascii_lowercase() != *checkpoint {
                return Err(
                    "IdentityMismatch: the engine serves a different checkpoint than the job pins"
                        .into(),
                );
            }
            if let Some(p) = &job.expected {
                if m.identity_sha256.as_ref() != Some(&p.identity)
                    || m.binary_sha256.as_ref() != Some(&p.binary)
                    || m.weights_sha256.as_ref() != Some(&p.weights)
                    || m.git_rev.as_ref() != Some(&p.revision)
                    || m.git_dirty != Some(false)
                    || m.model != *model
                {
                    return Err(
                        "IdentityMismatch: memory execution requires the registered engine".into(),
                    );
                }
            }
            Some(m)
        }
        Route::Provider { .. } => None,
    };

    let mut samples = Vec::with_capacity(job.items.len());
    for item in &job.items {
        let (util, limit) = if let Some(p) = &job.expected {
            let util = l.utilization().await.ok_or("no quiet GPU observation")?;
            let left = p.deadline.saturating_sub(super::now_secs());
            if left <= 1 {
                return Err("experiment expired".into());
            }
            (Some(util), per_item.min(Duration::from_secs(left - 1)))
        } else {
            (None, per_item)
        };
        // The post-read of one generation is also the pre-read of the next.
        let started = std::time::Instant::now();
        let got =
            tokio::time::timeout(limit, l.chat(&job.route, item.body.as_bytes(), &item.nonce))
                .await;
        let wall_us = started.elapsed().as_micros() as u64;
        if let (Route::Engine { model, .. }, Some(start)) = (&job.route, &pinned) {
            let end = l
                .identity(model)
                .await
                .map_err(|e| format!("EngineIdentity: {e}"))?;
            if end != *start {
                return Err(
                    "IdentityMismatch: the engine's measured model changed during the job".into(),
                );
            }
        }
        let mut sample = match got {
            Err(_) => failed(&item.handle, "timed out"),
            Ok(Err(e)) => failed(&item.handle, e),
            Ok(Ok(resp)) => answer(l, &job, item, &resp, pinned.as_ref())?,
        };
        sample["wall_us"] = wall_us.into();
        if let Some(gpu) = util {
            if sample["error"] != "" {
                return Err("incomplete memory generation".into());
            }
            sample["gpu_before_pct"] = gpu.into();
        }
        samples.push(sample);
    }
    Ok(json!({ "v": 1, "eval": job.eval, "arm": job.arm, "shard": job.shard, "samples": samples }))
}

#[test]
fn unobserved_usage_is_an_error_without_zero_filling() {
    let failure = failed("", "timed out");
    assert_eq!(failure["error"], "timed out");
    assert_eq!(
        failure["usage"],
        json!({"prompt_tokens": null, "completion_tokens": null})
    );
    assert_eq!(failure["completion"], "");

    for invalid in [Value::Null, json!(-1), json!(0.5), json!("0"), json!(false)] {
        let mut sample = json!({});
        set_usage(
            &mut sample,
            &json!({"prompt_tokens": 0, "completion_tokens": invalid}),
        );
        assert_eq!(
            sample["usage"],
            json!({"prompt_tokens": 0, "completion_tokens": null})
        );
        assert_eq!(sample["error"], "missing or invalid token usage");
        assert_eq!(sample["completion"], "");
        assert_eq!(sample["finish"], "");
    }
}

#[test]
fn reported_zero_is_distinct_from_an_absent_counter() {
    let mut sample = json!({});
    let mut counts = json!({"completion_tokens": 0});
    set_usage(&mut sample, &counts);
    assert_eq!(
        sample["usage"],
        json!({"prompt_tokens": null, "completion_tokens": 0})
    );
    assert_eq!(sample["error"], "missing or invalid token usage");

    counts["prompt_tokens"] = u64::MAX.into();
    let mut sample = json!({});
    set_usage(&mut sample, &counts);
    assert_eq!(sample["usage"], counts);
    assert!(sample.get("error").is_none());
}

#[cfg(test)]
#[path = "eval_tests.rs"]
mod tests;

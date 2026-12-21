use super::*;
use crate::attest::{measure, plan_of, request_digests, Attestor, Origin};
use std::collections::HashSet;
use std::sync::Mutex;

fn hex32(byte: u8) -> String {
    hex::encode([byte; 32])
}

fn identity() -> Value {
    json!({
        "model_id": "zen7",
        "base_model_sha256": hex32(9),
        "engine_version": "0.9.9",
        "identity_sha256": hex32(13),
        "runtime_state": [],
        "binary_sha256": hex32(14),
        "git_rev": "54067edc0",
        "git_dirty": false,
        "chat_template_sha256": hex32(5),
        "quantization": null,
        "artifacts": [
            {"role": "weights", "name": "model-00001.safetensors", "sha256": hex32(1)},
            {"role": "config", "name": "config.json", "sha256": hex32(3)},
            {"role": "tokenizer", "name": "tokenizer.json", "sha256": hex32(4)},
        ],
    })
}

/// An engine that answers every connection with `body`, as the attest tests' does.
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

/// The machine: a real attestor and ledger behind a stub engine port, answering a
/// generation the way the engine's proxy does (it records, then names the record in a header).
struct Stub {
    attestor: Attestor,
    port: u16,
    identity: Mutex<Value>,
    calls: Mutex<Vec<(Vec<u8>, String)>>,
    identity_reads: Mutex<u32>,
    /// After this many generations the engine's measured identity changes.
    swap_after: Mutex<Option<usize>>,
    delay: Mutex<Option<Duration>>,
    /// What the replies state as `served_identity`: None is the engine's or router's own,
    /// Some(None) is none at all, Some(Some(v)) is `v`.
    served: Mutex<Option<Option<Value>>>,
    _dir: tempfile::TempDir,
}

impl Stub {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let port = engine_serving(identity().to_string()).await;
        Self {
            attestor: Attestor::new(dir.path().join("attest")),
            port,
            identity: Mutex::new(identity()),
            calls: Mutex::new(vec![]),
            identity_reads: Mutex::new(0),
            swap_after: Mutex::new(None),
            delay: Mutex::new(None),
            served: Mutex::new(None),
            _dir: dir,
        }
    }

    fn calls(&self) -> usize {
        self.calls.lock().unwrap().len()
    }

    /// Make every reply state `served` (None: state nothing).
    fn state(&self, served: Option<Value>) {
        *self.served.lock().unwrap() = Some(served);
    }

    /// `reply` with the `served_identity` the test asks for, else `own`.
    fn stating(&self, mut reply: Value, own: Value) -> Value {
        match self.served.lock().unwrap().clone() {
            None => reply["served_identity"] = own,
            Some(Some(v)) => reply["served_identity"] = v,
            Some(None) => {}
        }
        reply
    }
}

fn engine_identity() -> Value {
    json!({"engine": {"checkpoint_sha256": hex32(9), "binary_sha256": hex32(6)}})
}

fn provider_identity() -> Value {
    json!({"provider": {"provider": "acme", "model": "served-model-2026", "fingerprint": "fp_abc"}})
}

impl Local for Stub {
    fn identity<'a>(&'a self, _model: &'a str) -> Fut<'a, Result<Measured, String>> {
        Box::pin(async move {
            *self.identity_reads.lock().unwrap() += 1;
            measure(&self.identity.lock().unwrap()).map_err(|r| r.reason())
        })
    }

    fn chat<'a>(&'a self, route: &'a Route, body: &'a [u8], nonce: &'a str) -> Fut<'a, Result<Response, String>> {
        Box::pin(async move {
            let n = {
                let mut calls = self.calls.lock().unwrap();
                calls.push((body.to_vec(), nonce.to_owned()));
                calls.len()
            };
            let delay = *self.delay.lock().unwrap();
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            if *self.swap_after.lock().unwrap() == Some(n) {
                self.identity.lock().unwrap()["artifacts"][0]["sha256"] = json!(hex32(77));
            }
            let usage = json!({"prompt_tokens": 12, "completion_tokens": 3});
            match route {
                Route::Provider { .. } => Ok(Response {
                    status: 200,
                    headers: vec![],
                    body: self
                        .stating(
                            json!({
                                "model": "served-model-2026", "system_fingerprint": "fp_abc",
                                "choices": [{"message": {"content": format!("answer {n}")}, "finish_reason": "stop"}],
                                "usage": usage,
                            }),
                            provider_identity(),
                        )
                        .to_string()
                        .into_bytes(),
                }),
                Route::Engine { model, .. } => {
                    let run = json!({
                        "input_ids_sha256": hex32(1), "output_ids_sha256": hex32(n as u8),
                        "sampling_sha256": hex32(7), "prompt_tokens": 12, "output_tokens": 3,
                        "rounds": 1, "unhashed_input": false, "identity_sha256": hex32(13),
                    });
                    let reply = self
                        .stating(
                            json!({
                                "choices": [{"message": {"content": format!("answer {n}")}, "finish_reason": "stop"}],
                                "id":format!("req-{n}"),
                                "usage": usage, "timings": {"run": run, "execution": {
                                    "backend":"cuda", "first_token_us": 750, "token_span_us": 1200,
                                    "passes_requested":1, "passes_executed":1, "fell_back_to_baseline":false,
                                }},
                            }),
                            engine_identity(),
                        )
                        .to_string()
                        .into_bytes();
                    let plan = plan_of(|k| k.eq_ignore_ascii_case(NONCE_HEADER).then_some(nonce), body);
                    let origin = Origin { who: WHO, model: Some(model.as_str()), port: self.port, auth: None, generation: 1 };
                    let header = match self.attestor.record(&origin, &plan, &reply).await {
                        Ok(id) => (RECORD_HEADER.to_string(), hex::encode(id)),
                        Err(r) => (REFUSED_HEADER.to_string(), r.code().to_string()),
                    };
                    Ok(Response { status: 200, headers: vec![header], body: reply })
                }
            }
        })
    }

    fn line(&self, record: &str) -> Option<Value> {
        self.attestor.line(record)
    }
}

fn body_of(i: u8) -> String {
    json!({"model": "zen7", "messages": [{"role": "user", "content": format!("question {i}")}], "temperature": 0})
        .to_string()
}

fn item(i: u8) -> Value {
    json!({"item": format!("h{i}"), "nonce": hex32(i + 100), "body": body_of(i)})
}

fn engine_job(items: Vec<Value>) -> Value {
    json!({
        "v": 1, "eval": "ev_1", "arm": "a", "shard": 0,
        "route": {"kind": "engine", "model": "zen7", "checkpoint_sha256": hex32(9)},
        "items": items,
    })
}

#[test]
fn a_memory_item_requires_a_reservation_on_the_local_engine() {
    let mut sample = item(1);
    let mut body: Value = serde_json::from_str(sample["body"].as_str().unwrap()).unwrap();
    body["session_memory"] = json!({"mode":"off"});
    sample["body"] = body.to_string().into();
    let mut job = engine_job(vec![sample.clone()]);
    assert!(parse(&job).is_err());
    job["required_backend"] = json!("CUDA");
    job["memory_gb"] = json!(8);
    assert!(parse(&job).is_err());
    job["deadline"] = json!(super::super::now_secs() + 3600);
    job["expected"] = json!({
        "git_rev":"ab".repeat(20),"identity_sha256":hex32(13),
        "binary_sha256":hex32(14),"weights_sha256":hex32(1),
    });
    assert!(parse(&job).is_ok());
    job["memory_gb"] = json!(7);
    assert!(parse(&job).is_err());
    assert!(parse(&provider_job(vec![sample])).is_err());
}

fn provider_job(items: Vec<Value>) -> Value {
    json!({
        "v": 1, "eval": "ev_1", "arm": "b", "shard": 3,
        "route": {"kind": "provider", "provider": "acme", "model": "zen7"},
        "items": items,
    })
}

const QUICK: Duration = Duration::from_secs(5);

#[tokio::test]
async fn the_nonce_header_and_the_exact_body_reach_the_engine_and_the_ledger_line_comes_back() {
    let m = Stub::new().await;
    let job = engine_job(vec![item(1), item(2)]);

    let out = run(&m, &job, QUICK).await.unwrap();

    let calls = m.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 2);
    for (i, (body, nonce)) in calls.iter().enumerate() {
        let want = &job["items"][i];
        assert_eq!(
            body.as_slice(),
            want["body"].as_str().unwrap().as_bytes(),
            "the body is sent byte for byte"
        );
        assert_eq!(nonce, want["nonce"].as_str().unwrap());
    }
    let s = &out["samples"][0];
    assert_eq!(
        (
            s["item"].as_str(),
            s["completion"].as_str(),
            s["finish"].as_str()
        ),
        (Some("h1"), Some("answer 1"), Some("stop"))
    );
    assert_eq!(
        s["usage"],
        json!({"prompt_tokens": 12, "completion_tokens": 3})
    );
    assert_eq!(s["error"], "");
    let line = &s["attest"];
    assert_eq!(
        line["nonce"],
        hex32(101),
        "the line holds the nonce the job carried"
    );
    assert_eq!(line["record"].as_str().map(str::len), Some(64));
    assert!(line["prompt_hash"].is_string());
    let (item_digest, request_digest) = request_digests(calls[0].0.as_slice()).unwrap();
    assert_eq!(
        line["item_sha256"],
        hex::encode(item_digest),
        "the digests are of the body the job built"
    );
    assert_eq!(line["request_sha256"], hex::encode(request_digest));
    assert_eq!(line["base_model_sha256"], hex32(9));
    assert_eq!(line["runtime_measured"], true);
    assert_eq!(line["execution"]["request_id"], "req-1");
    assert_eq!(line["execution"]["first_token_us"], 750);
    assert_eq!(line["execution"]["token_span_us"], 1200);
    assert!(s["wall_us"].as_u64().is_some_and(|n| n > 0));
    use sha2::{Digest, Sha256};
    assert_eq!(
        line["execution"]["completion_sha256"],
        hex::encode(Sha256::digest(b"answer 1"))
    );
    assert!(!line.to_string().contains("answer 1"));
    assert_eq!(
        s["served_identity"],
        engine_identity(),
        "the reply's identity, as the engine wrote it"
    );
    assert_eq!(out["samples"][1]["served_identity"], engine_identity());
    assert!(
        out.get("served").is_none(),
        "who served is per sample, not per job"
    );
    assert_eq!(
        (
            out["v"].clone(),
            out["eval"].clone(),
            out["arm"].clone(),
            out["shard"].clone()
        ),
        (json!(1), json!("ev_1"), json!("a"), json!(0))
    );
}

#[tokio::test]
async fn a_checkpoint_other_than_the_pin_fails_the_job_before_any_generation() {
    let m = Stub::new().await;
    let mut job = engine_job(vec![item(1)]);
    job["route"]["checkpoint_sha256"] = json!(hex32(8));

    let err = run(&m, &job, QUICK).await.unwrap_err();

    assert!(err.starts_with("IdentityMismatch"), "{err}");
    assert_eq!(m.calls(), 0, "nothing was generated");
}

#[tokio::test]
async fn memory_rejects_a_different_engine_before_any_generation() {
    let m = Stub::new().await;
    let mut j = engine_job(vec![item(1)]);
    let mut body: Value = serde_json::from_str(j["items"][0]["body"].as_str().unwrap()).unwrap();
    body["session_memory"] = json!({"mode":"off"});
    j["items"][0]["body"] = body.to_string().into();
    j["memory_gb"] = json!(8);
    j["required_backend"] = json!("CUDA");
    j["deadline"] = json!(super::super::now_secs() + 60);
    j["expected"] = json!({
        "git_rev":"ab".repeat(20),"identity_sha256":hex32(13),
        "binary_sha256":hex32(15),"weights_sha256":hex32(1),
    });
    let err = run(&m, &j, QUICK).await.unwrap_err();
    assert!(err.starts_with("IdentityMismatch"), "{err}");
    assert_eq!(m.calls(), 0);
}

#[tokio::test]
async fn an_engine_that_changes_model_mid_job_returns_no_sample() {
    let m = Stub::new().await;
    *m.swap_after.lock().unwrap() = Some(2);

    let err = run(&m, &engine_job(vec![item(1), item(2), item(3)]), QUICK)
        .await
        .unwrap_err();

    assert!(err.starts_with("IdentityMismatch"), "{err}");
    assert!(err.contains("changed during the job"), "{err}");
    assert_eq!(
        m.calls(),
        2,
        "never send the third item to a changed engine"
    );
}

#[tokio::test]
async fn a_generation_the_ledger_refused_has_no_attest_and_says_why() {
    let m = Stub::new().await;
    // A body with no message cannot carry a nonce: the attestor refuses to bind it.
    let no_message = json!({"item": "h9", "nonce": hex32(109), "body": json!({"model": "zen7", "temperature": 0}).to_string()});

    let out = run(&m, &engine_job(vec![item(1), no_message]), QUICK).await.unwrap();

    assert!(out["samples"][0]["attest"].is_object());
    let refused = &out["samples"][1];
    assert!(refused["attest"].is_null());
    assert_eq!(refused["completion"], "answer 2", "the completion is still returned, unattested");
    assert!(refused["error"].as_str().unwrap().starts_with("attest refused"), "{refused}");
}

#[tokio::test]
async fn a_line_that_is_not_the_generations_is_not_returned() {
    struct Wrong(Stub);
    impl Local for Wrong {
        fn identity<'a>(&'a self, m: &'a str) -> Fut<'a, Result<Measured, String>> {
            self.0.identity(m)
        }
        fn chat<'a>(&'a self, r: &'a Route, b: &'a [u8], n: &'a str) -> Fut<'a, Result<Response, String>> {
            self.0.chat(r, b, n)
        }
        fn line(&self, record: &str) -> Option<Value> {
            self.0.line(record).map(|mut l| {
                l["nonce"] = json!(hex32(1));
                l
            })
        }
    }
    let m = Wrong(Stub::new().await);

    let out = run(&m, &engine_job(vec![item(1)]), QUICK).await.unwrap();

    assert!(out["samples"][0]["attest"].is_null());
    assert_eq!(out["samples"][0]["error"], "the ledger line is not this generation's");
}

#[tokio::test]
async fn a_provider_route_reports_the_served_model_and_fingerprint_and_has_no_attest() {
    let m = Stub::new().await;

    let out = run(&m, &provider_job(vec![item(1), item(2)]), QUICK).await.unwrap();

    assert_eq!(out["samples"][0]["served_identity"], provider_identity());
    assert_eq!(out["samples"][1]["served_identity"], provider_identity());
    assert!(out.get("served").is_none());
    assert!(out["samples"][0]["attest"].is_null());
    assert_eq!(out["samples"][0]["error"], "");
    assert_eq!(out["samples"][1]["completion"], "answer 2");
    assert_eq!(out["shard"], 3);
    assert_eq!(*m.identity_reads.lock().unwrap(), 0, "a provider is not measured by the local engine");
    assert!(m.calls.lock().unwrap().iter().all(|(_, nonce)| !nonce.is_empty()));
}

#[tokio::test]
async fn a_slow_item_is_a_timeout_not_a_hang() {
    let m = Stub::new().await;
    *m.delay.lock().unwrap() = Some(Duration::from_secs(30));

    let out = run(&m, &engine_job(vec![item(1)]), Duration::from_millis(50)).await.unwrap();

    assert_eq!(out["samples"][0]["error"], "timed out");
    assert!(out["samples"][0]["attest"].is_null());
}

#[tokio::test]
async fn a_job_the_contract_does_not_name_is_refused_without_running() {
    let m = Stub::new().await;
    let base = engine_job(vec![item(1)]);
    let mut cases: Vec<(&str, Value)> = vec![];
    let mut c = base.clone();
    c["v"] = json!(2);
    cases.push(("v is not 1", c));
    let mut c = base.clone();
    c.as_object_mut().unwrap().remove("v");
    cases.push(("no v", c));
    cases.push(("26 items", engine_job((0..26).map(item).collect())));
    cases.push(("no items", engine_job(vec![])));
    let mut c = base.clone();
    c["memory_gb"] = json!(0);
    c["required_backend"] = json!("CUDA");
    cases.push(("zero reservation", c.clone()));
    c["memory_gb"] = json!(8);
    c["required_backend"] = json!(["CUDA"]);
    cases.push(("bad backend", c));
    let mut c = engine_job(vec![item(1)]);
    c["items"][0]["body"] = json!("{not json");
    cases.push(("a body that is not JSON", c));
    let mut c = engine_job(vec![item(1)]);
    c["items"][0]["body"] = json!("[1,2]");
    cases.push(("a body that is not an object", c));
    let mut c = engine_job(vec![item(1)]);
    c["items"][0]["gold"] = json!("B");
    cases.push(("a gold answer on an item", c));
    let mut c = base.clone();
    c["gold"] = json!(["B"]);
    cases.push(("a gold answer on the job", c));
    let mut c = base.clone();
    c["expected"] = json!("B");
    cases.push(("an expected answer on the job", c));
    let mut c = base.clone();
    c["route"]["extra"] = json!(1);
    cases.push(("a route field outside the contract", c));
    let mut c = base.clone();
    c["items"][0]["nonce"] = json!("ABC");
    cases.push(("a nonce that is not 64 lowercase hex", c));
    cases.push(("a repeated nonce", engine_job(vec![item(1), {
        let mut dup = item(2);
        dup["nonce"] = item(1)["nonce"].clone();
        dup
    }])));
    cases.push(("a repeated item", engine_job(vec![item(1), item(1)])));
    let mut c = base.clone();
    c["items"][0]["body"] = json!(json!({"model": "other", "messages": []}).to_string());
    cases.push(("a body for another model", c));
    let mut c = base.clone();
    c["items"][0]["body"] = json!(json!({"model": "zen7", "stream": true, "messages": []}).to_string());
    cases.push(("a streaming body", c));
    let mut c = base.clone();
    c["route"]["kind"] = json!("local");
    cases.push(("an unknown route kind", c));
    let mut c = base.clone();
    c["route"]["checkpoint_sha256"] = json!("abc");
    cases.push(("a pin that is not a digest", c));
    let mut c = base.clone();
    c["eval"] = json!("ev/../x");
    cases.push(("an eval id that is not a plain identifier", c));
    cases.push(("input that is not an object", json!([1])));
    for (what, job) in cases {
        let err = run(&m, &job, QUICK).await.unwrap_err();
        assert!(err.starts_with("InvalidConfig"), "{what}: {err}");
    }
    assert_eq!(m.calls(), 0, "no refused job reached the engine");
    assert_eq!(*m.identity_reads.lock().unwrap(), 0, "and none read its identity");
}

#[tokio::test]
async fn fields_cloud_stamps_on_every_job_are_accepted_and_a_full_shard_runs() {
    let m = Stub::new().await;
    let mut job = engine_job((0..MAX_ITEMS as u8).map(item).collect());
    job["_submitter"] = json!("someone");

    let out = run(&m, &job, QUICK).await.unwrap();

    assert_eq!(out["samples"].as_array().unwrap().len(), MAX_ITEMS);
    let records: HashSet<_> = out["samples"].as_array().unwrap().iter().map(|s| s["attest"]["record"].as_str().unwrap().to_owned()).collect();
    assert_eq!(records.len(), MAX_ITEMS, "every generation has its own record");
}

/// Every key the result may carry outside the ledger line, which is hanzod's own record and
/// is returned as written. A score, a verdict or a gold answer is not among them.
fn assert_raw_only(v: &Value, path: &str) {
    const ALLOWED: &[&str] = &[
        "v", "eval", "arm", "shard", "samples", "item", "completion", "finish", "usage", "prompt_tokens",
        "completion_tokens", "attest", "error", "served_identity", "engine", "checkpoint_sha256", "adapter_sha256",
        "binary_sha256", "provider", "model", "fingerprint", "wall_us",
    ];
    match v {
        Value::Object(map) => {
            for (k, child) in map {
                assert!(ALLOWED.contains(&k.as_str()), "{path}.{k} is not a raw completion field");
                if k != "attest" {
                    assert_raw_only(child, &format!("{path}.{k}"));
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|c| assert_raw_only(c, path)),
        _ => {}
    }
}

#[tokio::test]
async fn the_result_is_completions_and_identity_and_no_grade() {
    let m = Stub::new().await;
    for job in [engine_job(vec![item(1)]), provider_job(vec![item(2)])] {
        let out = run(&m, &job, QUICK).await.unwrap();
        assert_raw_only(&out, "$");
        let text = out.to_string();
        for banned in ["score", "correct", "gold", "grade", "verdict", "accuracy"] {
            assert!(!text.contains(&format!("\"{banned}")), "{banned}");
        }
    }
}

#[tokio::test]
async fn a_reply_without_a_valid_served_identity_is_an_error_sample_and_no_completion() {
    let m = Stub::new().await;
    let bad_engine = [
        None,
        Some(provider_identity()),
        Some(json!({"engine": {"checkpoint_sha256": hex32(10).to_uppercase()}})),
        Some(json!({"engine": {"checkpoint_sha256": "abc"}})),
        Some(json!({"engine": {}})),
        Some(json!({"engine": {"checkpoint_sha256": hex32(9), "extra": hex32(1)}})),
        Some(json!({"engine": {"checkpoint_sha256": hex32(9), "adapter_sha256": "no"}})),
        Some(json!({"engine": {"checkpoint_sha256": hex32(9)}, "provider": {"provider": "p", "model": "m"}})),
        Some(json!("engine")),
        Some(json!(null)),
    ];
    for state in bad_engine {
        m.state(state.clone());
        let out = run(&m, &engine_job(vec![item(1)]), QUICK).await.unwrap();
        let s = &out["samples"][0];
        assert_eq!(s["error"], "no served_identity", "{state:?}");
        assert_eq!((s["completion"].as_str(), s["finish"].as_str()), (Some(""), Some("")), "{state:?}");
        assert!(s["attest"].is_null() && s["served_identity"].is_null(), "{state:?}");
    }
    let bad_provider = [
        None,
        Some(engine_identity()),
        Some(json!({"provider": {"provider": "acme"}})),
        Some(json!({"provider": {"provider": "acme", "model": ""}})),
        Some(json!({"provider": {"provider": "acme", "model": "m", "fingerprint": ""}})),
        Some(json!({"provider": {"provider": "acme", "model": "m", "extra": "x"}})),
    ];
    for state in bad_provider {
        m.state(state.clone());
        let out = run(&m, &provider_job(vec![item(2)]), QUICK).await.unwrap();
        assert_eq!(out["samples"][0]["error"], "no served_identity", "{state:?}");
        assert_eq!(out["samples"][0]["completion"], "", "{state:?}");
    }
}

#[tokio::test]
async fn a_served_identity_is_passed_through_as_the_reply_wrote_it() {
    let m = Stub::new().await;
    let adapter = json!({"engine": {"checkpoint_sha256": hex32(9), "adapter_sha256": hex32(2), "binary_sha256": hex32(6)}});
    m.state(Some(adapter.clone()));
    let out = run(&m, &engine_job(vec![item(1)]), QUICK).await.unwrap();
    assert_eq!(out["samples"][0]["served_identity"], adapter);

    let bare = json!({"provider": {"provider": "acme", "model": "m-1"}});
    m.state(Some(bare.clone()));
    let out = run(&m, &provider_job(vec![item(2)]), QUICK).await.unwrap();
    assert_eq!(out["samples"][0]["served_identity"], bare, "no fingerprint is none, not an empty one");
}

#[tokio::test]
async fn a_generation_served_by_another_checkpoint_than_the_pin_fails_the_job() {
    let m = Stub::new().await;
    m.state(Some(json!({"engine": {"checkpoint_sha256": hex32(8)}})));

    let err = run(&m, &engine_job(vec![item(1)]), QUICK).await.unwrap_err();

    assert!(err.starts_with("IdentityMismatch"), "{err}");
}

#[test]
fn only_a_machines_own_pinned_lane_may_carry_an_eval_job() {
    let id = "dev_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    for suffix in ["", ".high", ".low"] {
        let q = format!("gpu:{id}{suffix}");
        assert_eq!(refusal(&q, Some(id)), None, "{q}");
        assert_eq!(refusal(&q, None), Some("eval_needs_pinned_lane"));
        let per_gpu = format!("gpu:{id}-gpu0{suffix}");
        assert_eq!(refusal(&per_gpu, Some(id)), None, "{per_gpu}");
        assert_eq!(refusal(&per_gpu, None), Some("eval_needs_pinned_lane"));
    }
    for no in [
        "gpu",
        "gpu:any",
        "gpu-jobs",
        "gpu:dev_bbb",
        "gpu:dgx",
        "queue:dgx.p4",
        "hanzod:dgx",
        "gpu:",
        "gpu:dev_aaa/x",
        "gpu:dev_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-gpu",
    ] {
        assert_eq!(refusal(no, Some(id)), Some("eval_needs_pinned_lane"), "{no}");
    }
}

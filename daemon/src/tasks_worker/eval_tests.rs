use super::*;
use crate::attest::{measure, plan_of, request_digests, Attestor, Origin};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::Mutex;

const DEVICE: &str = "dev_0123456789abcdef0123456789abcdef";
const SEED: &[u8; 32] = b"hanzo-eval-test-seed-not-a-key!!";

fn test_signer() -> Arc<Signer> {
    Arc::new(Signer::new(DEVICE.into(), Ed25519KeyPair::from_seed_unchecked(SEED).unwrap()).unwrap())
}

fn public() -> Vec<u8> {
    Ed25519KeyPair::from_seed_unchecked(SEED).unwrap().public_key().as_ref().to_vec()
}

/// The ids the stub engine generates for its `n`th reply.
fn ids_of(n: usize) -> Vec<u32> {
    vec![n as u32, 1000 + n as u32, 70_000, u32::MAX]
}

/// What a reply's `run` says of the generated ids.
#[derive(Clone, Copy)]
enum Reported {
    /// The ids, and the digest and count the engine measured of them.
    Honest,
    /// No ids at all: the engine only measures.
    Missing,
    /// Ids that are not the ones the engine measured.
    Forged,
    /// Ids that are fewer than the engine counted.
    Short,
}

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
    /// What the replies state as `served_identity`: None is the engine's own,
    /// Some(None) is none at all, Some(Some(v)) is `v`.
    served: Mutex<Option<Option<Value>>>,
    reported: Mutex<Reported>,
    /// The device key, or why there is none.
    signer: Mutex<Result<Arc<Signer>, String>>,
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
            reported: Mutex::new(Reported::Honest),
            signer: Mutex::new(Ok(test_signer())),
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

impl Local for Stub {
    fn identity<'a>(&'a self, _model: &'a str) -> Fut<'a, Result<Measured, String>> {
        Box::pin(async move {
            *self.identity_reads.lock().unwrap() += 1;
            measure(&self.identity.lock().unwrap()).map_err(|r| r.reason())
        })
    }

    fn chat<'a>(&'a self, body: &'a [u8], nonce: &'a str) -> Fut<'a, Result<Response, String>> {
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
            let usage = json!({"prompt_tokens": 12, "completion_tokens": 4});
            let ids = ids_of(n);
            let mut run = json!({
                "input_ids_sha256": hex32(1), "output_ids_sha256": hex::encode(engine_output_ids_sha256(&ids)),
                "sampling_sha256": hex32(7), "prompt_tokens": 12, "output_tokens": ids.len(),
                "rounds": 1, "unhashed_input": false, "output_ids": ids,
            });
            match *self.reported.lock().unwrap() {
                Reported::Honest => {}
                Reported::Missing => {
                    run.as_object_mut().unwrap().remove("output_ids");
                }
                Reported::Forged => run["output_ids"] = json!(ids_of(n + 50)),
                Reported::Short => run["output_tokens"] = json!(ids.len() + 1),
            }
            let reply = self
                .stating(
                    json!({
                        "choices": [{"message": {"content": format!("answer {n}")}, "finish_reason": "stop"}],
                        "usage": usage, "timings": {"run": run},
                    }),
                    engine_identity(),
                )
                .to_string()
                .into_bytes();
            let plan = plan_of(|k| k.eq_ignore_ascii_case(NONCE_HEADER).then_some(nonce), body);
            let origin = Origin { who: WHO, model: Some("zen7"), port: self.port, auth: None, generation: 1 };
            let header = match self.attestor.record(&origin, &plan, &reply).await {
                Ok(id) => (RECORD_HEADER.to_string(), hex::encode(id)),
                Err(r) => (REFUSED_HEADER.to_string(), r.code().to_string()),
            };
            Ok(Response { status: 200, headers: vec![header], body: reply })
        })
    }

    fn line(&self, record: &str) -> Option<Value> {
        self.attestor.line(record)
    }

    fn signer(&self) -> Result<Arc<Signer>, String> {
        self.signer.lock().unwrap().clone()
    }
}

/// The machine with the ledger line it hands back changed by `edit`.
struct Tamper(Stub, fn(&mut Value));

impl Local for Tamper {
    fn identity<'a>(&'a self, m: &'a str) -> Fut<'a, Result<Measured, String>> {
        self.0.identity(m)
    }
    fn chat<'a>(&'a self, b: &'a [u8], n: &'a str) -> Fut<'a, Result<Response, String>> {
        self.0.chat(b, n)
    }
    fn line(&self, record: &str) -> Option<Value> {
        self.0.line(record).map(|mut l| {
            (self.1)(&mut l);
            l
        })
    }
    fn signer(&self) -> Result<Arc<Signer>, String> {
        self.0.signer()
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

fn provider_job(items: Vec<Value>) -> Value {
    json!({
        "v": 1, "eval": "ev_1", "arm": "b", "shard": 3,
        "route": {"kind": "provider", "provider": "acme", "model": "zen7"},
        "items": items,
    })
}

/// The check cloud makes of a sample: the completion hashes to the signed digest and the
/// signature over the nine digests and the signer verifies under `public`. Written from the
/// contract and not from `attest::sign`.
fn verifies(public: &[u8], sample: &Value) -> bool {
    let a = &sample["attest"];
    let Some(completion) = sample["completion"].as_str() else { return false };
    if a["completion_sha256"] != hex::encode(Sha256::digest(completion.as_bytes())).as_str() {
        return false;
    }
    let mut m = b"hanzo/attest/line/v1\0".to_vec();
    for k in NINE {
        match a[k].as_str().and_then(|h| hex::decode(h).ok()).filter(|b| b.len() == 32) {
            Some(raw) => m.extend(raw),
            None => return false,
        }
    }
    let (Some(signer), Some(sig)) = (a["signer"].as_str(), a["sig"].as_str().and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())) else {
        return false;
    };
    m.extend(signer.as_bytes());
    a["alg"] == "ed25519" && a["signed"] == true && UnparsedPublicKey::new(&ED25519, public).verify(&m, &sig).is_ok()
}

/// The digests a signature covers, in order.
const NINE: [&str; 9] = [
    "record", "nonce", "item_sha256", "request_sha256", "prompt_hash", "input_ids_sha256", "base_model_sha256",
    "output_ids_sha256", "completion_sha256",
];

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
        assert_eq!(body.as_slice(), want["body"].as_str().unwrap().as_bytes(), "the body is sent byte for byte");
        assert_eq!(nonce, want["nonce"].as_str().unwrap());
    }
    let s = &out["samples"][0];
    assert_eq!((s["item"].as_str(), s["completion"].as_str(), s["finish"].as_str()), (Some("h1"), Some("answer 1"), Some("stop")));
    assert_eq!(s["usage"], json!({"prompt_tokens": 12, "completion_tokens": 4}));
    assert_eq!(s["error"], "");
    let line = &s["attest"];
    assert_eq!(line["nonce"], hex32(101), "the line holds the nonce the job carried");
    assert_eq!(line["record"].as_str().map(str::len), Some(64));
    assert!(line["prompt_hash"].is_string());
    let (item_digest, request_digest) = request_digests(calls[0].0.as_slice()).unwrap();
    assert_eq!(line["item_sha256"], hex::encode(item_digest), "the digests are of the body the job built");
    assert_eq!(line["request_sha256"], hex::encode(request_digest));
    assert_eq!(line["base_model_sha256"], hex32(9));
    assert!(verifies(&public(), s), "the sample verifies under the device's public key: {s}");
    assert_eq!(line["signer"], DEVICE);
    assert_eq!(line["alg"], "ed25519");
    assert_eq!(line["signed"], true);
    assert_eq!(s["served_identity"], engine_identity(), "the reply's identity, as the engine wrote it");
    assert_eq!(out["samples"][1]["served_identity"], engine_identity());
    assert!(out.get("served").is_none(), "who served is per sample, not per job");
    assert_eq!((out["v"].clone(), out["eval"].clone(), out["arm"].clone(), out["shard"].clone()), (json!(1), json!("ev_1"), json!("a"), json!(0)));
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
async fn an_engine_that_changes_model_mid_job_returns_no_sample() {
    let m = Stub::new().await;
    *m.swap_after.lock().unwrap() = Some(2);

    let err = run(&m, &engine_job(vec![item(1), item(2), item(3)]), QUICK).await.unwrap_err();

    assert!(err.starts_with("IdentityMismatch"), "{err}");
    assert!(err.contains("changed during the job"), "{err}");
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
    let m = Tamper(Stub::new().await, |l| l["nonce"] = json!(hex32(1)));

    let out = run(&m, &engine_job(vec![item(1)]), QUICK).await.unwrap();

    assert!(out["samples"][0]["attest"].is_null());
    assert_eq!(out["samples"][0]["error"], "the ledger line is not this generation's");
}

#[tokio::test]
async fn a_route_that_is_not_the_engine_is_not_served_and_nothing_runs() {
    let m = Stub::new().await;
    let mut other = provider_job(vec![item(1), item(2)]);
    let mut bare = provider_job(vec![item(1), item(2)]);
    bare["route"] = json!({"kind": "gateway"});
    other["route"]["kind"] = json!("local");
    for job in [provider_job(vec![item(1), item(2)]), other, bare] {
        let out = run(&m, &job, QUICK).await.unwrap();

        let want = |h: &str| json!({
            "item": h, "completion": "", "finish": "", "usage": {"prompt_tokens": 0, "completion_tokens": 0},
            "served_identity": null, "attest": null, "error": "route not served",
        });
        assert_eq!(out["samples"], json!([want("h1"), want("h2")]));
        assert_eq!((out["v"].clone(), out["eval"].clone(), out["shard"].clone()), (json!(1), json!("ev_1"), json!(3)));
    }
    assert_eq!(m.calls(), 0, "no generation was asked for");
    assert_eq!(*m.identity_reads.lock().unwrap(), 0, "the engine was not measured");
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
    c["route"]["kind"] = json!(3);
    cases.push(("a route kind that is not a string", c));
    let mut c = base.clone();
    c["route"].as_object_mut().unwrap().remove("kind");
    cases.push(("no route kind", c));
    let mut c = base.clone();
    c["route"].as_object_mut().unwrap().remove("model");
    cases.push(("an engine route with no model", c));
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
    assert!(out["samples"].as_array().unwrap().iter().all(|s| verifies(&public(), s)), "every sample is signed");
    let records: HashSet<_> = out["samples"].as_array().unwrap().iter().map(|s| s["attest"]["record"].as_str().unwrap().to_owned()).collect();
    assert_eq!(records.len(), MAX_ITEMS, "every generation has its own record");
}

/// Every key the result may carry outside the ledger line, which is hanzod's own record and
/// is returned as written. A score, a verdict or a gold answer is not among them.
fn assert_raw_only(v: &Value, path: &str) {
    const ALLOWED: &[&str] = &[
        "v", "eval", "arm", "shard", "samples", "item", "completion", "finish", "usage", "prompt_tokens",
        "completion_tokens", "attest", "error", "served_identity", "engine", "checkpoint_sha256", "adapter_sha256",
        "binary_sha256",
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
        Some(json!({"provider": {"provider": "acme", "model": "served-model-2026", "fingerprint": "fp_abc"}})),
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
}

#[tokio::test]
async fn a_served_identity_is_passed_through_as_the_reply_wrote_it() {
    let m = Stub::new().await;
    let adapter = json!({"engine": {"checkpoint_sha256": hex32(9), "adapter_sha256": hex32(2), "binary_sha256": hex32(6)}});
    m.state(Some(adapter.clone()));
    let out = run(&m, &engine_job(vec![item(1)]), QUICK).await.unwrap();
    assert_eq!(out["samples"][0]["served_identity"], adapter);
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
    for ok in ["gpu:dev_aaa", "gpu:dev_aaa.high", "gpu:dev_aaa.low", "gpu:dgx"] {
        assert_eq!(refusal(ok, "dev_aaa", "dgx"), None, "{ok}");
    }
    for no in ["gpu-jobs", "gpu:dev_bbb", "gpu:dev_aaa.normal", "queue:dgx.p4", "hanzod:dgx", "gpu:", "gpu:dev_aaa/x"] {
        assert_eq!(refusal(no, "dev_aaa", "dgx"), Some("eval_needs_pinned_lane"), "{no}");
    }
}

#[tokio::test]
async fn nothing_but_a_signed_line_is_returned_as_an_attest() {
    let m = Stub::new().await;
    let out = run(&m, &engine_job(vec![item(1), item(2), item(3)]), QUICK).await.unwrap();
    for (i, s) in out["samples"].as_array().unwrap().iter().enumerate() {
        let a = &s["attest"];
        assert_eq!((a["signed"].clone(), a["alg"].clone(), a["signer"].clone()), (json!(true), json!("ed25519"), json!(DEVICE)));
        assert!(verifies(&public(), s), "{s}");
        let sig = URL_SAFE_NO_PAD.decode(a["sig"].as_str().unwrap()).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(!a["sig"].as_str().unwrap().contains('='), "unpadded base64url");

        let mut want = Sha256::new();
        want.update(b"hanzo/attest/output/v1\0");
        for id in ids_of(i + 1) {
            want.update(id.to_le_bytes());
        }
        assert_eq!(a["output_ids_sha256"], hex::encode(want.finalize()).as_str(), "the ids the engine generated, not the text's");
        assert_eq!(a["engine_output_ids_sha256"], hex::encode(engine_output_ids_sha256(&ids_of(i + 1))).as_str());
        assert_eq!(a["completion_sha256"], hex::encode(Sha256::digest(format!("answer {}", i + 1).as_bytes())).as_str());
    }
}

#[tokio::test]
async fn changing_any_signed_digest_the_signer_or_the_completion_breaks_the_sample() {
    let m = Stub::new().await;
    let out = run(&m, &engine_job(vec![item(1)]), QUICK).await.unwrap();
    let s = &out["samples"][0];
    assert!(verifies(&public(), s));

    for k in NINE {
        let mut other = s.clone();
        let mut flipped = other["attest"][k].as_str().unwrap().to_owned();
        flipped.replace_range(..1, if flipped.starts_with('0') { "1" } else { "0" });
        other["attest"][k] = json!(flipped);
        assert!(!verifies(&public(), &other), "{k} is covered");
    }
    let mut other = s.clone();
    other["attest"]["signer"] = json!("dev_0123456789abcdef0123456789abcde0");
    assert!(!verifies(&public(), &other), "the signer is covered");
    let mut other = s.clone();
    other["completion"] = json!("answer 2");
    assert!(!verifies(&public(), &other), "the completion is covered");
    let mut other = s.clone();
    other["attest"]["completion_sha256"] = json!(hex::encode(Sha256::digest(b"answer 2")));
    assert!(!verifies(&public(), &other), "a digest swapped to match another text does not carry the signature");
    let stranger = Ed25519KeyPair::from_seed_unchecked(&[4u8; 32]).unwrap();
    assert!(!verifies(stranger.public_key().as_ref(), s), "another key does not verify it");
}

#[tokio::test]
async fn a_host_with_no_key_signs_nothing_and_generates_nothing() {
    let m = Stub::new().await;
    *m.signer.lock().unwrap() = Err("reading the device key /x: not found".into());

    let out = run(&m, &engine_job(vec![item(1), item(2)]), QUICK).await.unwrap();

    for (i, s) in out["samples"].as_array().unwrap().iter().enumerate() {
        assert_eq!(s["item"], format!("h{}", i + 1));
        assert_eq!(s["error"], "no device key: reading the device key /x: not found");
        assert!(s["attest"].is_null());
        assert_eq!(s["completion"], "");
    }
    assert_eq!(m.calls(), 0, "no nonce was spent on a line that could not be signed");
}

#[tokio::test]
async fn a_line_that_cannot_be_signed_is_an_error_sample_with_no_attest() {
    let cases: [(&str, fn(&mut Value)); 4] = [
        ("prompt_hash", |l| {
            l.as_object_mut().unwrap().remove("prompt_hash");
        }),
        ("item_sha256", |l| l["item_sha256"] = Value::Null),
        ("input_ids_sha256", |l| l["input_ids_sha256"] = json!(hex32(0xab).to_uppercase())),
        ("request_sha256", |l| l["request_sha256"] = json!("abc")),
    ];
    for (field, edit) in cases {
        let m = Tamper(Stub::new().await, edit);

        let out = run(&m, &engine_job(vec![item(1)]), QUICK).await.unwrap();

        let s = &out["samples"][0];
        assert!(s["attest"].is_null(), "{field}: {s}");
        assert!(s["error"].as_str().unwrap().starts_with("not signed"), "{field}: {s}");
        assert!(s["error"].as_str().unwrap().contains(field), "{field}: {s}");
        assert_eq!(s["completion"], "answer 1", "the completion is still returned, unattested");
    }
}

#[tokio::test]
async fn ids_the_engine_did_not_report_or_did_not_measure_are_not_signed() {
    for (reported, why) in [
        (Reported::Missing, "the engine did not report the generated token ids"),
        (Reported::Forged, "the reported token ids are not the ones the ledger line measured"),
        (Reported::Short, "the reported token ids are not as many as the ledger line counts"),
    ] {
        let m = Stub::new().await;
        *m.reported.lock().unwrap() = reported;

        let out = run(&m, &engine_job(vec![item(1)]), QUICK).await.unwrap();

        let s = &out["samples"][0];
        assert!(s["attest"].is_null(), "{why}: {s}");
        assert_eq!(s["error"], why);
        assert_eq!(s["completion"], "answer 1");
    }
}

#[tokio::test]
async fn ids_that_do_not_fit_a_u32_are_not_ids() {
    for bad in [json!([1, 4_294_967_296u64]), json!([1, -1]), json!([1, 1.5]), json!(["1"]), json!("1,2"), json!({"0": 1})] {
        let reply = json!({"timings": {"run": {"output_ids": bad}}}).to_string();
        assert_eq!(generated_ids(reply.as_bytes()), None, "{bad}");
    }
    let reply = json!({"usage": {"run": {"output_ids": [0u32, u32::MAX]}}}).to_string();
    assert_eq!(generated_ids(reply.as_bytes()), Some(vec![0, u32::MAX]));
    let long = json!({"timings": {"run": {"output_ids": vec![1u32; MAX_IDS + 1]}}}).to_string();
    assert_eq!(generated_ids(long.as_bytes()), None, "a reply cannot make this worker hold an unbounded list");
}

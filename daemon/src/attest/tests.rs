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

/// The `prompt_hash.cases` of gen `spec/fixtures/preimage.json`: nonce, run prompt digest,
/// prompt hash (none where a digest is not 64 lowercase hex).
const PROMPT_CASES: [(&str, &str, Option<&str>); 8] = [
    (
        "78377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb304",
        "72e90b12862b50c128997e1e01ade553ad9b68d2f3dff258a6605cd69437d59f",
        Some("9af8bb23a545b38deabc6c1dd3d6508f9d027414e63aaffe9629b1e2d638dc68"),
    ),
    (
        "e889d30b85421e8cc830d15f3b5008c1896600e9a9129e09bd301483cefe8981",
        "72e90b12862b50c128997e1e01ade553ad9b68d2f3dff258a6605cd69437d59f",
        Some("503f3093e2978c0923dd3aa387e6d3339aa38c34a3a8e344f8397faedb17c72d"),
    ),
    (
        "78377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb304",
        "6bfd1ce7c922fc52fb68feca20591a43900eb40711747f020eca11a801e1178a",
        Some("167a47b41a8fcf2a1160f5401eb6dd9dbd51fc8df69630fe3eae0eccf6b6b2c5"),
    ),
    (
        "78377B525757B494427F89014F97D79928F3938D14EB51E20FB5DEC9834EB304",
        "72e90b12862b50c128997e1e01ade553ad9b68d2f3dff258a6605cd69437d59f",
        None,
    ),
    (
        "78377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb3",
        "72e90b12862b50c128997e1e01ade553ad9b68d2f3dff258a6605cd69437d59f",
        None,
    ),
    (
        "0x377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb304",
        "72e90b12862b50c128997e1e01ade553ad9b68d2f3dff258a6605cd69437d59f",
        None,
    ),
    ("78377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb304", "", None),
    ("", "72e90b12862b50c128997e1e01ade553ad9b68d2f3dff258a6605cd69437d59f", None),
];
const NONCE: &str = PROMPT_CASES[0].0;
/// The engine digest of case 0: the ids `[1, 2, 3]`.
const PROMPT_DIGEST: &str = PROMPT_CASES[0].1;

#[test]
fn the_prompt_hash_is_the_one_gen_defines() {
    for (nonce, run_prompt, want) in PROMPT_CASES {
        let got = digest(nonce).ok().zip(digest(run_prompt).ok()).map(|(n, r)| hex::encode(prompt_hash(&n, &r)));
        assert_eq!(got.as_deref(), want, "{nonce} {run_prompt}");
    }
}

fn plan_headers<'a>(
    item: Option<&'a str>,
    config: Option<&'a str>,
    nonce: Option<&'a str>,
) -> impl Fn(&str) -> Option<&'a str> {
    move |k| match k {
        ITEM_HEADER => item,
        CONFIG_HEADER => config,
        NONCE_HEADER => nonce,
        _ => None,
    }
}

#[test]
fn a_plan_is_the_headers_that_are_digests_and_nothing_else_enters_the_hash() {
    assert_eq!(plan_of(|_| None), Ok(Plan::default()));
    let p = plan_of(plan_headers(None, None, Some(&format!(" {NONCE} ")))).unwrap();
    assert_eq!(p.nonce, Some(digest(NONCE).unwrap()));
    assert_eq!((p.item, p.config), (None, None));
    let bad = ["".to_string(), "abc".to_string(), NONCE.to_uppercase(), format!("0x{}", &NONCE[2..])];
    for bad in &bad {
        for h in [ITEM_HEADER, CONFIG_HEADER, NONCE_HEADER] {
            let only = |k: &str| (k == h).then_some(bad.as_str());
            assert!(matches!(plan_of(only), Err(Refusal::Malformed(_))), "{h} {bad}");
        }
    }
}

#[test]
fn the_nonce_and_the_ids_each_make_a_different_prompt() {
    let (n, r) = (digest(NONCE).unwrap(), digest(PROMPT_DIGEST).unwrap());
    assert_ne!(prompt_hash(&n, &r), prompt_hash(&[1u8; 32], &r));
    assert_ne!(prompt_hash(&n, &r), prompt_hash(&n, &[2u8; 32]));
}

#[test]
fn the_config_hash_moves_with_the_sampler_and_with_each_root() {
    let m = measure(&identity()).unwrap();
    let run = parse_run(&run_json(1, 2)).unwrap();
    let base = config_hash(&m, &run);
    assert_ne!(base, config_hash(&m, &Run { sampling: [1u8; 32], ..run.clone() }));
    for moved in [
        Measured { weights: [1u8; 32], ..m.clone() },
        Measured { tokenizer: [1u8; 32], ..m.clone() },
        Measured { config: [1u8; 32], ..m.clone() },
        Measured { quant: [1u8; 32], ..m.clone() },
    ] {
        assert_ne!(base, config_hash(&moved, &run));
    }
    let other_prompt = parse_run(&run_json(9, 2)).unwrap();
    assert_eq!(base, config_hash(&m, &other_prompt), "the prompt is not the arm");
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

/// A run whose prompt digest is the engine digest of gen's case 0.
fn run_of_case() -> Value {
    let mut r = run_json(1, 2);
    r["input_ids_sha256"] = json!(PROMPT_DIGEST);
    r
}

fn reply(run: &Value) -> Vec<u8> {
    json!({"choices": [{"message": {"content": "secret answer"}}], "timings": {"run": run}}).to_string().into_bytes()
}

fn with_nonce(nonce: &str) -> Result<Plan, Refusal> {
    plan_of(plan_headers(None, None, Some(nonce)))
}

fn origin(port: u16) -> Origin<'static> {
    Origin { who: "hanzo/ada", model: Some("zen7"), port, auth: None, generation: 1 }
}

#[tokio::test]
async fn a_generation_is_recorded_with_hashes_and_no_text() {
    let port = engine_serving(identity().to_string()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let body = reply(&run_of_case());

    let id = a.record(&origin(port), &with_nonce(NONCE), &body).await.unwrap();

    let lines = ledger_lines(&path);
    assert_eq!(lines.len(), 1);
    let e = &lines[0];
    assert_eq!(e["action"], "engine.attest");
    assert_eq!(e["who"], "hanzo/ada");
    assert_eq!(e["recorded"], true);
    assert!(e.get("attested").is_none());
    assert_eq!((e["git_rev"].as_str(), e["git_dirty"].as_bool()), (Some("54067edc0"), Some(false)));
    assert_eq!(e["record"], hex::encode(id));
    assert_eq!(e["nonce"], NONCE);
    assert_eq!(e["prompt_hash"], PROMPT_CASES[0].2.unwrap(), "the spec's hash, from the engine's digest");
    assert_eq!(e["input_ids_sha256"], PROMPT_DIGEST);
    assert_eq!(e["output_ids_sha256"], hex32(2));
    assert_eq!(e["sampling_sha256"], hex32(7));
    assert!(e["config_hash"].is_string());
    assert!(e["tee_quote"].is_null());
    assert!(!std::fs::read_to_string(&path).unwrap().contains("secret answer"));
    assert_eq!(ledger::verify(&path), Ok(1));
}

#[tokio::test]
async fn a_generation_without_a_nonce_is_recorded_with_no_prompt_hash() {
    let port = engine_serving(identity().to_string()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let origin = Origin { who: "w", model: None, port, auth: None, generation: 1 };
    let body = json!({"timings": {"run": run_json(1, 2)}}).to_string();

    a.record(&origin, &Ok(Plan::default()), body.as_bytes()).await.unwrap();
    a.record(&origin, &Ok(Plan::default()), body.as_bytes()).await.unwrap();
    let bad = Err(Refusal::Malformed("digest `abc`".into()));
    assert!(matches!(a.record(&origin, &bad, body.as_bytes()).await, Err(Refusal::Malformed(_))));

    let lines = ledger_lines(&path);
    assert_eq!(lines[0]["recorded"], true);
    assert!(lines[0]["prompt_hash"].is_null() && lines[0]["nonce"].is_null());
    assert_eq!(lines[2]["recorded"], false);
}

#[tokio::test]
async fn a_forged_item_or_config_header_is_refused_and_a_true_one_is_not() {
    let port = engine_serving(identity().to_string()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let body = reply(&run_of_case());
    let forged = hex32(0xee);
    let true_config = hex::encode(config_hash(
        &measure(&identity()).unwrap(),
        &parse_run(&run_of_case()).unwrap(),
    ));

    for (item, config, field) in [
        (Some(forged.as_str()), None, "item_input_sha256"),
        (None, Some(forged.as_str()), "config_hash"),
        (Some(PROMPT_DIGEST), Some(forged.as_str()), "config_hash"),
        (Some(forged.as_str()), Some(true_config.as_str()), "item_input_sha256"),
    ] {
        let plan = plan_of(plan_headers(item, config, Some(NONCE)));
        assert_eq!(a.record(&origin(port), &plan, &body).await, Err(Refusal::Mismatch(field.into())));
    }
    let lines = ledger_lines(&path);
    assert_eq!(lines.len(), 4);
    assert!(lines.iter().all(|l| l["recorded"] == false && l["reason"].as_str().unwrap().starts_with("mismatch: ")));
    assert!(lines.iter().all(|l| l.get("record").is_none() && l.get("nonce").is_none()));

    // What was refused spent no nonce: the true claims, same nonce, record.
    let plan = plan_of(plan_headers(Some(PROMPT_DIGEST), Some(true_config.as_str()), Some(NONCE)));
    assert!(a.record(&origin(port), &plan, &body).await.is_ok());
}

#[tokio::test]
async fn a_nonce_is_spent_by_the_record_that_carries_it_across_a_restart() {
    let port = engine_serving(identity().to_string()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let body = reply(&run_of_case());
    let other = hex32(0x42);

    let a = Attestor::new(path.clone());
    assert!(a.record(&origin(port), &with_nonce(NONCE), &body).await.is_ok());
    assert_eq!(a.record(&origin(port), &with_nonce(NONCE), &body).await, Err(Refusal::Reused));
    assert!(a.record(&origin(port), &with_nonce(&other), &body).await.is_ok(), "another nonce is free");

    // The same nonce, another tenant, the same prompt: still spent.
    let thief = Origin { who: "hanzo/eve", ..origin(port) };
    assert_eq!(a.record(&thief, &with_nonce(NONCE), &body).await, Err(Refusal::Reused));

    // After a restart the set is read back from the file.
    let a = Attestor::new(path.clone());
    assert_eq!(a.record(&origin(port), &with_nonce(NONCE), &body).await, Err(Refusal::Reused));
    assert_eq!(a.record(&origin(port), &with_nonce(&other), &body).await, Err(Refusal::Reused));

    let lines = ledger_lines(&path);
    let reasons: Vec<_> = lines.iter().filter(|l| l["recorded"] == false).map(|l| l["reason"].as_str().unwrap()).collect();
    assert_eq!(reasons, ["reused-nonce"; 4]);
    assert_eq!(lines.iter().filter(|l| l["recorded"] == true).count(), 2);
    assert_eq!(ledger::verify(&path), Ok(6));
}

#[tokio::test]
async fn the_declared_tier_is_not_a_hardware_attestation() {
    let port = engine_serving(identity().to_string()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    // A host that says it is confidential, as nvidia-smi on the PATH would let it say.
    *a.tier.lock().unwrap() = Some((1, "confidential-tee-io".into()));

    a.record(&origin(port), &with_nonce(NONCE), &reply(&run_of_case())).await.unwrap();

    let e = &ledger_lines(&path)[0];
    assert_eq!(e["declared_tier"], "confidential-tee-io");
    assert_eq!(e["hardware_attested"], false);
    assert!(e["tee_quote"].is_null());
    assert!(e.get("tier").is_none());
}

#[tokio::test]
async fn an_edited_line_breaks_the_chain_and_a_broken_chain_is_not_extended() {
    let port = engine_serving(identity().to_string()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let body = reply(&run_of_case());
    for n in [NONCE.to_string(), hex32(0x42), hex32(0x43)] {
        a.record(&origin(port), &with_nonce(&n), &body).await.unwrap();
    }
    assert_eq!(ledger::verify(&path), Ok(3));

    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replacen(&hex::encode(measure(&identity()).unwrap().weights), &hex32(0), 1)).unwrap();
    assert_eq!(ledger::verify(&path), Err(2), "the line after the edit no longer links");

    let after = Attestor::new(path.clone());
    let r = after.record(&origin(port), &with_nonce(&hex32(0x44)), &body).await;
    assert!(matches!(r, Err(Refusal::Ledger(ref m)) if m.contains("line 2")), "{r:?}");
    assert_eq!(r.unwrap_err().code(), "ledger");
}

#[tokio::test]
async fn a_write_that_fails_returns_no_id_and_spends_no_nonce() {
    let port = engine_serving(identity().to_string()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let body = reply(&run_of_case());

    // A directory where the file must be: the open fails.
    std::fs::create_dir(&path).unwrap();
    let r = a.record(&origin(port), &with_nonce(NONCE), &body).await;
    assert!(matches!(r, Err(Refusal::Ledger(_))), "{r:?}");
    assert_eq!(r.unwrap_err().code(), "ledger");

    std::fs::remove_dir(&path).unwrap();
    assert!(a.record(&origin(port), &with_nonce(NONCE), &body).await.is_ok(), "the nonce was not spent");
    assert_eq!(ledger::verify(&path), Ok(1));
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
    let none = Ok(Plan::default());

    let port = engine_serving(identity().to_string()).await;
    let origin = Origin { who: "w", model: None, port, auth: None, generation: 1 };
    a.record(&origin, &none, body.as_bytes()).await.unwrap();

    // Same engine generation, new quantization: the record moves with it.
    let port = engine_serving(q4.to_string()).await;
    let origin = Origin { port, ..origin };
    a.record(&origin, &none, body.as_bytes()).await.unwrap();

    let lines = ledger_lines(&path);
    assert_ne!(lines[0]["quant_root"], lines[1]["quant_root"]);
    assert_ne!(lines[0]["config_hash"], lines[1]["config_hash"]);
    assert_eq!(lines[0]["weights_root"], lines[1]["weights_root"]);

    // An engine that does not answer cannot be measured.
    let dead = Origin { port: 1, ..origin };
    assert!(matches!(a.record(&dead, &none, body.as_bytes()).await, Err(Refusal::Engine(_))));
}

#[tokio::test]
async fn an_answer_that_cannot_be_recorded_is_still_noted_with_the_reason() {
    let mut unmeasured = identity();
    unmeasured["artifacts"] = json!([]);
    let port = engine_serving(unmeasured.to_string()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let origin = Origin { who: "w", model: None, port, auth: None, generation: 1 };
    let with_run = json!({"timings": {"run": run_json(1, 2)}}).to_string();
    let none = Ok(Plan::default());

    assert_eq!(a.record(&origin, &none, with_run.as_bytes()).await, Err(Refusal::Unmeasured));
    assert_eq!(a.record(&origin, &none, b"{\"choices\":[]}").await, Err(Refusal::NoRun));
    let mut media = run_json(1, 2);
    media["unhashed_input"] = json!(true);
    let media = json!({"timings": {"run": media}}).to_string();
    assert_eq!(a.record(&origin, &none, media.as_bytes()).await, Err(Refusal::Unhashed));

    let lines = ledger_lines(&path);
    let reasons: Vec<&str> = lines.iter().map(|l| l["reason"].as_str().unwrap()).collect();
    assert_eq!(reasons, ["unmeasured-model", "no-run-record", "unhashed-input"]);
    assert!(lines.iter().all(|l| l["recorded"] == false && l.get("record").is_none()));
}

use super::*;

fn hex32(byte: u8) -> String {
    hex::encode([byte; 32])
}

fn identity() -> Value {
    json!({
        "model_id": "zen7",
        "identity_sha256": hex32(10),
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
        "identity_sha256": hex32(10),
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

/// The `prompt_hash.cases` of gen `spec/fixtures/preimage.json`: nonce, input ids, item, request,
/// prompt hash (none where a digest is not 64 lowercase hex).
const PROMPT_CASES: [(&str, &str, &str, &str, Option<&str>); 12] = [
    (
        "78377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb304",
        "aa1faabc22f19ca121f34a3c029147c46f292a679893805f253c9b0939375889",
        "d80e7b6510b5552b5bbfe320b544c1b366d83b948016a017964e3c0d05044885",
        "3e6ed88b4f03618219346853a05c2cef39377a57e2fd1830520e681c80471e44",
        Some("a77486763164a5027ea8e4ec406fee1cc64148ef853b970a2aeb74a9e96ce658"),
    ),
    (
        "e889d30b85421e8cc830d15f3b5008c1896600e9a9129e09bd301483cefe8981",
        "aa1faabc22f19ca121f34a3c029147c46f292a679893805f253c9b0939375889",
        "d80e7b6510b5552b5bbfe320b544c1b366d83b948016a017964e3c0d05044885",
        "3e6ed88b4f03618219346853a05c2cef39377a57e2fd1830520e681c80471e44",
        Some("0f17044a1e5df88dbe22b3c1c5385610ef27321a20a011369d66abd70506ddca"),
    ),
    (
        "78377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb304",
        "b0af7b7be52d485eb8aae14ccdee784bf967196a5ae129c9e24c05ae88762033",
        "d80e7b6510b5552b5bbfe320b544c1b366d83b948016a017964e3c0d05044885",
        "3e6ed88b4f03618219346853a05c2cef39377a57e2fd1830520e681c80471e44",
        Some("363348244543e4d932dd467b3be89b2eb42aaef7ba094d7952facb5ba784a013"),
    ),
    (
        "78377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb304",
        "aa1faabc22f19ca121f34a3c029147c46f292a679893805f253c9b0939375889",
        "563fdc26ad431ede606743e1bdb3d76a27f65a81bd50ba9bde9cfe1f1b8b9426",
        "3e6ed88b4f03618219346853a05c2cef39377a57e2fd1830520e681c80471e44",
        Some("676fd6309e3efd8c4aee988817f249344734983e317c3229c7d21bb86f1ee137"),
    ),
    (
        "78377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb304",
        "aa1faabc22f19ca121f34a3c029147c46f292a679893805f253c9b0939375889",
        "d80e7b6510b5552b5bbfe320b544c1b366d83b948016a017964e3c0d05044885",
        "f88a646453e22bf527aa97f7c92d19a504dabd6edc7593b5ee406605d3da42d9",
        Some("ec0d468b039bc5fc34bb89b0541fec752007cf6dcf8c4dcf08d3c834f6e09505"),
    ),
    (
        "78377B525757B494427F89014F97D79928F3938D14EB51E20FB5DEC9834EB304",
        "aa1faabc22f19ca121f34a3c029147c46f292a679893805f253c9b0939375889",
        "d80e7b6510b5552b5bbfe320b544c1b366d83b948016a017964e3c0d05044885",
        "3e6ed88b4f03618219346853a05c2cef39377a57e2fd1830520e681c80471e44",
        None,
    ),
    (
        "78377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb3",
        "aa1faabc22f19ca121f34a3c029147c46f292a679893805f253c9b0939375889",
        "d80e7b6510b5552b5bbfe320b544c1b366d83b948016a017964e3c0d05044885",
        "3e6ed88b4f03618219346853a05c2cef39377a57e2fd1830520e681c80471e44",
        None,
    ),
    (
        "0x377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb304",
        "aa1faabc22f19ca121f34a3c029147c46f292a679893805f253c9b0939375889",
        "d80e7b6510b5552b5bbfe320b544c1b366d83b948016a017964e3c0d05044885",
        "3e6ed88b4f03618219346853a05c2cef39377a57e2fd1830520e681c80471e44",
        None,
    ),
    (
        "78377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb304",
        "",
        "d80e7b6510b5552b5bbfe320b544c1b366d83b948016a017964e3c0d05044885",
        "3e6ed88b4f03618219346853a05c2cef39377a57e2fd1830520e681c80471e44",
        None,
    ),
    (
        "78377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb304",
        "aa1faabc22f19ca121f34a3c029147c46f292a679893805f253c9b0939375889",
        "",
        "3e6ed88b4f03618219346853a05c2cef39377a57e2fd1830520e681c80471e44",
        None,
    ),
    (
        "78377b525757b494427f89014f97d79928f3938d14eb51e20fb5dec9834eb304",
        "aa1faabc22f19ca121f34a3c029147c46f292a679893805f253c9b0939375889",
        "d80e7b6510b5552b5bbfe320b544c1b366d83b948016a017964e3c0d05044885",
        "",
        None,
    ),
    (
        "",
        "aa1faabc22f19ca121f34a3c029147c46f292a679893805f253c9b0939375889",
        "d80e7b6510b5552b5bbfe320b544c1b366d83b948016a017964e3c0d05044885",
        "3e6ed88b4f03618219346853a05c2cef39377a57e2fd1830520e681c80471e44",
        None,
    ),
];
/// The `request.cases` of the same file: body, `item_sha256`, `request_sha256`.
const REQUEST_CASES: [(&str, Option<&str>, Option<&str>); 9] = [
    (
        r#"{"model":"zen7","messages":[{"role":"system","content":"Be brief."},{"role":"user","content":"Name a prime."}],"temperature":0,"max_tokens":16}"#,
        Some("814d88d692fa55003b05016a07056890906c6ef2254c18952a0c2d16057b6d45"),
        Some("afd995fa2c33a455daf8cae7aefa28a1a11cf3975e57e8598aace90978b78f1e"),
    ),
    (
        r#"{"model":"zen7","messages":[{"role":"system","content":"Be brief."},{"role":"user","content":"Name a prime."}],"temperature":0,"max_tokens":16,"stream":true,"stream_options":{"include_usage":true},"user":"someone"}"#,
        Some("814d88d692fa55003b05016a07056890906c6ef2254c18952a0c2d16057b6d45"),
        Some("afd995fa2c33a455daf8cae7aefa28a1a11cf3975e57e8598aace90978b78f1e"),
    ),
    (
        r#"{"model":"zen7","messages":[{"role":"system","content":"Be brief."},{"role":"user","content":"Name a prime."}],"temperature":0,"max_tokens":17}"#,
        Some("814d88d692fa55003b05016a07056890906c6ef2254c18952a0c2d16057b6d45"),
        Some("58eee0bb3e4dcd528fee4db0c7b0d9a762de181ecf6b0f985334274658b01e1b"),
    ),
    (
        r#"{"model":"zen7","messages":[{"role":"system","content":"Be terse."},{"role":"user","content":"Name a prime."}],"temperature":0,"max_tokens":16}"#,
        Some("814d88d692fa55003b05016a07056890906c6ef2254c18952a0c2d16057b6d45"),
        Some("d601537016a81e64e6c7c6d7201286bd39ecdcfa8e4794664217e6190e7c3756"),
    ),
    (
        r#"{"model":"zen7","messages":[{"role":"system","content":"Be brief."},{"role":"user","content":"Name a prime!"}],"temperature":0,"max_tokens":16}"#,
        Some("26b64da9728828638a0b7d916f6bdcf8f982ff4f773a1ea5470388e33f12e362"),
        Some("afd995fa2c33a455daf8cae7aefa28a1a11cf3975e57e8598aace90978b78f1e"),
    ),
    (
        r#"{"model":"zen7","messages":[{"role":"user","content":[{"type":"text","text":"caf\u00e9 \"quoted\"\n"}]}],"seed":7}"#,
        Some("5f365e5d3dcc2a9bfc05d4349f5457538d1aaf53077576f139575c4bd5e9fd7a"),
        Some("04286905bb5a59f16205985a044bd45f151bfaafe66bcf1e2e7a76c07010bea0"),
    ),
    (
        r#"{"model":"zen7","messages":[{"role":"user","content":"caf\u00e9 \"quoted\"\n\u0001"}],"seed":7}"#,
        Some("753f89b2637ab02adaedb8200ca381d1b10a8151dee99a93b481640dc824a9b4"),
        Some("04286905bb5a59f16205985a044bd45f151bfaafe66bcf1e2e7a76c07010bea0"),
    ),
    (
        r#"{"model":"zen7","messages":[]}"#,
        None,
        None,
    ),
    (
        r#"{"model":"zen7"}"#,
        None,
        None,
    ),
];
const NONCE: &str = PROMPT_CASES[0].0;
/// The engine's `input_ids_sha256` of the end-to-end run: the digest of the ids `[1, 2, 3]`.
const IDS: &str = PROMPT_CASES[0].1;
/// The first request case: item `814d88d6...`, request `afd995fa...`.
const BODY: &str = REQUEST_CASES[0].0;
/// `SHA-256("hanzo/attest/prompt/v1" || 0x00 || NONCE || IDS || item || request)` of `BODY`,
/// computed outside this crate.
const BODY_PROMPT_HASH: &str = "c55b874bbf709986ca389332515ca5482a698e885644491148cbe3f9d4f4dc5f";

fn hex_of(h: Option<Hash>) -> Option<String> {
    h.map(hex::encode)
}

#[test]
fn the_prompt_hash_is_the_one_gen_defines() {
    for (nonce, ids, item, request, want) in PROMPT_CASES {
        let [n, i, it, r] = [nonce, ids, item, request].map(|d| digest(d).ok());
        let got = n.zip(i).zip(it).zip(r).map(|(((n, i), it), r)| hex::encode(prompt_hash(&n, &i, &it, &r)));
        assert_eq!(got.as_deref(), want, "{nonce} {ids} {item} {request}");
    }
}

#[test]
fn the_request_digests_are_the_ones_gen_defines() {
    for (body, item, request) in REQUEST_CASES {
        let (got_item, got_request) = request_digests(body.as_bytes()).unzip();
        assert_eq!((hex_of(got_item).as_deref(), hex_of(got_request).as_deref()), (item, request), "{body}");
    }
    assert_eq!(request_digests(b"not json"), None);
    assert_eq!(request_digests(b"[]"), None);
    assert_eq!(request_digests(br#"{"model":"zen7","prompt":"x"}"#), None, "a completion has no message");
}

fn headers<'a>(pairs: Vec<(&'static str, &'a str)>) -> impl Fn(&str) -> Option<&'a str> {
    move |k| pairs.iter().find(|(name, _)| *name == k).map(|(_, v)| *v)
}

fn with_nonce(nonce: &str) -> Result<Plan, Refusal> {
    plan_of(headers(vec![(NONCE_HEADER, nonce)]), BODY.as_bytes())
}

#[test]
fn a_plan_is_the_nonce_header_and_the_digests_of_the_body() {
    let none = plan_of(|_| None, BODY.as_bytes()).unwrap();
    assert_eq!(none.nonce, None);
    assert_eq!(hex_of(none.item).as_deref(), REQUEST_CASES[0].1);
    assert_eq!(hex_of(none.request).as_deref(), REQUEST_CASES[0].2);

    let planned = with_nonce(&format!(" {NONCE} ")).unwrap();
    assert_eq!(planned, Plan { nonce: Some(digest(NONCE).unwrap()), ..none });

    let no_message = plan_of(headers(vec![(NONCE_HEADER, NONCE)]), br#"{"model":"zen7","prompt":"x"}"#).unwrap();
    assert_eq!((no_message.item, no_message.request), (None, None));
    assert!(no_message.nonce.is_some());

    let bad = ["".to_string(), "abc".to_string(), NONCE.to_uppercase(), format!("0x{}", &NONCE[2..])];
    for bad in &bad {
        assert!(matches!(with_nonce(bad), Err(Refusal::Malformed(_))), "{bad}");
    }
}

#[test]
fn a_caller_cannot_send_the_digests_that_enter_the_hash() {
    let forged = hex32(0xee);
    let claims = vec![
        (NONCE_HEADER, NONCE),
        ("x-hanzo-item-input-sha256", forged.as_str()),
        ("x-hanzo-request-sha256", forged.as_str()),
        ("x-hanzo-config-hash", forged.as_str()),
        ("x-hanzo-input-ids-sha256", forged.as_str()),
    ];
    assert_eq!(plan_of(headers(claims), BODY.as_bytes()), with_nonce(NONCE));
}

#[test]
fn a_request_that_is_not_the_planned_one_hashes_to_another_prompt() {
    let hash = |body: &str| {
        let p = plan_of(headers(vec![(NONCE_HEADER, NONCE)]), body.as_bytes()).unwrap();
        prompt_hash(&p.nonce.unwrap(), &digest(IDS).unwrap(), &p.item.unwrap(), &p.request.unwrap())
    };
    let planned = hash(BODY);
    assert_eq!(hex::encode(planned), BODY_PROMPT_HASH);
    assert_eq!(planned, hash(REQUEST_CASES[1].0), "stream, stream_options and user are not the question");
    for other in [2, 3, 4] {
        assert_ne!(planned, hash(REQUEST_CASES[other].0), "case {other}: sampling, system prompt, last message");
    }
    let p = plan_of(headers(vec![(NONCE_HEADER, NONCE)]), BODY.as_bytes()).unwrap();
    let (n, i, it, r) = (p.nonce.unwrap(), digest(IDS).unwrap(), p.item.unwrap(), p.request.unwrap());
    assert_ne!(planned, prompt_hash(&[1u8; 32], &i, &it, &r), "the nonce");
    assert_ne!(planned, prompt_hash(&n, &[1u8; 32], &it, &r), "the ids the engine read");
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

/// A run whose input digest is `IDS`.
fn run_of_case() -> Value {
    let mut r = run_json(1, 2);
    r["input_ids_sha256"] = json!(IDS);
    r
}

fn reply(run: &Value) -> Vec<u8> {
    json!({"choices": [{"message": {"content": "secret answer"}}], "timings": {"run": run}}).to_string().into_bytes()
}

const STAMP: Stamp = Stamp { port: Some(1), generation: 1, epoch: 0 };

/// A run bound to what the engine on `port` reports now.
async fn dispatched(port: u16) -> Result<Bound, Refusal> {
    bind(Stamp { port: Some(port), ..STAMP }, None, Some("zen7")).await
}

/// The reply of the run bound as `bound`, with the engine as it stood at dispatch.
fn origin(bound: &Result<Bound, Refusal>) -> Origin<'_> {
    Origin { who: "hanzo/ada", model: Some("zen7"), bound, now: bound.as_ref().map_or(STAMP, |b| b.stamp) }
}

#[tokio::test]
async fn a_generation_is_recorded_with_hashes_and_no_text() {
    let port = engine_serving(identity().to_string()).await;
    let bound = dispatched(port).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let body = reply(&run_of_case());

    let id = a.record(&origin(&bound), &with_nonce(NONCE), &body).await.unwrap();

    let lines = ledger_lines(&path);
    assert_eq!(lines.len(), 1);
    let e = &lines[0];
    assert_eq!(e["action"], "engine.attest");
    assert_eq!(e["who"], "hanzo/ada");
    assert_eq!(e["recorded"], true);
    assert!(e.get("attested").is_none());
    assert_eq!((e["git_rev"].as_str(), e["git_dirty"].as_bool()), (Some("54067edc0"), Some(false)));
    assert_eq!(e["record"], hex::encode(id));
    assert_eq!(e["identity_sha256"], hex32(10), "the identity the run was bound to at dispatch");
    assert_eq!(e["nonce"], NONCE);
    assert_eq!(e["prompt_hash"], BODY_PROMPT_HASH, "four digests: the nonce, the engine's ids, hanzod's item and request");
    assert_eq!(e["item_sha256"], REQUEST_CASES[0].1.unwrap());
    assert_eq!(e["request_sha256"], REQUEST_CASES[0].2.unwrap());
    assert_eq!(e["input_ids_sha256"], IDS);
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
    let bound = dispatched(port).await;
    let origin = Origin { who: "w", model: None, ..origin(&bound) };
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
async fn a_nonce_on_a_request_with_no_message_is_refused_and_spends_nothing() {
    let port = engine_serving(identity().to_string()).await;
    let bound = dispatched(port).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let body = reply(&run_of_case());
    let completion = br#"{"model":"zen7","prompt":"x"}"#;

    let planned = plan_of(headers(vec![(NONCE_HEADER, NONCE)]), completion);
    assert!(matches!(a.record(&origin(&bound), &planned, &body).await, Err(Refusal::Malformed(_))));
    // No nonce, no message: recorded, with no digests to bind.
    let unplanned = plan_of(|_| None, completion);
    assert!(a.record(&origin(&bound), &unplanned, &body).await.is_ok());
    // The nonce was not spent by the refusal: the request it was planned for takes it.
    assert!(a.record(&origin(&bound), &with_nonce(NONCE), &body).await.is_ok());

    let lines = ledger_lines(&path);
    assert_eq!(lines[0]["recorded"], false);
    assert!(lines[0].get("nonce").is_none());
    assert!(lines[1]["item_sha256"].is_null() && lines[1]["request_sha256"].is_null() && lines[1]["prompt_hash"].is_null());
    assert_eq!(lines[2]["nonce"], NONCE);
}

#[tokio::test]
async fn a_nonce_is_spent_by_the_record_that_carries_it_across_a_restart() {
    let port = engine_serving(identity().to_string()).await;
    let bound = dispatched(port).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let body = reply(&run_of_case());
    let other = hex32(0x42);

    let a = Attestor::new(path.clone());
    assert!(a.record(&origin(&bound), &with_nonce(NONCE), &body).await.is_ok());
    assert_eq!(a.record(&origin(&bound), &with_nonce(NONCE), &body).await, Err(Refusal::Reused));
    assert!(a.record(&origin(&bound), &with_nonce(&other), &body).await.is_ok(), "another nonce is free");

    // The same nonce, another tenant, the same prompt: still spent.
    let thief = Origin { who: "hanzo/eve", ..origin(&bound) };
    assert_eq!(a.record(&thief, &with_nonce(NONCE), &body).await, Err(Refusal::Reused));

    // After a restart the set is read back from the file.
    let a = Attestor::new(path.clone());
    assert_eq!(a.record(&origin(&bound), &with_nonce(NONCE), &body).await, Err(Refusal::Reused));
    assert_eq!(a.record(&origin(&bound), &with_nonce(&other), &body).await, Err(Refusal::Reused));

    let lines = ledger_lines(&path);
    let reasons: Vec<_> = lines.iter().filter(|l| l["recorded"] == false).map(|l| l["reason"].as_str().unwrap()).collect();
    assert_eq!(reasons, ["reused-nonce"; 4]);
    assert_eq!(lines.iter().filter(|l| l["recorded"] == true).count(), 2);
    assert_eq!(ledger::verify(&path), Ok(6));
}

#[tokio::test]
async fn the_declared_tier_is_not_a_hardware_attestation() {
    let port = engine_serving(identity().to_string()).await;
    let bound = dispatched(port).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    // A host that says it is confidential, as nvidia-smi on the PATH would let it say.
    *a.tier.lock().unwrap() = Some((1, "confidential-tee-io".into()));

    a.record(&origin(&bound), &with_nonce(NONCE), &reply(&run_of_case())).await.unwrap();

    let e = &ledger_lines(&path)[0];
    assert_eq!(e["declared_tier"], "confidential-tee-io");
    assert_eq!(e["hardware_attested"], false);
    assert!(e["tee_quote"].is_null());
    assert!(e.get("tier").is_none());
}

#[tokio::test]
async fn an_edited_line_breaks_the_chain_and_a_broken_chain_is_not_extended() {
    let port = engine_serving(identity().to_string()).await;
    let bound = dispatched(port).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let body = reply(&run_of_case());
    for n in [NONCE.to_string(), hex32(0x42), hex32(0x43)] {
        a.record(&origin(&bound), &with_nonce(&n), &body).await.unwrap();
    }
    assert_eq!(ledger::verify(&path), Ok(3));

    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replacen(&hex::encode(measure(&identity()).unwrap().weights), &hex32(0), 1)).unwrap();
    assert_eq!(ledger::verify(&path), Err(2), "the line after the edit no longer links");

    let after = Attestor::new(path.clone());
    let r = after.record(&origin(&bound), &with_nonce(&hex32(0x44)), &body).await;
    assert!(matches!(r, Err(Refusal::Ledger(ref m)) if m.contains("line 2")), "{r:?}");
    assert_eq!(r.unwrap_err().code(), "ledger");
}

#[tokio::test]
async fn a_write_that_fails_returns_no_id_and_spends_no_nonce() {
    let port = engine_serving(identity().to_string()).await;
    let bound = dispatched(port).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let body = reply(&run_of_case());

    // A directory where the file must be: the open fails.
    std::fs::create_dir(&path).unwrap();
    let r = a.record(&origin(&bound), &with_nonce(NONCE), &body).await;
    assert!(matches!(r, Err(Refusal::Ledger(_))), "{r:?}");
    assert_eq!(r.unwrap_err().code(), "ledger");

    std::fs::remove_dir(&path).unwrap();
    assert!(a.record(&origin(&bound), &with_nonce(NONCE), &body).await.is_ok(), "the nonce was not spent");
    assert_eq!(ledger::verify(&path), Ok(1));
}

#[tokio::test]
async fn the_identity_is_read_for_each_generation_so_a_requantized_model_is_seen() {
    let q4 = {
        let mut v = identity();
        v["quantization"] = json!("Q4K");
        v["identity_sha256"] = json!(hex32(11));
        v
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let body = json!({"timings": {"run": run_json(1, 2)}}).to_string();
    let mut requantized = run_json(1, 2);
    requantized["identity_sha256"] = json!(hex32(11));
    let requantized = json!({"timings": {"run": requantized}}).to_string();
    let none = Ok(Plan::default());

    let port = engine_serving(identity().to_string()).await;
    let bound = dispatched(port).await;
    let first = Origin { who: "w", model: None, ..origin(&bound) };
    a.record(&first, &none, body.as_bytes()).await.unwrap();

    // Same engine generation, new quantization: the next run is bound to it.
    let port = engine_serving(q4.to_string()).await;
    let bound = dispatched(port).await;
    let second = Origin { who: "w", model: None, ..origin(&bound) };
    a.record(&second, &none, requantized.as_bytes()).await.unwrap();

    let lines = ledger_lines(&path);
    assert_ne!(lines[0]["identity_sha256"], lines[1]["identity_sha256"]);
    assert_ne!(lines[0]["quant_root"], lines[1]["quant_root"]);
    assert_ne!(lines[0]["config_hash"], lines[1]["config_hash"]);
    assert_eq!(lines[0]["weights_root"], lines[1]["weights_root"]);

    // An engine that does not answer cannot be measured.
    let bound = dispatched(1).await;
    let dead = Origin { who: "w", model: None, ..origin(&bound) };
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
    let bound = dispatched(port).await;
    let origin = Origin { who: "w", model: None, ..origin(&bound) };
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

/// An engine that answers each connection with `status` and `body`.
async fn engine_answering(status: u16, body: &str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let body = body.to_string();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let r = format!(
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(r.as_bytes()).await;
        }
    });
    port
}

fn served_identity() -> Value {
    json!({
        "model_id": "zen7",
        "identity_sha256": hex32(1),
        "base_model_sha256": hex32(2),
        "binary_sha256": hex32(3),
        "runtime_state": ["unmeasured:imatrix"],
    })
}

#[test]
fn the_served_identity_is_what_the_engine_measured_and_nothing_declared() {
    let id = Identity::read(&served_identity(), 7).unwrap();
    assert_eq!(
        serde_json::to_value(&id).unwrap(),
        json!({
            "model_id": "zen7", "generation": 7, "identity_sha256": hex32(1),
            "base_model_sha256": hex32(2), "binary_sha256": hex32(3),
            "runtime_state": ["unmeasured:imatrix"],
        })
    );

    // A binary the engine could not read, and an engine older than `runtime_state`.
    let mut older = served_identity();
    older["binary_sha256"] = Value::Null;
    older.as_object_mut().unwrap().remove("runtime_state");
    let id = Identity::read(&older, 1).unwrap();
    assert_eq!((id.binary_sha256, id.runtime_state), (None, vec![]));

    // No digest is filled in for one the engine did not give.
    for field in ["identity_sha256", "base_model_sha256"] {
        let mut v = served_identity();
        v.as_object_mut().unwrap().remove(field);
        assert!(matches!(Identity::read(&v, 1), Err(Refusal::Malformed(_))), "{field}");
        v[field] = json!(null);
        assert!(matches!(Identity::read(&v, 1), Err(Refusal::Malformed(_))), "{field}");
    }
    let (upper, short) = ("A".repeat(64), "a".repeat(63));
    for bad in ["", "AB", upper.as_str(), short.as_str()] {
        let mut v = served_identity();
        v["identity_sha256"] = json!(bad);
        assert!(matches!(Identity::read(&v, 1), Err(Refusal::Malformed(_))), "{bad}");
        let mut v = served_identity();
        v["binary_sha256"] = json!(bad);
        assert!(matches!(Identity::read(&v, 1), Err(Refusal::Malformed(_))), "binary {bad}");
    }
    let mut v = served_identity();
    v["runtime_state"] = json!("unmeasured:imatrix");
    assert!(matches!(Identity::read(&v, 1), Err(Refusal::Malformed(_))));
}

#[tokio::test]
async fn the_engine_identity_read_is_bounded_and_names_what_went_wrong() {
    let ok = engine_answering(200, &served_identity().to_string()).await;
    assert_eq!(engine_identity(ok, None, None).await.unwrap(), served_identity());

    let unmeasured = engine_answering(409, r#"{"error":"unmeasured"}"#).await;
    assert_eq!(engine_identity(unmeasured, None, Some("zen7")).await, Err(Refusal::Unmeasured));
    let other = engine_answering(500, "{}").await;
    assert_eq!(engine_identity(other, None, None).await, Err(Refusal::Engine("identity answered 500".into())));
    let garbled = engine_answering(200, "not json").await;
    assert!(matches!(engine_identity(garbled, None, None).await, Err(Refusal::Engine(_))));
    assert!(matches!(engine_identity(1, None, None).await, Err(Refusal::Engine(_))));

    // An engine that takes the request and never answers.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent = l.local_addr().unwrap().port();
    let held = tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            open.push(s);
        }
    });
    let started = std::time::Instant::now();
    let err = engine_identity(silent, None, None).await.unwrap_err();
    assert!(matches!(&err, Refusal::Engine(m) if m.contains("no answer")), "{err:?}");
    assert!(started.elapsed() < IDENTITY_TIMEOUT + Duration::from_secs(2));
    held.abort();
}

#[tokio::test]
async fn a_model_the_engine_did_not_measure_is_recorded_as_unmeasured() {
    let port = engine_answering(409, r#"{"error":"unmeasured"}"#).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let body = json!({"timings": {"run": run_json(1, 2)}}).to_string();

    let bound = dispatched(port).await;
    let origin = Origin { who: "w", model: None, ..origin(&bound) };
    assert_eq!(a.record(&origin, &Ok(Plan::default()), body.as_bytes()).await, Err(Refusal::Unmeasured));
    assert_eq!(ledger_lines(&path)[0]["reason"], "unmeasured-model");
}

#[test]
fn the_run_keeps_the_identity_the_engine_stamped() {
    assert_eq!(parse_run(&run_json(1, 2)).unwrap().identity, hex32(10));
    let mut other = run_json(1, 2);
    other["identity_sha256"] = json!(hex32(20));
    assert_eq!(parse_run(&other).unwrap().identity, hex32(20));
    // A run that names no identity is bound to none.
    let mut r = run_json(1, 2);
    r.as_object_mut().unwrap().remove("identity_sha256");
    assert!(matches!(parse_run(&r), Err(Refusal::Malformed(_))));
    r["identity_sha256"] = json!("");
    assert!(matches!(parse_run(&r), Err(Refusal::Malformed(_))));
    r["identity_sha256"] = json!(7);
    assert!(matches!(parse_run(&r), Err(Refusal::Malformed(_))));
}

/// An engine that answers each connection with whatever `body` holds at that moment.
async fn engine_switchable(body: String) -> (u16, std::sync::Arc<Mutex<String>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let serving = std::sync::Arc::new(Mutex::new(body));
    let held = serving.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let body = held.lock().unwrap().clone();
            let r = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(r.as_bytes()).await;
        }
    });
    (port, serving)
}

#[tokio::test]
async fn a_run_is_recorded_under_the_identity_read_at_dispatch_never_one_read_after_the_reply() {
    let (port, serving) = engine_switchable(identity().to_string()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let bound = dispatched(port).await;

    // The engine's model changes after the request was dispatched and before its reply is recorded.
    let mut after = identity();
    after["identity_sha256"] = json!(hex32(20));
    after["artifacts"][0]["sha256"] = json!(hex32(21));
    *serving.lock().unwrap() = after.to_string();

    a.record(&origin(&bound), &with_nonce(NONCE), &reply(&run_of_case())).await.unwrap();

    let e = &ledger_lines(&path)[0];
    assert_eq!(e["identity_sha256"], hex32(10));
    assert_eq!(e["weights_root"], hex::encode(measure(&identity()).unwrap().weights));
    assert_ne!(e["weights_root"], hex::encode(measure(&after).unwrap().weights));
}

#[tokio::test]
async fn a_run_under_another_identity_than_the_dispatched_one_is_voided_and_spends_nothing() {
    let port = engine_serving(identity().to_string()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let bound = dispatched(port).await;

    // Stamped with another identity, with two (rounds under different models), and with none.
    for stamped in [json!(hex32(20)), json!(format!("{}+{}", hex32(10), hex32(20)))] {
        let mut run = run_of_case();
        run["identity_sha256"] = stamped;
        let r = a.record(&origin(&bound), &with_nonce(NONCE), &reply(&run)).await;
        assert!(matches!(r, Err(Refusal::Voided(_))), "{r:?}");
        assert_eq!(r.unwrap_err().code(), "voided");
    }
    let mut unstamped = run_of_case();
    unstamped.as_object_mut().unwrap().remove("identity_sha256");
    let r = a.record(&origin(&bound), &with_nonce(NONCE), &reply(&unstamped)).await;
    assert!(matches!(r, Err(Refusal::Malformed(_))), "{r:?}");

    let lines = ledger_lines(&path);
    assert_eq!(lines.len(), 3);
    for l in &lines {
        assert_eq!(l["recorded"], false);
        assert!(l.get("record").is_none() && l.get("weights_root").is_none() && l.get("identity_sha256").is_none());
    }
    assert!(lines[0]["reason"].as_str().unwrap().starts_with("voided: "));
    assert!(lines[1]["reason"].as_str().unwrap().starts_with("voided: "));
    // The nonce was not spent: the run that was dispatched takes it.
    assert!(a.record(&origin(&bound), &with_nonce(NONCE), &reply(&run_of_case())).await.is_ok());
}

#[tokio::test]
async fn a_run_whose_engine_moved_between_dispatch_and_reply_is_voided() {
    let port = engine_serving(identity().to_string()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attest");
    let a = Attestor::new(path.clone());
    let bound = dispatched(port).await;
    let at = bound.as_ref().unwrap().stamp;

    for moved in [
        Stamp { generation: at.generation + 1, ..at },
        Stamp { epoch: at.epoch + 1, ..at },
        Stamp { port: None, ..at },
        Stamp { port: Some(2), ..at },
    ] {
        let o = Origin { now: moved, ..origin(&bound) };
        let r = a.record(&o, &with_nonce(NONCE), &reply(&run_of_case())).await;
        assert!(matches!(r, Err(Refusal::Voided(_))), "{moved:?}: {r:?}");
    }
    let lines = ledger_lines(&path);
    assert_eq!(lines.len(), 4);
    assert!(lines.iter().all(|l| l["recorded"] == false && l.get("record").is_none()));
    assert_eq!(lines[0]["generation"], at.generation + 1);
    // Unmoved, the same run is recorded.
    assert!(a.record(&origin(&bound), &with_nonce(NONCE), &reply(&run_of_case())).await.is_ok());
}

#[tokio::test]
async fn a_run_is_not_bound_when_no_engine_is_named() {
    let r = bind(Stamp { port: None, ..STAMP }, None, None).await;
    assert!(matches!(r, Err(Refusal::Engine(_))), "{r:?}");
}

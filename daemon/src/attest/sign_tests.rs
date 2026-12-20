use super::*;
use crate::machine::Linked;

const VECTOR: &str = include_str!("testdata/line_v1.json");

fn vector() -> Value {
    serde_json::from_str(VECTOR).unwrap()
}

fn key(v: &Value) -> Ed25519KeyPair {
    let seed = hex::decode(v["seed_hex"].as_str().unwrap()).unwrap();
    Ed25519KeyPair::from_seed_unchecked(&seed).unwrap()
}

fn ids(v: &Value) -> Vec<u32> {
    v["output_ids"].as_array().unwrap().iter().map(|n| n.as_u64().unwrap() as u32).collect()
}

fn digests(v: &Value) -> Digests {
    let d = |k: &str| -> Hash { hex::decode(v["digests"][k].as_str().unwrap()).unwrap().try_into().unwrap() };
    Digests {
        record: d("record"),
        nonce: d("nonce"),
        item: d("item_sha256"),
        request: d("request_sha256"),
        prompt: d("prompt_hash"),
        input_ids: d("input_ids_sha256"),
        base_model: d("base_model_sha256"),
        output_ids: d("output_ids_sha256"),
        completion: d("completion_sha256"),
    }
}

/// The ledger line the vector's digests came from: what hanzod wrote, the engine's own digest
/// of the ids where `output_ids_sha256` is, and fields the signature does not cover.
fn line(v: &Value) -> Value {
    let mut l = v["digests"].clone();
    l.as_object_mut().unwrap().remove("completion_sha256");
    l["output_tokens"] = json!(ids(v).len());
    l["id"] = json!(7);
    l["action"] = json!("engine.attest");
    l
}

/// The engine's digest of `ids`, from the vector's own statement of it and nothing in the
/// signer: the tag, each id as u32 little-endian, the count as u64 little-endian.
fn engine_digest(ids: &[u32]) -> String {
    let mut preimage = b"hanzo/run/output-ids/v1".to_vec();
    for id in ids {
        preimage.extend(id.to_le_bytes());
    }
    preimage.extend((ids.len() as u64).to_le_bytes());
    hex::encode(Sha256::digest(&preimage))
}

fn verifies(public: &[u8], d: &Digests, signer: &str, sig: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, public).verify(&message(d, signer), sig).is_ok()
}

#[test]
fn the_golden_vector_is_what_the_code_computes() {
    let v = vector();
    let k = key(&v);
    assert_eq!(hex::encode(k.public_key().as_ref()), v["public_key_hex"]);
    let d = digests(&v);
    assert_eq!(hex::encode(completion_sha256(v["completion"].as_str().unwrap())), v["digests"]["completion_sha256"]);

    let m = message(&d, v["signer"].as_str().unwrap());
    assert_eq!(m.len(), 20 + 1 + 9 * 32 + 36);
    assert_eq!(hex::encode(&m), v["message_hex"]);
    assert_eq!(URL_SAFE_NO_PAD.encode(k.sign(&m).as_ref()), v["sig"], "Ed25519 is deterministic");
}

#[test]
fn the_vectors_output_digest_is_the_engines_formula_over_its_ids_and_count() {
    let v = vector();
    assert_eq!(v["output_ids_count"], ids(&v).len());
    assert_eq!(engine_digest(&ids(&v)), v["digests"]["output_ids_sha256"].as_str().unwrap());

    let preimage = hex::decode(v["output_ids_preimage_hex"].as_str().unwrap()).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&preimage)), v["digests"]["output_ids_sha256"].as_str().unwrap());
    assert_eq!(&preimage[..23], b"hanzo/run/output-ids/v1");
    assert_eq!(preimage.len(), 23 + 4 * ids(&v).len() + 8, "no separator after the tag");
    assert_eq!(&preimage[23..27], &ids(&v)[0].to_le_bytes());
    assert_eq!(&preimage[preimage.len() - 8..], &(ids(&v).len() as u64).to_le_bytes());
    assert_ne!(engine_digest(&[1, 258]), engine_digest(&[258, 1]), "order is covered");
    assert_ne!(engine_digest(&[]), engine_digest(&[0]), "a zero id is an id");
}

#[test]
fn signing_a_ledger_line_yields_the_vectors_attest() {
    let v = vector();
    let signer = Signer::new(v["signer"].as_str().unwrap().into(), key(&v)).unwrap();
    let got = signer.sign(&line(&v), v["completion"].as_str().unwrap()).unwrap();

    assert_eq!(got["output_ids_sha256"], v["digests"]["output_ids_sha256"], "the line's own, not another");
    for (k, want) in v["attest"].as_object().unwrap() {
        assert_eq!(&got[k], want, "{k}");
    }
    let mut bare = got.clone();
    for added in ["completion_sha256", "signer", "alg", "signed", "sig"] {
        bare.as_object_mut().unwrap().remove(added);
    }
    assert_eq!(bare, line(&v), "the line as written, and five fields beside it");
    assert_eq!(signer.sign(&line(&v), v["completion"].as_str().unwrap()).unwrap(), got);
}

#[test]
fn the_signature_verifies_and_no_one_input_can_change() {
    let v = vector();
    let k = key(&v);
    let public = k.public_key().as_ref().to_vec();
    let sig = URL_SAFE_NO_PAD.decode(v["sig"].as_str().unwrap()).unwrap();
    let signer = v["signer"].as_str().unwrap();
    let d = digests(&v);
    assert!(verifies(&public, &d, signer, &sig));

    let nine: [(&str, fn(&mut Digests) -> &mut Hash); 9] = [
        ("record", |d| &mut d.record),
        ("nonce", |d| &mut d.nonce),
        ("item_sha256", |d| &mut d.item),
        ("request_sha256", |d| &mut d.request),
        ("prompt_hash", |d| &mut d.prompt),
        ("input_ids_sha256", |d| &mut d.input_ids),
        ("base_model_sha256", |d| &mut d.base_model),
        ("output_ids_sha256", |d| &mut d.output_ids),
        ("completion_sha256", |d| &mut d.completion),
    ];
    for (name, field) in nine {
        for bit in [0usize, 31] {
            let mut other = d;
            field(&mut other)[bit] ^= 1;
            assert!(!verifies(&public, &other, signer, &sig), "{name} byte {bit} is covered");
        }
    }
    assert!(!verifies(&public, &d, "dev_0123456789abcdef0123456789abcde0", &sig), "the signer is covered");
    assert!(!verifies(&public, &d, "src_0123456789abcdef0123456789abcdef", &sig), "the signer's kind is covered");

    let mut other = d;
    other.completion = completion_sha256("synthetic completion: other");
    assert!(!verifies(&public, &other, signer, &sig), "the completion is covered");
    let mut other = d;
    other.output_ids = hex::decode(engine_digest(&[1, 258, 65539])).unwrap().try_into().unwrap();
    assert!(!verifies(&public, &other, signer, &sig), "the output ids are covered");

    let mut bad = sig.clone();
    bad[0] ^= 1;
    assert!(!verifies(&public, &d, signer, &bad));
    let stranger = Ed25519KeyPair::from_seed_unchecked(&[1u8; 32]).unwrap();
    assert!(!verifies(stranger.public_key().as_ref(), &d, signer, &sig), "another key does not verify it");
}

#[test]
fn a_line_with_a_digest_that_is_not_bare_lowercase_hex_is_not_signed() {
    let v = vector();
    let signer = Signer::new(v["signer"].as_str().unwrap().into(), key(&v)).unwrap();
    let text = v["completion"].as_str().unwrap();
    for k in [
        "record", "nonce", "item_sha256", "request_sha256", "prompt_hash", "input_ids_sha256", "base_model_sha256",
        "output_ids_sha256",
    ] {
        let mut missing = line(&v);
        missing.as_object_mut().unwrap().remove(k);
        assert!(signer.sign(&missing, text).unwrap_err().contains(k), "{k} missing");
        let mut null = line(&v);
        null[k] = Value::Null;
        assert!(signer.sign(&null, text).is_err(), "{k} null");
        let mut upper = line(&v);
        upper[k] = json!("AB".repeat(32));
        assert!(signer.sign(&upper, text).is_err(), "{k} uppercase");
        let mut short = line(&v);
        short[k] = json!("ab".repeat(31));
        assert!(signer.sign(&short, text).is_err(), "{k} short");
        let mut prefixed = line(&v);
        prefixed[k] = json!(format!("0x{}", "ab".repeat(31)));
        assert!(signer.sign(&prefixed, text).is_err(), "{k} prefixed");
    }
    assert!(signer.sign(&json!([1]), text).is_err());
}

#[test]
fn only_a_registry_shaped_id_signs() {
    let k = || Ed25519KeyPair::from_seed_unchecked(&[3u8; 32]).unwrap();
    for ok in ["dev_0123456789abcdef0123456789abcdef", "src_00000000000000000000000000000000"] {
        assert!(Signer::new(ok.into(), k()).is_ok(), "{ok}");
    }
    for bad in [
        "",
        "dev_",
        "dev_0123456789abcdef0123456789abcde",
        "dev_0123456789abcdef0123456789abcdef0",
        "dev_0123456789ABCDEF0123456789abcdef",
        "usr_0123456789abcdef0123456789abcdef",
        "dev-0123456789abcdef0123456789abcdef",
        "dev_0123456789abcdef0123456789abcdeg",
    ] {
        assert!(Signer::new(bad.into(), k()).is_err(), "{bad:?}");
    }
}

#[test]
fn the_device_key_signs_only_with_the_id_the_registry_issued_for_it() {
    let dir = tempfile::tempdir().unwrap();
    let (settings, path) = (dir.path().join("hanzod.json"), dir.path().join("source-key.ed25519"));
    let id = "dev_0123456789abcdef0123456789abcdef";

    assert!(Signer::at(&settings, &path).is_err(), "no key");
    assert!(!path.exists(), "a missing key is not made: a key the registry never saw proves nothing");

    let pair = crate::machine::load_or_create_keypair(&path).unwrap();
    assert!(Signer::at(&settings, &path).unwrap_err().contains("no device id"), "a key with no id");

    crate::machine::save(&settings, Some(&Linked { id: id.into(), key: "00".repeat(32) })).unwrap();
    assert!(Signer::at(&settings, &path).unwrap_err().contains("different key"), "an id issued for another key");

    crate::machine::save(&settings, Some(&Linked { id: id.into(), key: crate::machine::fingerprint(&pair) })).unwrap();
    let signer = Signer::at(&settings, &path).unwrap();
    assert_eq!(signer.public(), pair.public_key().as_ref(), "it is the machine key, the one the registry holds");
    assert_eq!(signer.id, id);

    crate::machine::save(&settings, Some(&Linked { id: "dev_short".into(), key: crate::machine::fingerprint(&pair) })).unwrap();
    assert!(Signer::at(&settings, &path).is_err(), "an id the registry would not issue");

    crate::machine::save(&settings, None).unwrap();
    assert!(Signer::at(&settings, &path).is_err(), "a forgotten link");
}

#[test]
fn the_vector_names_itself_synthetic_and_carries_no_key_but_its_own() {
    let v = vector();
    assert!(v["synthetic"].as_str().unwrap().contains("made up"));
    assert_eq!(v["seed_hex"].as_str().unwrap().len(), 64);
    assert_eq!(hex::decode(v["seed_hex"].as_str().unwrap()).unwrap(), b"hanzo-attest-line-v1-test-seed!!");
}

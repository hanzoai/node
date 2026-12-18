// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The Rust handshake against the Go node's own bytes.
//!
//! `tests/vectors/pq_handshake.json` was written by `mesh/peer/handshake.go`,
//! through the generator in `tests/vectors/gen/` — sixteen complete handshakes
//! keyed by seed, so every value in the file is a function of a few bytes and
//! nothing in it can drift without the seeds changing. Each one is replayed
//! here from the seeds up: the two identities, the session keypair, both
//! transcript prefixes, both signatures, both wire messages, the transcript
//! commitment and the session key.
//!
//! Reading two implementations side by side does not establish that they agree.
//! This does, or fails.
//!
//! The refusals are proved the same way, from the same file: a signature made
//! under the context string the Rust node used BEFORE it spoke this protocol
//! is in every vector, and it must not verify. Neither may an initiator's
//! signature presented as a responder's, nor any of them once a byte moves.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use alloy_primitives::hex;
use lux_node::pq::{
    self, bind_aead_transcript, channel_bound, derive_aead_key, hash_transcript, name, verify,
    Config, Identity, Init, Kem, Profile, Resp, Role, CONTEXT_FINISH, CONTEXT_INITIATOR,
    CONTEXT_RESPONDER, PROTOCOL_VERSION, TLS_EXPORTER_LABEL,
};
use ml_kem::{ml_kem_1024, ml_kem_768, Decapsulate, KeyExport};
use serde_json::Value;

/// One handshake, decoded out of the file.
struct Vector {
    name: String,
    version: u8,
    profile: Profile,
    chain: [u8; 32],
    kem: Kem,
    channel: Vec<u8>,
    init_seed: [u8; 32],
    init_key: Vec<u8>,
    init_node: [u8; 20],
    kem_seed: Vec<u8>,
    kem_key: Vec<u8>,
    init_prefix: Vec<u8>,
    init_sig: Vec<u8>,
    init_canonical: Vec<u8>,
    resp_seed: [u8; 32],
    resp_key: Vec<u8>,
    resp_node: [u8; 20],
    encap_seed: [u8; 32],
    kem_ciphertext: Vec<u8>,
    resp_prefix: Vec<u8>,
    resp_sig: Vec<u8>,
    resp_canonical: Vec<u8>,
    finish_sig: Vec<u8>,
    shared: [u8; 32],
    transcript_hash: [u8; 48],
    aead_key: [u8; 32],
    legacy_sig: Vec<u8>,
    v1_sig: Vec<u8>,
}

fn bytes(v: &Value, path: &[&str]) -> Vec<u8> {
    let mut at = v;
    for step in path {
        at = at.get(step).unwrap_or_else(|| panic!("{path:?} is not in the vector file"));
    }
    hex::decode(at.as_str().unwrap_or_else(|| panic!("{path:?} is not hex")))
        .unwrap_or_else(|_| panic!("{path:?} does not decode"))
}

fn fixed<const N: usize>(v: &Value, path: &[&str]) -> [u8; N] {
    let raw = bytes(v, path);
    raw.as_slice()
        .try_into()
        .unwrap_or_else(|_| panic!("{path:?} is {} bytes, want {N}", raw.len()))
}

fn byte(v: &Value, key: &str) -> u8 {
    v.get(key).and_then(Value::as_u64).unwrap_or_else(|| panic!("{key} is not a number")) as u8
}

/// The file, and the retired contexts it carries for refusal proofs.
fn load() -> (Vec<Vector>, Vec<u8>, Vec<u8>) {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/pq_handshake.json"
    ))
    .expect("the conformance vectors are part of the tree");
    let file: Value = serde_json::from_str(&raw).expect("the vector file is JSON");

    assert_eq!(
        file["sigContextInitiator"].as_str().expect("initiator context"),
        std::str::from_utf8(CONTEXT_INITIATOR).expect("utf8")
    );
    assert_eq!(
        file["sigContextResponder"].as_str().expect("responder context"),
        std::str::from_utf8(CONTEXT_RESPONDER).expect("utf8")
    );
    assert_eq!(
        file["sigContextFinish"].as_str().expect("finish context"),
        std::str::from_utf8(CONTEXT_FINISH).expect("utf8")
    );
    assert_eq!(
        file["tlsExporterLabel"].as_str().expect("tls exporter label"),
        std::str::from_utf8(TLS_EXPORTER_LABEL).expect("utf8")
    );
    let legacy = file["legacyContext"].as_str().expect("legacy context").as_bytes().to_vec();
    let v1_ctx = file["v1ContextInitiator"].as_str().expect("v1 context").as_bytes().to_vec();

    let vectors = file["vectors"]
        .as_array()
        .expect("the file holds an array of vectors")
        .iter()
        .map(|v| Vector {
            name: v["name"].as_str().expect("name").to_string(),
            version: byte(v, "protocolVersion"),
            profile: Profile(byte(v, "profile")),
            chain: fixed(v, &["chainId"]),
            kem: Kem(byte(v, "kemScheme")),
            channel: bytes(v, &["channel"]),
            init_seed: fixed(v, &["init", "mldsaSeed"]),
            init_key: bytes(v, &["init", "mldsaPub"]),
            init_node: fixed(v, &["init", "nodeId"]),
            kem_seed: bytes(v, &["init", "kemSeed"]),
            kem_key: bytes(v, &["init", "kemPub"]),
            init_prefix: bytes(v, &["init", "transcriptPrefix"]),
            init_sig: bytes(v, &["init", "sig"]),
            init_canonical: bytes(v, &["init", "canonical"]),
            resp_seed: fixed(v, &["resp", "mldsaSeed"]),
            resp_key: bytes(v, &["resp", "mldsaPub"]),
            resp_node: fixed(v, &["resp", "nodeId"]),
            encap_seed: fixed(v, &["resp", "encapSeed"]),
            kem_ciphertext: bytes(v, &["resp", "kemCiphertext"]),
            resp_prefix: bytes(v, &["resp", "transcriptPrefix"]),
            resp_sig: bytes(v, &["resp", "sig"]),
            resp_canonical: bytes(v, &["resp", "canonical"]),
            finish_sig: bytes(v, &["finishSig"]),
            shared: fixed(v, &["sharedSecret"]),
            transcript_hash: fixed(v, &["transcriptHash"]),
            aead_key: fixed(v, &["aeadKey"]),
            legacy_sig: bytes(v, &["legacyContextSig"]),
            v1_sig: bytes(v, &["v1ContextSig"]),
        })
        .collect::<Vec<_>>();

    assert!(
        vectors.len() >= 12,
        "the file carries {} handshakes; twelve is the floor",
        vectors.len()
    );
    (vectors, legacy, v1_ctx)
}

/// The INIT and RESP a vector describes, rebuilt from its parts.
fn messages(v: &Vector) -> (Init, Resp) {
    (
        Init {
            version: v.version,
            profile: v.profile,
            chain: v.chain,
            kem: v.kem,
            node: v.init_node,
            identity_key: v.init_key.clone(),
            kem_key: v.kem_key.clone(),
            signature: v.init_sig.clone(),
        },
        Resp {
            version: v.version,
            profile: v.profile,
            chain: v.chain,
            kem: v.kem,
            node: v.resp_node,
            identity_key: v.resp_key.clone(),
            kem_ciphertext: v.kem_ciphertext.clone(),
            signature: v.resp_sig.clone(),
        },
    )
}

/// Derive the session keypair a vector's seed names, and hand back the
/// encapsulation key as it goes on the wire.
fn session_keypair(v: &Vector) -> (Ephemeral, Vec<u8>) {
    match v.kem {
        Kem::MLKEM768 => {
            let seed = v.kem_seed.as_slice().try_into().expect("64-byte ML-KEM seed");
            let dk = ml_kem_768::DecapsulationKey::from_seed(seed);
            let ek = dk.encapsulation_key().to_bytes().to_vec();
            (Ephemeral::K768(dk), ek)
        }
        Kem::MLKEM1024 => {
            let seed = v.kem_seed.as_slice().try_into().expect("64-byte ML-KEM seed");
            let dk = ml_kem_1024::DecapsulationKey::from_seed(seed);
            let ek = dk.encapsulation_key().to_bytes().to_vec();
            (Ephemeral::K1024(dk), ek)
        }
        other => panic!("the vector names {other:?}, which this node does not run"),
    }
}

enum Ephemeral {
    K768(ml_kem_768::DecapsulationKey),
    K1024(ml_kem_1024::DecapsulationKey),
}

impl Ephemeral {
    fn decapsulate(&self, ciphertext: &[u8]) -> [u8; 32] {
        match self {
            Ephemeral::K768(dk) => dk.decapsulate_slice(ciphertext).expect("width").into(),
            Ephemeral::K1024(dk) => dk.decapsulate_slice(ciphertext).expect("width").into(),
        }
    }

    /// Encapsulate under the vector's own randomness, which is the only way
    /// the ciphertext can be compared to a fixed one.
    fn encapsulate_deterministic(&self, m: &[u8; 32]) -> (Vec<u8>, [u8; 32]) {
        match self {
            Ephemeral::K768(dk) => {
                let (ct, ss) = dk.encapsulation_key().encapsulate_deterministic(&(*m).into());
                (ct.to_vec(), ss.into())
            }
            Ephemeral::K1024(dk) => {
                let (ct, ss) = dk.encapsulation_key().encapsulate_deterministic(&(*m).into());
                (ct.to_vec(), ss.into())
            }
        }
    }
}

#[test]
fn every_byte_the_go_node_produced_is_reproduced_here() {
    let (vectors, _, _) = load();
    for v in &vectors {
        let at = &v.name;
        assert_eq!(v.version, PROTOCOL_VERSION, "{at}: V2 protocol version");

        let initiator = Identity::from_seed(&v.init_seed.into());
        assert_eq!(initiator.public(), v.init_key, "{at}: initiator key");
        assert_eq!(initiator.node(), v.init_node, "{at}: initiator name");
        assert_eq!(name(&v.init_key), v.init_node, "{at}: name is the key");

        let responder = Identity::from_seed(&v.resp_seed.into());
        assert_eq!(responder.public(), v.resp_key, "{at}: responder key");
        assert_eq!(responder.node(), v.resp_node, "{at}: responder name");

        let (ephemeral, kem_key) = session_keypair(v);
        assert_eq!(kem_key, v.kem_key, "{at}: session key");

        let (init, resp) = messages(v);

        assert_eq!(init.prefix(), v.init_prefix, "{at}: INIT transcript prefix");
        let init_bound = channel_bound(&init.prefix(), &v.channel);
        assert_eq!(
            initiator.sign(&init_bound, CONTEXT_INITIATOR).expect("sign"),
            v.init_sig,
            "{at}: INIT signature"
        );
        assert_eq!(init.canonical(), v.init_canonical, "{at}: INIT on the wire");
        assert_eq!(
            Init::decode(&v.init_canonical, v.kem).expect("INIT decodes"),
            init,
            "{at}: INIT reads back to what was written"
        );
        verify(&v.init_key, &init_bound, CONTEXT_INITIATOR, &v.init_sig)
            .unwrap_or_else(|e| panic!("{at}: INIT signature does not verify: {e}"));

        let (ct, ss) = ephemeral.encapsulate_deterministic(&v.encap_seed);
        assert_eq!(ct, v.kem_ciphertext, "{at}: ciphertext");
        assert_eq!(ss, v.shared, "{at}: encapsulated secret");
        assert_eq!(ephemeral.decapsulate(&v.kem_ciphertext), v.shared, "{at}: decapsulated secret");

        assert_eq!(resp.prefix(&init), v.resp_prefix, "{at}: RESP transcript prefix");
        let resp_bound = channel_bound(&resp.prefix(&init), &v.channel);
        assert_eq!(
            responder.sign(&resp_bound, CONTEXT_RESPONDER).expect("sign"),
            v.resp_sig,
            "{at}: RESP signature"
        );
        assert_eq!(resp.canonical(), v.resp_canonical, "{at}: RESP on the wire");
        assert_eq!(
            Resp::decode(&v.resp_canonical, v.kem).expect("RESP decodes"),
            resp,
            "{at}: RESP reads back to what was written"
        );
        verify(&v.resp_key, &resp_bound, CONTEXT_RESPONDER, &v.resp_sig)
            .unwrap_or_else(|e| panic!("{at}: RESP signature does not verify: {e}"));

        let bound = bind_aead_transcript(&init, &resp);
        let finish_bound = channel_bound(&bound, &v.channel);
        assert_eq!(
            initiator.sign(&finish_bound, CONTEXT_FINISH).expect("finish sign"),
            v.finish_sig,
            "{at}: FINISH signature"
        );
        verify(&v.init_key, &finish_bound, CONTEXT_FINISH, &v.finish_sig)
            .unwrap_or_else(|e| panic!("{at}: FINISH signature does not verify: {e}"));

        let hash = hash_transcript(&bound);
        assert_eq!(hash, v.transcript_hash, "{at}: transcript commitment");
        assert_eq!(derive_aead_key(v.kem, &v.shared, &hash), v.aead_key, "{at}: session key");
    }
    eprintln!("{} V2 handshakes reproduced byte for byte", vectors.len());
}

#[test]
fn a_signature_under_the_context_this_node_used_to_sign_with_is_refused() {
    let (vectors, legacy, v1_ctx) = load();
    assert_eq!(legacy, b"lux-validator-link-v1");
    assert_eq!(v1_ctx, b"NODE_PQ_HANDSHAKE_V1/initiator");
    for v in &vectors {
        let at = &v.name;
        let init_bound = channel_bound(&v.init_prefix, &v.channel);
        assert!(
            matches!(
                verify(&v.init_key, &init_bound, CONTEXT_INITIATOR, &v.legacy_sig),
                Err(pq::Error::Unproven)
            ),
            "{at}: a signature under the old context was accepted"
        );
        verify(&v.init_key, &init_bound, &legacy, &v.legacy_sig)
            .unwrap_or_else(|e| panic!("{at}: the legacy signature is not even valid: {e}"));

        assert!(
            matches!(
                verify(&v.init_key, &init_bound, CONTEXT_INITIATOR, &v.v1_sig),
                Err(pq::Error::Unproven)
            ),
            "{at}: a signature under the retired V1 context was accepted"
        );
        verify(&v.init_key, &init_bound, &v1_ctx, &v.v1_sig)
            .unwrap_or_else(|e| panic!("{at}: the V1 signature is not even valid: {e}"));
    }
}

#[test]
fn an_initiators_signature_is_not_a_responders() {
    let (vectors, _, _) = load();
    for v in &vectors {
        let at = &v.name;
        let init_bound = channel_bound(&v.init_prefix, &v.channel);
        let resp_bound = channel_bound(&v.resp_prefix, &v.channel);
        assert!(
            matches!(
                verify(&v.init_key, &init_bound, CONTEXT_RESPONDER, &v.init_sig),
                Err(pq::Error::Unproven)
            ),
            "{at}: an initiator's signature passed as a responder's"
        );
        assert!(
            matches!(
                verify(&v.init_key, &init_bound, CONTEXT_FINISH, &v.init_sig),
                Err(pq::Error::Unproven)
            ),
            "{at}: an initiator's INIT signature passed as FINISH"
        );
        assert!(
            matches!(
                verify(&v.resp_key, &resp_bound, CONTEXT_INITIATOR, &v.resp_sig),
                Err(pq::Error::Unproven)
            ),
            "{at}: a responder's signature passed as an initiator's"
        );
    }
}

#[test]
fn one_byte_out_of_place_and_nothing_verifies() {
    let (vectors, _, _) = load();
    for v in &vectors {
        let at = &v.name;
        let init_bound = channel_bound(&v.init_prefix, &v.channel);

        for at_byte in [0usize, 1, 2, 40, 55, 60, 1000, 2000, 3100, 3198, init_bound.len() - 1] {
            let mut tampered = init_bound.clone();
            tampered[at_byte] ^= 0x01;
            assert!(
                matches!(
                    verify(&v.init_key, &tampered, CONTEXT_INITIATOR, &v.init_sig),
                    Err(pq::Error::Unproven)
                ),
                "{at}: byte {at_byte} of the INIT prefix moved and the signature still verified"
            );
        }

        for at_byte in [0usize, 32, 1000, 3308] {
            let mut tampered = v.init_sig.clone();
            tampered[at_byte] ^= 0x01;
            assert!(
                verify(&v.init_key, &init_bound, CONTEXT_INITIATOR, &tampered).is_err(),
                "{at}: byte {at_byte} of the signature moved and it still verified"
            );
        }

        let (init, resp) = messages(v);
        let bound = bind_aead_transcript(&init, &resp);
        for at_byte in [0usize, 1, 6512, 12_000, bound.len() - 1] {
            let mut tampered = bound.clone();
            tampered[at_byte] ^= 0x01;
            let hash = hash_transcript(&tampered);
            assert_ne!(hash, v.transcript_hash, "{at}: byte {at_byte} left the commitment unmoved");
            assert_ne!(
                derive_aead_key(v.kem, &v.shared, &hash),
                v.aead_key,
                "{at}: byte {at_byte} left the session key unmoved"
            );
        }

        let mut other = v.shared;
        other[0] ^= 0x01;
        assert_ne!(
            derive_aead_key(v.kem, &other, &v.transcript_hash),
            v.aead_key,
            "{at}: the session key does not depend on the KEM secret"
        );
    }
}

#[test]
fn a_message_the_go_node_did_not_write_does_not_decode_as_one() {
    let (vectors, _, _) = load();
    for v in &vectors {
        let at = &v.name;

        let other = if v.kem == Kem::MLKEM768 { Kem::MLKEM1024 } else { Kem::MLKEM768 };
        assert!(
            matches!(Init::decode(&v.init_canonical, other), Err(pq::Error::KemScheme { .. })),
            "{at}: an INIT decoded under a scheme it does not name"
        );

        let mut trailing = v.init_canonical.clone();
        trailing.push(0);
        assert!(Init::decode(&trailing, v.kem).is_err(), "{at}: trailing bytes accepted");

        assert!(
            Init::decode(&v.init_canonical[..v.init_canonical.len() - 1], v.kem).is_err(),
            "{at}: a truncated INIT decoded"
        );

        let decoded = Init::decode(&v.resp_canonical, v.kem);
        assert!(
            decoded.is_err() || decoded.expect("checked").kem_key != v.kem_key,
            "{at}: a RESP read as the INIT it answers"
        );
    }
}

#[test]
fn this_node_answers_the_go_node_over_a_socket() {
    let (vectors, _, _) = load();
    for v in &vectors {
        let at = &v.name;
        let cfg = Config {
            profile: v.profile,
            chain: v.chain,
            kem: v.kem,
            channel: v.channel.clone(),
        };
        let responder = Identity::from_seed(&v.resp_seed.into());
        let initiator = Identity::from_seed(&v.init_seed.into());

        // Non-strict profiles (e.g. PERMISSIVE) are unconditionally refused:
        // Strict PQ is the unconditional default with no permissive profile mode.
        if !v.profile.is_strict() {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("addr");
            let served = std::thread::spawn(move || {
                let (mut s, _) = listener.accept().expect("accept");
                pq::greet(&mut s, &cfg, &responder, Role::Responder, None)
            });
            let _wire = TcpStream::connect(addr).expect("dial");
            let refused = served.join().expect("responder");
            assert!(
                matches!(refused, Err(pq::Error::ProfileMismatch { .. })),
                "{at}: non-strict profile must be refused: {refused:?}"
            );
            continue;
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let served = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            pq::greet(&mut s, &cfg, &responder, Role::Responder, None)
        });

        let mut wire = TcpStream::connect(addr).expect("dial");
        wire.write_all(&(v.init_canonical.len() as u32).to_be_bytes()).expect("length");
        wire.write_all(&v.init_canonical).expect("INIT");

        let mut header = [0u8; 4];
        wire.read_exact(&mut header).expect("RESP length");
        let mut body = vec![0u8; u32::from_be_bytes(header) as usize];
        wire.read_exact(&mut body).expect("RESP body");

        let (init, _) = messages(v);
        let resp = Resp::decode(&body, v.kem).unwrap_or_else(|e| panic!("{at}: RESP: {e}"));
        assert_eq!(resp.version, PROTOCOL_VERSION, "{at}: RESP version");
        assert_eq!(resp.node, v.resp_node, "{at}: RESP names the wrong node");
        assert_eq!(resp.kem, v.kem, "{at}: RESP answered with another scheme");
        verify(
            &resp.identity_key,
            &channel_bound(&resp.prefix(&init), &v.channel),
            CONTEXT_RESPONDER,
            &resp.signature,
        )
        .unwrap_or_else(|e| panic!("{at}: this node's own RESP does not verify: {e}"));

        let bound = bind_aead_transcript(&init, &resp);
        let finish_sig =
            initiator.sign(&channel_bound(&bound, &v.channel), CONTEXT_FINISH).expect("finish");
        wire.write_all(&(finish_sig.len() as u32).to_be_bytes()).expect("FINISH length");
        wire.write_all(&finish_sig).expect("FINISH");

        let session = served.join().expect("responder").unwrap_or_else(|e| {
            panic!("{at}: this node refused the Go node's V2 INIT/FINISH: {e}")
        });
        assert_eq!(session.peer, v.init_node, "{at}: the responder learned the wrong name");
        assert_eq!(session.key, v.init_key, "{at}: the responder kept the wrong key");

        let (ephemeral, _) = session_keypair(v);
        let shared = ephemeral.decapsulate(&resp.kem_ciphertext);
        let hash = hash_transcript(&bound);
        assert_eq!(
            derive_aead_key(v.kem, &shared, &hash),
            session.secret,
            "{at}: the two ends derived different keys"
        );
    }
}

#[test]
fn this_node_refuses_a_go_init_that_was_tampered_with_in_flight() {
    let (vectors, _, _) = load();
    let v = &vectors[0];
    let cfg = Config {
        profile: v.profile,
        chain: v.chain,
        kem: v.kem,
        channel: v.channel.clone(),
    };

    for at_byte in [2000usize, 3000] {
        let responder = Identity::from_seed(&v.resp_seed.into());
        let mut wire_bytes = v.init_canonical.clone();
        wire_bytes[at_byte] ^= 0x01;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let cfg_clone = cfg.clone();
        let served = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            pq::greet(&mut s, &cfg_clone, &responder, Role::Responder, None)
        });
        let mut wire = TcpStream::connect(addr).expect("dial");
        let _ = wire.write_all(&(wire_bytes.len() as u32).to_be_bytes());
        let _ = wire.write_all(&wire_bytes);
        let outcome = served.join().expect("responder");
        assert!(
            matches!(outcome, Err(pq::Error::Unproven)),
            "byte {at_byte} moved and the handshake did not stop at the signature: {outcome:?}"
        );
    }

    // Downgrade to V1 (0x01): refused before any lattice arithmetic runs.
    {
        let responder = Identity::from_seed(&v.resp_seed.into());
        let mut wire_bytes = v.init_canonical.clone();
        wire_bytes[0] = 0x01;
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let cfg_clone = cfg.clone();
        let served = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            pq::greet(&mut s, &cfg_clone, &responder, Role::Responder, None)
        });
        let mut wire = TcpStream::connect(addr).expect("dial");
        let _ = wire.write_all(&(wire_bytes.len() as u32).to_be_bytes());
        let _ = wire.write_all(&wire_bytes);
        assert!(
            matches!(served.join().expect("responder"), Err(pq::Error::BadVersion(0x01))),
            "V1 downgrade (0x01) was not rejected with BadVersion(0x01)"
        );
    }

    let responder = Identity::from_seed(&v.resp_seed.into());
    let mut wire_bytes = v.init_canonical.clone();
    wire_bytes[2] ^= 0x01;
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let served = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("accept");
        pq::greet(&mut s, &cfg, &responder, Role::Responder, None)
    });
    let mut wire = TcpStream::connect(addr).expect("dial");
    let _ = wire.write_all(&(wire_bytes.len() as u32).to_be_bytes());
    let _ = wire.write_all(&wire_bytes);
    assert!(
        matches!(served.join().expect("responder"), Err(pq::Error::ChainMismatch)),
        "a peer on another chain was admitted"
    );
}

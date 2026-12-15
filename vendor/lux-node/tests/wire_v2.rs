// Copyright (C) 2019-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

//! Canonical wire_v2 conformance tests: verifies byte-for-byte parity with the
//! shared normative `tests/vectors/wire-v2-vectors.json` produced by Go, plus
//! rejection tests and live TCP PQ v2/v1 + AEAD-sealed Host mesh round-trips.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::hex;
use lux_node::host::{Config as HostConfig, Host};
use lux_node::pq::{
    self, GreetOptions, Identity, Kem, Role, PROTOCOL_VERSION_V1, PROTOCOL_VERSION_V2,
};
use lux_node::wire_v2::{
    self, Answer, Ask, Error, Greeting, Proposal, Record, Sealer, Session, Vote, BATCH_MAX,
    BLOCK_MAX, FLAG_AEAD_SEALED, FLAG_LP0117_VOTE, FLAG_SIGNED_PROPOSAL, GREETING_LEN, LINK_MAX,
    MSG_ANSWER, MSG_ASK, MSG_GREETING, MSG_PROPOSAL, MSG_TX, MSG_VOTE, PROPOSAL_HEAD,
    SEALED_LINK_MAX, TX_MAX, VOTE_DOMAIN_PREFIX, VOTE_MESSAGE_LEN, VOTE_PAYLOAD_LEN,
    WIRE_VERSION_V2,
};
use serde::Deserialize;
use sha3::{Digest, Sha3_256};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VectorFile {
    constants: ConstantsVec,
    chain_id_hex: String,
    other_chain_id_hex: String,
    greeting: GreetingVec,
    ask: AskVec,
    answer: AnswerVec,
    tx: TxVec,
    proposal: ProposalVec,
    vote: VoteVec,
    aead: AeadVec,
    pq_key_schedule: PqKeyScheduleVec,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ConstantsVec {
    wire_version: u16,
    msg_ask: u8,
    msg_answer: u8,
    msg_tx: u8,
    msg_proposal: u8,
    msg_vote: u8,
    msg_greeting: u8,
    block_max: u32,
    proposal_head: usize,
    link_max: u32,
    sealed_link_max: u32,
    tx_max: u32,
    batch_max: u32,
    vote_payload_len: usize,
    greeting_len: usize,
    flag_aead_sealed: u32,
    flag_signed_proposal: u32,
    flag_lp0117_vote: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GreetingVec {
    wire_version: u16,
    flags: u32,
    chain_id_hex: String,
    max_frame: u32,
    node_id_hex: String,
    payload_hex: String,
    frame_hex: String,
    #[serde(rename = "frameSha3_256")]
    frame_sha3_256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AskVec {
    from: u64,
    count: u32,
    payload_hex: String,
    frame_hex: String,
    #[serde(rename = "frameSha3_256")]
    frame_sha3_256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AnswerRecordVec {
    block_hex: String,
    cert_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AnswerVec {
    from: u64,
    tip: u64,
    records: Vec<AnswerRecordVec>,
    payload_hex: String,
    frame_hex: String,
    #[serde(rename = "frameSha3_256")]
    frame_sha3_256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TxVec {
    tx_hex: String,
    frame_hex: String,
    #[serde(rename = "frameSha3_256")]
    frame_sha3_256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProposalVec {
    height: u64,
    slot: u64,
    signature_hex: String,
    block_hex: String,
    payload_hex: String,
    frame_hex: String,
    #[serde(rename = "frameSha3_256")]
    frame_sha3_256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VoteVec {
    signed_message_hex: String,
    node_id_hex: String,
    signature_hex: String,
    payload_hex: String,
    frame_hex: String,
    #[serde(rename = "frameSha3_256")]
    frame_sha3_256: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AeadFrameVec {
    direction: String,
    seq: u64,
    msg_type: u8,
    plaintext_hex: String,
    ciphertext_hex: String,
    sealed_frame_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AeadVec {
    aead_key_hex: String,
    chain_id_hex: String,
    i2r_key_hex: String,
    r2i_key_hex: String,
    frames: Vec<AeadFrameVec>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PqKeyScheduleVec {
    scheme: u8,
    shared_secret_hex: String,
    transcript_hex: String,
    transcript_hash_hex: String,
    aead_key_hex: String,
}

fn sha3_hex(b: &[u8]) -> String {
    hex::encode(Sha3_256::digest(b))
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex in vector")
}

#[test]
fn wire_v2_normative_vectors_match_go_byte_for_byte() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/wire-v2-vectors.json"
    ))
    .expect("read wire-v2-vectors.json");
    let v: VectorFile = serde_json::from_str(&raw).expect("parse wire-v2-vectors.json");

    // Constants parity
    assert_eq!(v.constants.wire_version, WIRE_VERSION_V2);
    assert_eq!(v.constants.msg_ask, MSG_ASK);
    assert_eq!(v.constants.msg_answer, MSG_ANSWER);
    assert_eq!(v.constants.msg_tx, MSG_TX);
    assert_eq!(v.constants.msg_proposal, MSG_PROPOSAL);
    assert_eq!(v.constants.msg_vote, MSG_VOTE);
    assert_eq!(v.constants.msg_greeting, MSG_GREETING);
    assert_eq!(v.constants.block_max, BLOCK_MAX);
    assert_eq!(v.constants.proposal_head, PROPOSAL_HEAD);
    assert_eq!(v.constants.link_max, LINK_MAX);
    assert_eq!(v.constants.sealed_link_max, SEALED_LINK_MAX);
    assert_eq!(v.constants.tx_max, TX_MAX);
    assert_eq!(v.constants.batch_max, BATCH_MAX);
    assert_eq!(v.constants.vote_payload_len, VOTE_PAYLOAD_LEN);
    assert_eq!(v.constants.greeting_len, GREETING_LEN);
    assert_eq!(v.constants.flag_aead_sealed, FLAG_AEAD_SEALED);
    assert_eq!(v.constants.flag_signed_proposal, FLAG_SIGNED_PROPOSAL);
    assert_eq!(v.constants.flag_lp0117_vote, FLAG_LP0117_VOTE);
    assert_ne!(v.chain_id_hex, v.other_chain_id_hex);

    // 1. Greeting
    let g_frame = unhex(&v.greeting.frame_hex);
    let (mt, payload) =
        wire_v2::decode_frame(&g_frame, GREETING_LEN as u32).expect("decode greeting frame");
    assert_eq!(mt, MSG_GREETING);
    assert_eq!(hex::encode(&payload), v.greeting.payload_hex);
    let g = Greeting::decode(&payload).expect("decode greeting");
    assert_eq!(g.wire_version, v.greeting.wire_version);
    assert_eq!(g.flags, v.greeting.flags);
    assert_eq!(hex::encode(g.chain_id), v.greeting.chain_id_hex);
    assert_eq!(g.max_frame, v.greeting.max_frame);
    assert_eq!(hex::encode(g.node_id), v.greeting.node_id_hex);
    assert_eq!(g.encode().expect("re-encode greeting"), payload);
    assert_eq!(sha3_hex(&g_frame), v.greeting.frame_sha3_256);

    // 2. Ask
    let ask_frame = unhex(&v.ask.frame_hex);
    let (mt, payload) = wire_v2::decode_frame(&ask_frame, 12).expect("decode ask frame");
    assert_eq!(mt, MSG_ASK);
    assert_eq!(hex::encode(&payload), v.ask.payload_hex);
    let ask = Ask::decode(&payload).expect("decode ask");
    assert_eq!(ask.from, v.ask.from);
    assert_eq!(ask.count, v.ask.count);
    assert_eq!(ask.encode().expect("re-encode ask"), payload);
    assert_eq!(sha3_hex(&ask_frame), v.ask.frame_sha3_256);

    // 3. Answer
    let ans_frame = unhex(&v.answer.frame_hex);
    let (mt, payload) = wire_v2::decode_frame(&ans_frame, LINK_MAX).expect("decode answer frame");
    assert_eq!(mt, MSG_ANSWER);
    assert_eq!(hex::encode(&payload), v.answer.payload_hex);
    let ans = Answer::decode(&payload, BATCH_MAX).expect("decode answer");
    assert_eq!(ans.from, v.answer.from);
    assert_eq!(ans.tip, v.answer.tip);
    assert_eq!(ans.records.len(), v.answer.records.len());
    for (got, want) in ans.records.iter().zip(v.answer.records.iter()) {
        assert_eq!(hex::encode(&got.block), want.block_hex);
        assert_eq!(hex::encode(&got.cert), want.cert_hex);
    }
    assert_eq!(ans.encode().expect("re-encode answer"), payload);
    assert_eq!(sha3_hex(&ans_frame), v.answer.frame_sha3_256);

    // 4. Tx
    let tx_frame = unhex(&v.tx.frame_hex);
    let (mt, payload) = wire_v2::decode_frame(&tx_frame, TX_MAX).expect("decode tx frame");
    assert_eq!(mt, MSG_TX);
    wire_v2::validate_tx(&payload).expect("valid tx");
    assert_eq!(hex::encode(&payload), v.tx.tx_hex);
    assert_eq!(sha3_hex(&tx_frame), v.tx.frame_sha3_256);

    // 5. Proposal
    let prop_frame = unhex(&v.proposal.frame_hex);
    let (mt, payload) =
        wire_v2::decode_frame(&prop_frame, LINK_MAX).expect("decode proposal frame");
    assert_eq!(mt, MSG_PROPOSAL);
    assert_eq!(hex::encode(&payload), v.proposal.payload_hex);
    let prop = Proposal::decode(&payload).expect("decode proposal");
    assert_eq!(prop.height, v.proposal.height);
    assert_eq!(prop.slot, v.proposal.slot);
    assert_eq!(hex::encode(&prop.signature), v.proposal.signature_hex);
    assert_eq!(hex::encode(&prop.block), v.proposal.block_hex);
    assert_eq!(prop.encode().expect("re-encode proposal"), payload);
    assert_eq!(sha3_hex(&prop_frame), v.proposal.frame_sha3_256);

    // 6. Vote
    let vote_frame = unhex(&v.vote.frame_hex);
    let (mt, payload) =
        wire_v2::decode_frame(&vote_frame, VOTE_PAYLOAD_LEN as u32).expect("decode vote frame");
    assert_eq!(mt, MSG_VOTE);
    assert_eq!(hex::encode(&payload), v.vote.payload_hex);
    let vote = Vote::decode(&payload).expect("decode vote");
    assert_eq!(hex::encode(vote.signed_message), v.vote.signed_message_hex);
    assert_eq!(hex::encode(vote.node_id), v.vote.node_id_hex);
    assert_eq!(hex::encode(vote.signature), v.vote.signature_hex);
    assert_eq!(vote.encode().expect("re-encode vote"), payload);
    assert_eq!(sha3_hex(&vote_frame), v.vote.frame_sha3_256);

    // 7. PQ Key Schedule
    let ss: [u8; 32] = unhex(&v.pq_key_schedule.shared_secret_hex).try_into().expect("32 bytes");
    let th = pq::hash_transcript(&unhex(&v.pq_key_schedule.transcript_hex));
    assert_eq!(hex::encode(th), v.pq_key_schedule.transcript_hash_hex);
    let ak = pq::derive_aead_key(Kem(v.pq_key_schedule.scheme), &ss, &th);
    assert_eq!(hex::encode(ak), v.pq_key_schedule.aead_key_hex);

    // 8. Directional AEAD key derivation + seal/open byte parity
    let aead_key: [u8; 32] = unhex(&v.aead.aead_key_hex).try_into().expect("32 bytes");
    let chain_id: [u8; 32] = unhex(&v.aead.chain_id_hex).try_into().expect("32 bytes");
    let (i2r, r2i) = wire_v2::derive_direction_keys(&aead_key, &chain_id);
    assert_eq!(hex::encode(i2r), v.aead.i2r_key_hex);
    assert_eq!(hex::encode(r2i), v.aead.r2i_key_hex);

    let mut init_s = Sealer::new(&aead_key, chain_id, true);
    let mut resp_s = Sealer::new(&aead_key, chain_id, false);
    for f in &v.aead.frames {
        let pt = unhex(&f.plaintext_hex);
        let want_ct = unhex(&f.ciphertext_hex);
        let want_frame = unhex(&f.sealed_frame_hex);
        let (sender, receiver) = if f.direction == "i2r" {
            (&mut init_s, &mut resp_s)
        } else {
            (&mut resp_s, &mut init_s)
        };
        assert_eq!(sender.send_seq(), f.seq);
        assert_eq!(receiver.recv_seq(), f.seq);

        let got_ct = sender.seal(f.msg_type, &pt).expect("seal");
        assert_eq!(got_ct, want_ct);
        let got_frame = wire_v2::encode_frame(f.msg_type, &got_ct).expect("encode sealed frame");
        assert_eq!(got_frame, want_frame);

        let mut cursor = Cursor::new(want_frame);
        let (got_type, got_pt) = receiver.read_sealed_frame(&mut cursor, LINK_MAX).expect("open");
        assert_eq!(got_type, f.msg_type);
        assert_eq!(got_pt, pt);
    }
}

#[test]
fn wire_v2_rejects_malformed_oversized_and_wrong_chain() {
    let mut chain_a = [0u8; 32];
    let mut chain_b = [0u8; 32];
    chain_a[0] = 0xAA;
    chain_b[0] = 0xBB;
    let mut node_a = [0u8; 20];
    let mut node_b = [0u8; 20];
    node_a[0] = 0x01;
    node_b[0] = 0x02;

    // 1. Oversized frame refused at header before allocation
    let oversized_hdr = [0x00, 0x20, 0x0D, 0x00, MSG_PROPOSAL];
    assert!(matches!(
        wire_v2::read_frame(&mut Cursor::new(oversized_hdr), LINK_MAX),
        Err(Error::FrameTooLarge { .. })
    ));

    // 2. Wrong ChainID refused on Greeting negotiation
    let g_a = Greeting {
        wire_version: WIRE_VERSION_V2,
        flags: FLAG_AEAD_SEALED,
        chain_id: chain_a,
        max_frame: LINK_MAX,
        node_id: node_a,
    };
    let g_b = Greeting {
        wire_version: WIRE_VERSION_V2,
        flags: FLAG_AEAD_SEALED,
        chain_id: chain_b,
        max_frame: LINK_MAX,
        node_id: node_b,
    };
    assert_eq!(wire_v2::negotiate(&g_a, &g_b, true), Err(Error::ChainMismatch));

    // 3. Reflected NodeID refused
    assert_eq!(wire_v2::negotiate(&g_a, &g_a, true), Err(Error::ReflectedPeer));

    // 4. Required AEAD refused when peer omits FLAG_AEAD_SEALED
    let g_plain = Greeting {
        wire_version: WIRE_VERSION_V2,
        flags: FLAG_SIGNED_PROPOSAL,
        chain_id: chain_a,
        max_frame: LINK_MAX,
        node_id: node_b,
    };
    assert_eq!(wire_v2::negotiate(&g_a, &g_plain, true), Err(Error::AeadRequired));

    // 5. Unknown greeting flags refused
    let mut bad_g = g_a.encode().expect("encode");
    bad_g[6] = 0x80;
    assert!(matches!(Greeting::decode(&bad_g), Err(Error::UnknownFlags(_))));

    // 6. Legacy bare RLP block (0xc0...) refused under MSG_PROPOSAL
    let mut bare_rlp = vec![0u8; PROPOSAL_HEAD + 16];
    bare_rlp[0] = 0xc0;
    assert_eq!(Proposal::decode(&bare_rlp), Err(Error::BadProposal));

    // 7. Invalid Ask refused
    assert_eq!(Ask::decode(&[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]), Err(Error::BadAsk));
    assert_eq!(Ask::decode(&[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 65]), Err(Error::BadAsk));
    assert_eq!(
        Ask::decode(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1]),
        Err(Error::BadAsk)
    );
    assert_eq!(Ask::decode(&[1, 2, 3]), Err(Error::BadAsk));

    // 8. Empty / oversized Tx refused
    assert_eq!(wire_v2::validate_tx(&[]), Err(Error::BadTx));
    assert_eq!(wire_v2::validate_tx(&vec![0u8; TX_MAX as usize + 1]), Err(Error::BadTx));

    // 9. Malformed Vote refused (trailing bytes, bad prefix, accept=2)
    let mut msg = [0u8; VOTE_MESSAGE_LEN];
    msg[..18].copy_from_slice(VOTE_DOMAIN_PREFIX);
    msg[VOTE_MESSAGE_LEN - 1] = 1;
    let good_vote = Vote { signed_message: msg, node_id: node_a, signature: [0x55; 96] }
        .encode()
        .expect("encode vote");
    let mut with_tail = good_vote.clone();
    with_tail.push(0);
    assert_eq!(Vote::decode(&with_tail), Err(Error::TrailingBytes));
    let mut bad_prefix = good_vote.clone();
    bad_prefix[4] = b'X';
    assert_eq!(Vote::decode(&bad_prefix), Err(Error::BadVote));
    let mut bad_accept = good_vote;
    bad_accept[4 + VOTE_MESSAGE_LEN - 1] = 2;
    assert_eq!(Vote::decode(&bad_accept), Err(Error::BadVote));

    // 10. AEAD tamper rejection
    let key = [0x42u8; 32];
    let mut s_init = Sealer::new(&key, chain_a, true);
    let mut s_resp = Sealer::new(&key, chain_a, false);
    let mut s_other = Sealer::new(&key, chain_b, false);

    let ct = s_init.seal(MSG_TX, b"hello-tx").expect("seal");
    assert_eq!(s_resp.open(MSG_VOTE, &ct), Err(Error::DecryptFailed));
    assert_eq!(s_resp.recv_seq(), 0);
    assert_eq!(s_other.open(MSG_TX, &ct), Err(Error::DecryptFailed));
    assert_eq!(s_init.open(MSG_TX, &ct), Err(Error::DecryptFailed));
    let mut flipped = ct.clone();
    flipped[0] ^= 0x01;
    assert_eq!(s_resp.open(MSG_TX, &flipped), Err(Error::DecryptFailed));
    let pt = s_resp.open(MSG_TX, &ct).expect("valid open still works");
    assert_eq!(pt, b"hello-tx");
    assert_eq!(s_resp.recv_seq(), 1);
    assert_eq!(s_resp.open(MSG_TX, &ct), Err(Error::DecryptFailed));
}

#[test]
fn wire_v2_session_pq_v2_and_legacy_v1_negotiation_over_tcp() {
    let chain: [u8; 32] =
        hex::decode("f3dd044b6940a9719036e03987207d9a245995cf2a0f22e8acce4c485f483fa1")
            .expect("hex")
            .try_into()
            .expect("32 bytes");
    let a = Arc::new(Identity::generate().expect("id a"));
    let b = Arc::new(Identity::generate().expect("id b"));
    let flags = FLAG_AEAD_SEALED | FLAG_SIGNED_PROPOSAL | FLAG_LP0117_VOTE;

    for (ver, allow_v1, channel) in [
        (PROTOCOL_VERSION_V2, false, b"tls-exporter-channel-binding-32b".to_vec()),
        (PROTOCOL_VERSION_V1, true, Vec::new()),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let b_id = Arc::clone(&b);
        let ch_resp = channel.clone();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            let mut opts = GreetOptions::strict_pq_v2(chain, ch_resp);
            opts.allow_legacy_v1 = allow_v1;
            let mut sess =
                Session::open(stream, &opts, &b_id, Role::Responder, None, flags, LINK_MAX, true)
                    .expect("responder session");
            let (mt, payload) = sess.read_message().expect("read ask");
            assert_eq!(mt, MSG_ASK);
            let ask = Ask::decode(&payload).expect("decode ask");
            assert_eq!(ask, Ask { from: 42, count: 8 });
            let ans = Answer {
                from: 42,
                tip: 100,
                records: vec![Record { block: vec![1, 2, 3], cert: vec![4, 5] }],
            }
            .encode()
            .expect("encode ans");
            sess.write_message(MSG_ANSWER, &ans).expect("write ans");
            sess.aead_key
        });

        let stream = TcpStream::connect(addr).expect("connect");
        let opts = if ver == PROTOCOL_VERSION_V1 {
            GreetOptions::legacy_v1(chain)
        } else {
            GreetOptions::strict_pq_v2(chain, channel)
        };
        let mut sess = Session::open(
            stream,
            &opts,
            &a,
            Role::Initiator,
            Some(b.node()),
            flags,
            LINK_MAX,
            true,
        )
        .expect("initiator session");
        let ask = Ask { from: 42, count: 8 }.encode().expect("encode ask");
        sess.write_message(MSG_ASK, &ask).expect("write ask");
        let (mt, ans_bytes) = sess.read_message().expect("read ans");
        assert_eq!(mt, MSG_ANSWER);
        let ans = Answer::decode(&ans_bytes, 8).expect("decode ans");
        assert_eq!(ans.from, 42);
        assert_eq!(ans.tip, 100);
        let resp_key = server.join().expect("server thread");
        assert_eq!(sess.aead_key, resp_key);
    }
}

#[test]
fn host_wire_v2_sealed_mesh_rejects_wrong_chain_and_links_matching_chain() {
    let mut chain_a = [0u8; 32];
    let mut chain_b = [0u8; 32];
    chain_a[0] = 0x11;
    chain_b[0] = 0x22;

    let id1 = Arc::new(Identity::generate().expect("id1"));
    let id2 = Arc::new(Identity::generate().expect("id2"));
    let h1 = Host::bind_wire_v2(
        HostConfig { identity: Arc::clone(&id1), bind: "127.0.0.1:0".parse().expect("addr") },
        chain_a,
        true,
        false,
    )
    .expect("bind h1");
    let h2 = Host::bind_wire_v2(
        HostConfig { identity: Arc::clone(&id2), bind: "127.0.0.1:0".parse().expect("addr") },
        chain_a,
        true,
        false,
    )
    .expect("bind h2");

    let peers: BTreeMap<_, SocketAddr> =
        BTreeMap::from([(h1.node(), h1.addr()), (h2.node(), h2.addr())]);
    let peers2 = peers.clone();
    let j = std::thread::spawn(move || {
        let n = h2.connect(&peers2, Duration::from_secs(5));
        (h2, n)
    });
    assert_eq!(h1.connect(&peers, Duration::from_secs(5)), 1);
    let (_h2, n2) = j.join().expect("join");
    assert_eq!(n2, 1);

    // Wrong chain host MUST be rejected
    let id3 = Arc::new(Identity::generate().expect("id3"));
    let h3 = Host::bind_wire_v2(
        HostConfig { identity: Arc::clone(&id3), bind: "127.0.0.1:0".parse().expect("addr") },
        chain_b,
        true,
        false,
    )
    .expect("bind h3");
    let cross_peers: BTreeMap<_, SocketAddr> =
        BTreeMap::from([(h1.node(), h1.addr()), (h3.node(), h3.addr())]);
    assert_eq!(h3.connect(&cross_peers, Duration::from_millis(300)), 0);
}

//! The receipt wire against the vectors `attestor/receipt` (Go) produces.

use lux_consensus::pq::PqSigningKey;
use poai::receipt::{self, Compute, Usage};
use sha2::{Digest, Sha256};

fn seeded(tag: &str) -> PqSigningKey {
    PqSigningKey::from_seed_bytes(&Sha256::digest(tag).into())
}

fn set(key: &PqSigningKey, domain: &str, body: &[u8]) -> Vec<u8> {
    let mut s = vec![0, 0];
    s.extend(key.sign_ctx(&receipt::message(domain, body), &[]).unwrap());
    s
}

#[test]
fn rust_encodes_and_signs_what_go_does() {
    let v: serde_json::Value = serde_json::from_str(include_str!("receipt_vectors.json")).unwrap();
    let want = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
    let (node, issuer) = (seeded("hanzo/vector/node"), seeded("hanzo/vector/issuer"));
    assert_eq!(node.public_key(), want("node_pub"));
    assert_eq!(issuer.public_key(), want("issuer_pub"));

    let workload: [u8; 32] = want("workload").try_into().unwrap();
    let id = receipt::node_id(node.public_key());
    assert_eq!(id.to_vec(), want("node_id"));
    let model: [u8; 32] = Sha256::digest("zen7").into();
    let mut nonce = [0u8; 16];
    nonce[..3].copy_from_slice(&[1, 2, 3]);
    let compute = Compute {
        network: 36964,
        workload,
        node: id,
        model,
        input_tokens: 120,
        output_tokens: 480,
        compute_ms: 2300,
        epoch: 3,
        issued_at: 1_800_000_000,
        nonce,
    };
    let mut user = [0u8; 20];
    user[0] = 0x11;
    let mut provider = [0u8; 20];
    provider[0] = 0x22;
    let usage = Usage {
        network: 36964,
        workload,
        node: id,
        model,
        input_tokens: 120,
        output_tokens: 480,
        epoch: 3,
        user,
        provider,
        paid_micro_usd: 1000,
        issued_at: 1_800_000_001,
    };
    let (c, u) = (compute.marshal(), usage.marshal());
    assert_eq!(c, want("compute"));
    assert_eq!(u, want("usage"));
    assert_eq!(Compute::unmarshal(&c).unwrap(), compute);
    assert_eq!(Usage::unmarshal(&u).unwrap(), usage);
    let csig = set(&node, receipt::DOMAIN_COMPUTE, &c);
    assert_eq!(csig, want("compute_sig"));
    assert_eq!(set(&issuer, receipt::DOMAIN_USAGE, &u), want("usage_sig"));
    let mut claim = [0u8; 32];
    claim[0] = 9;
    assert_eq!(receipt::leaf(&claim, &c, &u).to_vec(), want("leaf"));

    // A compute signature is not a usage signature.
    let pinned = [node.public_key().to_vec()];
    assert!(receipt::open_set(receipt::DOMAIN_COMPUTE, &c, &csig, &pinned, 1).is_ok());
    assert!(receipt::open_set(receipt::DOMAIN_USAGE, &c, &csig, &pinned, 1).is_err());
}

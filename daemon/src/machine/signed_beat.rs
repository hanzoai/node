// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::signature::Ed25519KeyPair;
use serde_json::{json, Value};

/// The bytes the cloud verifies a heartbeat against (`beatMessage`): the id and
/// the lowercase hex SHA-256 of the exact beat document sent.
pub fn signing_message(id: &str, doc: &str) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "hanzo-source-heartbeat/2\n{id}\n{}\n",
        hex::encode(Sha256::digest(doc.as_bytes()))
    )
}

pub(super) fn body(kp: &Ed25519KeyPair, id: &str, heartbeat: &Value, claims: &[String]) -> Value {
    let doc = if claims.is_empty() {
        heartbeat.to_string()
    } else {
        let mut doc = heartbeat.clone();
        doc["task_claims"] = json!(claims);
        doc.to_string()
    };
    let sig = URL_SAFE_NO_PAD.encode(kp.sign(signing_message(id, &doc).as_bytes()).as_ref());
    json!({ "beat": doc, "sig": sig })
}

// A previous device registry strictly rejects the new field. A rolling
// upgrade may retry only that refusal with the original signed document.
pub(super) fn unsupported(reply: &(u16, Value)) -> bool {
    if reply.0 != 400 {
        return false;
    }
    let error = reply.1.to_string();
    error.contains("unknown field") && error.contains("task_claims")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{KeyPair, UnparsedPublicKey, ED25519};

    #[test]
    fn signed_heartbeat_commits_to_active_assignments() {
        let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let verifier = UnparsedPublicKey::new(&ED25519, pair.public_key().as_ref());
        let id = "device";
        let beat = json!({"busy":1, "version":"current"});
        let reference = "a".repeat(64);
        let active =
            super::super::task_claims::enter(false, "beat-service", id, &reference).unwrap();
        let refs = super::super::task_claims::current("beat-service", id);
        let envelope = body(&pair, id, &beat, &refs);
        let msg = envelope["beat"].as_str().unwrap();
        let sig = URL_SAFE_NO_PAD
            .decode(envelope["sig"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(msg).unwrap()["task_claims"],
            json!([reference])
        );
        verifier
            .verify(signing_message(id, msg).as_bytes(), &sig)
            .unwrap();
        drop(active);
        let after = super::super::task_claims::current("beat-service", id);
        let plain = body(&pair, id, &beat, &after);
        assert_eq!(plain["beat"], beat.to_string());
        assert!(verifier
            .verify(
                signing_message(id, plain["beat"].as_str().unwrap()).as_bytes(),
                &sig
            )
            .is_err());
    }

    #[test]
    fn only_an_unsupported_claim_field_permits_a_legacy_retry() {
        let err = json!({"error":"json: unknown field \"task_claims\""});
        assert!(unsupported(&(400, err.clone())));
        assert!(!unsupported(&(401, err)));
        assert!(!unsupported(&(400, json!({"error":"invalid task_claims"}))));
    }
}

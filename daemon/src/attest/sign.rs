//! The signed form of one engine ledger line, what an `eval.run` sample returns as `attest`.
//!
//! hanzod signs the line with the device key the registry holds the public half of, and the
//! signature covers nine 32-byte digests and the signer's id, so a verifier needs nothing but
//! the registered key and the sample:
//!
//! - eight digests of the ledger line, as it wrote them: `record`, `nonce`, `item_sha256`,
//!   `request_sha256`, `prompt_hash`, `input_ids_sha256`, `base_model_sha256` and
//!   `output_ids_sha256`. The last is the engine's own digest of the token ids it generated:
//!   `SHA-256("hanzo/run/output-ids/v1" || each id as u32 little-endian || the count of ids as
//!   u64 little-endian)`, with no 0x00 after the tag, as the engine's `run_record.rs` measures
//!   it for one pass of one choice. A verifier with the ids recomputes it;
//! - `completion_sha256 = SHA-256(the completion, as UTF-8)`.
//!
//! `M = "hanzo/attest/line/v1" || 0x00 || the nine digests as their raw bytes, in that order ||
//! signer`, fixed length (345 bytes for a 36-byte id), so no separator is needed. `sig` is the
//! Ed25519 signature over `M`, unpadded base64url. `alg` names the scheme, so a later registry
//! key of another kind changes its value and not the shape. The vector in
//! `testdata/line_v1.json` is the spec's worked example.

use super::{digest, Hash};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

pub const ALG: &str = "ed25519";
const LINE_TAG: &[u8] = b"hanzo/attest/line/v1";

/// The nine digests a signature covers, in the order `M` takes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digests {
    pub record: Hash,
    pub nonce: Hash,
    pub item: Hash,
    pub request: Hash,
    pub prompt: Hash,
    pub input_ids: Hash,
    pub base_model: Hash,
    pub output_ids: Hash,
    pub completion: Hash,
}

impl Digests {
    /// The eight digests of `line`, each bare lowercase hex, and the one this worker computes
    /// from the `completion` it returns.
    pub fn of(line: &Value, completion: &str) -> Result<Self, String> {
        let field = |k: &str| -> Result<Hash, String> {
            let hex = line
                .get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("the ledger line has no {k}"))?;
            digest(hex).map_err(|_| format!("the ledger line's {k} is not 64 lowercase hex digits"))
        };
        Ok(Self {
            record: field("record")?,
            nonce: field("nonce")?,
            item: field("item_sha256")?,
            request: field("request_sha256")?,
            prompt: field("prompt_hash")?,
            input_ids: field("input_ids_sha256")?,
            base_model: field("base_model_sha256")?,
            output_ids: field("output_ids_sha256")?,
            completion: completion_sha256(completion),
        })
    }
}

/// `SHA-256` of the completion's UTF-8 bytes.
pub fn completion_sha256(completion: &str) -> Hash {
    Sha256::digest(completion.as_bytes()).into()
}

/// The bytes that are signed.
pub fn message(d: &Digests, signer: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(LINE_TAG.len() + 1 + 9 * 32 + signer.len());
    m.extend_from_slice(LINE_TAG);
    m.push(0);
    for part in [
        &d.record,
        &d.nonce,
        &d.item,
        &d.request,
        &d.prompt,
        &d.input_ids,
        &d.base_model,
        &d.output_ids,
        &d.completion,
    ] {
        m.extend_from_slice(part);
    }
    m.extend_from_slice(signer.as_bytes());
    m
}

/// A device id as the registry issues it: `dev_` or `src_` and 32 lowercase hex digits.
fn is_device_id(id: &str) -> bool {
    id.len() == 36
        && (id.starts_with("dev_") || id.starts_with("src_"))
        && id[4..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// This host's device key and the id the registry issued for it.
pub struct Signer {
    id: String,
    key: Ed25519KeyPair,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer").field("id", &self.id).finish_non_exhaustive()
    }
}

impl Signer {
    pub fn new(id: String, key: Ed25519KeyPair) -> Result<Self, String> {
        if !is_device_id(&id) {
            return Err("the device id is not dev_ or src_ and 32 lowercase hex digits".into());
        }
        Ok(Self { id, key })
    }

    /// The key at the machine's key path and the id kept for it in `hanzod.json`.
    pub fn load() -> Result<Self, String> {
        let key = crate::machine::key_path().ok_or("no config directory for the device key")?;
        Self::at(&crate::engine::config_path(), &key)
    }

    /// The key at `key` and the id `settings` holds for it. The id is good only with the key
    /// that linked it; a key that was never linked, or was replaced, does not sign. A missing
    /// key is not made here: a key the registry has never seen proves nothing.
    pub fn at(settings: &Path, key: &Path) -> Result<Self, String> {
        let pkcs8 = std::fs::read(key).map_err(|e| format!("reading the device key {}: {e}", key.display()))?;
        let pair = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| format!("{} is not an Ed25519 key", key.display()))?;
        let link = crate::machine::saved(settings).ok_or("this host has no device id from the registry")?;
        if link.key != crate::machine::fingerprint(&pair) {
            return Err("the device id was issued for a different key than the one on disk".into());
        }
        Self::new(link.id, pair)
    }

    /// The public half, as the registry holds it.
    pub fn public(&self) -> &[u8] {
        self.key.public_key().as_ref()
    }

    /// `line` as the ledger wrote it with the completion's digest and the signature beside it.
    /// A signature that does not verify under the key's own public half is not returned.
    pub fn sign(&self, line: &Value, completion: &str) -> Result<Value, String> {
        let d = Digests::of(line, completion)?;
        let m = message(&d, &self.id);
        let sig = self.key.sign(&m);
        UnparsedPublicKey::new(&ED25519, self.public())
            .verify(&m, sig.as_ref())
            .map_err(|_| "the signature does not verify under the device key".to_string())?;
        let mut out = line.as_object().ok_or("the ledger line is not an object")?.clone();
        for (k, v) in [
            ("completion_sha256", json!(hex::encode(d.completion))),
            ("signer", json!(self.id)),
            ("alg", json!(ALG)),
            ("signed", json!(true)),
            ("sig", json!(URL_SAFE_NO_PAD.encode(sig.as_ref()))),
        ] {
            out.insert(k.into(), v);
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
#[path = "sign_tests.rs"]
mod tests;

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Proof-of-AI in this node: the embedded validator's signer and settlement on
//! Hanzo mainnet (`poai` crate), and the compute statement of each recorded
//! engine run. It is on only where `<chain data>/poai.json` pins a policy.

use crate::chain::EmbeddedMultiConfig;
use serde_json::Value;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};

/// Hanzo mainnet's chain id, the network receipts name, and its RPC alias.
const CHAIN_ID: u32 = 36963;
const ALIAS: &str = "hanzo";

static VALIDATOR: OnceLock<Arc<poai::Validator>> = OnceLock::new();

/// Start beside the embedded chain the environment configures.
pub fn start(running: Arc<AtomicBool>) {
    let Ok(Some(cfg)) = EmbeddedMultiConfig::from_env() else {
        return;
    };
    let port = cfg.rpc.port();
    match poai::node::start(&cfg.data, ALIAS, CHAIN_ID, port, &cfg.peers, running) {
        Ok(Some(v)) => {
            let _ = VALIDATOR.set(v);
        }
        Ok(None) => {}
        Err(e) => eprintln!("poai: not started: {e}"),
    }
}

/// Milliseconds of prefill and generation the engine reports in a reply, whole
/// or the tail of a stream.
fn compute_ms(body: &[u8]) -> Option<u64> {
    let of = |v: &Value| {
        let t = v.get("timings")?;
        let ms = |k: &str| t.get(k).and_then(Value::as_f64);
        Some((ms("prompt_ms")? + ms("predicted_ms")?).ceil() as u64)
    };
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        return of(&v);
    }
    String::from_utf8_lossy(body)
        .lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .filter_map(|d| serde_json::from_str::<Value>(d.trim()).ok())
        .filter_map(|v| of(&v))
        .last()
}

/// Sign the compute statement of the recorded run `record`, whose ledger line is
/// `line`. The record handle names the workload.
pub async fn observe(record: [u8; 32], line: Option<Value>, body: &[u8]) {
    let Some(validator) = VALIDATOR.get().cloned() else {
        return;
    };
    let Some(line) = line else { return };
    let mut model = [0u8; 32];
    let measured = line["base_model_sha256"]
        .as_str()
        .is_some_and(|h| hex::decode_to_slice(h, &mut model).is_ok());
    let count = |k: &str| line[k].as_u64().unwrap_or(0);
    let (input, output) = (count("prompt_tokens"), count("output_tokens"));
    let Some(ms) = compute_ms(body).filter(|_| measured) else {
        return;
    };
    let signed =
        tokio::task::spawn_blocking(move || validator.observe(record, model, input, output, ms));
    match signed.await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("poai: run not stated: {e}"),
        Err(e) => eprintln!("poai: run not stated: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_time_is_read_from_a_reply_or_the_tail_of_a_stream() {
        let whole = br#"{"timings":{"prompt_ms":10.5,"predicted_ms":20}}"#;
        assert_eq!(compute_ms(whole), Some(31));
        let tail = b"ms\":1}\n\ndata: {\"timings\":{\"prompt_ms\":1,\"predicted_ms\":2}}\n\ndata: [DONE]\n";
        assert_eq!(compute_ms(tail), Some(3));
        assert_eq!(compute_ms(b"{}"), None);
    }
}

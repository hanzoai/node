// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Live placement hints for Science. Check the engine again on claim. An
//! inventory hint never qualifies a run or replaces per-sample receipts.

use super::{canonical_arch, is_device_id, TasksWorker, WorkerConfig};
use serde_json::{json, Value};
use std::io::Read;
use std::time::Duration;

const PINS: [&str; 4] = ["base_model_sha256", "weights_sha256", "config_sha256", "adapter_sha256"];

fn digest(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) && s.bytes().any(|b| b != b'0')
    })
}

// No task-supplied addresses, redirects, credentials, model aliases or artifact paths.
fn engine(port: u16) -> Option<Value> {
    let client = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(2))
        .build();
    let response = client.get(&format!("http://127.0.0.1:{port}/v1/learning/identity")).call().ok()?;
    if response.status() != 200 {
        return None;
    }
    let raw: Value = serde_json::from_reader(response.into_reader().take(1 << 20)).ok()?;
    measured(&raw)
}

fn measured(raw: &Value) -> Option<Value> {
    if !digest(&raw["base_model_sha256"]) || !digest(&raw["weights_sha256"])
        || !digest(&raw["binary_sha256"]) || raw["weights_scheme"].as_str()?.trim().is_empty()
        || raw["loaded_models"].as_array()?.len() != 1
    {
        return None;
    }
    let mut identity = json!({});
    for name in PINS {
        if !raw[name].is_null() {
            if !digest(&raw[name]) {
                return None;
            }
            identity[name] = raw[name].clone();
        }
    }
    Some(identity)
}

fn matches(expected: &Value, actual: &Value) -> bool {
    let Some(fields) = expected.as_object() else { return false };
    !fields.is_empty()
        && fields.iter().all(|(key, want)| {
            PINS.contains(&key.as_str()) && digest(want) && want == &actual[key.as_str()]
        })
        && (actual["adapter_sha256"].is_null() || fields.contains_key("adapter_sha256"))
}

impl TasksWorker {
    pub(super) async fn placement(&self, cfg: &WorkerConfig) -> Value {
        let Some(device) = (self.device)().filter(|id| is_device_id(id)) else {
            return Value::Null;
        };
        let queue = format!("gpu:{device}");
        if !self.claim_queues_for(Some(&device)).contains(&queue) {
            return Value::Null;
        }
        let cap = self.effective();
        let hold = cfg.min_free_memory_gb.saturating_add(cfg.p1_reserve_gb);
        let limit = cfg.max_job_memory_gb.unwrap_or(u64::MAX);
        let port = self.engine.port();
        let (headroom, identity) = tokio::task::spawn_blocking(move || {
            let free = crate::memory_admission::measured_available().ok().map(|bytes| {
                ((bytes as u64).min(cap.memory_bytes) >> 30).saturating_sub(hold).min(limit)
            });
            (free, port.and_then(engine))
        }).await.unwrap_or_default();
        json!({
            "device_id": device, "queue": queue, "arch": canonical_arch(&self.hw.arch),
            "backends": self.hw.backends, "gpu_count": cap.gpus, "available_gib": headroom,
            "identity": identity,
        })
    }

    pub(super) async fn placement_mismatch(&self, input: &Value) -> Option<&'static str> {
        if let Some(arch) = input.get("required_arch") {
            if arch.as_str().map(canonical_arch).filter(|s| !s.is_empty()) != Some(canonical_arch(&self.hw.arch)) {
                return Some("architecture_mismatch");
            }
        }
        let requested = input.get("required_identity")?;
        let port = self.engine.port();
        let now = tokio::task::spawn_blocking(move || port.and_then(engine)).await.ok().flatten();
        match now {
            Some(identity) if matches(requested, &identity) => None,
            Some(_) => Some("checkpoint_mismatch"),
            None => Some("engine_identity_unavailable"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_measured_and_exact() {
        let sha = "a".repeat(64);
        let mut raw = json!({"base_model_sha256": sha, "model_id":"zen7"});
        assert!(measured(&raw).is_none());
        raw["weights_sha256"] = json!("b".repeat(64));
        raw["binary_sha256"] = json!("c".repeat(64));
        raw["weights_scheme"] = json!("manifest");
        raw["loaded_models"] = json!(["zen7"]);
        raw["active_projects"] = json!(["private"]);
        let clean = measured(&raw).unwrap();
        assert!(clean.get("active_projects").is_none());
        let pin = json!({"base_model_sha256":sha});
        assert!(matches(&pin, &clean));
        for bad in [json!({}), json!(null), json!({"model_id":"zen7"}),
                    json!({"weights_sha256":sha}), json!({"config_sha256":null})] {
            assert!(!matches(&bad, &clean));
        }
        raw["adapter_sha256"] = json!("d".repeat(64));
        assert!(!matches(&pin, &measured(&raw).unwrap()));
        raw["loaded_models"] = json!(["a","b"]);
        assert!(measured(&raw).is_none());
    }
}

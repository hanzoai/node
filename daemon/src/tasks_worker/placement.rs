// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Live placement hints for Science. Check the engine again on claim. An
//! inventory hint never qualifies a run or replaces per-sample receipts.

use super::delivery::Ability;
use super::{canonical_arch, is_device_id, TasksWorker, WorkerConfig};
use serde_json::{json, Value};

const PINS: [&str; 4] = [
    "base_model_sha256",
    "weights_sha256",
    "config_sha256",
    "adapter_sha256",
];

fn digest(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes().all(|b| matches!(b,b'0'..=b'9' | b'a'..=b'f'))
            && s.bytes().any(|b| b != s.as_bytes()[0])
    })
}

fn measured(raw: &Value) -> Option<Value> {
    let loaded = raw["loaded_models"].as_array()?;
    if ![
        "base_model_sha256",
        "weights_sha256",
        "identity_sha256",
        "binary_sha256",
    ]
    .iter()
    .all(|k| digest(&raw[*k]))
        || !matches!(raw["weights_scheme"].as_str()?, "file" | "sharded-manifest")
        || raw["git_dirty"] != false
        || !raw["git_rev"].as_str().is_some_and(|s| {
            s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
        || !raw["runtime_state"].as_array()?.is_empty()
        || loaded.len() != 1
        || raw["model_id"].as_str()?.trim().is_empty()
        || loaded[0] != raw["model_id"]
    {
        return None;
    }
    let mut identity = json!({
        "identity_sha256": raw["identity_sha256"],
        "binary_sha256": raw["binary_sha256"],
        "git_rev": raw["git_rev"],
    });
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
    let Some(fields) = expected.as_object() else {
        return false;
    };
    (fields.contains_key("base_model_sha256") || fields.contains_key("weights_sha256"))
        && fields.iter().all(|(key, want)| {
            PINS.contains(&key.as_str()) && digest(want) && want == &actual[key.as_str()]
        })
        && (actual["adapter_sha256"].is_null() || fields.contains_key("adapter_sha256"))
}

impl TasksWorker {
    // Placement is read-only. Do not start a model to discover where a job can run.
    pub(super) async fn live_identity(&self) -> Option<Value> {
        let generation = self.engine.generation();
        let port = self.engine.port()?;
        let auth = crate::runtimes::upstream_auth_header("hanzo-engine");
        let raw = crate::attest::engine_identity(port, auth.as_deref(), None)
            .await
            .ok()?;
        if self.engine.generation() != generation || self.engine.port() != Some(port) {
            return None;
        }
        measured(&raw)?;
        Some(raw)
    }

    /// The bounds of what this machine takes, whatever runs on it at the moment. Nothing
    /// it would take is left out: a job that only reads the model loaded here needs no
    /// memory of its own, so with a model loaded the machine's memory is the one bound.
    pub(super) fn ability(&self, cfg: &WorkerConfig) -> Ability {
        let total = self.effective().memory_bytes >> 30;
        let memory_gb = if total == 0 || self.engine.port().is_some() {
            total
        } else {
            total
                .saturating_sub(cfg.min_free_memory_gb)
                .min(cfg.max_job_memory_gb.unwrap_or(u64::MAX))
                .max(1)
        };
        let backends = if self.gpu_withheld() {
            vec!["CPU".to_string()]
        } else {
            self.hw.backends.clone()
        };
        Ability {
            backends,
            memory_gb,
        }
    }

    pub(super) async fn placement(&self, cfg: &WorkerConfig) -> Value {
        let Some(device) = (self.device)().filter(|id| is_device_id(id)) else {
            return Value::Null;
        };
        let queue = format!("gpu:{device}");
        // Registration can succeed while Cloud rejects every claim. Advertise a
        // device only after its exact queue answered 204 in a recent idle poll.
        let ready = self
            .state
            .lock()
            .unwrap()
            .idle_queue
            .as_ref()
            .is_some_and(|(q, at)| {
                q == &queue && at.elapsed().as_secs() < 2 * super::HEARTBEAT_SECS
            });
        if !cfg.enabled || !ready || !self.claim_queues_for(Some(&device)).contains(&queue) {
            return Value::Null;
        }
        let cap = self.effective();
        let floor = if cfg.min_free_memory_gb > 0 {
            cfg.min_free_memory_gb
        } else {
            crate::memory_admission::default_os_safety_floor_gib(self.hw.memory_bytes as usize)
        };
        let hold = floor.saturating_add(cfg.p1_reserve_gb);
        let limit = cfg.max_job_memory_gb.unwrap_or(u64::MAX);
        let ledger = self.ledger_path.clone();
        let headroom = tokio::task::spawn_blocking(move || {
            crate::memory_admission::measured_available_at(&ledger)
                .ok()
                .map(|bytes| {
                    ((bytes as u64).min(cap.memory_bytes) >> 30)
                        .saturating_sub(hold)
                        .min(limit)
                })
        })
        .await
        .unwrap_or_default();
        let identity = self.live_identity().await.as_ref().and_then(measured);
        json!({
            "device_id": device, "queue": queue, "arch": canonical_arch(&self.hw.arch),
            "backends": self.hw.backends, "gpu_count": cap.gpus, "available_gib": headroom,
            "identity": identity,
        })
    }

    pub(super) async fn placement_mismatch(&self, input: &Value) -> Option<&'static str> {
        if let Some(arch) = input.get("required_arch") {
            if arch.as_str().map(canonical_arch).filter(|s| !s.is_empty())
                != Some(canonical_arch(&self.hw.arch))
            {
                return Some("architecture_mismatch");
            }
        }
        let requested = input.get("required_identity")?;
        let now = self.live_identity().await.as_ref().and_then(measured);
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
        let sha = "0a".repeat(32);
        let mut raw = json!({"base_model_sha256": sha, "model_id":"zen7"});
        assert!(measured(&raw).is_none());
        raw["weights_sha256"] = json!("0b".repeat(32));
        raw["binary_sha256"] = json!("0c".repeat(32));
        raw["weights_scheme"] = json!("sharded-manifest");
        raw["identity_sha256"] = json!("ab".repeat(32));
        raw["git_dirty"] = json!(false);
        raw["git_rev"] = json!("fa".repeat(20));
        raw["runtime_state"] = json!([]);
        raw["config_sha256"] = json!("ef".repeat(32));
        raw["loaded_models"] = json!(["zen7"]);
        raw["active_projects"] = json!(["private"]);
        let clean = measured(&raw).unwrap();
        assert!(clean.get("active_projects").is_none());
        for key in ["identity_sha256", "binary_sha256", "git_rev"] {
            assert_eq!(clean[key], raw[key]);
        }
        for (key, bad) in [
            ("identity_sha256", Value::Null),
            ("binary_sha256", json!("a".repeat(64))),
            ("runtime_state", json!(["unmeasured:weights"])),
            ("runtime_state", Value::Null),
            ("git_dirty", json!(true)),
            ("git_dirty", Value::Null),
            ("git_rev", json!("unknown")),
            ("weights_scheme", json!("alias")),
            ("model_id", json!("elsewhere")),
        ] {
            let mut changed = raw.clone();
            changed[key] = bad;
            assert!(measured(&changed).is_none());
        }
        assert!(!matches(&json!({"config_sha256":"ef".repeat(32)}), &clean));
        let pin = json!({"base_model_sha256":sha});
        assert!(matches(&pin, &clean));
        for bad in [
            json!({}),
            json!(null),
            json!({"model_id":"zen7"}),
            json!({"weights_sha256":sha}),
            json!({"config_sha256":null}),
        ] {
            assert!(!matches(&bad, &clean));
        }
        raw["adapter_sha256"] = json!("0d".repeat(32));
        assert!(!matches(&pin, &measured(&raw).unwrap()));
        raw["loaded_models"] = json!(["a", "b"]);
        assert!(measured(&raw).is_none());
    }
}

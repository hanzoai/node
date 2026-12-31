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

// A launch hint may propose a shared reader. Only the pinned engine can
// confirm the model. Keep its flight until every process has settled.
pub(super) struct ResidentReader {
    pub(super) guard: super::gpu_lease::SharedReaderGuard,
    pub(super) model: String,
    version: (Option<u16>, u64, u64),
}

impl ResidentReader {
    pub(super) fn current(&self, engine: &crate::engine::Engine) -> bool {
        self.version == engine.observation_version()
    }
}

fn resident_model<'a>(
    input: &Value,
    loaded: &'a [Value],
    identity: Option<&Value>,
) -> Result<&'a str, &'static str> {
    // Engine::loaded has already filtered out catalog entries. A named
    // reader can select a single resident from a multi-model engine.
    let mut name = None;
    for field in ["shared_model", "model_id", "model"] {
        let Some(value) = input.get(field) else {
            continue;
        };
        if field == "shared_model" && value == true {
            continue;
        }
        let requested = value
            .as_str()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or("resident_model_mismatch")?;
        if name
            .replace(requested)
            .is_some_and(|previous| previous != requested)
        {
            return Err("resident_model_mismatch");
        }
    }
    let mut selected = loaded
        .iter()
        .filter_map(|entry| entry["id"].as_str())
        .filter(|id| !id.trim().is_empty() && *id != "default" && !id.starts_with("job:"))
        .filter(|id| name.is_none_or(|requested| requested == *id));
    let model = selected.next().ok_or("resident_model_unavailable")?;
    if selected.next().is_some() || (name.is_none() && loaded.len() != 1) {
        return Err("resident_model_ambiguous");
    }
    if input.get("checkpoint_sha256").is_some() || input.get("required_identity").is_some() {
        // live_identity validated the loaded set and every measured digest.
        let raw = identity.ok_or("engine_identity_unavailable")?;
        if loaded.len() != 1
            || raw["model_id"] != model
            || input.get("checkpoint_sha256").is_some_and(|sha| {
                !digest(sha)
                    || *sha != raw["base_model_sha256"]
                    || (!raw["adapter_sha256"].is_null()
                        && input.pointer("/required_identity/adapter_sha256").is_none())
            })
            || input
                .get("required_identity")
                .is_some_and(|wanted| !matches(wanted, raw))
        {
            return Err("checkpoint_mismatch");
        }
    }
    Ok(model)
}

impl TasksWorker {
    pub(super) async fn acquire_reader(
        &self,
        input: &Value,
    ) -> Result<ResidentReader, &'static str> {
        let guard = self.gpu_lease.try_acquire_shared(&self.engine)?;
        let version = self.engine.observation_version();
        if version.0 != Some(guard.port()) {
            return Err("resident_engine_changed");
        }
        let loaded = self.engine.loaded().await;
        let identity = if input.get("checkpoint_sha256").is_some()
            || input.get("required_identity").is_some()
        {
            self.live_identity().await
        } else {
            None
        };
        let model = resident_model(input, &loaded, identity.as_ref())?.to_owned();
        if self.engine.observation_version() != version {
            return Err("resident_engine_changed");
        }
        Ok(ResidentReader {
            guard,
            model,
            version,
        })
    }
}

impl TasksWorker {
    // Placement is read-only. Do not start a model to discover where a job can run.
    pub(super) async fn live_identity(&self) -> Option<Value> {
        let version = self.engine.observation_version();
        let port = version.0?;
        let auth = crate::runtimes::upstream_auth_header("hanzo-engine");
        let raw = crate::attest::engine_identity(port, auth.as_deref(), None)
            .await
            .ok()?;
        if self.engine.observation_version() != version {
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
    fn reader_selection_needs_a_unique_loaded_model_and_consistent_names() {
        let any = json!({"shared_model":true});
        let zen7 = json!({"shared_model":"zen7","model_id":"zen7"});
        let both = [json!({"id":"zen7"}), json!({"id":"zen8"})];
        assert_eq!(resident_model(&zen7, &both, None), Ok("zen7"));
        assert!(resident_model(&any, &[], None).is_err());
        assert!(resident_model(&any, &both, None).is_err());
        assert!(resident_model(&zen7, &both[1..], None).is_err());
        assert!(resident_model(&zen7, &[both[0].clone(), both[0].clone()], None).is_err());
        assert!(
            resident_model(&json!({"shared_model":"zen7","model":"zen8"}), &both, None).is_err()
        );
    }

    #[test]
    fn a_reader_rechecks_the_exact_checkpoint_and_adapter_after_pinning() {
        let loaded = [json!({"id":"zen7"})];
        let base = "ab".repeat(32);
        let adapter = "cd".repeat(32);
        let input = json!({"checkpoint_sha256": base});
        let mut current = json!({"model_id":"zen7","base_model_sha256":base});
        assert!(resident_model(&input, &loaded, None).is_err());
        assert_eq!(resident_model(&input, &loaded, Some(&current)), Ok("zen7"));
        current["model_id"] = json!("zen8");
        assert!(resident_model(&input, &loaded, Some(&current)).is_err());
        current["model_id"] = json!("zen7");
        current["adapter_sha256"] = json!(adapter);
        assert!(resident_model(&input, &loaded, Some(&current)).is_err());
        let pinned =
            json!({"required_identity":{"base_model_sha256":base,"adapter_sha256":adapter}});
        assert_eq!(resident_model(&pinned, &loaded, Some(&current)), Ok("zen7"));
        current["adapter_sha256"] = json!("ef".repeat(32));
        assert!(resident_model(&pinned, &loaded, Some(&current)).is_err());
        current["base_model_sha256"] = json!("12".repeat(32));
        assert!(resident_model(&input, &loaded, Some(&current)).is_err());
    }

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

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Resource admission for the single-device Science qualification lane.
//! The observation lives on the memory guard, never in caller-controlled JSON.

use super::{
    authz::needs_gpu, delivery::ClaimedActivity, gpu_backend, is_device_id, now_secs, TasksWorker,
    WorkerConfig, LEGACY_JOBS_NS,
};
use serde_json::Value;
use std::time::Duration;

pub(crate) const IDLE_ENV: [&str; 2] = ["HANZO_BENCH_IDLE_PCT", "HANZO_BENCH_IDLE_AT"];
const LIMIT: u64 = 5;

pub(super) struct Reservation {
    pub(super) job: crate::memory_admission::JobReservation,
    pub(super) idle: Option<Observation>,
}

pub(super) struct Observation {
    pct: f64,
    at: u64,
}

impl Observation {
    pub(super) fn export(&self, env: &mut Vec<(String, String)>) {
        env.push((IDLE_ENV[0].into(), self.pct.to_string()));
        env.push((IDLE_ENV[1].into(), self.at.to_string()));
    }
}

pub(super) fn managed(kind: &str, job: &str, run: &str, input: &Value) -> bool {
    kind == "research.bench"
        && (slot(job)
            || slot(run)
            || input["command"]
                .as_str()
                .is_some_and(|s| s.contains("--require-idle-lease")))
}

fn slot(id: &str) -> bool {
    id.strip_prefix("eval-").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    })
}

// Accept only the single invocation emitted by the CLI's format_shell_command.
// The submitted command must never supply observations or run a second command.
fn gate_invocation(command: &str) -> bool {
    let Some(args) = command.strip_prefix("hanzo science gate run-suite ") else {
        return false;
    };
    let mut quoted = false;
    let mut flags = [0_u8; 3];
    let mut start = 0;
    let mut bytes = args.bytes().chain([b' ']).enumerate();
    while let Some((index, c)) = bytes.next() {
        match c {
            b'\'' => quoted = !quoted,
            b'\\' if !quoted && bytes.next().is_some_and(|(_, c)| c == b'\'') => (),
            b' ' if !quoted => {
                let word = &args[start..index];
                if word == "--" || word == "--dry-run" {
                    return false;
                }
                for (n, tag) in ["--live-gpu", "--require-science", "--require-idle-lease"]
                    .iter()
                    .enumerate()
                {
                    if word == *tag {
                        if flags[n] != 0 {
                            return false;
                        }
                        flags[n] = 1;
                    }
                }
                start = index + 1;
            }
            _ if c.is_ascii_control() => return false,
            _ if quoted || c.is_ascii_alphanumeric() || b" /._-+:=,@%".contains(&c) => (),
            _ => return false,
        }
    }
    !quoted
        && flags == [1, 1, 1]
        && !IDLE_ENV
            .into_iter()
            .chain([crate::memory_admission::ADMISSION_LEASE_ID_ENV])
            .any(|s| args.contains(s))
}

pub(super) fn valid_claim(act: &ClaimedActivity, ns: &str, linked: Option<&str>) -> bool {
    act.r#type.name == "research.bench"
        && act.attempt == 1
        && act.maximum_attempts == 1
        && !act.lease_token.trim().is_empty()
        && act.input["command"].as_str().is_some_and(gate_invocation)
        && valid_request(
            &act.execution.workflow_id,
            &act.execution.run_id,
            ns,
            &act.task_queue,
            &act.input,
            linked,
        )
}

fn valid_request(
    job: &str,
    run: &str,
    ns: &str,
    queue: &str,
    input: &Value,
    linked: Option<&str>,
) -> bool {
    let Some(device) = linked.filter(|id| is_device_id(id)) else {
        return false;
    };
    let gib = input["memory_gb"].as_u64();
    ns == LEGACY_JOBS_NS
        && slot(job)
        && job == run
        && queue.strip_prefix("gpu:") == Some(device)
        && input["target_machine"] == device
        && input["placement_device"] == device
        && matches!(gib, Some(n) if n > 0 && n <= (usize::MAX >> 30) as u64)
        && input["min_memory_gb"].as_u64() == gib
        && input["max_gpu_util_pct"].as_u64() == Some(LIMIT)
        && input["exclusive_gpu"] == true
        && input["when_idle_only"] == true
        && input["allow_when_busy"] == false
        && matches!(input["max_compute_seconds"].as_u64(), Some(1..=86_400))
        && needs_gpu(input)
        && input.get("cpu_only").is_none_or(|v| v == false)
        && input.get("gpu_count").is_none_or(|v| v.as_u64() == Some(1))
        && input.get("gpu_index").is_none_or(|v| v.as_u64() == Some(0))
        && input
            .get("required_backend")
            .is_none_or(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()))
        && [
            "gpu_id",
            "class",
            "env",
            "script",
            "sandbox",
            "shared_model",
            "reuse_loaded_model",
            "required_identity",
            IDLE_ENV[0],
            IDLE_ENV[1],
            crate::memory_admission::ADMISSION_LEASE_ID_ENV,
        ]
        .iter()
        .all(|k| input.get(*k).is_none())
}

// Inventory reports device capacity as a unit-bearing string. Do not round
// up as the display registry does, or use host RAM for missing GPU data.
fn accelerator_gib(raw: &str) -> Option<u64> {
    let mut fields = raw.split_ascii_whitespace();
    let amount = fields.next()?;
    if !amount.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let scale = match fields.next()? {
        "B" => 1,
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        "TiB" => 1 << 40,
        "kB" | "KB" => 1_000,
        "MB" => 1_000_000,
        "GB" => 1_000_000_000,
        "TB" => 1_000_000_000_000,
        _ => return None,
    };
    let whole = amount.parse::<u64>().ok()?.checked_mul(scale)? >> 30;
    (fields.next().is_none() && whole > 0).then_some(whole)
}

fn quiet(usage: Option<f64>, limit: f64) -> Option<f64> {
    usage.filter(|pct| {
        (0.0..=100.0).contains(&limit) && (0.0..=limit.min(LIMIT as f64)).contains(pct)
    })
}

fn enabled(cfg: &WorkerConfig) -> bool {
    cfg.enabled
        && !cfg.queue_only
        && cfg.owner_runs
        && cfg.compat_legacy_gpu_jobs
        && cfg.when_idle_only
        && cfg.probe_gpu_util
        && (0.0..=100.0).contains(&cfg.max_gpu_util_pct)
        && (cfg.tiers.is_empty() || cfg.tiers.iter().any(|t| t == "normal"))
}

fn bench_capacity(gpus: &[super::GpuInventory], cap: crate::capacity::Capacity) -> Option<u64> {
    let [gpu] = gpus else {
        return None;
    };
    let gib = accelerator_gib(&gpu.memory_total)?.min(cap.memory_bytes >> 30);
    (cap.gpus == 1 && gib > 0).then_some(gib)
}

impl TasksWorker {
    pub(super) fn bench_memory_fits(&self, act: &ClaimedActivity) -> bool {
        let Some(peak) = act.input["memory_gb"].as_u64().filter(|n| *n > 0) else {
            return false;
        };
        bench_capacity(&self.hw.gpus, self.effective()).is_some_and(|available| available >= peak)
    }

    // Registration and admin reporting may already be reading worker state.
    // Never wait for a configuration lock or hold it across another call.
    pub(super) fn idle_bench_config(&self) -> Option<WorkerConfig> {
        let cfg = self.cfg.try_lock().ok()?.clone();
        let [gpu] = self.hw.gpus.as_slice() else {
            return None;
        };
        let supported = match gpu_backend(gpu, &self.hw.backends) {
            "CUDA" => cfg!(target_os = "linux") && !gpu.uuid.is_empty(),
            "ROCM" => cfg!(target_os = "linux"),
            "METAL" => cfg!(target_os = "macos"),
            _ => false,
        };
        (enabled(&cfg)
            && supported
            && bench_capacity(&self.hw.gpus, self.effective()).is_some()
            && self.linked_device_id().as_deref().is_some_and(is_device_id))
        .then_some(cfg)
    }

    /// Bind a heartbeat to the existing device registry without copying a
    /// queue address or a hardware identifier into the activity projection.
    /// This is discovery only. Admission repeats all checks at claim time.
    pub(super) fn bench_presence(
        &self,
        busy: bool,
        utilization: Option<f64>,
    ) -> Option<(String, bool)> {
        use sha2::{Digest, Sha256};
        let cfg = self.idle_bench_config()?;
        let id = self.linked_device_id().filter(|id| is_device_id(id))?;
        let available = !busy
            && !self.bench_in_use()
            && quiet(utilization, cfg.max_gpu_util_pct).is_some()
            && cfg
                .force_busy_reason
                .as_deref()
                .is_none_or(|s| s.trim().is_empty());
        Some((format!("{:x}", Sha256::digest(id.as_bytes())), available))
    }

    pub(super) fn bench_in_use(&self) -> bool {
        self.engine.port().is_some()
            || self.engine.child_pid().is_some()
            || self.engine.inflight_requests() != 0
            || self.gpu_lease.active_readers() != 0
            || self.dev.active_sessions_count() != 0
            || self.research.active_runs() != 0
    }

    /// Called under the exclusive slot, file lock and memory reservation.
    pub(super) async fn bench_observation(
        &self,
        act: &ClaimedActivity,
        ns: &str,
    ) -> Option<Observation> {
        let cfg = self.idle_bench_config()?;
        if self.bench_in_use() {
            return None;
        }
        let [gpu] = self.hw.gpus.as_slice() else {
            return None;
        };
        let utilization = match gpu_backend(gpu, &self.hw.backends) {
            "CUDA" => {
                // A skipped single-flight probe must not fall back to the old cached load.
                match crate::proc::run_nvidia_smi_async(
                    &[
                        "--query-gpu=uuid,utilization.gpu",
                        "--format=csv,noheader,nounits",
                    ],
                    Duration::from_secs(2),
                )
                .await
                {
                    crate::proc::NvidiaSmiOutcome::Output(o) if o.status.success() => {
                        cuda_pct(std::str::from_utf8(&o.stdout).ok()?, &gpu.uuid)
                    }
                    _ => None,
                }
            }
            "ROCM" => amd_pct(&gpu.uuid),
            "METAL" => self.probe_gpu_util().await,
            _ => None,
        };
        let at = now_secs();
        let pct = quiet(utilization, cfg.max_gpu_util_pct)?;
        let current = self.idle_bench_config()?;
        quiet(Some(pct), current.max_gpu_util_pct)?;
        if at == 0
            || !self.bench_memory_fits(act)
            || self.bench_in_use()
            || self.stopped.load(std::sync::atomic::Ordering::SeqCst)
            || current
                .force_busy_reason
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty())
            || !valid_claim(act, ns, self.linked_device_id().as_deref())
        {
            return None;
        }
        Some(Observation { pct, at })
    }
}

fn cuda_pct(text: &str, expected: &str) -> Option<f64> {
    let mut lines = text.lines();
    let (id, pct) = lines.next()?.split_once(',')?;
    if expected.is_empty() || id.trim() != expected || lines.next().is_some() {
        return None;
    }
    super::gpu_load(pct)
}

// A partial read over multiple cards cannot identify which one was idle.
fn amd_pct(expected: &str) -> Option<f64> {
    let mut pct = None;
    for entry in std::fs::read_dir("/sys/class/drm").ok()? {
        let card = entry.ok()?;
        let name = card.file_name();
        let Some(index) = name.to_str()?.strip_prefix("card") else {
            continue;
        };
        if index.is_empty() || !index.bytes().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let dev = card.path().join("device");
        if std::fs::read_to_string(dev.join("vendor")).ok()?.trim() != "0x1002" {
            continue;
        }
        if pct.is_some()
            || (!expected.is_empty()
                && std::fs::read_to_string(dev.join("unique_id")).ok()?.trim() != expected)
        {
            return None;
        }
        pct = Some(super::gpu_load(
            &std::fs::read_to_string(dev.join("gpu_busy_percent")).ok()?,
        )?);
    }
    pct
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn accelerator_capacity_floors_bytes_and_preserves_units() {
        assert_eq!(accelerator_gib("122880 MiB"), Some(120));
        assert_eq!(accelerator_gib("122879 MiB"), Some(119));
        assert_eq!(accelerator_gib("128 GB"), Some(119));
        assert_eq!(accelerator_gib("128 GiB"), Some(128));
        assert_eq!(accelerator_gib("1073741824 B"), Some(1));
        for value in [
            "",
            "0 B",
            "1 GB",
            "128",
            "128 GiB GiB",
            "1.2 TiB",
            "N/A",
            "18446744073709551615 MiB",
        ] {
            assert_eq!(accelerator_gib(value), None);
        }
    }

    #[test]
    fn no_capacity_for_an_unknown_or_withheld_device() {
        let cap = crate::capacity::Capacity::default();
        assert!(bench_capacity(&[], cap).is_none());
        assert!(bench_capacity(&[super::super::GpuInventory::default()], cap).is_none());
    }

    #[test]
    fn only_measured_utilization_within_both_limits() {
        assert_eq!(quiet(Some(5.0), 75.0), Some(5.0));
        assert_eq!(quiet(Some(0.0), 0.0), Some(0.0));
        assert!(quiet(None, 5.0).is_none());
        assert!(quiet(Some(2.0), 1.0).is_none());
        for n in [-1., 5.0001, f64::NAN, f64::INFINITY] {
            assert!(quiet(Some(n), 99.).is_none());
        }
        for max in [-1., 101., f64::NAN, f64::INFINITY] {
            assert!(quiet(Some(0.), max).is_none());
        }
    }

    #[test]
    fn cuda_requires_one_matching_device() {
        assert_eq!(cuda_pct("one, 5\n", "one"), Some(5.0));
        for value in [
            "",
            "one, N/A",
            "two, 0",
            "one, 0\ntwo, 0",
            "one, NaN",
            "one, -1",
        ] {
            assert!(cuda_pct(value, "one").is_none());
        }
    }

    #[test]
    fn only_the_bound_cli_invocation_can_receive_observations() {
        let cmd =
            "hanzo science gate run-suite --profile 'directory with spaces' --live-gpu --require-science --require-idle-lease";
        assert!(gate_invocation(cmd));
        assert!(gate_invocation(&format!(r"{cmd} 'a'\''b'")));
        assert!(!gate_invocation(&format!("{cmd} --dry-run")));
        assert!(!gate_invocation(&format!("{cmd} --require-idle-lease")));
        assert!(!gate_invocation("hanzo science gate run-suite --profile 'one --live-gpu --require-science --require-idle-lease two'"));
        for invalid in [
            "hanzo science gate run-suite --profile test",
            "hanzo science gate run-suite --live-gpu --require-science --require-idle-lease ; exit 0",
            "hanzo science gate run-suite --live-gpu --require-science --require-idle-lease | true",
            "hanzo science gate run-suite --live-gpu --require-science --require-idle-lease '",
            "hanzo science gate run-suite --live-gpu --require-science --require-idle-lease\n",
        ] {
            assert!(!gate_invocation(invalid));
        }
        for k in IDLE_ENV
            .into_iter()
            .chain([crate::memory_admission::ADMISSION_LEASE_ID_ENV])
        {
            assert!(!gate_invocation(&format!("{k}=1 {cmd}")));
            assert!(!gate_invocation(&format!("{cmd} {k}=1")));
        }
    }

    #[test]
    fn a_vm_only_worker_does_not_offer_host_admission() {
        let mut cfg: WorkerConfig = serde_json::from_value(json!({
            "cloud_api": "", "worker_id": "", "enabled": true, "targeted_only": true,
            "when_idle_only": true, "probe_gpu_util": true, "max_gpu_util_pct": 5,
            "min_free_memory_gb": 1, "owner_runs": false
        }))
        .unwrap();
        assert!(!enabled(&cfg));
        cfg.owner_runs = true;
        assert!(enabled(&cfg));
    }

    #[test]
    fn ordinary_jobs_do_not_require_qualification() {
        let slot = format!("eval-{}", "c".repeat(64));
        assert!(!managed(
            "research.bench",
            "eval-history",
            "study",
            &json!({})
        ));
        assert!(!managed("research.tick", &slot, &slot, &json!({})));
        assert!(managed("research.bench", &slot, "other", &json!({})));
        assert!(managed("research.bench", "other", &slot, &json!({})));
    }

    #[test]
    fn admission_is_bound_to_the_execution_and_exact_limits() {
        // Input grammar only. Never construct a lease, result or score.
        let id = format!("eval-{}", "a".repeat(64));
        let device = format!("dev_{}", "b".repeat(32));
        let q = format!("gpu:{device}");
        let request = json!({"target_machine":device,"placement_device":device,
            "memory_gb":1,"min_memory_gb":1,"max_gpu_util_pct":5,
            "exclusive_gpu":true,"when_idle_only":true,"allow_when_busy":false,
            "max_compute_seconds":86400});
        let valid =
            |input: &Value| valid_request(&id, &id, LEGACY_JOBS_NS, &q, input, Some(&device));
        assert!(valid(&request));
        assert!(!valid_request(&id, &id, LEGACY_JOBS_NS, &q, &request, None));
        assert!(!valid_request(&id, &id, "gpu", &q, &request, Some(&device)));
        assert!(!valid_request(
            &id,
            &id,
            LEGACY_JOBS_NS,
            "gpu:any",
            &request,
            Some(&device)
        ));
        assert!(!valid_request(
            &id,
            "other",
            LEGACY_JOBS_NS,
            &q,
            &request,
            Some(&device)
        ));
        for bad in [id.to_uppercase(), id[1..].into(), format!("{id}0")] {
            assert!(!valid_request(
                &bad,
                &bad,
                LEGACY_JOBS_NS,
                &q,
                &request,
                Some(&device)
            ));
        }
        for name in request.as_object().unwrap().keys() {
            let mut v = request.clone();
            v.as_object_mut().unwrap().remove(name);
            assert!(!valid(&v));
        }
        for (name, value) in [
            ("cpu_only", json!(true)),
            ("required_backend", json!(" CPU ")),
            ("gpu_count", json!(0)),
            ("gpu_index", json!(1)),
            ("max_gpu_util_pct", json!(6)),
            ("max_gpu_util_pct", json!(5.0)),
            (crate::memory_admission::ADMISSION_LEASE_ID_ENV, json!(null)),
            ("placement_device", json!("other")),
            ("memory_gb", json!(2)),
            ("memory_gb", json!(1.0)),
            ("max_compute_seconds", json!(0)),
            ("max_compute_seconds", json!(86401)),
            ("exclusive_gpu", json!(false)),
            ("allow_when_busy", json!(true)),
            ("when_idle_only", json!(false)),
            ("env", json!({})),
            ("sandbox", json!("hanzo-vm")),
            (IDLE_ENV[0], json!(0)),
            (IDLE_ENV[1], json!(0)),
        ] {
            let mut v = request.clone();
            v[name] = value;
            assert!(!valid(&v), "{name}");
        }
        for n in [0, u64::MAX] {
            let mut v = request.clone();
            v["memory_gb"] = json!(n);
            v["min_memory_gb"] = json!(n);
            assert!(!valid(&v));
        }
    }
}

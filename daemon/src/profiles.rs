// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/engine/profiles`: hardware fingerprinting, evidence-gated optimization
//! profile promotion, automatic & manual rollback, and opt-in anonymized telemetry.
//!
//! Answered natively by `hanzod` (resident subsystem, zero external processes):
//! - `GET  /v1/engine/profiles`                   detected hardware, active profile, history, telemetry opt-in
//! - `GET  /v1/engine/profiles/hardware`          live `HardwareFingerprint`
//! - `POST /v1/engine/profiles/promote`           evidence-gated profile promotion (hard rejects unverified candidates)
//! - `POST /v1/engine/profiles/rollback`          manual rollback to previous known-good profile
//! - `POST /v1/engine/profiles/health`            runtime health ingestion + automatic regression rollback
//! - `PUT  /v1/engine/profiles/telemetry/opt-in`  toggle anonymized telemetry opt-in (`{"enabled": bool}`)
//! - `POST /v1/engine/profiles/telemetry`         record anonymized telemetry sample (403 unless opted in)

use crate::table::{Fut, Reply, Subsystem};
use crate::zap::{Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_ERROR_RATE: f64 = 0.05;
const MIN_THROUGHPUT_RATIO: f64 = 0.80;
const TELEMETRY_BUCKET_SECS: u64 = 3600;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Detected host hardware characteristics used to key kernel optimization profiles.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HardwareFingerprint {
    pub os: String,
    pub os_version: String,
    pub arch: String,
    pub chip: String,
    pub chip_gen: String,
    pub cpu_cores: u32,
    pub gpu_cores: u32,
    pub memory_gb: u64,
}

impl HardwareFingerprint {
    /// Canonical profile key, e.g. `apple-m4-max-40c-128gb-q4_k_m-decode`.
    pub fn device_key(&self, quant: &str, workload: &str) -> String {
        let mut parts: Vec<String> = Vec::with_capacity(5);
        let gen = if self.chip_gen.trim().is_empty() {
            slugify(&self.chip)
        } else {
            slugify(&self.chip_gen)
        };
        if !gen.is_empty() {
            parts.push(gen);
        } else {
            parts.push(format!("{}-{}", slugify(&self.os), slugify(&self.arch)));
        }
        if self.gpu_cores > 0 {
            parts.push(format!("{}c", self.gpu_cores));
        }
        if self.memory_gb > 0 {
            parts.push(format!("{}gb", self.memory_gb));
        }
        let q = normalize_quant(quant);
        if !q.is_empty() {
            parts.push(q);
        }
        let w = slugify(workload);
        if !w.is_empty() {
            parts.push(w);
        }
        parts.join("-")
    }
}

/// Verification evidence required to pass the promotion gate.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct EvidenceSummary {
    pub decision: String,
    pub numerical_correctness: bool,
    pub quality_no_regression: bool,
    #[serde(default)]
    pub mcnemar_p: Option<f64>,
    #[serde(default)]
    pub ci_low: Option<f64>,
    #[serde(default)]
    pub ci_high: Option<f64>,
    pub tok_per_sec: f64,
    #[serde(default)]
    pub energy_per_token: Option<f64>,
}

/// Versioned, hardware-keyed optimization profile distributed to `hanzo-engine`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct OptProfile {
    pub profile_id: String,
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub device_key: String,
    #[serde(default = "detect_hardware")]
    pub hardware: HardwareFingerprint,
    pub quantization: String,
    pub workload: String,
    #[serde(default)]
    pub kernel_params: Value,
    pub evidence: EvidenceSummary,
    #[serde(default)]
    pub promoted_at: u64,
    #[serde(default)]
    pub previous_profile_id: Option<String>,
}

/// Recorded rollback transition.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RollbackResult {
    pub rolled_back: bool,
    pub from_profile_id: String,
    pub to_profile_id: String,
    pub reason: String,
    pub automatic: bool,
    pub rolled_back_at: u64,
    pub active_profile: OptProfile,
}

/// Result of evaluating a runtime health observation against the active profile.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct HealthEvaluation {
    pub healthy: bool,
    pub rolled_back: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub active_profile_id: Option<String>,
    #[serde(default)]
    pub rollback: Option<RollbackResult>,
}

/// Caller-supplied telemetry payload; unknown/PII fields are ignored by serde.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TelemetrySampleInput {
    #[serde(default)]
    pub chip_gen: Option<String>,
    #[serde(default)]
    pub gpu_cores: Option<u32>,
    #[serde(default)]
    pub memory_gb: Option<u64>,
    #[serde(default)]
    pub quantization: String,
    #[serde(default)]
    pub workload: String,
    #[serde(default)]
    pub profile_id: String,
    pub tok_per_sec: f64,
    #[serde(default)]
    pub ttft_ms: Option<f64>,
    #[serde(default)]
    pub energy_j_per_tok: Option<f64>,
    #[serde(default = "default_true")]
    pub numerical_ok: bool,
}

fn default_true() -> bool {
    true
}

/// Strict allowlisted, PII-free telemetry record persisted to `telemetry.jsonl`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AnonymizedTelemetry {
    pub chip_gen: String,
    pub gpu_cores: u32,
    pub memory_gb: u64,
    pub quantization: String,
    pub workload: String,
    pub profile_id: String,
    pub tok_per_sec: f64,
    pub ttft_ms: Option<f64>,
    pub energy_j_per_tok: Option<f64>,
    pub numerical_ok: bool,
    pub ts_bucket: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ProfileConfig {
    #[serde(default)]
    telemetry_opt_in: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TelemetryError {
    OptInRequired,
    InvalidPayload(String),
    Io(String),
}

impl std::fmt::Display for TelemetryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TelemetryError::OptInRequired => {
                write!(f, "telemetry opt-in required: enable via PUT /v1/engine/profiles/telemetry/opt-in")
            }
            TelemetryError::InvalidPayload(msg) => write!(f, "invalid telemetry payload: {msg}"),
            TelemetryError::Io(msg) => write!(f, "telemetry storage error: {msg}"),
        }
    }
}

/// Detect live hardware fingerprint on macOS (Apple Silicon) or Linux/other platforms.
/// Never fails or hangs.
pub fn detect_hardware() -> HardwareFingerprint {
    #[cfg(target_os = "macos")]
    {
        detect_hardware_macos()
    }
    #[cfg(not(target_os = "macos"))]
    {
        detect_hardware_other()
    }
}

#[cfg(target_os = "macos")]
fn detect_hardware_macos() -> HardwareFingerprint {
    let chip = sysctl_string("machdep.cpu.brand_string")
        .or_else(|| run_cmd_timeout("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"], Duration::from_secs(2)))
        .or_else(|| sysctl_string("hw.model"))
        .unwrap_or_else(|| "Apple Silicon".to_string());

    let mem_bytes = sysctl_u64("hw.memsize")
        .or_else(|| {
            run_cmd_timeout("/usr/sbin/sysctl", &["-n", "hw.memsize"], Duration::from_secs(2))
                .and_then(|s| s.trim().parse::<u64>().ok())
        })
        .unwrap_or(0);
    let memory_gb = mem_bytes / (1u64 << 30);

    let cpu_cores = sysctl_u32("hw.ncpu")
        .or_else(|| {
            run_cmd_timeout("/usr/sbin/sysctl", &["-n", "hw.ncpu"], Duration::from_secs(2))
                .and_then(|s| s.trim().parse::<u32>().ok())
        })
        .or_else(|| std::thread::available_parallelism().ok().map(|n| n.get() as u32))
        .unwrap_or(1);

    let gpu_cores = detect_macos_gpu_cores().unwrap_or(0);

    let os_version = sysctl_string("kern.osproductversion")
        .or_else(|| run_cmd_timeout("/usr/bin/sw_vers", &["-productVersion"], Duration::from_secs(2)))
        .unwrap_or_else(|| "unknown".to_string());

    let chip_gen = slugify(&chip);
    HardwareFingerprint {
        os: crate::tasks_worker::canonical_os("macos"),
        os_version,
        arch: crate::tasks_worker::canonical_arch(std::env::consts::ARCH),
        chip,
        chip_gen,
        cpu_cores,
        gpu_cores,
        memory_gb,
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_gpu_cores() -> Option<u32> {
    if let Some(out) = run_cmd_timeout(
        "/usr/sbin/ioreg",
        &["-r", "-d", "1", "-c", "AGXAccelerator"],
        Duration::from_secs(2),
    ) {
        if let Some(cores) = parse_ioreg_gpu_cores(&out) {
            return Some(cores);
        }
    }
    if let Some(out) = run_cmd_timeout(
        "/usr/sbin/system_profiler",
        &["SPDisplaysDataType"],
        Duration::from_secs(3),
    ) {
        if let Some(cores) = parse_system_profiler_gpu_cores(&out) {
            return Some(cores);
        }
    }
    None
}

fn parse_ioreg_gpu_cores(text: &str) -> Option<u32> {
    for line in text.lines() {
        if let Some(pos) = line.find("\"gpu-core-count\"") {
            let rest = &line[pos + "\"gpu-core-count\"".len()..];
            if let Some((_, val)) = rest.split_once('=') {
                if let Ok(n) = val.trim().parse::<u32>() {
                    if n > 0 {
                        return Some(n);
                    }
                }
            }
        }
    }
    None
}

fn parse_system_profiler_gpu_cores(text: &str) -> Option<u32> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Total Number of Cores:") {
            if let Ok(n) = rest.trim().parse::<u32>() {
                if n > 0 {
                    return Some(n);
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn sysctl_string(key: &str) -> Option<String> {
    let cname = std::ffi::CString::new(key).ok()?;
    let mut len: usize = 0;
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            buf.as_mut_ptr() as *mut _,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    while buf.last() == Some(&0) {
        buf.pop();
    }
    let s = String::from_utf8_lossy(&buf).trim().to_string();
    (!s.is_empty()).then_some(s)
}

#[cfg(target_os = "macos")]
fn sysctl_u64(key: &str) -> Option<u64> {
    let cname = std::ffi::CString::new(key).ok()?;
    let mut val: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            &mut val as *mut u64 as *mut _,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && val > 0).then_some(val)
}

#[cfg(target_os = "macos")]
fn sysctl_u32(key: &str) -> Option<u32> {
    let cname = std::ffi::CString::new(key).ok()?;
    let mut val: u32 = 0;
    let mut len = std::mem::size_of::<u32>();
    let rc = unsafe {
        libc::sysctlbyname(
            cname.as_ptr(),
            &mut val as *mut u32 as *mut _,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && val > 0).then_some(val)
}

#[cfg(not(target_os = "macos"))]
fn detect_hardware_other() -> HardwareFingerprint {
    let chip = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                let k = k.trim();
                if k == "model name" || k == "Model" || k == "Hardware" {
                    let v = v.trim();
                    if !v.is_empty() {
                        return Some(v.to_string());
                    }
                }
                None
            })
        })
        .unwrap_or_else(|| format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH));

    let mem_bytes = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("MemTotal:")?
                    .trim()
                    .strip_suffix("kB")?
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
        })
        .map(|kb| kb * 1024)
        .unwrap_or(0);
    let memory_gb = mem_bytes / (1u64 << 30);

    let cpu_cores = std::thread::available_parallelism()
        .ok()
        .map(|n| n.get() as u32)
        .unwrap_or(1);

    let os_version = std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("VERSION_ID=")
                    .map(|v| v.trim().trim_matches('"').to_string())
            })
        })
        .or_else(|| run_cmd_timeout("/bin/uname", &["-r"], Duration::from_secs(2)))
        .unwrap_or_else(|| "unknown".to_string());

    let chip_gen = slugify(&chip);
    HardwareFingerprint {
        os: crate::tasks_worker::canonical_os(std::env::consts::OS),
        os_version,
        arch: crate::tasks_worker::canonical_arch(std::env::consts::ARCH),
        chip,
        chip_gen,
        cpu_cores,
        gpu_cores: 0,
        memory_gb,
    }
}

fn run_cmd_timeout(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let mut child = crate::proc::bg_std_cmd(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let out = child.wait_with_output().ok()?;
                let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return (!text.is_empty()).then_some(text);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => return None,
        }
    }
}

fn slugify(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_dash = true;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn normalize_quant(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_sep = true;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !prev_sep {
            out.push('-');
            prev_sep = true;
        }
    }
    while out.ends_with('-') || out.ends_with('_') {
        out.pop();
    }
    out
}

fn validate_profile_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 128 {
        return Err("profile_id must be 1..=128 characters".into());
    }
    if id == "." || id == ".." {
        return Err("profile_id must not be '.' or '..'".into());
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err("profile_id may only contain ASCII letters, digits, '-', '_', '.'".into());
    }
    Ok(())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("profile");
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{pid}.{seq}"));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

/// Persistent store for optimization profiles, history snapshots, rollback audit log,
/// and opt-in anonymized telemetry under `<data_dir>/profiles/`.
pub struct ProfileStore {
    root: PathBuf,
    lock: Mutex<()>,
}

impl ProfileStore {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            lock: Mutex::new(()),
        }
    }

    #[allow(dead_code)]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn active_path(&self) -> PathBuf {
        self.root.join("active.json")
    }

    fn history_dir(&self) -> PathBuf {
        self.root.join("history")
    }

    fn history_path(&self, profile_id: &str) -> PathBuf {
        self.history_dir().join(format!("{profile_id}.json"))
    }

    fn config_path(&self) -> PathBuf {
        self.root.join("config.json")
    }

    pub fn telemetry_path(&self) -> PathBuf {
        self.root.join("telemetry.jsonl")
    }

    pub fn rollbacks_path(&self) -> PathBuf {
        self.root.join("rollbacks.jsonl")
    }

    /// Read the currently active profile, if one has been promoted.
    pub fn active(&self) -> Option<OptProfile> {
        let _g = self.lock.lock().unwrap();
        self.read_active_unlocked()
    }

    fn read_active_unlocked(&self) -> Option<OptProfile> {
        let bytes = std::fs::read(self.active_path()).ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// List archived historical profiles sorted by monotonic version descending.
    pub fn list_history(&self) -> Vec<OptProfile> {
        let _g = self.lock.lock().unwrap();
        let Ok(entries) = std::fs::read_dir(self.history_dir()) else {
            return Vec::new();
        };
        let mut list: Vec<OptProfile> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) != Some("json") {
                    return None;
                }
                let bytes = std::fs::read(&p).ok()?;
                serde_json::from_slice::<OptProfile>(&bytes).ok()
            })
            .collect();
        list.sort_by(|a, b| b.version.cmp(&a.version).then_with(|| b.promoted_at.cmp(&a.promoted_at)));
        list
    }

    /// Evidence-gated atomic promotion.
    /// HARD REJECTS any candidate that does not have:
    /// - `evidence.decision == "PROMOTE"`
    /// - `evidence.numerical_correctness == true`
    /// - `evidence.quality_no_regression == true`
    pub fn promote(&self, mut candidate: OptProfile) -> Result<OptProfile, String> {
        validate_profile_id(&candidate.profile_id)?;

        if candidate.evidence.decision != "PROMOTE" {
            return Err(format!(
                "evidence gate rejected: decision is '{}', required 'PROMOTE'",
                candidate.evidence.decision
            ));
        }
        if !candidate.evidence.numerical_correctness {
            return Err("evidence gate rejected: numerical_correctness is false".into());
        }
        if !candidate.evidence.quality_no_regression {
            return Err("evidence gate rejected: quality_no_regression is false".into());
        }
        if !candidate.evidence.tok_per_sec.is_finite() || candidate.evidence.tok_per_sec < 0.0 {
            return Err("evidence gate rejected: tok_per_sec must be a non-negative finite number".into());
        }

        let _g = self.lock.lock().unwrap();
        let prev = self.read_active_unlocked();

        if let Some(ref old) = prev {
            // Snapshot existing active profile into history before switching.
            let old_bytes = serde_json::to_vec_pretty(old)
                .map_err(|e| format!("failed to serialize active profile snapshot: {e}"))?;
            atomic_write(&self.history_path(&old.profile_id), &old_bytes)
                .map_err(|e| format!("failed to snapshot active profile to history: {e}"))?;
            candidate.previous_profile_id = Some(old.profile_id.clone());
            candidate.version = candidate.version.max(old.version.saturating_add(1));
        } else {
            candidate.previous_profile_id = None;
            if candidate.version == 0 {
                candidate.version = 1;
            }
        }

        if candidate.device_key.trim().is_empty() {
            candidate.device_key = candidate
                .hardware
                .device_key(&candidate.quantization, &candidate.workload);
        }
        if candidate.promoted_at == 0 {
            candidate.promoted_at = now_secs();
        }

        let new_bytes = serde_json::to_vec_pretty(&candidate)
            .map_err(|e| format!("failed to serialize candidate profile: {e}"))?;
        // Persist in history and atomically swap active.json.
        atomic_write(&self.history_path(&candidate.profile_id), &new_bytes)
            .map_err(|e| format!("failed to write profile history: {e}"))?;
        atomic_write(&self.active_path(), &new_bytes)
            .map_err(|e| format!("failed to write active profile: {e}"))?;

        Ok(candidate)
    }

    /// Manually roll back active profile to `previous_profile_id` from history.
    pub fn rollback(&self, reason: &str) -> Result<RollbackResult, String> {
        self.rollback_with_mode(reason, false)
    }

    fn rollback_with_mode(&self, reason: &str, automatic: bool) -> Result<RollbackResult, String> {
        let _g = self.lock.lock().unwrap();
        self.rollback_unlocked(reason, automatic)
    }

    fn rollback_unlocked(&self, reason: &str, automatic: bool) -> Result<RollbackResult, String> {
        let current = self
            .read_active_unlocked()
            .ok_or_else(|| "no active profile exists to roll back".to_string())?;
        let prev_id = current
            .previous_profile_id
            .clone()
            .ok_or_else(|| "no previous profile available for rollback".to_string())?;
        validate_profile_id(&prev_id)?;

        let prev_path = self.history_path(&prev_id);
        let prev_bytes = std::fs::read(&prev_path)
            .map_err(|e| format!("previous profile '{prev_id}' missing from history: {e}"))?;
        let prev_profile: OptProfile = serde_json::from_slice(&prev_bytes)
            .map_err(|e| format!("previous profile '{prev_id}' corrupted in history: {e}"))?;

        atomic_write(&self.active_path(), &prev_bytes)
            .map_err(|e| format!("failed to restore previous profile as active: {e}"))?;

        let rolled_back_at = now_secs();
        let reason_clean = if reason.trim().is_empty() {
            if automatic {
                "automatic health regression rollback".to_string()
            } else {
                "manual rollback".to_string()
            }
        } else {
            reason.trim().to_string()
        };

        let event = json!({
            "from_profile_id": current.profile_id,
            "to_profile_id": prev_profile.profile_id,
            "reason": reason_clean,
            "automatic": automatic,
            "rolled_back_at": rolled_back_at,
        });
        let _ = self.append_jsonl_unlocked(&self.rollbacks_path(), &event);

        Ok(RollbackResult {
            rolled_back: true,
            from_profile_id: current.profile_id,
            to_profile_id: prev_profile.profile_id.clone(),
            reason: reason_clean,
            automatic,
            rolled_back_at,
            active_profile: prev_profile,
        })
    }

    /// Evaluate live runtime metrics against the active profile and automatically roll back on:
    /// - `!numerical_ok`, OR
    /// - `error_rate > 0.05`, OR
    /// - `observed_tok_s < 0.80 * active.evidence.tok_per_sec`
    pub fn evaluate_health_and_maybe_rollback(
        &self,
        observed_tok_s: f64,
        numerical_ok: bool,
        error_rate: f64,
    ) -> Result<HealthEvaluation, String> {
        if !observed_tok_s.is_finite() || observed_tok_s < 0.0 {
            return Err("observed_tok_s must be a non-negative finite number".into());
        }
        if !error_rate.is_finite() || !(0.0..=1.0).contains(&error_rate) {
            return Err("error_rate must be a finite number in [0.0, 1.0]".into());
        }

        let _g = self.lock.lock().unwrap();
        let Some(active) = self.read_active_unlocked() else {
            return Ok(HealthEvaluation {
                healthy: true,
                rolled_back: false,
                reason: None,
                active_profile_id: None,
                rollback: None,
            });
        };

        let mut failures: Vec<String> = Vec::new();
        if !numerical_ok {
            failures.push("numerical_ok=false (numerical drift detected)".into());
        }
        if error_rate > MAX_ERROR_RATE {
            failures.push(format!(
                "error_rate={error_rate:.4} exceeded max threshold {MAX_ERROR_RATE:.2}"
            ));
        }
        let min_tok_s = MIN_THROUGHPUT_RATIO * active.evidence.tok_per_sec;
        if active.evidence.tok_per_sec > 0.0 && observed_tok_s < min_tok_s {
            failures.push(format!(
                "observed_tok_s={observed_tok_s:.2} fell below 80% of promoted {:.2} tok/s (min {:.2})",
                active.evidence.tok_per_sec, min_tok_s
            ));
        }

        if failures.is_empty() {
            return Ok(HealthEvaluation {
                healthy: true,
                rolled_back: false,
                reason: None,
                active_profile_id: Some(active.profile_id),
                rollback: None,
            });
        }

        let reason = failures.join("; ");
        match self.rollback_unlocked(&reason, true) {
            Ok(rb) => Ok(HealthEvaluation {
                healthy: false,
                rolled_back: true,
                reason: Some(reason),
                active_profile_id: Some(rb.to_profile_id.clone()),
                rollback: Some(rb),
            }),
            Err(no_prev) => Ok(HealthEvaluation {
                healthy: false,
                rolled_back: false,
                reason: Some(format!("{reason} (rollback unavailable: {no_prev})")),
                active_profile_id: Some(active.profile_id),
                rollback: None,
            }),
        }
    }

    /// Whether the user has explicitly opted in to anonymized telemetry (default: `false`).
    pub fn telemetry_opt_in(&self) -> bool {
        let _g = self.lock.lock().unwrap();
        self.read_config_unlocked().telemetry_opt_in
    }

    fn read_config_unlocked(&self) -> ProfileConfig {
        std::fs::read(self.config_path())
            .ok()
            .and_then(|b| serde_json::from_slice::<ProfileConfig>(&b).ok())
            .unwrap_or_default()
    }

    /// Persist telemetry opt-in state in `<root>/config.json`.
    pub fn set_telemetry_opt_in(&self, enabled: bool) -> io::Result<bool> {
        let _g = self.lock.lock().unwrap();
        let cfg = ProfileConfig {
            telemetry_opt_in: enabled,
        };
        let bytes = serde_json::to_vec_pretty(&cfg).map_err(io::Error::other)?;
        atomic_write(&self.config_path(), &bytes)?;
        Ok(enabled)
    }

    /// Record an anonymized telemetry sample if and only if the user has opted in.
    /// Any PII (hostname, IP, username, paths, etc.) is excluded by construction.
    pub fn record_telemetry(&self, input: TelemetrySampleInput) -> Result<AnonymizedTelemetry, TelemetryError> {
        if !input.tok_per_sec.is_finite() || input.tok_per_sec < 0.0 {
            return Err(TelemetryError::InvalidPayload(
                "tok_per_sec must be a non-negative finite number".into(),
            ));
        }

        let _g = self.lock.lock().unwrap();
        if !self.read_config_unlocked().telemetry_opt_in {
            return Err(TelemetryError::OptInRequired);
        }

        let hw = detect_hardware();
        let active = self.read_active_unlocked();
        let chip_gen = input
            .chip_gen
            .as_deref()
            .map(slugify)
            .filter(|s| !s.is_empty())
            .unwrap_or(hw.chip_gen);
        let gpu_cores = input.gpu_cores.unwrap_or(hw.gpu_cores);
        let memory_gb = input.memory_gb.unwrap_or(hw.memory_gb);
        let quantization = if !input.quantization.trim().is_empty() {
            normalize_quant(&input.quantization)
        } else {
            active
                .as_ref()
                .map(|p| normalize_quant(&p.quantization))
                .unwrap_or_default()
        };
        let workload = if !input.workload.trim().is_empty() {
            slugify(&input.workload)
        } else {
            active
                .as_ref()
                .map(|p| slugify(&p.workload))
                .unwrap_or_default()
        };
        let profile_id = if !input.profile_id.trim().is_empty() {
            slugify_profile_id(&input.profile_id)
        } else {
            active
                .as_ref()
                .map(|p| p.profile_id.clone())
                .unwrap_or_else(|| "none".into())
        };

        let ts_bucket = (now_secs() / TELEMETRY_BUCKET_SECS) * TELEMETRY_BUCKET_SECS;
        let record = AnonymizedTelemetry {
            chip_gen,
            gpu_cores,
            memory_gb,
            quantization,
            workload,
            profile_id,
            tok_per_sec: input.tok_per_sec,
            ttft_ms: input.ttft_ms.filter(|v| v.is_finite() && *v >= 0.0),
            energy_j_per_tok: input.energy_j_per_tok.filter(|v| v.is_finite() && *v >= 0.0),
            numerical_ok: input.numerical_ok,
            ts_bucket,
        };

        let val = serde_json::to_value(&record).map_err(|e| TelemetryError::Io(e.to_string()))?;
        self.append_jsonl_unlocked(&self.telemetry_path(), &val)
            .map_err(|e| TelemetryError::Io(e.to_string()))?;
        Ok(record)
    }

    fn append_jsonl_unlocked(&self, path: &Path, val: &Value) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut line = serde_json::to_string(val).map_err(io::Error::other)?;
        line.push('\n');
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        f.write_all(line.as_bytes())?;
        f.flush()
    }
}

fn slugify_profile_id(id: &str) -> String {
    id.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(128)
        .collect()
}

/// Resident `/v1/engine/profiles` subsystem.
pub struct Profiles {
    store: Arc<ProfileStore>,
}

impl Profiles {
    pub fn new(root: PathBuf) -> Self {
        Self {
            store: Arc::new(ProfileStore::new(root)),
        }
    }

    #[allow(dead_code)]
    pub fn store(&self) -> &Arc<ProfileStore> {
        &self.store
    }

    fn handle(&self, req: &Request) -> Response {
        let raw_path = req.path();
        let sub_path = raw_path
            .strip_prefix("/v1/ai/profiles")
            .or_else(|| raw_path.strip_prefix("/v1/engine/profiles"));
        let Some(sub_path) = sub_path else {
            return Response::error(404, "no such profiles route");
        };
        match (req.method.as_str(), sub_path) {
            ("GET", "") => {
                let hardware = detect_hardware();
                let active_profile = self.store.active();
                let history = self.store.list_history();
                let telemetry_opt_in = self.store.telemetry_opt_in();
                Response::json(
                    200,
                    &json!({
                        "hardware": hardware,
                        "active_profile": active_profile,
                        "history": history,
                        "telemetry_opt_in": telemetry_opt_in,
                    }),
                )
            }
            ("GET", "/hardware") => {
                let hardware = detect_hardware();
                Response::json(200, &json!(hardware))
            }
            ("POST", "/promote") => {
                let candidate: OptProfile = match serde_json::from_slice(&req.body) {
                    Ok(c) => c,
                    Err(e) => {
                        return Response::json(
                            400,
                            &json!({ "promoted": false, "error": format!("invalid profile JSON: {e}") }),
                        );
                    }
                };
                match self.store.promote(candidate) {
                    Ok(profile) => Response::json(
                        200,
                        &json!({ "promoted": true, "profile": profile }),
                    ),
                    Err(reason) => Response::json(
                        400,
                        &json!({ "promoted": false, "error": reason }),
                    ),
                }
            }
            ("POST", "/rollback") => {
                let reason = if req.body.is_empty() {
                    "manual rollback".to_string()
                } else {
                    serde_json::from_slice::<Value>(&req.body)
                        .ok()
                        .and_then(|v| v.get("reason")?.as_str().map(str::to_owned))
                        .unwrap_or_else(|| "manual rollback".to_string())
                };
                match self.store.rollback(&reason) {
                    Ok(res) => Response::json(200, &json!(res)),
                    Err(msg) => Response::json(409, &json!({ "rolled_back": false, "error": msg })),
                }
            }
            ("POST", "/health") => {
                #[derive(Deserialize)]
                struct HealthBody {
                    observed_tok_s: f64,
                    numerical_ok: bool,
                    #[serde(default)]
                    error_rate: f64,
                }
                let body: HealthBody = match serde_json::from_slice(&req.body) {
                    Ok(b) => b,
                    Err(e) => {
                        return Response::json(
                            400,
                            &json!({ "error": format!("invalid health payload: {e}") }),
                        );
                    }
                };
                match self.store.evaluate_health_and_maybe_rollback(
                    body.observed_tok_s,
                    body.numerical_ok,
                    body.error_rate,
                ) {
                    Ok(eval) => Response::json(200, &json!(eval)),
                    Err(msg) => Response::json(400, &json!({ "error": msg })),
                }
            }
            ("PUT", "/telemetry/opt-in") => {
                #[derive(Deserialize)]
                struct OptInBody {
                    enabled: bool,
                }
                let body: OptInBody = match serde_json::from_slice(&req.body) {
                    Ok(b) => b,
                    Err(e) => {
                        return Response::json(
                            400,
                            &json!({ "error": format!("body must be {{\"enabled\": true|false}}: {e}") }),
                        );
                    }
                };
                match self.store.set_telemetry_opt_in(body.enabled) {
                    Ok(enabled) => Response::json(200, &json!({ "telemetry_opt_in": enabled })),
                    Err(e) => Response::error(500, &format!("failed to save telemetry opt-in: {e}")),
                }
            }
            ("POST", "/telemetry") => {
                let sample: TelemetrySampleInput = match serde_json::from_slice(&req.body) {
                    Ok(s) => s,
                    Err(e) => {
                        return Response::json(
                            400,
                            &json!({ "recorded": false, "error": format!("invalid telemetry JSON: {e}") }),
                        );
                    }
                };
                match self.store.record_telemetry(sample) {
                    Ok(rec) => Response::json(200, &json!({ "recorded": true, "sample": rec })),
                    Err(TelemetryError::OptInRequired) => Response::json(
                        403,
                        &json!({
                            "recorded": false,
                            "error": TelemetryError::OptInRequired.to_string(),
                        }),
                    ),
                    Err(TelemetryError::InvalidPayload(msg)) => {
                        Response::json(400, &json!({ "recorded": false, "error": msg }))
                    }
                    Err(TelemetryError::Io(msg)) => {
                        Response::json(500, &json!({ "recorded": false, "error": msg }))
                    }
                }
            }
            (_, "")
            | (_, "/hardware")
            | (_, "/promote")
            | (_, "/rollback")
            | (_, "/health")
            | (_, "/telemetry/opt-in")
            | (_, "/telemetry") => Response::error(405, "method not allowed"),
            _ => Response::error(404, "no such profiles route"),
        }
    }
}

impl Subsystem for Profiles {
    fn name(&self) -> &'static str {
        "ai-profiles"
    }

    fn prefix(&self) -> &'static str {
        "/v1/ai/profiles"
    }

    fn resident(&self) -> bool {
        true
    }

    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn frame<'a>(&'a self, _who: &'a str, req: Request) -> Fut<'a, io::Result<Reply>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move {
            let resp = tokio::task::spawn_blocking(move || {
                let sub = Profiles { store };
                sub.handle(&req)
            })
            .await
            .map_err(io::Error::other)?;
            Ok(Reply::Whole(resp))
        })
    }

    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile(id: &str, tok_per_sec: f64, decision: &str, num_ok: bool, qual_ok: bool) -> OptProfile {
        let hw = detect_hardware();
        let device_key = hw.device_key("q4_k_m", "decode");
        OptProfile {
            profile_id: id.into(),
            version: 0,
            device_key,
            hardware: hw,
            quantization: "q4_k_m".into(),
            workload: "decode".into(),
            kernel_params: json!({
                "moe_decode": { "tile": 64, "simdgroups": 4, "fusion": true },
                "zen7_loop": { "depth": 3, "pass_bias_path": "adaptive", "adaptive_exit_threshold": 0.92 }
            }),
            evidence: EvidenceSummary {
                decision: decision.into(),
                numerical_correctness: num_ok,
                quality_no_regression: qual_ok,
                mcnemar_p: Some(0.41),
                ci_low: Some(1.08),
                ci_high: Some(1.24),
                tok_per_sec,
                energy_per_token: Some(0.14),
            },
            promoted_at: 0,
            previous_profile_id: None,
        }
    }

    #[test]
    fn hardware_detection_returns_valid_fingerprint_and_device_key() {
        let hw = detect_hardware();
        assert!(!hw.chip.is_empty(), "chip must not be empty");
        assert!(!hw.chip_gen.is_empty(), "chip_gen must not be empty");
        assert!(hw.memory_gb > 0, "memory_gb must be positive");
        assert!(hw.cpu_cores > 0, "cpu_cores must be positive");
        assert!(!hw.os_version.is_empty(), "os_version must not be empty");

        #[cfg(target_os = "macos")]
        {
            assert_eq!(hw.os, "darwin");
            assert!(hw.gpu_cores > 0, "expected Apple Silicon GPU core count > 0, got {}", hw.gpu_cores);
        }

        let key = hw.device_key("Q4_K_M", "decode");
        assert!(key.starts_with(&hw.chip_gen));
        assert!(key.contains(&format!("{}gb", hw.memory_gb)));
        assert!(key.ends_with("-q4_k_m-decode"));

        // Verify canonical Apple M4 Max format explicitly.
        let m4_max = HardwareFingerprint {
            os: "macos".into(),
            os_version: "27.2.1".into(),
            arch: "aarch64".into(),
            chip: "Apple M4 Max".into(),
            chip_gen: "apple-m4-max".into(),
            cpu_cores: 16,
            gpu_cores: 40,
            memory_gb: 128,
        };
        assert_eq!(
            m4_max.device_key("Q4_K_M", "decode"),
            "apple-m4-max-40c-128gb-q4_k_m-decode"
        );

        // Verify parsers for ioreg and system_profiler outputs.
        assert_eq!(parse_ioreg_gpu_cores("      \"gpu-core-count\" = 40\n"), Some(40));
        assert_eq!(
            parse_system_profiler_gpu_cores("      Total Number of Cores: 40\n"),
            Some(40)
        );
    }

    #[test]
    fn evidence_gate_rejects_unverified_numerical_and_quality_failures() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(tmp.path().join("profiles"));

        let hold = sample_profile("prof-hold", 65.0, "HOLD", true, true);
        let err = store.promote(hold).unwrap_err();
        assert!(err.contains("HOLD") && err.contains("PROMOTE"), "unexpected err: {err}");

        let bad_num = sample_profile("prof-bad-num", 65.0, "PROMOTE", false, true);
        let err = store.promote(bad_num).unwrap_err();
        assert!(err.contains("numerical_correctness"), "unexpected err: {err}");

        let bad_qual = sample_profile("prof-bad-qual", 65.0, "PROMOTE", true, false);
        let err = store.promote(bad_qual).unwrap_err();
        assert!(err.contains("quality_no_regression"), "unexpected err: {err}");

        assert!(store.active().is_none(), "no rejected candidate may become active");
    }

    #[test]
    fn valid_promotion_updates_active_and_history_and_manual_rollback_restores_previous() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(tmp.path().join("profiles"));

        let p1 = store
            .promote(sample_profile("prof-v1", 52.0, "PROMOTE", true, true))
            .unwrap();
        assert_eq!(p1.profile_id, "prof-v1");
        assert_eq!(p1.version, 1);
        assert_eq!(p1.previous_profile_id, None);
        assert!(p1.promoted_at > 0);
        assert_eq!(store.active().unwrap().profile_id, "prof-v1");

        // Cannot roll back when there is no prior profile.
        assert!(store.rollback("test").is_err());

        let p2 = store
            .promote(sample_profile("prof-v2", 68.5, "PROMOTE", true, true))
            .unwrap();
        assert_eq!(p2.profile_id, "prof-v2");
        assert_eq!(p2.version, 2);
        assert_eq!(p2.previous_profile_id.as_deref(), Some("prof-v1"));
        assert_eq!(store.active().unwrap().profile_id, "prof-v2");

        let history = store.list_history();
        assert_eq!(history.len(), 2);
        assert!(history.iter().any(|p| p.profile_id == "prof-v1"));
        assert!(history.iter().any(|p| p.profile_id == "prof-v2"));

        // Manual rollback restores prof-v1 cleanly.
        let rb = store.rollback("operator requested revert").unwrap();
        assert!(rb.rolled_back);
        assert!(!rb.automatic);
        assert_eq!(rb.from_profile_id, "prof-v2");
        assert_eq!(rb.to_profile_id, "prof-v1");
        assert_eq!(rb.active_profile.profile_id, "prof-v1");
        assert_eq!(store.active().unwrap().profile_id, "prof-v1");

        // Rollback audit log persisted.
        let audit = std::fs::read_to_string(store.rollbacks_path()).unwrap();
        assert!(audit.contains("operator requested revert"));
        assert!(audit.contains("prof-v2"));
        assert!(audit.contains("prof-v1"));
    }

    #[test]
    fn automatic_health_rollback_triggers_on_numerical_failure_or_throughput_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(tmp.path().join("profiles"));

        store
            .promote(sample_profile("prof-safe", 50.0, "PROMOTE", true, true))
            .unwrap();
        store
            .promote(sample_profile("prof-fast", 100.0, "PROMOTE", true, true))
            .unwrap();

        // Healthy observation stays on prof-fast.
        let ok = store.evaluate_health_and_maybe_rollback(95.0, true, 0.01).unwrap();
        assert!(ok.healthy);
        assert!(!ok.rolled_back);
        assert_eq!(store.active().unwrap().profile_id, "prof-fast");

        // Numerical failure triggers automatic rollback to prof-safe.
        let num_fail = store.evaluate_health_and_maybe_rollback(98.0, false, 0.0).unwrap();
        assert!(!num_fail.healthy);
        assert!(num_fail.rolled_back);
        assert_eq!(num_fail.active_profile_id.as_deref(), Some("prof-safe"));
        assert!(num_fail.rollback.as_ref().unwrap().automatic);
        assert_eq!(store.active().unwrap().profile_id, "prof-safe");

        // Promote a new candidate and test >20% throughput drop (75 < 80% of 100).
        store
            .promote(sample_profile("prof-fast-2", 100.0, "PROMOTE", true, true))
            .unwrap();
        let slow = store.evaluate_health_and_maybe_rollback(75.0, true, 0.0).unwrap();
        assert!(!slow.healthy);
        assert!(slow.rolled_back);
        assert_eq!(slow.active_profile_id.as_deref(), Some("prof-safe"));
        assert!(slow.reason.as_deref().unwrap().contains("80%"));
        assert_eq!(store.active().unwrap().profile_id, "prof-safe");

        // Promote another candidate and test error_rate > 0.05.
        store
            .promote(sample_profile("prof-fast-3", 100.0, "PROMOTE", true, true))
            .unwrap();
        let err_spike = store.evaluate_health_and_maybe_rollback(99.0, true, 0.08).unwrap();
        assert!(!err_spike.healthy);
        assert!(err_spike.rolled_back);
        assert_eq!(err_spike.active_profile_id.as_deref(), Some("prof-safe"));
        assert!(err_spike.reason.as_deref().unwrap().contains("error_rate"));
    }

    #[test]
    fn telemetry_rejects_when_opted_out_and_anonymizes_when_opted_in() {
        let tmp = tempfile::tempdir().unwrap();
        let store = ProfileStore::new(tmp.path().join("profiles"));

        assert!(!store.telemetry_opt_in(), "telemetry must default to opted out");

        let raw_with_pii = json!({
            "hostname": "secret-macbook.local",
            "ip": "192.168.1.42",
            "username": "alice",
            "email": "alice@example.com",
            "quantization": "Q4_K_M",
            "workload": "decode",
            "profile_id": "prof-v1",
            "tok_per_sec": 64.2,
            "ttft_ms": 18.5,
            "energy_j_per_tok": 0.12,
            "numerical_ok": true
        });
        let input: TelemetrySampleInput = serde_json::from_value(raw_with_pii.clone()).unwrap();

        // Rejected while opted out.
        assert_eq!(store.record_telemetry(input.clone()), Err(TelemetryError::OptInRequired));
        assert!(!store.telemetry_path().exists());

        // Opt in and submit again.
        assert!(store.set_telemetry_opt_in(true).unwrap());
        assert!(store.telemetry_opt_in());
        let recorded = store.record_telemetry(input).unwrap();
        assert_eq!(recorded.quantization, "q4_k_m");
        assert_eq!(recorded.workload, "decode");
        assert_eq!(recorded.profile_id, "prof-v1");
        assert_eq!(recorded.tok_per_sec, 64.2);
        assert_eq!(recorded.ts_bucket % TELEMETRY_BUCKET_SECS, 0);

        let disk = std::fs::read_to_string(store.telemetry_path()).unwrap();
        for forbidden in ["secret-macbook", "192.168.1.42", "alice", "hostname", "username", "email"] {
            assert!(!disk.contains(forbidden), "telemetry must not retain PII '{forbidden}'");
        }
        let parsed: Value = serde_json::from_str(disk.trim()).unwrap();
        let obj = parsed.as_object().unwrap();
        for expected_key in [
            "chip_gen",
            "gpu_cores",
            "memory_gb",
            "quantization",
            "workload",
            "profile_id",
            "tok_per_sec",
            "ttft_ms",
            "energy_j_per_tok",
            "numerical_ok",
            "ts_bucket",
        ] {
            assert!(obj.contains_key(expected_key), "missing key {expected_key}");
        }
        assert_eq!(obj.len(), 11, "telemetry must contain ONLY the 11 anonymized keys");

        // Opting back out blocks further writes.
        assert!(!store.set_telemetry_opt_in(false).unwrap());
        let input2: TelemetrySampleInput = serde_json::from_value(raw_with_pii).unwrap();
        assert_eq!(store.record_telemetry(input2), Err(TelemetryError::OptInRequired));
    }

    #[tokio::test]
    async fn subsystem_routes_handle_all_profile_endpoints() {
        let tmp = tempfile::tempdir().unwrap();
        let sub = Profiles::new(tmp.path().join("profiles"));
        assert_eq!(sub.name(), "ai-profiles");
        assert_eq!(sub.prefix(), "/v1/ai/profiles");
        assert!(sub.resident());

        let call = |method: &str, target: &str, body: Vec<u8>| {
            let sub_ref = &sub;
            let req = Request {
                method: method.into(),
                target: target.into(),
                headers: vec![],
                body,
            };
            async move {
                let Reply::Whole(resp) = sub_ref.frame("local/user", req).await.unwrap() else {
                    panic!("expected whole reply");
                };
                resp
            }
        };

        // GET /v1/engine/profiles/hardware
        let r = call("GET", "/v1/engine/profiles/hardware", vec![]).await;
        assert_eq!(r.status, 200);
        let hw: HardwareFingerprint = serde_json::from_slice(&r.body).unwrap();
        assert!(hw.memory_gb > 0);

        // GET /v1/engine/profiles
        let r = call("GET", "/v1/engine/profiles", vec![]).await;
        assert_eq!(r.status, 200);
        let v: Value = serde_json::from_slice(&r.body).unwrap();
        assert!(v["active_profile"].is_null());
        assert_eq!(v["telemetry_opt_in"], false);

        // POST /v1/engine/profiles/promote (rejected HOLD -> 400)
        let bad = sample_profile("p-bad", 50.0, "HOLD", true, true);
        let r = call("POST", "/v1/engine/profiles/promote", serde_json::to_vec(&bad).unwrap()).await;
        assert_eq!(r.status, 400);

        // POST /v1/engine/profiles/promote (accepted p1 -> 200)
        let p1 = sample_profile("p-1", 50.0, "PROMOTE", true, true);
        let r = call("POST", "/v1/engine/profiles/promote", serde_json::to_vec(&p1).unwrap()).await;
        assert_eq!(r.status, 200);

        // POST /v1/engine/profiles/rollback with no prior -> 409
        let r = call("POST", "/v1/engine/profiles/rollback", vec![]).await;
        assert_eq!(r.status, 409);

        // Promote p2, then trigger auto-rollback via POST /v1/engine/profiles/health
        let p2 = sample_profile("p-2", 100.0, "PROMOTE", true, true);
        let r = call("POST", "/v1/engine/profiles/promote", serde_json::to_vec(&p2).unwrap()).await;
        assert_eq!(r.status, 200);

        let r = call(
            "POST",
            "/v1/engine/profiles/health",
            serde_json::to_vec(&json!({ "observed_tok_s": 70.0, "numerical_ok": true, "error_rate": 0.0 })).unwrap(),
        )
        .await;
        assert_eq!(r.status, 200);
        let hv: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(hv["healthy"], false);
        assert_eq!(hv["rolled_back"], true);
        assert_eq!(hv["active_profile_id"], "p-1");

        // Telemetry: 403 before opt-in, 200 after PUT opt-in
        let sample = serde_json::to_vec(&json!({
            "quantization": "q4_k_m",
            "workload": "decode",
            "profile_id": "p-1",
            "tok_per_sec": 51.0,
            "numerical_ok": true
        }))
        .unwrap();
        let r = call("POST", "/v1/engine/profiles/telemetry", sample.clone()).await;
        assert_eq!(r.status, 403);

        let r = call(
            "PUT",
            "/v1/engine/profiles/telemetry/opt-in",
            serde_json::to_vec(&json!({ "enabled": true })).unwrap(),
        )
        .await;
        assert_eq!(r.status, 200);

        let r = call("POST", "/v1/engine/profiles/telemetry", sample).await;
        assert_eq!(r.status, 200);
        let tv: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(tv["recorded"], true);
    }
}

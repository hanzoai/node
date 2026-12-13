// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Atomic, zero-daemon, fail-closed storage-aware workload admission for `hanzod`.
//!
//! Integrates with `memory_admission.rs` into one native `hanzod` resource-governance layer:
//! - **Atomic capacity reservations**: subtracts the sum of all active cross-process leases
//!   on the same underlying block device (`device_id` via `stat.st_dev`) plus the incoming
//!   workload's `estimated_write_bytes` before checking minimum free space & protected floor.
//! - **Per-device accounting**: multiple filesystems/mounts sharing one NVMe/SSD share the
//!   same `device_id` reservation pool.
//! - **Fail-closed safety**: corrupted reservation ledgers (`ERR_STORAGE_LEDGER_CORRUPT`) and
//!   missing required Linux I/O PSI telemetry (`ERR_STORAGE_TELEMETRY_MISSING`) deny admission
//!   rather than silently allowing overload.
//! - **Hysteresis & cooldown**: tripping I/O PSI (`>=25%` full avg10 or `>=20%` avg60) or
//!   NVMe temperature (`>=65C`) sets a persisted cooldown (`60s` default) and requires recovery
//!   below clear thresholds (`<15%` PSI full, `<58C` NVMe) before re-admitting heavy workloads.
//! - **Unified resource governance**: `check_combined_resource_admission()` and
//!   `combined_governance_snapshot()` evaluate storage + unified memory together.
//! - Zero extra daemons and zero background polling loops.

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

const GIB: u64 = 1024 * 1024 * 1024;

pub const DEFAULT_MIN_FREE_PCT: f64 = 20.0;
pub const DEFAULT_CLAIM_MIN_FREE_PCT: f64 = 3.0;
pub const DEFAULT_MIN_FREE_GIB: u64 = 64;
pub const DEFAULT_WARNING_USED_PCT: f64 = 90.0;
pub const DEFAULT_MAX_IO_PSI_FULL_AVG10: f64 = 25.0;
pub const DEFAULT_MAX_IO_PSI_FULL_AVG60: f64 = 20.0;
pub const DEFAULT_CLEAR_IO_PSI_FULL_AVG10: f64 = 15.0;
pub const DEFAULT_MAX_NVME_TEMP_C: f64 = 65.0;
pub const DEFAULT_CLEAR_NVME_TEMP_C: f64 = 58.0;
pub const DEFAULT_COOLDOWN_SECS: u64 = 60;
pub const DEFAULT_MAX_CONCURRENT_HEAVY_IO_JOBS: usize = 1;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct IoPressure {
    pub some_avg10: f64,
    pub some_avg60: f64,
    pub full_avg10: f64,
    pub full_avg60: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorageMetrics {
    pub mount_path: String,
    pub device_id: u64,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_pct: f64,
    pub free_pct: f64,
    pub io_psi: Option<IoPressure>,
    pub nvme_max_temp_c: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StoragePolicy {
    pub min_free_pct: f64,
    pub claim_min_free_pct: f64,
    pub protected_infra_reserve_bytes: u64,
    pub max_io_psi_full_avg10: f64,
    pub max_io_psi_full_avg60: f64,
    pub clear_io_psi_full_avg10: f64,
    pub max_nvme_temp_c: f64,
    pub clear_nvme_temp_c: f64,
    pub cooldown_secs: u64,
    pub max_concurrent_heavy_io_jobs: usize,
    pub require_psi_telemetry: bool,
}

impl Default for StoragePolicy {
    fn default() -> Self {
        Self {
            min_free_pct: DEFAULT_MIN_FREE_PCT,
            claim_min_free_pct: DEFAULT_CLAIM_MIN_FREE_PCT,
            protected_infra_reserve_bytes: DEFAULT_MIN_FREE_GIB * GIB,
            max_io_psi_full_avg10: DEFAULT_MAX_IO_PSI_FULL_AVG10,
            max_io_psi_full_avg60: DEFAULT_MAX_IO_PSI_FULL_AVG60,
            clear_io_psi_full_avg10: DEFAULT_CLEAR_IO_PSI_FULL_AVG10,
            max_nvme_temp_c: DEFAULT_MAX_NVME_TEMP_C,
            clear_nvme_temp_c: DEFAULT_CLEAR_NVME_TEMP_C,
            cooldown_secs: DEFAULT_COOLDOWN_SECS,
            max_concurrent_heavy_io_jobs: DEFAULT_MAX_CONCURRENT_HEAVY_IO_JOBS,
            require_psi_telemetry: cfg!(target_os = "linux"),
        }
    }
}

impl StoragePolicy {
    pub fn from_env() -> Self {
        let mut p = Self::default();
        if let Ok(raw) = fs::read(crate::paths::data().join("hanzod.json")) {
            if let Ok(cfg) = serde_json::from_slice::<serde_json::Value>(&raw) {
                if let Some(sa) = cfg.get("storage_admission") {
                    if let Some(n) = sa.get("min_free_pct").and_then(|v| v.as_f64()) {
                        if (1.0..=95.0).contains(&n) {
                            p.min_free_pct = n;
                        }
                    }
                    if let Some(n) = sa.get("claim_min_free_pct").and_then(|v| v.as_f64()) {
                        if (1.0..=95.0).contains(&n) {
                            p.claim_min_free_pct = n;
                        }
                    } else if let Some(max_u) = sa.get("max_used_pct").and_then(|v| v.as_f64()) {
                        if (50.0..=99.0).contains(&max_u) {
                            p.claim_min_free_pct = (100.0 - max_u).clamp(1.0, 95.0);
                        }
                    }
                    if let Some(n) = sa.get("min_free_gib").and_then(|v| v.as_u64()) {
                        p.protected_infra_reserve_bytes = n.saturating_mul(GIB);
                    }
                }
            }
        }
        if let Ok(v) = std::env::var("HANZO_STORAGE_MIN_FREE_PCT") {
            if let Ok(n) = v.trim().parse::<f64>() {
                if (1.0..=95.0).contains(&n) {
                    p.min_free_pct = n;
                }
            }
        }
        if let Ok(v) = std::env::var("HANZO_STORAGE_CLAIM_MIN_FREE_PCT") {
            if let Ok(n) = v.trim().parse::<f64>() {
                if (1.0..=95.0).contains(&n) {
                    p.claim_min_free_pct = n;
                }
            }
        } else if let Ok(v) = std::env::var("HANZO_STORAGE_MAX_USED_PCT") {
            if let Ok(max_u) = v.trim().parse::<f64>() {
                if (50.0..=99.0).contains(&max_u) {
                    p.claim_min_free_pct = (100.0 - max_u).clamp(1.0, 95.0);
                }
            }
        }
        if let Ok(v) = std::env::var("HANZO_STORAGE_MIN_FREE_GIB") {
            if let Ok(n) = v.trim().parse::<u64>() {
                p.protected_infra_reserve_bytes = n.saturating_mul(GIB);
            }
        }
        if let Ok(v) = std::env::var("HANZO_STORAGE_MAX_IO_PSI_FULL") {
            if let Ok(n) = v.trim().parse::<f64>() {
                if (1.0..=100.0).contains(&n) {
                    p.max_io_psi_full_avg10 = n;
                    p.max_io_psi_full_avg60 = (n * 0.8).max(1.0);
                    p.clear_io_psi_full_avg10 = (n * 0.6).max(1.0);
                }
            }
        }
        if let Ok(v) = std::env::var("HANZO_STORAGE_MAX_NVME_TEMP_C") {
            if let Ok(n) = v.trim().parse::<f64>() {
                if (30.0..=95.0).contains(&n) {
                    p.max_nvme_temp_c = n;
                    p.clear_nvme_temp_c = (n - 7.0).max(25.0);
                }
            }
        }
        if let Ok(v) = std::env::var("HANZO_STORAGE_COOLDOWN_SECS") {
            if let Ok(n) = v.trim().parse::<u64>() {
                p.cooldown_secs = n;
            }
        }
        if let Ok(v) = std::env::var("HANZO_STORAGE_MAX_CONCURRENT_IO_JOBS") {
            if let Ok(n) = v.trim().parse::<usize>() {
                p.max_concurrent_heavy_io_jobs = n.max(1);
            }
        }
        p
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageLeaseRecord {
    pub lease_id: String,
    pub pid: u32,
    pub process_start_ticks: Option<u64>,
    #[serde(default)]
    pub device_id: u64,
    pub workload_id: String,
    pub estimated_write_bytes: u64,
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StorageLedgerFile {
    version: u32,
    #[serde(default)]
    cooldown_until_unix: u64,
    #[serde(default)]
    cooldown_reason: Option<String>,
    leases: Vec<StorageLeaseRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageAdmissionSnapshot {
    pub ledger_path: String,
    pub admitted: bool,
    pub deny_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub cooldown_until_unix: u64,
    pub reserved_bytes_on_device: u64,
    pub metrics: StorageMetrics,
    pub min_free_pct: f64,
    pub claim_min_free_pct: f64,
    pub protected_infra_reserve_bytes: u64,
    pub max_io_psi_full_avg10: f64,
    pub max_io_psi_full_avg60: f64,
    pub max_nvme_temp_c: f64,
    pub max_concurrent_heavy_io_jobs: usize,
    pub active_leases: Vec<StorageLeaseRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceGovernanceSnapshot {
    pub admitted: bool,
    pub deny_reasons: Vec<String>,
    pub memory: Option<crate::memory_admission::AdmissionSnapshot>,
    pub storage: Option<StorageAdmissionSnapshot>,
}

pub fn default_ledger_path() -> PathBuf {
    if let Ok(explicit) = std::env::var("HANZO_STORAGE_ADMISSION_PATH") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(target_os = "linux")]
    {
        let system_dir = Path::new("/run/hanzo");
        if is_writable_dir(system_dir) {
            return system_dir.join("storage-admission.json");
        }
    }
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("hanzo-storage-admission.json");
        }
    }
    std::env::temp_dir().join("hanzo-storage-admission.json")
}

pub fn default_mount_path() -> String {
    std::env::var("HANZO_STORAGE_MOUNT_PATH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/".to_string())
}

#[cfg(target_os = "linux")]
fn is_writable_dir(dir: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    if !dir.is_dir() {
        return false;
    }
    if let Ok(c) = CString::new(dir.as_os_str().as_bytes()) {
        return unsafe { libc::access(c.as_ptr(), libc::W_OK | libc::X_OK) == 0 };
    }
    false
}

#[cfg(target_os = "linux")]
fn linux_process_start_ticks(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let fields: Vec<&str> = stat.get(rparen + 2..)?.split_whitespace().collect();
    fields.get(19)?.parse::<u64>().ok()
}

fn is_lease_pid_alive(record: &StorageLeaseRecord) -> bool {
    if record.pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(record.pid as libc::pid_t, 0) };
        if rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return false;
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(recorded) = record.process_start_ticks {
        match linux_process_start_ticks(record.pid) {
            Some(actual) if actual == recorded => {}
            _ => return false,
        }
    }
    true
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parses Linux `/proc/pressure/io` into `IoPressure`.
pub fn parse_proc_pressure_io(content: &str) -> Option<IoPressure> {
    let mut some_avg10 = None;
    let mut some_avg60 = None;
    let mut full_avg10 = None;
    let mut full_avg60 = None;

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let kind = match parts.next() {
            Some(k) => k,
            None => continue,
        };
        let mut a10 = None;
        let mut a60 = None;
        for tok in parts {
            if let Some(v) = tok.strip_prefix("avg10=") {
                a10 = v.parse::<f64>().ok();
            } else if let Some(v) = tok.strip_prefix("avg60=") {
                a60 = v.parse::<f64>().ok();
            }
        }
        match kind {
            "some" => {
                some_avg10 = a10;
                some_avg60 = a60;
            }
            "full" => {
                full_avg10 = a10;
                full_avg60 = a60;
            }
            _ => {}
        }
    }

    Some(IoPressure {
        some_avg10: some_avg10?,
        some_avg60: some_avg60?,
        full_avg10: full_avg10?,
        full_avg60: full_avg60?,
    })
}

#[cfg(target_os = "linux")]
fn read_host_io_psi() -> Option<IoPressure> {
    let content = fs::read_to_string("/proc/pressure/io").ok()?;
    parse_proc_pressure_io(&content)
}

#[cfg(not(target_os = "linux"))]
fn read_host_io_psi() -> Option<IoPressure> {
    None
}

#[cfg(target_os = "linux")]
fn read_host_nvme_max_temp_c() -> Option<f64> {
    let mut max_c: Option<f64> = None;
    let entries = fs::read_dir("/sys/class/hwmon").ok()?;
    for entry in entries.flatten() {
        let dir = entry.path();
        let name = fs::read_to_string(dir.join("name")).unwrap_or_default();
        if !name.trim().starts_with("nvme") {
            continue;
        }
        if let Ok(files) = fs::read_dir(&dir) {
            for f in files.flatten() {
                let fname = f.file_name();
                let s = fname.to_string_lossy();
                if s.starts_with("temp") && s.ends_with("_input") {
                    if let Ok(raw) = fs::read_to_string(f.path()) {
                        if let Ok(millic) = raw.trim().parse::<f64>() {
                            let c = millic / 1000.0;
                            if (0.0..=150.0).contains(&c) {
                                max_c = Some(max_c.map_or(c, |m| m.max(c)));
                            }
                        }
                    }
                }
            }
        }
    }
    max_c
}

#[cfg(not(target_os = "linux"))]
fn read_host_nvme_max_temp_c() -> Option<f64> {
    None
}

#[cfg(unix)]
fn read_mount_capacity_and_dev(path: &str) -> io::Result<(u64, u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::fs::MetadataExt;
    let dev_id = fs::metadata(path)?.dev();
    let cpath = CString::new(path)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut st) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let frsize = if st.f_frsize > 0 { st.f_frsize as u64 } else { st.f_bsize as u64 };
    let total = (st.f_blocks as u64).saturating_mul(frsize);
    let avail = (st.f_bavail as u64).saturating_mul(frsize);
    Ok((total, avail, dev_id))
}

#[cfg(not(unix))]
fn read_mount_capacity_and_dev(_path: &str) -> io::Result<(u64, u64, u64)> {
    Ok((0, 0, 0))
}

pub fn sample_host_metrics(mount_path: &str) -> io::Result<StorageMetrics> {
    let (total_bytes, available_bytes, device_id) = read_mount_capacity_and_dev(mount_path)?;
    let free_pct = if total_bytes > 0 {
        (available_bytes as f64 / total_bytes as f64) * 100.0
    } else {
        0.0
    };
    let used_pct = (100.0 - free_pct).clamp(0.0, 100.0);
    Ok(StorageMetrics {
        mount_path: mount_path.to_string(),
        device_id,
        total_bytes,
        available_bytes,
        used_pct,
        free_pct,
        io_psi: read_host_io_psi(),
        nvme_max_temp_c: read_host_nvme_max_temp_c(),
    })
}

/// Sums active disk write reservations targeting the same underlying block device.
pub fn reserved_bytes_for_device(active_leases: &[StorageLeaseRecord], device_id: u64) -> u64 {
    active_leases
        .iter()
        .filter(|l| device_id == 0 || l.device_id == 0 || l.device_id == device_id)
        .fold(0u64, |acc, l| acc.saturating_add(l.estimated_write_bytes))
}

/// Pure, deterministic, fail-closed storage admission gate with cumulative per-device
/// atomic capacity reservations and hysteresis/cooldown anti-oscillation.
///
/// Returns `(result, updated_cooldown_until_unix)` so callers can persist hysteresis state.
pub fn evaluate_admission_with_hysteresis(
    metrics: &StorageMetrics,
    active_leases: &[StorageLeaseRecord],
    policy: &StoragePolicy,
    workload_id: &str,
    estimated_write_bytes: u64,
    now_unix: u64,
    cooldown_until_unix: u64,
) -> (Result<(), String>, u64) {
    // 1. Fail-closed on missing capacity or required Linux PSI telemetry.
    if metrics.total_bytes == 0 {
        return (
            Err(format!(
                "ERR_STORAGE_TELEMETRY_MISSING: workload '{workload_id}' denied fail-closed — mount '{}' reported total_bytes=0",
                metrics.mount_path
            )),
            cooldown_until_unix,
        );
    }
    if policy.require_psi_telemetry && metrics.io_psi.is_none() {
        return (
            Err(format!(
                "ERR_STORAGE_TELEMETRY_MISSING: workload '{workload_id}' denied fail-closed — /proc/pressure/io unavailable"
            )),
            cooldown_until_unix,
        );
    }

    // 2. Cumulative atomic per-device disk reservation check (existing leases + incoming request).
    // Revised storage pressure policy: zero-write task claims and probes on multi-TB volumes
    // (>= 512 GiB) operate normally up to 95% and remain admissible up to 97% (claim_min_free_pct
    // = 3%) while preserving the 64 GiB protected infrastructure floor; heavy disk allocations keep
    // min_free_pct.
    let already_reserved = reserved_bytes_for_device(active_leases, metrics.device_id);
    let total_reserved = already_reserved.saturating_add(estimated_write_bytes);
    let effective_avail = metrics.available_bytes.saturating_sub(total_reserved);
    let effective_free_pct = (effective_avail as f64 / metrics.total_bytes as f64) * 100.0;
    let is_claim_or_probe = estimated_write_bytes == 0
        && (workload_id == "tasks_worker_claim" || workload_id == "status_probe")
        && metrics.total_bytes >= 512 * GIB;
    let required_min_free_pct = if is_claim_or_probe {
        policy.claim_min_free_pct
    } else {
        policy.min_free_pct
    };
    if effective_free_pct < required_min_free_pct
        || effective_avail < policy.protected_infra_reserve_bytes
    {
        return (
            Err(format!(
                "ERR_STORAGE_CAPACITY_DENIED: workload '{workload_id}' rejected — dev={} mount '{}' would have {:.1}% ({:.1} GiB) free after {:.1} GiB cumulative reservations ({:.1} GiB active + {:.1} GiB requested; min {:.1}% and {:.1} GiB protected floor required)",
                metrics.device_id,
                metrics.mount_path,
                effective_free_pct,
                effective_avail as f64 / GIB as f64,
                total_reserved as f64 / GIB as f64,
                already_reserved as f64 / GIB as f64,
                estimated_write_bytes as f64 / GIB as f64,
                required_min_free_pct,
                policy.protected_infra_reserve_bytes as f64 / GIB as f64,
            )),
            cooldown_until_unix,
        );
    }

    // 3. I/O PSI backpressure + thermal-aware admission with hysteresis cooldown.
    let mut tripped_reason: Option<String> = None;
    if let Some(psi) = metrics.io_psi {
        if psi.full_avg10 >= policy.max_io_psi_full_avg10
            || psi.full_avg60 >= policy.max_io_psi_full_avg60
        {
            tripped_reason = Some(format!(
                "ERR_STORAGE_IO_PRESSURE_DENIED: workload '{workload_id}' deferred — host I/O PSI full avg10={:.2}% avg60={:.2}% exceeds limits (avg10<{:.1}%, avg60<{:.1}%)",
                psi.full_avg10,
                psi.full_avg60,
                policy.max_io_psi_full_avg10,
                policy.max_io_psi_full_avg60,
            ));
        }
    }
    if tripped_reason.is_none() {
        if let Some(temp_c) = metrics.nvme_max_temp_c {
            if temp_c >= policy.max_nvme_temp_c {
                tripped_reason = Some(format!(
                    "ERR_STORAGE_THERMAL_DENIED: workload '{workload_id}' deferred — NVMe temperature {:.1}C >= ceiling {:.1}C",
                    temp_c,
                    policy.max_nvme_temp_c,
                ));
            }
        }
    }
    if let Some(reason) = tripped_reason {
        let new_cooldown = now_unix.saturating_add(policy.cooldown_secs);
        return (Err(reason), new_cooldown.max(cooldown_until_unix));
    }

    // 4. Hysteresis: while inside cooldown window (or not yet cleared below clear thresholds),
    // keep deferring to prevent scheduling oscillation.
    if cooldown_until_unix > 0 {
        let psi_cleared = metrics
            .io_psi
            .map(|p| p.full_avg10 < policy.clear_io_psi_full_avg10)
            .unwrap_or(true);
        let temp_cleared = metrics
            .nvme_max_temp_c
            .map(|t| t < policy.clear_nvme_temp_c)
            .unwrap_or(true);
        if now_unix < cooldown_until_unix || !psi_cleared || !temp_cleared {
            return (
                Err(format!(
                    "ERR_STORAGE_COOLDOWN_ACTIVE: workload '{workload_id}' deferred by hysteresis cooldown (remaining={}s, psi_cleared={psi_cleared}, temp_cleared={temp_cleared})",
                    cooldown_until_unix.saturating_sub(now_unix),
                )),
                cooldown_until_unix,
            );
        }
    }

    // 5. Per-device heavy-I/O concurrency budget.
    if estimated_write_bytes > 0 {
        let dev_leases: Vec<&StorageLeaseRecord> = active_leases
            .iter()
            .filter(|l| metrics.device_id == 0 || l.device_id == 0 || l.device_id == metrics.device_id)
            .collect();
        if dev_leases.len() >= policy.max_concurrent_heavy_io_jobs {
            let holders: Vec<String> = dev_leases
                .iter()
                .map(|l| {
                    format!(
                        "pid={} {}={:.1}GiB",
                        l.pid,
                        l.workload_id,
                        l.estimated_write_bytes as f64 / GIB as f64
                    )
                })
                .collect();
            return (
                Err(format!(
                    "ERR_STORAGE_CONCURRENCY_DENIED: workload '{workload_id}' rejected — {} heavy I/O lease(s) active on dev={} [{}] (max_concurrent_heavy_io_jobs={})",
                    dev_leases.len(),
                    metrics.device_id,
                    holders.join(", "),
                    policy.max_concurrent_heavy_io_jobs,
                )),
                0,
            );
        }
    }

    (Ok(()), 0)
}

struct FlockGuard {
    #[allow(dead_code)]
    file: File,
}

impl FlockGuard {
    fn lock_exclusive(ledger_path: &Path) -> io::Result<Self> {
        if let Some(parent) = ledger_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut lock_os = ledger_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self { file })
    }
}

/// Fail-closed ledger reader: missing file initializes an empty v1 ledger; an existing
/// unreadable or corrupted JSON ledger returns `ERR_STORAGE_LEDGER_CORRUPT`.
fn read_reaped_ledger_strict(ledger_path: &Path) -> Result<StorageLedgerFile, String> {
    match fs::read_to_string(ledger_path) {
        Ok(raw) => {
            if raw.trim().is_empty() {
                return Err(format!(
                    "ERR_STORAGE_LEDGER_CORRUPT: storage admission ledger '{}' is empty",
                    ledger_path.display()
                ));
            }
            let mut ledger: StorageLedgerFile = serde_json::from_str(&raw).map_err(|e| {
                format!(
                    "ERR_STORAGE_LEDGER_CORRUPT: failed to parse '{}': {e}",
                    ledger_path.display()
                )
            })?;
            ledger.version = 1;
            ledger.leases.retain(is_lease_pid_alive);
            Ok(ledger)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(StorageLedgerFile {
            version: 1,
            cooldown_until_unix: 0,
            cooldown_reason: None,
            leases: Vec::new(),
        }),
        Err(e) => Err(format!(
            "ERR_STORAGE_LEDGER_CORRUPT: failed to read '{}': {e}",
            ledger_path.display()
        )),
    }
}

fn write_ledger_atomic(ledger_path: &Path, ledger: &StorageLedgerFile) -> io::Result<()> {
    let body = serde_json::to_vec_pretty(ledger)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let tmp = ledger_path.with_extension("json.tmp");
    fs::write(&tmp, body)?;
    fs::rename(&tmp, ledger_path)?;
    Ok(())
}

/// Checks whether this host can safely admit a workload right now (fail-closed, persists cooldown).
pub fn check_workload_admission(workload_id: &str, estimated_write_bytes: u64) -> Result<(), String> {
    let ledger_path = default_ledger_path();
    let mount = default_mount_path();
    let policy = StoragePolicy::from_env();
    let _guard = FlockGuard::lock_exclusive(&ledger_path)
        .map_err(|e| format!("ERR_STORAGE_LOCK_FAILED: {e}"))?;
    let mut ledger = read_reaped_ledger_strict(&ledger_path)?;
    let metrics = sample_host_metrics(&mount)
        .map_err(|e| format!("ERR_STORAGE_TELEMETRY_MISSING: {e}"))?;
    let now = unix_now();
    let (res, new_cooldown) = evaluate_admission_with_hysteresis(
        &metrics,
        &ledger.leases,
        &policy,
        workload_id,
        estimated_write_bytes,
        now,
        ledger.cooldown_until_unix,
    );
    if new_cooldown != ledger.cooldown_until_unix {
        ledger.cooldown_until_unix = new_cooldown;
        ledger.cooldown_reason = res.as_ref().err().cloned();
        let _ = write_ledger_atomic(&ledger_path, &ledger);
    }
    res
}

/// Unified native `hanzod` resource-governance check combining storage admission and
/// physical unified-memory admission (zero competing schedulers).
pub fn check_combined_resource_admission(
    workload_id: &str,
    estimated_write_bytes: u64,
    estimated_model_weights_bytes: usize,
) -> Result<(), String> {
    check_workload_admission(workload_id, estimated_write_bytes)?;
    if estimated_model_weights_bytes > 0 {
        crate::memory_admission::check_spawn_admission(workload_id, estimated_model_weights_bytes).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Atomically acquires a cross-process per-device storage lease under `flock(2)`.
pub fn acquire_lease_at(
    ledger_path: &Path,
    metrics: &StorageMetrics,
    policy: &StoragePolicy,
    workload_id: &str,
    estimated_write_bytes: u64,
) -> Result<StorageLeaseRecord, String> {
    let _guard = FlockGuard::lock_exclusive(ledger_path)
        .map_err(|e| format!("ERR_STORAGE_LOCK_FAILED: {e}"))?;
    let mut ledger = read_reaped_ledger_strict(ledger_path)?;
    let now = unix_now();
    let (res, new_cooldown) = evaluate_admission_with_hysteresis(
        metrics,
        &ledger.leases,
        policy,
        workload_id,
        estimated_write_bytes,
        now,
        ledger.cooldown_until_unix,
    );
    if let Err(err) = res {
        if new_cooldown != ledger.cooldown_until_unix {
            ledger.cooldown_until_unix = new_cooldown;
            ledger.cooldown_reason = Some(err.clone());
            let _ = write_ledger_atomic(ledger_path, &ledger);
        }
        return Err(err);
    }
    ledger.cooldown_until_unix = 0;
    ledger.cooldown_reason = None;
    let pid = std::process::id();
    #[cfg(target_os = "linux")]
    let start_ticks = linux_process_start_ticks(pid);
    #[cfg(not(target_os = "linux"))]
    let start_ticks = None;
    let rec = StorageLeaseRecord {
        lease_id: format!("storage-pid-{pid}-{now}-{estimated_write_bytes}"),
        pid,
        process_start_ticks: start_ticks,
        device_id: metrics.device_id,
        workload_id: workload_id.to_string(),
        estimated_write_bytes,
        updated_at_unix: now,
    };
    ledger.leases.push(rec.clone());
    write_ledger_atomic(ledger_path, &ledger)
        .map_err(|e| format!("ERR_STORAGE_LEDGER_WRITE_FAILED: {e}"))?;
    Ok(rec)
}

pub fn release_lease_at(ledger_path: &Path, lease_id: &str) -> io::Result<()> {
    let _guard = FlockGuard::lock_exclusive(ledger_path)?;
    let mut ledger = read_reaped_ledger_strict(ledger_path)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    ledger.leases.retain(|l| l.lease_id != lease_id);
    write_ledger_atomic(ledger_path, &ledger)
}

pub fn snapshot() -> Result<StorageAdmissionSnapshot, String> {
    let ledger_path = default_ledger_path();
    let mount = default_mount_path();
    let policy = StoragePolicy::from_env();
    let _guard = FlockGuard::lock_exclusive(&ledger_path)
        .map_err(|e| format!("ERR_STORAGE_LOCK_FAILED: {e}"))?;
    let ledger = read_reaped_ledger_strict(&ledger_path)?;
    let metrics = sample_host_metrics(&mount)
        .map_err(|e| format!("ERR_STORAGE_TELEMETRY_MISSING: {e}"))?;
    let now = unix_now();
    let (check, _) = evaluate_admission_with_hysteresis(
        &metrics,
        &ledger.leases,
        &policy,
        "status_probe",
        0,
        now,
        ledger.cooldown_until_unix,
    );
    let reserved = reserved_bytes_for_device(&ledger.leases, metrics.device_id);
    let warning = if metrics.used_pct >= 95.0 {
        Some(format!(
            "STORAGE_PRESSURE_WARNING: mount '{}' at {:.1}% used ({:.1} GiB free); cache reclamation recommended above 95%",
            metrics.mount_path,
            metrics.used_pct,
            metrics.available_bytes as f64 / GIB as f64,
        ))
    } else if metrics.used_pct >= DEFAULT_WARNING_USED_PCT {
        Some(format!(
            "STORAGE_PRESSURE_ADVISORY: mount '{}' at {:.1}% used ({:.1} GiB free)",
            metrics.mount_path,
            metrics.used_pct,
            metrics.available_bytes as f64 / GIB as f64,
        ))
    } else {
        None
    };
    Ok(StorageAdmissionSnapshot {
        ledger_path: ledger_path.display().to_string(),
        admitted: check.is_ok(),
        deny_reason: check.err(),
        warning,
        cooldown_until_unix: ledger.cooldown_until_unix,
        reserved_bytes_on_device: reserved,
        metrics,
        min_free_pct: policy.min_free_pct,
        claim_min_free_pct: policy.claim_min_free_pct,
        protected_infra_reserve_bytes: policy.protected_infra_reserve_bytes,
        max_io_psi_full_avg10: policy.max_io_psi_full_avg10,
        max_io_psi_full_avg60: policy.max_io_psi_full_avg60,
        max_nvme_temp_c: policy.max_nvme_temp_c,
        max_concurrent_heavy_io_jobs: policy.max_concurrent_heavy_io_jobs,
        active_leases: ledger.leases,
    })
}

pub fn combined_governance_snapshot() -> ResourceGovernanceSnapshot {
    let memory = crate::memory_admission::snapshot().ok();
    let storage = snapshot().ok();
    let mut deny_reasons = Vec::new();
    match &storage {
        Some(s) if !s.admitted => {
            if let Some(r) = &s.deny_reason {
                deny_reasons.push(r.clone());
            }
        }
        None => deny_reasons.push("ERR_STORAGE_TELEMETRY_MISSING: snapshot failed".into()),
        _ => {}
    }
    ResourceGovernanceSnapshot {
        admitted: deny_reasons.is_empty(),
        deny_reasons,
        memory,
        storage,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_metrics() -> StorageMetrics {
        StorageMetrics {
            mount_path: "/".to_string(),
            device_id: 259,
            total_bytes: 1600 * GIB,
            available_bytes: 600 * GIB,
            used_pct: 62.5,
            free_pct: 37.5,
            io_psi: Some(IoPressure {
                some_avg10: 2.5,
                some_avg60: 3.1,
                full_avg10: 2.1,
                full_avg60: 2.8,
            }),
            nvme_max_temp_c: Some(48.0),
        }
    }

    #[test]
    fn parse_proc_pressure_io_extracts_some_and_full_averages() {
        let sample = "some avg10=96.36 avg60=90.32 avg300=86.36 total=3093408020\nfull avg10=91.43 avg60=84.99 avg300=81.21 total=2823281080\n";
        let psi = parse_proc_pressure_io(sample).expect("parse io psi");
        assert!((psi.some_avg10 - 96.36).abs() < 1e-6);
        assert!((psi.full_avg10 - 91.43).abs() < 1e-6);
    }

    #[test]
    fn cumulative_atomic_disk_reservation_across_mounts_on_same_device() {
        let m = healthy_metrics(); // 600 GiB free on 1600 GiB (min 20% = 320 GiB)
        let mut policy = StoragePolicy::default();
        policy.max_concurrent_heavy_io_jobs = 4;
        // Existing lease on same device_id=259 already reserved 250 GiB.
        let existing = vec![StorageLeaseRecord {
            lease_id: "l1".into(),
            pid: std::process::id(),
            process_start_ticks: None,
            device_id: 259,
            workload_id: "export-1".into(),
            estimated_write_bytes: 250 * GIB,
            updated_at_unix: 1000,
        }];
        // Requesting another 50 GiB leaves 300 GiB (18.75% < 20%) -> MUST DENY.
        let (res, _) = evaluate_admission_with_hysteresis(&m, &existing, &policy, "build-2", 50 * GIB, 1000, 0);
        let err = res.expect_err("cumulative per-device reservation must deny");
        assert!(err.contains("ERR_STORAGE_CAPACITY_DENIED"), "got: {err}");

        // A lease on a DIFFERENT block device (device_id=999) must not consume device 259 capacity.
        let other_dev = vec![StorageLeaseRecord {
            device_id: 999,
            ..existing[0].clone()
        }];
        let (res_ok, _) = evaluate_admission_with_hysteresis(&m, &other_dev, &policy, "build-2", 50 * GIB, 1000, 0);
        assert!(res_ok.is_ok(), "different device should be admitted: {res_ok:?}");
    }

    #[test]
    fn fail_closed_on_corrupted_ledger_and_missing_telemetry() {
        let tmp = std::env::temp_dir().join(format!("hanzo-storage-corrupt-{}.json", std::process::id()));
        fs::write(&tmp, "{corrupt json").unwrap();
        let err = acquire_lease_at(&tmp, &healthy_metrics(), &StoragePolicy::default(), "b1", 10 * GIB)
            .expect_err("corrupt ledger must fail closed");
        assert!(err.contains("ERR_STORAGE_LEDGER_CORRUPT"), "got: {err}");
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(tmp.with_extension("json.lock"));

        // Missing PSI telemetry must fail closed when required.
        let mut m = healthy_metrics();
        m.io_psi = None;
        let mut p = StoragePolicy::default();
        p.require_psi_telemetry = true;
        let (res, _) = evaluate_admission_with_hysteresis(&m, &[], &p, "b1", 0, 1000, 0);
        let err = res.expect_err("missing psi must fail closed");
        assert!(err.contains("ERR_STORAGE_TELEMETRY_MISSING"), "got: {err}");
    }

    #[test]
    fn hysteresis_and_cooldown_prevent_scheduling_oscillation() {
        let policy = StoragePolicy::default();
        let mut hot = healthy_metrics();
        hot.io_psi = Some(IoPressure { some_avg10: 40.0, some_avg60: 30.0, full_avg10: 30.0, full_avg60: 25.0 });

        // Step 1: Spike trips admission and sets cooldown to t=1060.
        let (res1, cd) = evaluate_admission_with_hysteresis(&hot, &[], &policy, "b1", 0, 1000, 0);
        assert!(res1.unwrap_err().contains("ERR_STORAGE_IO_PRESSURE_DENIED"));
        assert_eq!(cd, 1060);

        // Step 2: PSI dips to 18% (below trip 25% but ABOVE clear 15%) at t=1070 -> still deferred!
        let mut mid = healthy_metrics();
        mid.io_psi = Some(IoPressure { some_avg10: 20.0, some_avg60: 18.0, full_avg10: 18.0, full_avg60: 16.0 });
        let (res2, cd2) = evaluate_admission_with_hysteresis(&mid, &[], &policy, "b1", 0, 1070, cd);
        assert!(res2.unwrap_err().contains("ERR_STORAGE_COOLDOWN_ACTIVE"));
        assert_eq!(cd2, 1060);

        // Step 3: PSI drops to 2.1% (<15%) at t=1020 (still inside 60s cooldown) -> still deferred!
        let cool = healthy_metrics();
        let (res3, _) = evaluate_admission_with_hysteresis(&cool, &[], &policy, "b1", 0, 1020, cd);
        assert!(res3.unwrap_err().contains("ERR_STORAGE_COOLDOWN_ACTIVE"));

        // Step 4: PSI < 15%, temp < 58C, AND t=1061 >= cooldown -> clears and admits!
        let (res4, cd4) = evaluate_admission_with_hysteresis(&cool, &[], &policy, "b1", 0, 1061, cd);
        assert!(res4.is_ok());
        assert_eq!(cd4, 0);
    }

    #[test]
    fn denies_concurrent_heavy_io_build_and_reaps_dead_pid_lease() {
        let tmp = std::env::temp_dir().join(format!(
            "hanzo-storage-admission-test-{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);
        let m = healthy_metrics();
        let policy = StoragePolicy::default();

        let dead = StorageLedgerFile {
            version: 1,
            cooldown_until_unix: 0,
            cooldown_reason: None,
            leases: vec![StorageLeaseRecord {
                lease_id: "dead-1".into(),
                pid: 999_999,
                process_start_ticks: Some(1),
                device_id: 259,
                workload_id: "stale-build".into(),
                estimated_write_bytes: 10 * GIB,
                updated_at_unix: 1,
            }],
        };
        write_ledger_atomic(&tmp, &dead).unwrap();

        let lease = acquire_lease_at(&tmp, &m, &policy, "build-1", 10 * GIB)
            .expect("first live build admitted");

        let err = acquire_lease_at(&tmp, &m, &policy, "build-2", 10 * GIB)
            .expect_err("second concurrent heavy build must be denied");
        assert!(err.contains("ERR_STORAGE_CONCURRENCY_DENIED"), "got: {err}");

        release_lease_at(&tmp, &lease.lease_id).unwrap();
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(tmp.with_extension("json.lock"));
    }

    #[test]
    fn denies_build_when_nvme_temperature_exceeds_thermal_ceiling() {
        let mut m = healthy_metrics();
        m.nvme_max_temp_c = Some(71.0);
        let (res, cd) = evaluate_admission_with_hysteresis(&m, &[], &StoragePolicy::default(), "cloud-build", 0, 2000, 0);
        assert!(res.unwrap_err().contains("ERR_STORAGE_THERMAL_DENIED"));
        assert_eq!(cd, 2060);
    }

    #[test]
    fn revised_policy_admits_dgx_96pct_when_above_64_gib_and_denies_past_97pct_or_floor() {
        let mut policy = StoragePolicy::default();
        policy.min_free_pct = 10.0; // simulate legacy systemd override

        // 3.7 TB volume with 145 GiB free (3.9% free / 96.1% used) -> tasks_worker_claim MUST admit!
        let dgx_96 = StorageMetrics {
            mount_path: "/".into(),
            device_id: 66306,
            total_bytes: 3700 * GIB,
            available_bytes: 145 * GIB,
            used_pct: 96.08,
            free_pct: 3.92,
            io_psi: Some(IoPressure {
                some_avg10: 0.5,
                some_avg60: 0.4,
                full_avg10: 0.1,
                full_avg60: 0.1,
            }),
            nvme_max_temp_c: Some(45.0),
        };
        let (ok_96, _) =
            evaluate_admission_with_hysteresis(&dgx_96, &[], &policy, "tasks_worker_claim", 0, 1000, 0);
        assert!(ok_96.is_ok(), "96% with 145 GiB free must admit tasks_worker_claim: {ok_96:?}");

        // 97.5% used (92.5 GiB free, < 3% free) -> MUST DENY even if > 64 GiB.
        let dgx_975 = StorageMetrics {
            available_bytes: 92 * GIB,
            used_pct: 97.5,
            free_pct: 2.5,
            ..dgx_96.clone()
        };
        let (deny_pct, _) = evaluate_admission_with_hysteresis(
            &dgx_975,
            &[],
            &policy,
            "tasks_worker_claim",
            0,
            1000,
            0,
        );
        assert!(deny_pct.unwrap_err().contains("ERR_STORAGE_CAPACITY_DENIED"));

        // < 64 GiB protected floor (50 GiB free on 1000 GiB -> 5% free, but < 64 GiB) -> MUST DENY.
        let floor_breach = StorageMetrics {
            total_bytes: 1000 * GIB,
            available_bytes: 50 * GIB,
            used_pct: 95.0,
            free_pct: 5.0,
            ..dgx_96
        };
        let (deny_floor, _) = evaluate_admission_with_hysteresis(
            &floor_breach,
            &[],
            &policy,
            "tasks_worker_claim",
            0,
            1000,
            0,
        );
        assert!(deny_floor.unwrap_err().contains("ERR_STORAGE_CAPACITY_DENIED"));
    }
}

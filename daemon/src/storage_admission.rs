// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Atomic, zero-daemon storage-aware workload admission for `hanzod`.
//!
//! Mirrors `memory_admission.rs` for storage safety on single-NVMe and QLC nodes:
//! - Enforces minimum free-space capacity reservation (`statvfs`, default >= 20% free & >= 64 GiB).
//! - Enforces adaptive backpressure from Linux `/proc/pressure/io` PSI (`full avg10` / `avg60`).
//! - Enforces thermal-aware admission from NVMe hwmon sensors (`/sys/class/hwmon`).
//! - Enforces atomic cross-process concurrency leases via `flock(2)` on
//!   `/run/hanzo/storage-admission.json.lock` (auto-reaping dead PIDs).
//! - Zero extra daemons and zero background polling loops: sampled on demand when claiming
//!   workloads (`tasks_worker::busy_status`) and queried by `/v1/engine/status`.

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

const GIB: u64 = 1024 * 1024 * 1024;

pub const DEFAULT_MIN_FREE_PCT: f64 = 20.0;
pub const DEFAULT_MIN_FREE_GIB: u64 = 64;
pub const DEFAULT_MAX_IO_PSI_FULL_AVG10: f64 = 25.0;
pub const DEFAULT_MAX_IO_PSI_FULL_AVG60: f64 = 20.0;
pub const DEFAULT_MAX_NVME_TEMP_C: f64 = 65.0;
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
    pub min_free_bytes: u64,
    pub max_io_psi_full_avg10: f64,
    pub max_io_psi_full_avg60: f64,
    pub max_nvme_temp_c: f64,
    pub max_concurrent_heavy_io_jobs: usize,
}

impl Default for StoragePolicy {
    fn default() -> Self {
        Self {
            min_free_pct: DEFAULT_MIN_FREE_PCT,
            min_free_bytes: DEFAULT_MIN_FREE_GIB * GIB,
            max_io_psi_full_avg10: DEFAULT_MAX_IO_PSI_FULL_AVG10,
            max_io_psi_full_avg60: DEFAULT_MAX_IO_PSI_FULL_AVG60,
            max_nvme_temp_c: DEFAULT_MAX_NVME_TEMP_C,
            max_concurrent_heavy_io_jobs: DEFAULT_MAX_CONCURRENT_HEAVY_IO_JOBS,
        }
    }
}

impl StoragePolicy {
    pub fn from_env() -> Self {
        let mut p = Self::default();
        if let Ok(v) = std::env::var("HANZO_STORAGE_MIN_FREE_PCT") {
            if let Ok(n) = v.trim().parse::<f64>() {
                if (1.0..=95.0).contains(&n) {
                    p.min_free_pct = n;
                }
            }
        }
        if let Ok(v) = std::env::var("HANZO_STORAGE_MIN_FREE_GIB") {
            if let Ok(n) = v.trim().parse::<u64>() {
                p.min_free_bytes = n.saturating_mul(GIB);
            }
        }
        if let Ok(v) = std::env::var("HANZO_STORAGE_MAX_IO_PSI_FULL") {
            if let Ok(n) = v.trim().parse::<f64>() {
                if (1.0..=100.0).contains(&n) {
                    p.max_io_psi_full_avg10 = n;
                    p.max_io_psi_full_avg60 = (n * 0.8).max(1.0);
                }
            }
        }
        if let Ok(v) = std::env::var("HANZO_STORAGE_MAX_NVME_TEMP_C") {
            if let Ok(n) = v.trim().parse::<f64>() {
                if (30.0..=95.0).contains(&n) {
                    p.max_nvme_temp_c = n;
                }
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
    pub workload_id: String,
    pub estimated_write_bytes: u64,
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StorageLedgerFile {
    version: u32,
    leases: Vec<StorageLeaseRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageAdmissionSnapshot {
    pub ledger_path: String,
    pub admitted: bool,
    pub deny_reason: Option<String>,
    pub metrics: StorageMetrics,
    pub min_free_pct: f64,
    pub min_free_bytes: u64,
    pub max_io_psi_full_avg10: f64,
    pub max_io_psi_full_avg60: f64,
    pub max_nvme_temp_c: f64,
    pub max_concurrent_heavy_io_jobs: usize,
    pub active_leases: Vec<StorageLeaseRecord>,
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
fn read_mount_capacity(path: &str) -> io::Result<(u64, u64)> {
    use std::ffi::CString;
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
    Ok((total, avail))
}

#[cfg(not(unix))]
fn read_mount_capacity(_path: &str) -> io::Result<(u64, u64)> {
    Ok((0, 0))
}

pub fn sample_host_metrics(mount_path: &str) -> io::Result<StorageMetrics> {
    let (total_bytes, available_bytes) = read_mount_capacity(mount_path)?;
    let free_pct = if total_bytes > 0 {
        (available_bytes as f64 / total_bytes as f64) * 100.0
    } else {
        100.0
    };
    let used_pct = (100.0 - free_pct).clamp(0.0, 100.0);
    Ok(StorageMetrics {
        mount_path: mount_path.to_string(),
        total_bytes,
        available_bytes,
        used_pct,
        free_pct,
        io_psi: read_host_io_psi(),
        nvme_max_temp_c: read_host_nvme_max_temp_c(),
    })
}

/// Pure, deterministic storage-admission gate evaluated against host metrics, active leases,
/// policy ceilings, and requested write footprint.
pub fn evaluate_admission(
    metrics: &StorageMetrics,
    active_leases: &[StorageLeaseRecord],
    policy: &StoragePolicy,
    workload_id: &str,
    estimated_write_bytes: u64,
) -> Result<(), String> {
    if metrics.total_bytes > 0 {
        let effective_avail = metrics.available_bytes.saturating_sub(estimated_write_bytes);
        let effective_free_pct = (effective_avail as f64 / metrics.total_bytes as f64) * 100.0;
        if effective_free_pct < policy.min_free_pct || effective_avail < policy.min_free_bytes {
            return Err(format!(
                "ERR_STORAGE_CAPACITY_DENIED: workload '{workload_id}' rejected — mount '{}' would have {:.1}% ({:.1} GiB) free after {:.1} GiB reservation (min {:.1}% and {:.1} GiB required)",
                metrics.mount_path,
                effective_free_pct,
                effective_avail as f64 / GIB as f64,
                estimated_write_bytes as f64 / GIB as f64,
                policy.min_free_pct,
                policy.min_free_bytes as f64 / GIB as f64,
            ));
        }
    }

    if let Some(psi) = metrics.io_psi {
        if psi.full_avg10 >= policy.max_io_psi_full_avg10
            || psi.full_avg60 >= policy.max_io_psi_full_avg60
        {
            return Err(format!(
                "ERR_STORAGE_IO_PRESSURE_DENIED: workload '{workload_id}' deferred — host I/O PSI full avg10={:.2}% avg60={:.2}% exceeds limits (avg10<{:.1}%, avg60<{:.1}%)",
                psi.full_avg10,
                psi.full_avg60,
                policy.max_io_psi_full_avg10,
                policy.max_io_psi_full_avg60,
            ));
        }
    }

    if let Some(temp_c) = metrics.nvme_max_temp_c {
        if temp_c >= policy.max_nvme_temp_c {
            return Err(format!(
                "ERR_STORAGE_THERMAL_DENIED: workload '{workload_id}' deferred — NVMe temperature {:.1}C >= ceiling {:.1}C",
                temp_c,
                policy.max_nvme_temp_c,
            ));
        }
    }

    if estimated_write_bytes > 0 && active_leases.len() >= policy.max_concurrent_heavy_io_jobs {
        let holders: Vec<String> = active_leases
            .iter()
            .map(|l| format!("pid={} {}={:.1}GiB", l.pid, l.workload_id, l.estimated_write_bytes as f64 / GIB as f64))
            .collect();
        return Err(format!(
            "ERR_STORAGE_CONCURRENCY_DENIED: workload '{workload_id}' rejected — {} heavy I/O lease(s) already active [{}] (max_concurrent_heavy_io_jobs={})",
            active_leases.len(),
            holders.join(", "),
            policy.max_concurrent_heavy_io_jobs,
        ));
    }

    Ok(())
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

fn read_reaped_ledger(ledger_path: &Path) -> StorageLedgerFile {
    let mut ledger: StorageLedgerFile = fs::read_to_string(ledger_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    ledger.version = 1;
    ledger.leases.retain(is_lease_pid_alive);
    ledger
}

fn write_ledger_atomic(ledger_path: &Path, ledger: &StorageLedgerFile) -> io::Result<()> {
    let body = serde_json::to_vec_pretty(ledger)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let tmp = ledger_path.with_extension("json.tmp");
    fs::write(&tmp, body)?;
    fs::rename(&tmp, ledger_path)?;
    Ok(())
}

/// Checks whether this host can safely admit a workload right now without saturating storage.
pub fn check_workload_admission(workload_id: &str, estimated_write_bytes: u64) -> Result<(), String> {
    let ledger_path = default_ledger_path();
    let mount = default_mount_path();
    let policy = StoragePolicy::from_env();
    let _guard = FlockGuard::lock_exclusive(&ledger_path)
        .map_err(|e| format!("storage admission lock failed: {e}"))?;
    let ledger = read_reaped_ledger(&ledger_path);
    let metrics = sample_host_metrics(&mount)
        .map_err(|e| format!("storage admission metrics probe failed: {e}"))?;
    evaluate_admission(&metrics, &ledger.leases, &policy, workload_id, estimated_write_bytes)
}

/// Atomically acquires a cross-process storage lease for a heavy I/O workload (e.g. build/export).
pub fn acquire_lease_at(
    ledger_path: &Path,
    metrics: &StorageMetrics,
    policy: &StoragePolicy,
    workload_id: &str,
    estimated_write_bytes: u64,
) -> Result<StorageLeaseRecord, String> {
    let _guard = FlockGuard::lock_exclusive(ledger_path)
        .map_err(|e| format!("storage admission lock failed: {e}"))?;
    let mut ledger = read_reaped_ledger(ledger_path);
    evaluate_admission(metrics, &ledger.leases, policy, workload_id, estimated_write_bytes)?;
    let pid = std::process::id();
    let now = unix_now();
    #[cfg(target_os = "linux")]
    let start_ticks = linux_process_start_ticks(pid);
    #[cfg(not(target_os = "linux"))]
    let start_ticks = None;
    let rec = StorageLeaseRecord {
        lease_id: format!("storage-pid-{pid}-{now}-{estimated_write_bytes}"),
        pid,
        process_start_ticks: start_ticks,
        workload_id: workload_id.to_string(),
        estimated_write_bytes,
        updated_at_unix: now,
    };
    ledger.leases.push(rec.clone());
    write_ledger_atomic(ledger_path, &ledger)
        .map_err(|e| format!("storage admission ledger write failed: {e}"))?;
    Ok(rec)
}

/// Releases a previously acquired storage lease.
pub fn release_lease_at(ledger_path: &Path, lease_id: &str) -> io::Result<()> {
    let _guard = FlockGuard::lock_exclusive(ledger_path)?;
    let mut ledger = read_reaped_ledger(ledger_path);
    ledger.leases.retain(|l| l.lease_id != lease_id);
    write_ledger_atomic(ledger_path, &ledger)
}

/// Captures a live telemetry snapshot for `/v1/engine/status`.
pub fn snapshot() -> Result<StorageAdmissionSnapshot, String> {
    let ledger_path = default_ledger_path();
    let mount = default_mount_path();
    let policy = StoragePolicy::from_env();
    let _guard = FlockGuard::lock_exclusive(&ledger_path)
        .map_err(|e| format!("storage admission lock failed: {e}"))?;
    let ledger = read_reaped_ledger(&ledger_path);
    let metrics = sample_host_metrics(&mount)
        .map_err(|e| format!("storage admission metrics probe failed: {e}"))?;
    let check = evaluate_admission(&metrics, &ledger.leases, &policy, "status_probe", 0);
    Ok(StorageAdmissionSnapshot {
        ledger_path: ledger_path.display().to_string(),
        admitted: check.is_ok(),
        deny_reason: check.err(),
        metrics,
        min_free_pct: policy.min_free_pct,
        min_free_bytes: policy.min_free_bytes,
        max_io_psi_full_avg10: policy.max_io_psi_full_avg10,
        max_io_psi_full_avg60: policy.max_io_psi_full_avg60,
        max_nvme_temp_c: policy.max_nvme_temp_c,
        max_concurrent_heavy_io_jobs: policy.max_concurrent_heavy_io_jobs,
        active_leases: ledger.leases,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_metrics() -> StorageMetrics {
        StorageMetrics {
            mount_path: "/".to_string(),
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
        assert!((psi.some_avg60 - 90.32).abs() < 1e-6);
        assert!((psi.full_avg10 - 91.43).abs() < 1e-6);
        assert!((psi.full_avg60 - 84.99).abs() < 1e-6);
    }

    #[test]
    fn denies_build_when_disk_free_below_minimum_reserve() {
        let mut m = healthy_metrics();
        m.available_bytes = 262 * GIB;
        m.free_pct = 16.375;
        m.used_pct = 83.625;
        let err = evaluate_admission(&m, &[], &StoragePolicy::default(), "cloud-build", 20 * GIB)
            .expect_err("must deny below 20% free");
        assert!(err.contains("ERR_STORAGE_CAPACITY_DENIED"), "got: {err}");
    }

    #[test]
    fn denies_build_when_io_psi_full_exceeds_threshold() {
        let mut m = healthy_metrics();
        m.io_psi = Some(IoPressure {
            some_avg10: 91.8,
            some_avg60: 88.2,
            full_avg10: 89.0,
            full_avg60: 84.5,
        });
        let err = evaluate_admission(&m, &[], &StoragePolicy::default(), "cloud-build", 0)
            .expect_err("must deny high io psi");
        assert!(err.contains("ERR_STORAGE_IO_PRESSURE_DENIED"), "got: {err}");
    }

    #[test]
    fn denies_build_when_nvme_temperature_exceeds_thermal_ceiling() {
        let mut m = healthy_metrics();
        m.nvme_max_temp_c = Some(71.0);
        let err = evaluate_admission(&m, &[], &StoragePolicy::default(), "cloud-build", 0)
            .expect_err("must deny overheated nvme");
        assert!(err.contains("ERR_STORAGE_THERMAL_DENIED"), "got: {err}");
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
            leases: vec![StorageLeaseRecord {
                lease_id: "dead-1".into(),
                pid: 999_999,
                process_start_ticks: Some(1),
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
    fn allows_workload_when_capacity_psi_thermal_and_concurrency_healthy() {
        let m = healthy_metrics();
        assert!(evaluate_admission(&m, &[], &StoragePolicy::default(), "build-ok", 20 * GIB).is_ok());
    }
}

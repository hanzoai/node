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
//!   NVMe Composite temperature (`>=70C`) sets a persisted cooldown (`60s` default) and requires recovery
//!   below clear thresholds (`<15%` PSI full, `<65C` NVMe Composite) before re-admitting heavy workloads.
//! - **Unified resource governance**: `check_combined_resource_admission()` and
//!   `combined_governance_snapshot()` evaluate storage + unified memory together.
//! - Zero extra daemons and zero background polling loops.

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

const GIB: u64 = 1024 * 1024 * 1024;

/// A host may fill to 95% before new work is refused; the absolute floor
/// below still protects small disks.
pub const DEFAULT_MIN_FREE_PCT: f64 = 5.0;
pub const DEFAULT_MIN_FREE_GIB: u64 = 64;
pub const DEFAULT_MAX_IO_PSI_FULL_AVG10: f64 = 25.0;
pub const DEFAULT_MAX_IO_PSI_FULL_AVG60: f64 = 20.0;
pub const DEFAULT_CLEAR_IO_PSI_FULL_AVG10: f64 = 15.0;
pub const DEFAULT_MAX_NVME_TEMP_C: f64 = 70.0;
pub const DEFAULT_CLEAR_NVME_TEMP_C: f64 = 65.0;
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
        if let Ok(v) = std::env::var("HANZO_STORAGE_MIN_FREE_PCT") {
            if let Ok(n) = v.trim().parse::<f64>() {
                if (0.0..=95.0).contains(&n) {
                    p.min_free_pct = n;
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
                    p.clear_nvme_temp_c = (n - 5.0).max(25.0);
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
    pub cooldown_until_unix: u64,
    pub reserved_bytes_on_device: u64,
    pub metrics: StorageMetrics,
    pub min_free_pct: f64,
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

fn read_temp_millic_file(path: &Path) -> Option<f64> {
    let raw = fs::read_to_string(path).ok()?;
    let millic = raw.trim().parse::<f64>().ok()?;
    let c = millic / 1000.0;
    (0.0..=150.0).contains(&c).then_some(c)
}

/// Reads the NVMe Composite (or primary `temp1_input`) temperature from a single
/// storage hwmon directory. Ignores secondary ASIC/controller hotspot sensors
/// (`temp2_input` / `Sensor 1`, etc.) when Composite / `temp1_input` is present.
fn read_storage_hwmon_composite_c(hwmon_dir: &Path) -> Option<f64> {
    if let Ok(files) = fs::read_dir(hwmon_dir) {
        for f in files.flatten() {
            let name = f.file_name();
            let s = name.to_string_lossy();
            if let Some(stem) = s.strip_suffix("_label") {
                if stem.starts_with("temp") {
                    if let Ok(label) = fs::read_to_string(f.path()) {
                        if label.trim().eq_ignore_ascii_case("composite") {
                            if let Some(c) =
                                read_temp_millic_file(&hwmon_dir.join(format!("{stem}_input")))
                            {
                                return Some(c);
                            }
                        }
                    }
                }
            }
        }
    }
    read_temp_millic_file(&hwmon_dir.join("temp1_input"))
}

/// Reads the maximum NVMe / storage Composite temperature from sysfs roots:
/// 1. `<nvme_class_root>/nvme*/hwmon*/temp1_input` (direct NVMe class devices)
/// 2. `<hwmon_root>/hwmon*` ONLY where `name` is `"nvme"` or `"drivetemp"`.
///
/// Non-storage sensors (`acpitz*`, `k10temp`, `coretemp`, `amdgpu`, `mt7925*`, etc.)
/// and secondary NVMe controller sensors (`temp2_input`+) are strictly ignored.
pub fn read_nvme_max_temp_c_from(nvme_class_root: &Path, hwmon_root: &Path) -> Option<f64> {
    let mut max_c: Option<f64> = None;

    if let Ok(nvmes) = fs::read_dir(nvme_class_root) {
        for nvme in nvmes.flatten() {
            if !nvme.file_name().to_string_lossy().starts_with("nvme") {
                continue;
            }
            if let Ok(children) = fs::read_dir(nvme.path()) {
                for child in children.flatten() {
                    if !child.file_name().to_string_lossy().starts_with("hwmon") {
                        continue;
                    }
                    if let Some(c) = read_storage_hwmon_composite_c(&child.path()) {
                        max_c = Some(max_c.map_or(c, |m| m.max(c)));
                    }
                }
            }
        }
    }

    if let Ok(entries) = fs::read_dir(hwmon_root) {
        for entry in entries.flatten() {
            let dir = entry.path();
            let name = fs::read_to_string(dir.join("name")).unwrap_or_default();
            if !matches!(name.trim(), "nvme" | "drivetemp") {
                continue;
            }
            if let Some(c) = read_storage_hwmon_composite_c(&dir) {
                max_c = Some(max_c.map_or(c, |m| m.max(c)));
            }
        }
    }

    max_c
}

#[cfg(target_os = "linux")]
fn read_host_nvme_max_temp_c() -> Option<f64> {
    read_nvme_max_temp_c_from(Path::new("/sys/class/nvme"), Path::new("/sys/class/hwmon"))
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
    let already_reserved = reserved_bytes_for_device(active_leases, metrics.device_id);
    let total_reserved = already_reserved.saturating_add(estimated_write_bytes);
    let effective_avail = metrics.available_bytes.saturating_sub(total_reserved);
    let effective_free_pct = (effective_avail as f64 / metrics.total_bytes as f64) * 100.0;
    if effective_free_pct < policy.min_free_pct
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
                policy.min_free_pct,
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
            .open(&lock_path)
            .map_err(|e| crate::proc::at(&lock_path, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return Err(crate::proc::at(&lock_path, io::Error::last_os_error()));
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
    fs::write(&tmp, body).map_err(|e| crate::proc::at(&tmp, e))?;
    fs::rename(&tmp, ledger_path).map_err(|e| crate::proc::at(ledger_path, e))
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
    Ok(StorageAdmissionSnapshot {
        ledger_path: ledger_path.display().to_string(),
        admitted: check.is_ok(),
        deny_reason: check.err(),
        cooldown_until_unix: ledger.cooldown_until_unix,
        reserved_bytes_on_device: reserved,
        metrics,
        min_free_pct: policy.min_free_pct,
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
pub(crate) mod tests {
    use super::*;

    /// The capacity cases below are written against a 20% floor.
    fn policy20() -> StoragePolicy {
        StoragePolicy { min_free_pct: 20.0, ..StoragePolicy::default() }
    }

    pub(crate) fn healthy_metrics() -> StorageMetrics {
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
        let mut policy = policy20();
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
        let err = acquire_lease_at(&tmp, &healthy_metrics(), &policy20(), "b1", 10 * GIB)
            .expect_err("corrupt ledger must fail closed");
        assert!(err.contains("ERR_STORAGE_LEDGER_CORRUPT"), "got: {err}");
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(tmp.with_extension("json.lock"));

        // Missing PSI telemetry must fail closed when required.
        let mut m = healthy_metrics();
        m.io_psi = None;
        let mut p = policy20();
        p.require_psi_telemetry = true;
        let (res, _) = evaluate_admission_with_hysteresis(&m, &[], &p, "b1", 0, 1000, 0);
        let err = res.expect_err("missing psi must fail closed");
        assert!(err.contains("ERR_STORAGE_TELEMETRY_MISSING"), "got: {err}");
    }

    #[test]
    fn hysteresis_and_cooldown_prevent_scheduling_oscillation() {
        let policy = policy20();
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
        let policy = policy20();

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
        let (res, cd) = evaluate_admission_with_hysteresis(&m, &[], &policy20(), "cloud-build", 0, 2000, 0);
        assert!(res.unwrap_err().contains("ERR_STORAGE_THERMAL_DENIED"));
        assert_eq!(cd, 2060);
    }

    #[test]
    fn non_nvme_acpitz_at_86c_never_trips_while_nvme_composite_at_56c_clears_cleanly() {
        let root = tempfile::tempdir().unwrap();
        let nvme_root = root.path().join("class_nvme");
        let hwmon_root = root.path().join("class_hwmon");

        // Non-NVMe thermal zones (CPU acpitz at 86C, GPU at 96C, Wi-Fi at 75C).
        for (idx, name, millic) in [
            (0, "acpitz_0", "86000"),
            (1, "acpitz_2", "85400"),
            (2, "amdgpu", "96000"),
            (3, "mt7925_phy0", "75000"),
        ] {
            let h = hwmon_root.join(format!("hwmon{idx}"));
            fs::create_dir_all(&h).unwrap();
            fs::write(h.join("name"), format!("{name}\n")).unwrap();
            fs::write(h.join("temp1_input"), format!("{millic}\n")).unwrap();
        }

        // Actual NVMe device: Composite temp1_input = 56.0C, secondary controller Sensor 1 = 84.85C.
        let nvme_hwmon = nvme_root.join("nvme0").join("hwmon7");
        fs::create_dir_all(&nvme_hwmon).unwrap();
        fs::write(nvme_hwmon.join("name"), "nvme\n").unwrap();
        fs::write(nvme_hwmon.join("temp1_label"), "Composite\n").unwrap();
        fs::write(nvme_hwmon.join("temp1_input"), "56000\n").unwrap();
        fs::write(nvme_hwmon.join("temp2_label"), "Sensor 1\n").unwrap();
        fs::write(nvme_hwmon.join("temp2_input"), "84850\n").unwrap();

        // Companion hwmon symlink/dir for nvme with identical readings.
        let hwmon_nvme = hwmon_root.join("hwmon7");
        fs::create_dir_all(&hwmon_nvme).unwrap();
        fs::write(hwmon_nvme.join("name"), "nvme\n").unwrap();
        fs::write(hwmon_nvme.join("temp1_label"), "Composite\n").unwrap();
        fs::write(hwmon_nvme.join("temp1_input"), "56000\n").unwrap();
        fs::write(hwmon_nvme.join("temp2_label"), "Sensor 1\n").unwrap();
        fs::write(hwmon_nvme.join("temp2_input"), "84850\n").unwrap();

        let measured = read_nvme_max_temp_c_from(&nvme_root, &hwmon_root)
            .expect("must read NVMe Composite temperature");
        assert!(
            (measured - 56.0).abs() < 1e-6,
            "expected NVMe Composite 56.0C (ignoring acpitz 86C & Sensor 1 84.85C), got {measured}"
        );

        let policy = policy20();
        assert_eq!(policy.max_nvme_temp_c, 70.0);
        assert_eq!(policy.clear_nvme_temp_c, 65.0);

        let mut m = healthy_metrics();
        m.nvme_max_temp_c = Some(measured);

        // Fresh admission succeeds cleanly at 56C.
        let (res_fresh, cd_fresh) =
            evaluate_admission_with_hysteresis(&m, &[], &policy, "tasks_worker_claim", 0, 2000, 0);
        assert!(res_fresh.is_ok(), "56C NVMe must admit: {res_fresh:?}");
        assert_eq!(cd_fresh, 0);

        // Even after a prior cooldown expires (remaining=0s), 56C < 65C clear threshold clears cleanly.
        let (res_clear, cd_clear) = evaluate_admission_with_hysteresis(
            &m,
            &[],
            &policy,
            "tasks_worker_claim",
            0,
            2061,
            2060,
        );
        assert!(
            res_clear.is_ok(),
            "56C NVMe must clear expired cooldown: {res_clear:?}"
        );
        assert_eq!(cd_clear, 0);

        // If only non-NVMe sensors exist (no nvme/drivetemp), sensor reader returns None (never trips).
        let only_acpitz_nvme = root.path().join("empty_nvme");
        let only_acpitz_hwmon = root.path().join("only_acpitz_hwmon");
        let h0 = only_acpitz_hwmon.join("hwmon0");
        fs::create_dir_all(&h0).unwrap();
        fs::write(h0.join("name"), "acpitz_0\n").unwrap();
        fs::write(h0.join("temp1_input"), "86000\n").unwrap();
        assert_eq!(
            read_nvme_max_temp_c_from(&only_acpitz_nvme, &only_acpitz_hwmon),
            None
        );
    }

    #[test]
    fn default_floor_admits_a_host_filled_to_ninety_four_percent() {
        let mut m = healthy_metrics();
        m.total_bytes = 3700 * GIB;
        m.available_bytes = 222 * GIB;
        m.free_pct = 6.0;
        m.used_pct = 94.0;
        let (res, _) = evaluate_admission_with_hysteresis(
            &m, &[], &StoragePolicy::default(), "tasks_worker_claim", 0, 2000, 0);
        assert!(res.is_ok(), "got: {res:?}");
        m.available_bytes = 148 * GIB;
        m.free_pct = 4.0;
        m.used_pct = 96.0;
        let (res, _) = evaluate_admission_with_hysteresis(
            &m, &[], &StoragePolicy::default(), "tasks_worker_claim", 0, 2000, 0);
        assert!(res.expect_err("below the floor").contains("ERR_STORAGE_CAPACITY_DENIED"));
    }
}

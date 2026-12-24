// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Shared atomic physical-memory admission contract between `hanzod` and `hanzo-engine`.
//!
//! Uses the exact same `flock(2)`-serialized JSON ledger (`memory-admission.json`) as
//! `hanzo-engine` (zero extra daemons):
//! - Accounts for **physical RAM only** (never treats swap as available model capacity).
//! - Reserves an infrastructure floor (`infra_reserve_bytes`) for OS, `sshd`, `k3s`, `sqld`,
//!   and `hanzod`.
//! - Auto-reaps dead PIDs (verifying Linux `/proc/<pid>/stat` start ticks against PID reuse).
//! - Used by `hanzod` both for pre-spawn admission checks and live `/v1/engine/status` telemetry,
//!   while forwarding `HANZO_MEMORY_ADMISSION_PATH` to child `hanzo-engine` processes so all
//!   inference engines (daemon-managed or shell-launched) share ONE enforceable ledger.

use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

const GIB: usize = 1024 * 1024 * 1024;
const MIB: usize = 1024 * 1024;
const MIN_INFRA_RESERVE_BYTES: usize = 2 * GIB;

/// Models with weight footprint >= 8 GiB count as a "large inference instance".
/// By default, at most 1 large inference instance may run concurrently on a unified-memory node
/// (small sidecars such as 2 GiB classifiers still coexist cleanly within the physical budget).
pub const LARGE_MODEL_THRESHOLD_BYTES: usize = 8 * GIB;

/// Default runtime/activation overhead added on top of model weight bytes for pre-spawn admission.
pub const DEFAULT_RUNTIME_OVERHEAD_BYTES: usize = 2 * GIB;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalMemory {
    pub total_bytes: usize,
    pub available_bytes: usize,
    pub swap_used_bytes: usize,
}

impl PhysicalMemory {
    pub fn read_host() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let content = fs::read_to_string("/proc/meminfo")?;
            Self::parse_linux_meminfo(&content)
        }
        #[cfg(target_os = "macos")]
        {
            Self::read_macos_physical()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Ok(Self {
                total_bytes: 0,
                available_bytes: 0,
                swap_used_bytes: 0,
            })
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn parse_linux_meminfo(content: &str) -> io::Result<Self> {
        let mut mem_total_kb: Option<u64> = None;
        let mut mem_avail_kb: Option<u64> = None;
        let mut mem_free_kb: Option<u64> = None;
        let mut swap_total_kb: u64 = 0;
        let mut swap_free_kb: u64 = 0;

        for line in content.lines() {
            let mut parts = line.split_whitespace();
            let Some(key) = parts.next() else { continue };
            let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
                continue;
            };
            match key {
                "MemTotal:" => mem_total_kb = Some(val),
                "MemAvailable:" => mem_avail_kb = Some(val),
                "MemFree:" => mem_free_kb = Some(val),
                "SwapTotal:" => swap_total_kb = val,
                "SwapFree:" => swap_free_kb = val,
                _ => {}
            }
        }
        let total_kb = mem_total_kb
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing MemTotal"))?;
        let avail_kb = mem_avail_kb.or(mem_free_kb).unwrap_or(0);
        let swap_used_kb = swap_total_kb.saturating_sub(swap_free_kb);
        Ok(Self {
            total_bytes: usize::try_from(total_kb.saturating_mul(1024)).unwrap_or(usize::MAX),
            available_bytes: usize::try_from(avail_kb.saturating_mul(1024)).unwrap_or(usize::MAX),
            swap_used_bytes: usize::try_from(swap_used_kb.saturating_mul(1024))
                .unwrap_or(usize::MAX),
        })
    }

    #[cfg(target_os = "macos")]
    fn read_macos_physical() -> io::Result<Self> {
        let total_out = crate::proc::bg_std_cmd("sysctl")
            .args(["-n", "hw.memsize"])
            .output()?;
        let total_bytes = String::from_utf8_lossy(&total_out.stdout)
            .trim()
            .parse::<usize>()
            .unwrap_or(0);

        let vm_out = crate::proc::bg_std_cmd("vm_stat").output()?;
        let text = String::from_utf8_lossy(&vm_out.stdout);
        let page_size = text
            .lines()
            .next()
            .and_then(|l| l.split("page size of ").nth(1))
            .and_then(|s| s.split_whitespace().next())
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap_or(16384);

        let parse_pages = |prefix: &str| -> usize {
            text.lines()
                .find(|l| l.starts_with(prefix))
                .and_then(|l| l.split(':').nth(1))
                .map(|s| s.trim().trim_end_matches('.'))
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(0)
        };
        let free_pages = parse_pages("Pages free")
            + parse_pages("Pages inactive")
            + parse_pages("Pages speculative")
            + parse_pages("Pages purgeable");
        let available_bytes = free_pages.saturating_mul(page_size).min(total_bytes);

        let swap_out = crate::proc::bg_std_cmd("sysctl")
            .args(["-n", "vm.swapusage"])
            .output()
            .ok();
        let swap_used_bytes = swap_out
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| {
                let used = s.split("used = ").nth(1)?.split_whitespace().next()?;
                if let Some(m) = used.strip_suffix('M') {
                    m.parse::<f64>().ok().map(|v| (v * MIB as f64) as usize)
                } else if let Some(g) = used.strip_suffix('G') {
                    g.parse::<f64>().ok().map(|v| (v * GIB as f64) as usize)
                } else {
                    None
                }
            })
            .unwrap_or(0);

        Ok(Self {
            total_bytes,
            available_bytes,
            swap_used_bytes,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionPolicy {
    pub infra_reserve_bytes: usize,
    pub host_budget_bytes: usize,
    pub max_concurrent_large_models: usize,
}

impl AdmissionPolicy {
    pub fn for_host(phys: PhysicalMemory) -> Self {
        #[cfg(target_os = "macos")]
        let default_reserve = if phys.total_bytes >= 16 * GIB {
            // macOS `vm_stat` available bytes already exclude wired kernel + active desktop apps;
            // reserve 12.5% (min 4 GiB, e.g. 8 GiB on 64 GiB Mac) as an untouched safety buffer.
            (4 * GIB).max(phys.total_bytes / 8)
        } else {
            phys.total_bytes / 4
        };
        #[cfg(not(target_os = "macos"))]
        let default_reserve = if phys.total_bytes >= 64 * GIB {
            (24 * GIB).max(phys.total_bytes / 5)
        } else if phys.total_bytes >= 16 * GIB {
            (4 * GIB).max(phys.total_bytes / 4)
        } else {
            phys.total_bytes / 4
        };

        let env_reserve = std::env::var("HANZO_INFRA_RESERVE_MIB")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map(|mib| mib.saturating_mul(MIB))
            .or_else(|| {
                std::env::var("HANZO_INFRA_RESERVE_GIB")
                    .ok()
                    .and_then(|v| v.parse::<f64>().ok())
                    .filter(|g| g.is_finite() && *g >= 0.0)
                    .map(|g| (g * GIB as f64) as usize)
            });

        let floor = if phys.total_bytes >= 16 * GIB {
            MIN_INFRA_RESERVE_BYTES
        } else {
            0
        };
        let infra_reserve_bytes = env_reserve
            .unwrap_or(default_reserve)
            .max(floor)
            .min(phys.total_bytes);

        let fraction = std::env::var("IGPU_MEMORY_FRACTION")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .filter(|f| f.is_finite() && *f > 0.0 && *f <= 1.0)
            .unwrap_or(0.85);

        let frac_budget = (phys.total_bytes as f64 * fraction) as usize;
        let host_budget_bytes = frac_budget.min(phys.total_bytes.saturating_sub(infra_reserve_bytes));

        let max_concurrent_large_models = std::env::var("HANZO_MAX_CONCURRENT_LARGE_MODELS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(1);

        Self {
            infra_reserve_bytes,
            host_budget_bytes,
            max_concurrent_large_models,
        }
    }

    /// The same policy with the budget held to `ceiling`, the memory the node
    /// capacity policy allows (`crate::capacity`).
    pub fn within(mut self, ceiling: Option<usize>) -> Self {
        if let Some(c) = ceiling {
            self.host_budget_bytes = self.host_budget_bytes.min(c);
        }
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryLeaseRecord {
    pub lease_id: String,
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start_ticks: Option<u64>,
    pub model_id: String,
    pub weights_bytes: usize,
    pub kv_bytes: usize,
    pub overhead_bytes: usize,
    pub total_bytes: usize,
    pub updated_at_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AdmissionLedgerFile {
    version: u32,
    host_total_bytes: usize,
    host_budget_bytes: usize,
    infra_reserve_bytes: usize,
    leases: Vec<MemoryLeaseRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdmissionSnapshot {
    pub ledger_path: String,
    pub physical_total_bytes: usize,
    pub physical_available_bytes: usize,
    pub swap_used_bytes: usize,
    pub infra_reserve_bytes: usize,
    pub host_budget_bytes: usize,
    pub reserved_total_bytes: usize,
    pub active_leases: Vec<MemoryLeaseRecord>,
}

/// Canonical shared ledger path used identically by `hanzod` and `hanzo-engine`.
pub fn default_ledger_path() -> PathBuf {
    if let Ok(p) = std::env::var("HANZO_MEMORY_ADMISSION_PATH") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    let system_dir = Path::new("/run/hanzo");
    if system_dir.is_dir() && is_dir_writable(system_dir) {
        return system_dir.join("memory-admission.json");
    }
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(&xdg);
        if !xdg.trim().is_empty() && p.is_dir() && is_dir_writable(&p) {
            return p.join("hanzo-memory-admission.json");
        }
    }
    std::env::temp_dir().join("hanzo-memory-admission.json")
}

fn is_dir_writable(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let Ok(c) = CString::new(dir.as_os_str().as_bytes()) {
            return unsafe { libc::access(c.as_ptr(), libc::W_OK | libc::X_OK) == 0 };
        }
    }
    dir.metadata()
        .map(|m| !m.permissions().readonly())
        .unwrap_or(false)
}

fn is_pid_alive(pid: u32, expected_start_ticks: Option<u64>) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return false;
        }
    }
    #[cfg(target_os = "linux")]
    if let Some(expected) = expected_start_ticks {
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
            if let Some(rparen) = stat.rfind(')') {
                if let Some(actual) = stat
                    .get(rparen + 2..)
                    .and_then(|rest| rest.split_whitespace().nth(19))
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    if actual != expected {
                        return false;
                    }
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = expected_start_ticks;
    true
}

fn live_pid_rss_bytes(pid: u32) -> usize {
    #[cfg(target_os = "linux")]
    {
        let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
            return 0;
        };
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(kb) = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    return usize::try_from(kb.saturating_mul(1024)).unwrap_or(0);
                }
            }
        }
        0
    }
    #[cfg(target_os = "macos")]
    {
        let Ok(pid) = libc::pid_t::try_from(pid) else { return 0 };
        if pid <= 0 {
            return 0;
        }
        // Query XNU's exact `ri_phys_footprint` (physical RAM + wired Metal GPU allocations) via
        // `proc_pid_rusage` so already-materialized weights in this or peer processes are never
        // double-subtracted from `vm_stat` available pages.
        let mut ri: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::proc_pid_rusage(
                pid as libc::c_int,
                libc::RUSAGE_INFO_V4,
                (&mut ri as *mut libc::rusage_info_v4).cast::<libc::rusage_info_t>(),
            )
        };
        if rc == 0 {
            let bytes = ri.ri_phys_footprint.max(ri.ri_resident_size);
            return usize::try_from(bytes).unwrap_or(0);
        }
        // Fallback to `proc_pidinfo(PROC_PIDTASKINFO)` if `proc_pid_rusage` fails (e.g. EPERM).
        let mut info = std::mem::MaybeUninit::<libc::proc_taskinfo>::uninit();
        let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
        // SAFETY: libproc fills an aligned proc_taskinfo. Only use a complete
        // record. A vanished process or denied query gives no resident credit.
        unsafe {
            let n = libc::proc_pidinfo(pid, libc::PROC_PIDTASKINFO, 0, info.as_mut_ptr().cast(), size);
            if n != size {
                return 0;
            }
            usize::try_from(info.assume_init().pti_resident_size).unwrap_or(0)
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        0
    }
}

/// Charge the outstanding bytes once per process. A worker's own RSS
/// cannot satisfy reservations for the jobs it will spawn.
fn outstanding_bytes(leases: &[MemoryLeaseRecord], mut rss: impl FnMut(u32) -> usize) -> usize {
    let mut engines = std::collections::BTreeMap::<u32, usize>::new();
    let mut outstanding = 0usize;
    for lease in leases {
        if lease.weights_bytes == 0 || lease.pid == 0 {
            outstanding = outstanding.saturating_add(lease.total_bytes);
        } else {
            let bytes = engines.entry(lease.pid).or_default();
            *bytes = bytes.saturating_add(lease.total_bytes);
        }
    }
    for (pid, bytes) in engines {
        outstanding = outstanding.saturating_add(bytes.saturating_sub(rss(pid)));
    }
    outstanding
}

struct FlockGuard {
    _file: File,
}

impl FlockGuard {
    fn lock(ledger_path: &Path) -> io::Result<Self> {
        if let Some(parent) = ledger_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut lock_os = ledger_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(PathBuf::from(lock_os))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self { _file: file })
    }
}

/// Bytes of system RAM the GPU holds as GTT on AMD unified-memory parts (Strix
/// Halo). Those pages are pinned and shared with the CPU, so they are subtracted
/// from what a new workload may count on. Zero where there is no such counter.
pub fn gtt_used_bytes() -> usize {
    #[cfg(target_os = "linux")]
    {
        let mut worst = 0usize;
        if let Ok(rd) = fs::read_dir("/sys/class/drm") {
            for e in rd.flatten() {
                let p = e.path().join("device/mem_info_gtt_used");
                if let Some(v) = fs::read_to_string(p).ok().and_then(|t| t.trim().parse::<usize>().ok()) {
                    worst = worst.max(v);
                }
            }
        }
        worst
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Memory a new workload can count on, measured now: the kernel's available
/// figure, less what admitted leases have yet to touch, and never more than what
/// the GPU's pinned GTT pages leave of the total. Swap is not capacity.
pub fn effective_available(phys: PhysicalMemory, leases: &[MemoryLeaseRecord]) -> usize {
    let unmaterialized = outstanding_bytes(leases, live_pid_rss_bytes);
    phys.available_bytes
        .saturating_sub(unmaterialized)
        .min(phys.total_bytes.saturating_sub(gtt_used_bytes()))
}

/// A held share of memory for one queued job. Dropping it releases the share.
pub struct JobReservation {
    ledger_path: PathBuf,
    lease_id: String,
}

impl Drop for JobReservation {
    fn drop(&mut self) {
        if let Ok(_g) = FlockGuard::lock(&self.ledger_path) {
            let mut l = read_ledger(&self.ledger_path);
            l.leases.retain(|x| x.lease_id != self.lease_id);
            let _ = write_ledger(&self.ledger_path, &l);
        }
    }
}

fn read_ledger(path: &Path) -> AdmissionLedgerFile {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn write_ledger(path: &Path, l: &AdmissionLedgerFile) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, serde_json::to_vec(l).map_err(io::Error::other)?)?;
    fs::rename(tmp, path)
}

/// Admits and reserves `bytes` for a job in one step under the shared ledger lock
/// that engines also take, so two admissions cannot both claim the same free
/// memory. `headroom_bytes` is what must remain after the reservation. The lease
/// carries zero weights, so a job never counts as a large served model.
/// The node capacity policy's memory is a ceiling on everything reserved at once.
pub fn reserve_job(job_id: &str, bytes: usize, headroom_bytes: usize) -> io::Result<JobReservation> {
    reserve_job_at(
        default_ledger_path(),
        job_id,
        bytes,
        headroom_bytes,
        crate::capacity::memory_ceiling(),
    )
}

pub(crate) fn reserve_job_at(
    ledger_path: PathBuf,
    job_id: &str,
    bytes: usize,
    headroom_bytes: usize,
    ceiling: Option<usize>,
) -> io::Result<JobReservation> {
    let phys = PhysicalMemory::read_host()?;
    let _g = FlockGuard::lock(&ledger_path)?;
    let mut ledger = read_ledger(&ledger_path);
    ledger.leases.retain(|l| is_pid_alive(l.pid, l.process_start_ticks));
    if let Some(cap) = ceiling {
        let reserved = ledger
            .leases
            .iter()
            .map(|l| l.total_bytes)
            .fold(0usize, usize::saturating_add);
        if reserved.saturating_add(bytes) > cap {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!(
                    "ERR_JOB_ADMISSION_DENIED: '{job_id}' needs {:.1} GiB, {:.1} GiB already reserved of the {:.1} GiB the node capacity policy allows",
                    to_gib(bytes),
                    to_gib(reserved),
                    to_gib(cap)
                ),
            ));
        }
    }
    let avail = effective_available(phys, &ledger.leases);
    if avail < bytes.saturating_add(headroom_bytes) {
        return Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            format!(
                "ERR_JOB_ADMISSION_DENIED: '{job_id}' needs {:.1} GiB plus {:.1} GiB headroom, {:.1} GiB measured available",
                to_gib(bytes),
                to_gib(headroom_bytes),
                to_gib(avail)
            ),
        ));
    }
    let lease_id = format!("job-{job_id}-{}", std::process::id());
    ledger.leases.retain(|l| l.lease_id != lease_id);
    ledger.leases.push(MemoryLeaseRecord {
        lease_id: lease_id.clone(),
        pid: std::process::id(),
        process_start_ticks: None,
        model_id: format!("job:{job_id}"),
        weights_bytes: 0,
        kv_bytes: 0,
        overhead_bytes: bytes,
        total_bytes: bytes,
        updated_at_unix: 0,
    });
    write_ledger(&ledger_path, &ledger)?;
    Ok(JobReservation { ledger_path, lease_id })
}

/// Measured availability for a pre-check (leases read under the lock).
pub fn measured_available() -> io::Result<usize> {
    measured_available_at(&default_ledger_path())
}

fn measured_available_at(ledger_path: &Path) -> io::Result<usize> {
    let phys = PhysicalMemory::read_host()?;
    let _g = FlockGuard::lock(ledger_path)?;
    let leases = read_live_leases_locked(ledger_path);
    Ok(effective_available(phys, &leases))
}

fn to_gib(bytes: usize) -> f64 {
    bytes as f64 / GIB as f64
}

fn read_live_leases_locked(ledger_path: &Path) -> Vec<MemoryLeaseRecord> {
    let mut ledger: AdmissionLedgerFile = fs::read_to_string(ledger_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    ledger
        .leases
        .retain(|l| is_pid_alive(l.pid, l.process_start_ticks));
    ledger.leases
}

/// Returns a live snapshot of host physical RAM, policy, and active engine reservations.
pub fn snapshot() -> io::Result<AdmissionSnapshot> {
    let ledger_path = default_ledger_path();
    let phys = PhysicalMemory::read_host()?;
    let policy = AdmissionPolicy::for_host(phys).within(crate::capacity::memory_ceiling());
    let _guard = FlockGuard::lock(&ledger_path)?;
    let active_leases = read_live_leases_locked(&ledger_path);
    let reserved_total_bytes = active_leases
        .iter()
        .map(|l| l.total_bytes)
        .fold(0usize, usize::saturating_add);
    Ok(AdmissionSnapshot {
        ledger_path: ledger_path.display().to_string(),
        physical_total_bytes: phys.total_bytes,
        physical_available_bytes: phys.available_bytes,
        swap_used_bytes: phys.swap_used_bytes,
        infra_reserve_bytes: policy.infra_reserve_bytes,
        host_budget_bytes: policy.host_budget_bytes,
        reserved_total_bytes,
        active_leases,
    })
}

/// Pre-spawn admission check executed by `hanzod` before spawning `hanzo-engine`.
///
/// The child `hanzo-engine` also atomically acquires its own `flock(2)` lease before loading
/// weights, so even direct shell invocations outside `hanzod` cannot bypass enforcement.
pub fn check_spawn_admission(model_id: &str, estimated_weights_bytes: usize) -> io::Result<()> {
    if estimated_weights_bytes == 0 {
        return Ok(());
    }
    let ledger_path = default_ledger_path();
    let phys = PhysicalMemory::read_host()?;
    if phys.total_bytes == 0 {
        return Ok(());
    }
    let policy = AdmissionPolicy::for_host(phys).within(crate::capacity::memory_ceiling());
    let _guard = FlockGuard::lock(&ledger_path)?;
    let active_leases = read_live_leases_locked(&ledger_path);
    check_admission_math(
        model_id,
        estimated_weights_bytes,
        estimated_weights_bytes.saturating_add(DEFAULT_RUNTIME_OVERHEAD_BYTES),
        phys,
        policy,
        &active_leases,
        live_pid_rss_bytes,
    )
}

fn check_admission_math<FRss>(
    model_id: &str,
    weights_bytes: usize,
    requested_total: usize,
    phys: PhysicalMemory,
    policy: AdmissionPolicy,
    active_leases: &[MemoryLeaseRecord],
    rss_fn: FRss,
) -> io::Result<()>
where
    FRss: FnMut(u32) -> usize,
{
    if weights_bytes >= LARGE_MODEL_THRESHOLD_BYTES {
        let active_large: Vec<&MemoryLeaseRecord> = active_leases
            .iter()
            .filter(|l| l.weights_bytes >= LARGE_MODEL_THRESHOLD_BYTES)
            .collect();
        if active_large.len() >= policy.max_concurrent_large_models {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!(
                    "ERR_UNIFIED_MEMORY_ADMISSION_DENIED: refusing to spawn large model '{model_id}' ({:.2} GiB weights) — \
                     {} large inference instance(s) already active (max_concurrent_large_models={}); stop/unload the existing model first",
                    to_gib(weights_bytes),
                    active_large.len(),
                    policy.max_concurrent_large_models,
                ),
            ));
        }
    }
    let active_reserved: usize = active_leases
        .iter()
        .map(|l| l.total_bytes)
        .fold(0usize, usize::saturating_add);
    let projected = active_reserved.saturating_add(requested_total);
    if projected > policy.host_budget_bytes {
        return Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            format!(
                "ERR_UNIFIED_MEMORY_ADMISSION_DENIED: refusing to spawn '{model_id}' ({:.2} GiB) — \
                 active leases ({:.2} GiB) + requested reaches {:.2} GiB > host budget {:.2} GiB \
                 (infra reserve {:.2} GiB; swap {:.2} GiB excluded)",
                to_gib(requested_total),
                to_gib(active_reserved),
                to_gib(projected),
                to_gib(policy.host_budget_bytes),
                to_gib(policy.infra_reserve_bytes),
                to_gib(phys.swap_used_bytes),
            ),
        ));
    }

    let unmaterialized = outstanding_bytes(active_leases, rss_fn);
    let effective_avail = phys.available_bytes.saturating_sub(unmaterialized);
    let required_avail = requested_total.saturating_add(policy.infra_reserve_bytes);
    if effective_avail < required_avail {
        return Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            format!(
                "ERR_UNIFIED_MEMORY_ADMISSION_DENIED: refusing to spawn '{model_id}' — needs {:.2} GiB + \
                 {:.2} GiB infra reserve ({:.2} GiB), but only {:.2} GiB physical RAM is available \
                 (swap {:.2} GiB excluded)",
                to_gib(requested_total),
                to_gib(policy.infra_reserve_bytes),
                to_gib(required_avail),
                to_gib(effective_avail),
                to_gib(phys.swap_used_bytes),
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn live_pid_rss_bytes_reports_nonzero_for_current_process() {
        assert!(
            live_pid_rss_bytes(std::process::id()) > 0,
            "live_pid_rss_bytes(self) must be > 0 so resident model weights are never double-subtracted"
        );
        assert_eq!(live_pid_rss_bytes(0), 0);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn reads_current_macos_rss_and_gives_no_credit_for_invalid_pid() {
        assert!(live_pid_rss_bytes(std::process::id()) > 0);
        assert_eq!(live_pid_rss_bytes(0), 0);
        assert_eq!(live_pid_rss_bytes(u32::MAX), 0);
    }

    #[test]
    fn deducts_resident_engine_ram_only_once_and_keeps_job_reservations() {
        let mut leases = vec![MemoryLeaseRecord {
            lease_id: "engine".into(),
            pid: 101,
            process_start_ticks: None,
            model_id: "test".into(),
            weights_bytes: 55 * GIB,
            kv_bytes: 0,
            overhead_bytes: 2 * GIB,
            total_bytes: 57 * GIB,
            updated_at_unix: 0,
        }];
        assert_eq!(outstanding_bytes(&leases, |_| 0), 57 * GIB);
        assert_eq!(outstanding_bytes(&leases, |_| 17 * GIB), 40 * GIB);
        assert_eq!(outstanding_bytes(&leases, |_| 60 * GIB), 0);
        leases.push(MemoryLeaseRecord {
            lease_id: "second".into(),
            weights_bytes: 4 * GIB,
            total_bytes: 6 * GIB,
            ..leases[0].clone()
        });
        leases.push(MemoryLeaseRecord {
            lease_id: "job".into(),
            pid: 102,
            weights_bytes: 0,
            total_bytes: 2 * GIB,
            ..leases[0].clone()
        });
        let mut calls = 0;
        let pending = outstanding_bytes(&leases, |pid| {
            assert_eq!(pid, 101);
            calls += 1;
            17 * GIB
        });
        assert_eq!(calls, 1);
        assert_eq!(pending, 48 * GIB);
    }

    #[test]
    fn hanzod_denies_duplicate_model_spawn_when_physical_headroom_insufficient() {
        let phys = PhysicalMemory {
            total_bytes: 121 * GIB,
            available_bytes: 48 * GIB,
            swap_used_bytes: 26 * GIB,
        };
        let policy = AdmissionPolicy {
            infra_reserve_bytes: 24 * GIB,
            host_budget_bytes: 96 * GIB,
            max_concurrent_large_models: 1,
        };
        let active = vec![MemoryLeaseRecord {
            lease_id: "prod-1234".into(),
            pid: 1001,
            process_start_ticks: Some(11),
            model_id: "Qwen4-35B-A3B".into(),
            weights_bytes: 32 * GIB,
            kv_bytes: 4 * GIB,
            overhead_bytes: 2 * GIB,
            total_bytes: 38 * GIB,
            updated_at_unix: 1,
        }];
        let err = check_admission_math(
            "Qwen4-35B-A3B-bench",
            32 * GIB,
            34 * GIB,
            phys,
            policy,
            &active,
            |_| 38 * GIB,
        )
        .expect_err("duplicate 34 GiB spawn must be denied")
        .to_string();
        assert!(err.contains("ERR_UNIFIED_MEMORY_ADMISSION_DENIED"), "{err}");

        // Small sidecar (2 GiB < 8 GiB threshold) still coexists cleanly when physical headroom allows.
        check_admission_math(
            "small-sidecar",
            2 * GIB,
            4 * GIB,
            phys,
            policy,
            &active,
            |_| 38 * GIB,
        )
        .expect("small 2 GiB sidecar must coexist cleanly alongside 1 large model");
    }

    #[test]
    fn hanzod_allows_spawn_within_physical_budget_and_reserve() {
        let phys = PhysicalMemory {
            total_bytes: 121 * GIB,
            available_bytes: 80 * GIB,
            swap_used_bytes: 0,
        };
        let policy = AdmissionPolicy {
            infra_reserve_bytes: 24 * GIB,
            host_budget_bytes: 96 * GIB,
            max_concurrent_large_models: 1,
        };
        check_admission_math("Qwen4-35B-A3B", 32 * GIB, 34 * GIB, phys, policy, &[], |_| 0)
            .expect("single 34 GiB model fits cleanly in 80 GiB available");
    }

    #[test]
    fn a_job_reservation_holds_until_dropped_and_refuses_the_overcommit() {
        let dir = std::env::temp_dir().join(format!("hanzo-resv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ledger = dir.join("m.json");
        let avail = measured_available_at(&ledger).unwrap();
        // Half of what is free is admitted and held ...
        let half = avail / 2;
        let held = reserve_job_at(ledger.clone(), "a", half, 0, None).unwrap();
        // ... so asking for most of the free memory again is refused: the reservation holds.
        assert!(reserve_job_at(ledger.clone(), "b", avail - half / 2, 0, None).is_err());
        assert!(measured_available_at(&ledger).unwrap() < avail - half / 2);
        // An oversize ask is refused outright.
        assert!(reserve_job_at(ledger.clone(), "c", avail.saturating_add(1 << 30), 0, None).is_err());
        drop(held);
        // Released: the same ask fits again.
        assert!(reserve_job_at(ledger.clone(), "d", half, 0, None).is_ok());
    }

    #[test]
    fn the_capacity_ceiling_bounds_everything_reserved_at_once() {
        let dir = std::env::temp_dir().join(format!("hanzo-resv-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ledger = dir.join("m.json");
        let ceiling = Some(2 * MIB);
        let held = reserve_job_at(ledger.clone(), "a", MIB + MIB / 2, 0, ceiling).unwrap();
        let err = reserve_job_at(ledger.clone(), "b", MIB, 0, ceiling)
            .err()
            .expect("past the ceiling")
            .to_string();
        assert!(err.contains("node capacity policy"), "{err}");
        assert!(reserve_job_at(ledger.clone(), "c", MIB / 2, 0, ceiling).is_ok());
        drop(held);
        assert!(reserve_job_at(ledger.clone(), "d", MIB, 0, ceiling).is_ok());
    }

    #[test]
    fn the_capacity_ceiling_lowers_the_engine_budget() {
        let p = AdmissionPolicy {
            infra_reserve_bytes: 24 * GIB,
            host_budget_bytes: 96 * GIB,
            max_concurrent_large_models: 1,
        };
        assert_eq!(p.within(None), p);
        assert_eq!(p.within(Some(48 * GIB)).host_budget_bytes, 48 * GIB);
        assert_eq!(p.within(Some(200 * GIB)).host_budget_bytes, 96 * GIB);
    }
}

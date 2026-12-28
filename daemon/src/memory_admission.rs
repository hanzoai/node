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

use crate::proc;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

const GIB: usize = 1024 * 1024 * 1024;
const MIB: usize = 1024 * 1024;
const MIN_INFRA_RESERVE_BYTES: usize = 2 * GIB;

/// Default post-`MemAvailable` OS safety floor on `>= 64 GiB` unified-memory hosts.
///
/// Linux `/proc/meminfo` `MemAvailable` (and macOS `vm_stat` available pages) ALREADY
/// exclude the kernel, `k3s` VM, `hanzod`, and running host services; subtracting an
/// infrastructure-sized reserve again double-counts host services. Keep only a compact
/// `4..8 GiB` OS safety margin on top of `MemAvailable`.
pub const DEFAULT_OS_SAFETY_FLOOR_GIB: u64 = 8;

/// Post-`MemAvailable` OS safety floor in bytes for a host with `total_bytes` physical RAM:
/// - `>= 64 GiB`: `8 GiB`
/// - `16..64 GiB`: `4 GiB`
/// - `< 16 GiB`: `total_bytes / 4` (capped at `4 GiB`)
pub fn default_os_safety_floor_bytes(total_bytes: usize) -> usize {
    if total_bytes >= 64 * GIB {
        (DEFAULT_OS_SAFETY_FLOOR_GIB as usize) * GIB
    } else if total_bytes >= 16 * GIB {
        4 * GIB
    } else {
        (total_bytes / 4).min(4 * GIB)
    }
}

/// Whole-GiB post-`MemAvailable` OS safety floor for `total_bytes`.
pub fn default_os_safety_floor_gib(total_bytes: usize) -> u64 {
    (default_os_safety_floor_bytes(total_bytes) / GIB) as u64
}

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
        let default_reserve = default_os_safety_floor_bytes(phys.total_bytes);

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
        let host_budget_bytes =
            frac_budget.min(phys.total_bytes.saturating_sub(infra_reserve_bytes));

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
    #[serde(default)]
    pub unmaterialized_bytes: usize,
    #[serde(default)]
    pub effective_available_bytes: usize,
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

fn linux_process_start_ticks(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rparen = stat.rfind(')')?;
        stat.get(rparen + 2..)?
            .split_whitespace()
            .nth(19)?
            .parse::<u64>()
            .ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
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
    if let Some(expected) = expected_start_ticks {
        if let Some(actual) = linux_process_start_ticks(pid) {
            if actual != expected {
                return false;
            }
        }
    }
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
        let Ok(pid) = libc::pid_t::try_from(pid) else {
            return 0;
        };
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
            let n = libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTASKINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            );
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

/// Whether a zero-weight lease is a system VM reservation (`job:system-vm:*` or `system-vm:*`).
fn is_system_vm_lease(lease: &MemoryLeaseRecord) -> bool {
    let m = lease.model_id.trim();
    m.starts_with("job:system-vm:") || m.starts_with("system-vm:") || m == "system-vm"
}

/// Live descendant PIDs of `supervisor_pid` whose process image is a VM binary
/// (`hanzo-vm`). On Linux this walks `/proc` once (`ppid` + `comm` from `stat`),
/// so a system VM supervised by `hanzod` is credited for the VM's RSS and not
/// for unrelated sibling processes (`hanzo-engine`, other jobs).
fn live_vm_descendant_pids(supervisor_pid: u32) -> Vec<u32> {
    if supervisor_pid == 0 {
        return Vec::new();
    }
    #[cfg(target_os = "linux")]
    {
        use std::collections::{BTreeMap, VecDeque};
        let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut comms: std::collections::HashMap<u32, String> = std::collections::HashMap::new();
        let Ok(rd) = fs::read_dir("/proc") else {
            return Vec::new();
        };
        for entry in rd.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            let Some(rparen) = stat.rfind(')') else {
                continue;
            };
            let comm = stat
                .find('(')
                .map(|lp| stat[lp + 1..rparen].to_string())
                .unwrap_or_default();
            let mut fields = stat[rparen + 1..].split_whitespace();
            let _state = fields.next();
            let Some(ppid) = fields.next().and_then(|v| v.parse::<u32>().ok()) else {
                continue;
            };
            children.entry(ppid).or_default().push(pid);
            comms.insert(pid, comm);
        }
        let mut out = Vec::new();
        let mut queue = VecDeque::from([supervisor_pid]);
        let mut seen = std::collections::BTreeSet::from([supervisor_pid]);
        while let Some(cur) = queue.pop_front() {
            if let Some(kids) = children.get(&cur) {
                for &kid in kids {
                    if !seen.insert(kid) {
                        continue;
                    }
                    let is_vm = comms
                        .get(&kid)
                        .map_or(false, |c| c.contains("hanzo-vm"))
                        || fs::read_to_string(format!("/proc/{kid}/cmdline"))
                            .map(|c| c.contains("hanzo-vm"))
                            .unwrap_or(false);
                    if is_vm {
                        out.push(kid);
                    }
                    queue.push_back(kid);
                }
            }
        }
        out.sort_unstable();
        out
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = supervisor_pid;
        Vec::new()
    }
}

fn outstanding_bytes_with(
    leases: &[MemoryLeaseRecord],
    mut rss: impl FnMut(u32) -> usize,
    vm_descendants: impl Fn(u32) -> Vec<u32>,
) -> usize {
    let mut engines = std::collections::BTreeMap::<u32, usize>::new();
    let mut system_vms = std::collections::BTreeMap::<u32, usize>::new();
    let mut outstanding = 0usize;
    for lease in leases {
        if lease.weights_bytes > 0 {
            if lease.pid != 0 {
                let bytes = engines.entry(lease.pid).or_default();
                *bytes = bytes.saturating_add(lease.total_bytes);
            } else {
                outstanding = outstanding.saturating_add(lease.total_bytes);
            }
        } else if lease.pid == 0 {
            // No pid yet: nothing is materialized in RAM, so reserve the full amount.
            outstanding = outstanding.saturating_add(lease.total_bytes);
        } else if is_system_vm_lease(lease) {
            // Group system-VM leases per supervisor PID so supervisor and VM child RSS
            // are credited at most once across multiple leases (never double-credited).
            let bytes = system_vms.entry(lease.pid).or_default();
            *bytes = bytes.saturating_add(lease.total_bytes);
        } else {
            // General non-weight job reservations keep their full reservation:
            // their materialized RSS belongs to job children, not the supervisor.
            outstanding = outstanding.saturating_add(lease.total_bytes);
        }
    }
    let mut credited_pids = std::collections::BTreeSet::<u32>::new();
    for (pid, bytes) in system_vms {
        // `MemAvailable` already excludes resident physical RSS (never swap).
        // Credit each live supervisor / `hanzo-vm` descendant PID at most once
        // and reserve only `max(0, reserved_bytes - resident_bytes)`.
        let mut materialized = if credited_pids.insert(pid) {
            rss(pid)
        } else {
            0
        };
        for child in vm_descendants(pid) {
            if credited_pids.insert(child) {
                materialized = materialized.saturating_add(rss(child));
            }
        }
        outstanding = outstanding.saturating_add(bytes.saturating_sub(materialized));
    }
    for (pid, bytes) in engines {
        let materialized = if credited_pids.insert(pid) {
            rss(pid)
        } else {
            0
        };
        outstanding = outstanding.saturating_add(bytes.saturating_sub(materialized));
    }
    outstanding
}

/// Charge the outstanding bytes once per process. A worker's own RSS
/// cannot satisfy reservations for the jobs it will spawn.
fn outstanding_bytes(leases: &[MemoryLeaseRecord], rss: impl FnMut(u32) -> usize) -> usize {
    outstanding_bytes_with(leases, rss, live_vm_descendant_pids)
}

struct FlockGuard {
    _file: File,
}

impl FlockGuard {
    fn lock(ledger_path: &Path) -> io::Result<Self> {
        if let Some(parent) = ledger_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| proc::at(parent, e))?;
            }
        }
        let mut lock_os = ledger_path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| proc::at(&lock_path, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return Err(proc::at(&lock_path, io::Error::last_os_error()));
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
                if let Some(v) = fs::read_to_string(p)
                    .ok()
                    .and_then(|t| t.trim().parse::<usize>().ok())
                {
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
    effective_available_with(phys, leases, live_pid_rss_bytes, live_vm_descendant_pids)
}

fn effective_available_with(
    phys: PhysicalMemory,
    leases: &[MemoryLeaseRecord],
    rss: impl FnMut(u32) -> usize,
    vm_descendants: impl Fn(u32) -> Vec<u32>,
) -> usize {
    effective_available_with_gtt(phys, leases, rss, vm_descendants, gtt_used_bytes())
}

fn effective_available_with_gtt(
    phys: PhysicalMemory,
    leases: &[MemoryLeaseRecord],
    rss: impl FnMut(u32) -> usize,
    vm_descendants: impl Fn(u32) -> Vec<u32>,
    gtt_used: usize,
) -> usize {
    let unmaterialized = outstanding_bytes_with(leases, rss, vm_descendants);
    phys.available_bytes
        .saturating_sub(unmaterialized)
        .min(phys.total_bytes.saturating_sub(gtt_used))
}

/// Environment variable exported to spawned GPU job subprocesses naming the
/// parent `memory-admission.json` job reservation (`job:<id>`) so child
/// `hanzo-engine` instances never subtract their own parent job's reservation.
pub const ADMISSION_LEASE_ID_ENV: &str = "HANZO_ADMISSION_LEASE_ID";

/// Cloneable handle to update the live PID of an active [`JobReservation`]
/// without transferring ownership of its `Drop` guard.
#[derive(Debug, Clone)]
pub struct JobLeaseHandle {
    ledger_path: PathBuf,
    lease_id: String,
}

impl JobLeaseHandle {
    /// Atomically updates the recorded PID (and Linux start ticks) for this
    /// reservation in `memory-admission.json` so `hanzo-engine` credits the
    /// actual child process's resident RSS instead of `hanzod`'s PID.
    pub fn update_pid(&self, pid: u32) -> io::Result<()> {
        if pid == 0 {
            return Ok(());
        }
        let _g = FlockGuard::lock(&self.ledger_path)?;
        let mut ledger = read_ledger(&self.ledger_path);
        let mut changed = false;
        for rec in &mut ledger.leases {
            if rec.lease_id == self.lease_id {
                rec.pid = pid;
                rec.process_start_ticks = linux_process_start_ticks(pid);
                changed = true;
                break;
            }
        }
        if changed {
            write_ledger(&self.ledger_path, &ledger)?;
        }
        Ok(())
    }
}

/// A held share of memory for one queued job. Dropping it releases the share.
pub struct JobReservation {
    ledger_path: PathBuf,
    lease_id: String,
    model_id: String,
}

impl JobReservation {
    #[allow(dead_code)]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    /// Canonical reservation identifier (`job:<id>`) recorded as `model_id` in
    /// `memory-admission.json` and exported via `HANZO_ADMISSION_LEASE_ID`.
    pub fn model_id(&self) -> &str {
        &self.model_id
    }

    pub fn lease_handle(&self) -> JobLeaseHandle {
        JobLeaseHandle {
            ledger_path: self.ledger_path.clone(),
            lease_id: self.lease_id.clone(),
        }
    }

    pub fn update_pid(&self, pid: u32) -> io::Result<()> {
        self.lease_handle().update_pid(pid)
    }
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
    fs::write(&tmp, serde_json::to_vec(l).map_err(io::Error::other)?)
        .map_err(|e| proc::at(&tmp, e))?;
    fs::rename(tmp, path).map_err(|e| proc::at(path, e))
}

/// Admits and reserves `bytes` for a job in one step under the shared ledger lock
/// that engines also take, so two admissions cannot both claim the same free
/// memory. `headroom_bytes` is what must remain after the reservation. The lease
/// carries zero weights, so a job never counts as a large served model.
/// The node capacity policy's memory is a ceiling on everything reserved at once.
pub fn reserve_job(
    job_id: &str,
    bytes: usize,
    headroom_bytes: usize,
) -> io::Result<JobReservation> {
    reserve_job_at(
        default_ledger_path(),
        job_id,
        bytes,
        headroom_bytes,
        crate::capacity::memory_ceiling(),
    )
}

pub fn reserve_job_at(
    ledger_path: PathBuf,
    job_id: &str,
    bytes: usize,
    headroom_bytes: usize,
    ceiling: Option<usize>,
) -> io::Result<JobReservation> {
    let phys = PhysicalMemory::read_host()?;
    let _g = FlockGuard::lock(&ledger_path)?;
    let mut ledger = read_ledger(&ledger_path);
    ledger
        .leases
        .retain(|l| is_pid_alive(l.pid, l.process_start_ticks));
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
    let model_id = format!("job:{job_id}");
    ledger.leases.retain(|l| l.lease_id != lease_id);
    ledger.leases.push(MemoryLeaseRecord {
        lease_id: lease_id.clone(),
        pid: std::process::id(),
        process_start_ticks: linux_process_start_ticks(std::process::id()),
        model_id: model_id.clone(),
        weights_bytes: 0,
        kv_bytes: 0,
        overhead_bytes: bytes,
        total_bytes: bytes,
        updated_at_unix: 0,
    });
    write_ledger(&ledger_path, &ledger)?;
    Ok(JobReservation {
        ledger_path,
        lease_id,
        model_id,
    })
}

/// Maximum concurrent large-model leases (`weights_bytes >= 8 GiB`) allowed by host policy.
pub fn max_concurrent_large_models() -> usize {
    std::env::var("HANZO_MAX_CONCURRENT_LARGE_MODELS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(1)
}

/// Returns all live leases currently recorded in `ledger_path`, auto-reaping dead PIDs.
pub fn active_leases_at(ledger_path: &Path) -> io::Result<Vec<MemoryLeaseRecord>> {
    let _g = FlockGuard::lock(ledger_path)?;
    Ok(read_live_leases_locked(ledger_path))
}

/// Filters `leases` to active large-model instances (`weights_bytes >= 8 GiB`), excluding
/// an optional `managed_engine_pid` owned by this daemon.
pub fn filter_unmanaged_large_models(
    leases: &[MemoryLeaseRecord],
    managed_engine_pid: Option<u32>,
) -> Vec<MemoryLeaseRecord> {
    leases
        .iter()
        .filter(|l| {
            l.weights_bytes >= LARGE_MODEL_THRESHOLD_BYTES
                && managed_engine_pid.map_or(true, |mpid| l.pid != mpid)
        })
        .cloned()
        .collect()
}

/// Returns live unmanaged peer large-model leases in `ledger_path`, excluding `managed_engine_pid`.
pub fn unmanaged_large_model_leases_at(
    ledger_path: &Path,
    managed_engine_pid: Option<u32>,
) -> io::Result<Vec<MemoryLeaseRecord>> {
    let leases = active_leases_at(ledger_path)?;
    Ok(filter_unmanaged_large_models(&leases, managed_engine_pid))
}

/// Estimated physical bytes currently occupied by `pid` (max of its live RSS and its
/// recorded ledger leases), used to judge whether unloading an idle managed engine frees
/// enough headroom for a queued exclusive GPU job.
pub fn pid_reclaimable_bytes_at(ledger_path: &Path, pid: u32) -> usize {
    let rss = live_pid_rss_bytes(pid);
    let leased = active_leases_at(ledger_path)
        .ok()
        .map(|leases| {
            leases
                .iter()
                .filter(|l| l.pid == pid)
                .map(|l| l.total_bytes)
                .fold(0usize, usize::saturating_add)
        })
        .unwrap_or(0);
    rss.max(leased)
}

/// Measured availability for a pre-check (leases read under the lock).
pub fn measured_available() -> io::Result<usize> {
    measured_available_at(&default_ledger_path())
}

pub fn measured_available_at(ledger_path: &Path) -> io::Result<usize> {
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
    let unmaterialized_bytes =
        outstanding_bytes_with(&active_leases, live_pid_rss_bytes, live_vm_descendant_pids);
    let effective_available_bytes = phys
        .available_bytes
        .saturating_sub(unmaterialized_bytes)
        .min(phys.total_bytes.saturating_sub(gtt_used_bytes()));
    Ok(AdmissionSnapshot {
        ledger_path: ledger_path.display().to_string(),
        physical_total_bytes: phys.total_bytes,
        physical_available_bytes: phys.available_bytes,
        swap_used_bytes: phys.swap_used_bytes,
        infra_reserve_bytes: policy.infra_reserve_bytes,
        host_budget_bytes: policy.host_budget_bytes,
        reserved_total_bytes,
        unmaterialized_bytes,
        effective_available_bytes,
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
    check_admission_math_with(
        model_id,
        weights_bytes,
        requested_total,
        phys,
        policy,
        active_leases,
        rss_fn,
        live_vm_descendant_pids,
        gtt_used_bytes(),
    )
}

#[allow(clippy::too_many_arguments)]
fn check_admission_math_with<FRss, FVmDesc>(
    model_id: &str,
    weights_bytes: usize,
    requested_total: usize,
    phys: PhysicalMemory,
    policy: AdmissionPolicy,
    active_leases: &[MemoryLeaseRecord],
    rss_fn: FRss,
    vm_descendants_fn: FVmDesc,
    gtt_used: usize,
) -> io::Result<()>
where
    FRss: FnMut(u32) -> usize,
    FVmDesc: Fn(u32) -> Vec<u32>,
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

    let unmaterialized = outstanding_bytes_with(active_leases, rss_fn, vm_descendants_fn);
    let effective_avail = phys
        .available_bytes
        .saturating_sub(unmaterialized)
        .min(phys.total_bytes.saturating_sub(gtt_used));
    let required_avail = requested_total.saturating_add(policy.infra_reserve_bytes);
    if effective_avail < required_avail {
        return Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            format!(
                "ERR_UNIFIED_MEMORY_ADMISSION_DENIED: refusing to spawn '{model_id}' — needs {:.2} GiB + \
                 {:.2} GiB infra reserve ({:.2} GiB), but only {:.2} GiB physical RAM is available \
                 (MemAvailable {:.2} GiB - unmaterialized leases {:.2} GiB; swap {:.2} GiB excluded)",
                to_gib(requested_total),
                to_gib(policy.infra_reserve_bytes),
                to_gib(required_avail),
                to_gib(effective_avail),
                to_gib(phys.available_bytes),
                to_gib(unmaterialized),
                to_gib(phys.swap_used_bytes),
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "memory_admission_tests.rs"]
mod tests;

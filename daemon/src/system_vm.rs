// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Daemon-owned `SystemVm` supervisor for host infrastructure `hanzo-vm` instances (e.g. `k3s-node`).
//!
//! Strictly separate from owner-scoped `/v1/vm` (`vm_manager.rs`) and multi-tenant
//! `/v1/sandbox` (`sandbox_vm.rs`):
//! - Driven by `HANZO_K3S_VM_*` environment configuration.
//! - Boots `hanzo-vm run --stdio [--persist=<name> | --no-copy-rootfs] --allow-absolute-mounts`
//!   with optional `--nested-virt`, `--kernel`, `--initrd`, `--rootfs`, `--net-tap` (`IFACE[:MAC]`),
//!   repeatable `--disk` (`PATH[:ro|:rw][:direct|:cached][:discard|:nodiscard]`), `--mount`
//!   (`HOST:GUEST[:ro|:rw][:nocache|:cache=never|auto|always]`), and `--expose-host`
//!   (omitted when `--net-tap` is active). Virtio-balloon is always enabled in `hanzo-vm`.
//! - Prefers native binary ZAP (`zap+unix://<home>/vm.zap.sock`) for control frames when
//!   exposed by `hanzo-vm`, with quiet stdio lifecycle handling.
//! - Reserves guest RAM + VMM overhead through the shared `memory_admission` ledger with
//!   configurable `HANZO_K3S_VM_HEADROOM_MB` so `hanzo-engine`, `kai-2`, `k3s-node`, and
//!   sibling sandboxes never OOM unified-memory nodes.
//! - Enforces single-owner disk safety (exclusive `flock` + external `--persist` conflict check)
//!   and supervises readiness, crash recovery with exponential backoff, and graceful shutdown.

use crate::ledger::Ledger;
use crate::memory_admission::{self, AdmissionPolicy, JobReservation, PhysicalMemory};
use crate::proc;
#[cfg(unix)]
use crate::vm_zap::VmZapClient;
use serde::Serialize;
use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin};
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;

pub const DEFAULT_SYSTEM_VM_NAME: &str = "k3s-node";
pub const DEFAULT_SYSTEM_VM_CPUS: u32 = 4;
pub const DEFAULT_SYSTEM_VM_MEMORY_MB: u64 = 8192;
pub const MIN_SYSTEM_VM_MEMORY_MB: u64 = 512;
pub const VMM_OVERHEAD_MB: u64 = 256;
pub const DEFAULT_READY_TIMEOUT_SECS: u64 = 60;
/// Default shutdown grace: allows guest `boot_cmd` drain + `hanzo-vm`'s 30s ext4 sync + stop.
pub const DEFAULT_SHUTDOWN_GRACE_SECS: u64 = 45;
pub const DEFAULT_INITIAL_BACKOFF_MS: u64 = 1_000;
pub const DEFAULT_MAX_BACKOFF_MS: u64 = 60_000;
/// Aggressive Go GC target for the embedded k3s control plane (replaces Go default 100 / legacy 50).
pub const DEFAULT_K3S_GOGC: u32 = 20;
/// Soft Go heap ceiling for the embedded k3s control plane (safe headroom while cutting idle heap).
pub const DEFAULT_K3S_GOMEMLIMIT: &str = "768MiB";
const MIN_HEADROOM_MB_LARGE_HOST: u64 = 2048;
const LARGE_HOST_THRESHOLD_BYTES: usize = 16 * 1024 * 1024 * 1024;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn parse_bool(raw: Option<String>) -> bool {
    matches!(
        raw.as_deref().map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

/// Parse a size in MiB from either a plain integer (`49152`) or human unit (`48GiB`, `48G`, `49152MiB`, `49152M`).
pub fn parse_size_mb(raw: Option<String>) -> Option<u64> {
    let s = raw?.trim().to_string();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<u64>() {
        return Some(n);
    }
    let lower = s.to_ascii_lowercase();
    if let Some(num) = lower.strip_suffix("gib").or_else(|| lower.strip_suffix('g')) {
        return num.trim().parse::<u64>().ok().and_then(|v| v.checked_mul(1024));
    }
    if let Some(num) = lower.strip_suffix("mib").or_else(|| lower.strip_suffix('m')) {
        return num.trim().parse::<u64>().ok();
    }
    None
}

/// Compute the total `hanzod` shutdown timeout for a given `SystemVm` grace window,
/// reserving 30s afterward for `engine.unload()`, embedded HA, and embedded chain shutdown.
pub fn shutdown_budget_for(vm_grace_secs: Option<u64>) -> Duration {
    let vm_grace = vm_grace_secs
        .filter(|&s| s >= 1)
        .unwrap_or(DEFAULT_SHUTDOWN_GRACE_SECS);
    Duration::from_secs(vm_grace.saturating_add(30).clamp(45, 150))
}

/// Total shutdown budget for `hanzod` when tearing down `SystemVm` before HA/chain shutdown.
pub fn shutdown_budget() -> Duration {
    let vm_grace = std::env::var("HANZO_K3S_VM_SHUTDOWN_GRACE_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok());
    shutdown_budget_for(vm_grace)
}

/// Effective untouched host headroom required alongside `SystemVm`'s memory reservation.
/// Uses `override_mb` (`HANZO_K3S_VM_HEADROOM_MB`) when set, floored at 2 GiB on >=16 GiB hosts,
/// otherwise falls back to `AdmissionPolicy::for_host(phys).infra_reserve_bytes`.
pub fn effective_headroom_bytes(phys: PhysicalMemory, override_mb: Option<u64>) -> usize {
    if let Some(mb) = override_mb {
        let floor = if phys.total_bytes >= LARGE_HOST_THRESHOLD_BYTES {
            (MIN_HEADROOM_MB_LARGE_HOST as usize).saturating_mul(1024 * 1024)
        } else {
            0
        };
        let requested = (mb as usize).saturating_mul(1024 * 1024);
        requested.max(floor).min(phys.total_bytes)
    } else {
        AdmissionPolicy::for_host(phys).infra_reserve_bytes
    }
}

fn parse_csv(raw: Option<String>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn sanitize_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(48));
    for ch in raw.trim().chars() {
        if out.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        }
    }
    let trimmed = out.trim_matches(|c| c == '-' || c == '_').to_string();
    if trimmed.is_empty() {
        DEFAULT_SYSTEM_VM_NAME.to_string()
    } else {
        trimmed
    }
}

fn valid_expose_spec(spec: &str) -> bool {
    let parts: Vec<&str> = spec.split(':').collect();
    match parts.as_slice() {
        [p] => p.parse::<u16>().is_ok_and(|n| n > 0),
        [h, g] => h.parse::<u16>().is_ok_and(|n| n > 0) && g.parse::<u16>().is_ok_and(|n| n > 0),
        _ => false,
    }
}

fn parse_mount_cache_opt(opt: &str) -> Option<&'static str> {
    match opt {
        "nocache" | "cache=never" => Some("never"),
        "cache=auto" => Some("auto"),
        "cache=always" => Some("always"),
        _ => None,
    }
}

/// Validate `HOST:GUEST[:ro|:rw][:nocache|:cache=never|auto|always]` (matching `hanzo-vm`).
fn valid_mount_spec(spec: &str) -> bool {
    if spec.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() < 2 || parts[0].is_empty() || parts[1].is_empty() {
        return false;
    }
    let mut rw_mode: Option<bool> = None;
    let mut cache_mode: Option<&str> = None;
    for &tok in &parts[2..] {
        match tok {
            "ro" => {
                if rw_mode == Some(true) {
                    return false;
                }
                rw_mode = Some(false);
            }
            "rw" => {
                if rw_mode == Some(false) {
                    return false;
                }
                rw_mode = Some(true);
            }
            other => {
                let Some(cm) = parse_mount_cache_opt(other) else {
                    return false;
                };
                if cache_mode.is_some_and(|prev| prev != cm) {
                    return false;
                }
                cache_mode = Some(cm);
            }
        }
    }
    true
}

fn mount_is_rw(spec: &str) -> bool {
    spec.split(':').skip(2).any(|opt| opt == "rw")
}

/// Validate `PATH[:ro|:rw][:direct|:cached][:discard|:nodiscard]` (matching `hanzo-vm`).
fn valid_disk_spec(spec: &str) -> bool {
    if !valid_simple_arg(spec) {
        return false;
    }
    let parts: Vec<&str> = spec.split(':').collect();
    if parts[0].is_empty() {
        return false;
    }
    let mut ro: Option<bool> = None;
    let mut direct: Option<bool> = None;
    let mut discard: Option<bool> = None;
    for &tok in &parts[1..] {
        match tok {
            "ro" => {
                if ro == Some(false) {
                    return false;
                }
                ro = Some(true);
            }
            "rw" => {
                if ro == Some(true) {
                    return false;
                }
                ro = Some(false);
            }
            "direct" => {
                if direct == Some(false) {
                    return false;
                }
                direct = Some(true);
            }
            "cached" => {
                if direct == Some(true) {
                    return false;
                }
                direct = Some(false);
            }
            "discard" => {
                if discard == Some(false) {
                    return false;
                }
                discard = Some(true);
            }
            "nodiscard" => {
                if discard == Some(true) {
                    return false;
                }
                discard = Some(false);
            }
            _ => return false,
        }
    }
    true
}

fn valid_mac(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn valid_tap_spec(spec: &str) -> bool {
    if !valid_simple_arg(spec) {
        return false;
    }
    match spec.split_once(':') {
        Some((iface, mac)) => !iface.is_empty() && valid_mac(mac),
        None => true,
    }
}

fn valid_simple_arg(val: &str) -> bool {
    !val.is_empty()
        && !val.starts_with('-')
        && !val.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// Validate Go runtime `GOMEMLIMIT` syntax (`<positive-int>[B|KiB|MiB|GiB|TiB]` or `off`)
/// so shell-safe values only are exported into the guest k3s boot command.
pub(crate) fn valid_gomemlimit(raw: &str) -> bool {
    if raw == "off" {
        return true;
    }
    let digits = ["KiB", "MiB", "GiB", "TiB", "B"]
        .iter()
        .find_map(|suffix| raw.strip_suffix(suffix))
        .unwrap_or(raw);
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<u64>().is_ok_and(|n| n > 0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemVmConfig {
    pub enabled: bool,
    pub name: String,
    pub cpus: u32,
    pub memory_mb: u64,
    pub headroom_mb: Option<u64>,
    pub nested_virt: bool,
    pub disk_size_mb: Option<u64>,
    pub boot_cmd: Option<String>,
    pub k3s_gogc: u32,
    pub k3s_gomemlimit: String,
    pub kernel: Option<PathBuf>,
    pub initrd: Option<PathBuf>,
    pub rootfs: Option<PathBuf>,
    pub tap: Option<String>,
    pub disks: Vec<String>,
    pub mounts: Vec<String>,
    pub expose_host: Vec<String>,
    pub ready_timeout: Duration,
    pub shutdown_grace: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for SystemVmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            name: DEFAULT_SYSTEM_VM_NAME.to_string(),
            cpus: DEFAULT_SYSTEM_VM_CPUS,
            memory_mb: DEFAULT_SYSTEM_VM_MEMORY_MB,
            headroom_mb: None,
            nested_virt: false,
            disk_size_mb: None,
            boot_cmd: None,
            k3s_gogc: DEFAULT_K3S_GOGC,
            k3s_gomemlimit: DEFAULT_K3S_GOMEMLIMIT.to_string(),
            kernel: None,
            initrd: None,
            rootfs: None,
            tap: None,
            disks: Vec::new(),
            mounts: Vec::new(),
            expose_host: Vec::new(),
            ready_timeout: Duration::from_secs(DEFAULT_READY_TIMEOUT_SECS),
            shutdown_grace: Duration::from_secs(DEFAULT_SHUTDOWN_GRACE_SECS),
            initial_backoff: Duration::from_millis(DEFAULT_INITIAL_BACKOFF_MS),
            max_backoff: Duration::from_millis(DEFAULT_MAX_BACKOFF_MS),
        }
    }
}

impl SystemVmConfig {
    /// Load configuration with zero-env auto-negotiation:
    /// - On Linux with KVM + a local stage3/vm-k3s bundle, auto-enables and sizes
    ///   for minimum host CPU/RAM footprint unless explicitly disabled (`HANZO_K3S_VM=0`).
    /// - On macOS, stays disabled by default (lightweight consensus + Metal host).
    pub fn from_env() -> Self {
        let explicit_disable = std::env::var("HANZO_K3S_VM")
            .or_else(|_| std::env::var("HANZO_K3S_VM_ENABLED"))
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"));
        let has_sizing_override = ["HANZO_K3S_VM_MEMORY_MB", "HANZO_K3S_VM_CPUS", "HANZO_K3S_VM_NAME"]
            .iter()
            .any(|k| std::env::var(k).ok().is_some_and(|v| !v.trim().is_empty()));
        #[cfg(target_os = "linux")]
        let auto_linux_vm = Path::new("/dev/kvm").exists()
            && dirs::home_dir().is_some_and(|h| {
                h.join(".hanzo/stage3/boot-k3s-node.sh").is_file()
                    || h.join(".hanzo/vm-k3s/dgx-rootfs.ext4").is_file()
            });
        #[cfg(not(target_os = "linux"))]
        let auto_linux_vm = false;

        let mut cfg = Self::from_lookup(|k| std::env::var(k).ok());
        if !explicit_disable
            && (cfg.enabled || cfg.has_explicit_config() || has_sizing_override || auto_linux_vm)
        {
            cfg.enabled = true;
            stdio::apply_host_defaults(&mut cfg);
        }
        cfg
    }

    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let enabled = parse_bool(get("HANZO_K3S_VM").or_else(|| get("HANZO_K3S_VM_ENABLED")));
        let name = get("HANZO_K3S_VM_NAME")
            .as_deref()
            .map(sanitize_name)
            .unwrap_or_else(|| DEFAULT_SYSTEM_VM_NAME.to_string());
        let cpus = get("HANZO_K3S_VM_CPUS")
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&c| c >= 1)
            .unwrap_or(DEFAULT_SYSTEM_VM_CPUS);
        let memory_mb = parse_size_mb(get("HANZO_K3S_VM_MEMORY_MB"))
            .filter(|&m| m >= MIN_SYSTEM_VM_MEMORY_MB)
            .unwrap_or(DEFAULT_SYSTEM_VM_MEMORY_MB);
        let headroom_mb = parse_size_mb(get("HANZO_K3S_VM_HEADROOM_MB"));
        let nested_virt = parse_bool(get("HANZO_K3S_VM_NESTED_VIRT"));
        let disk_size_mb = parse_size_mb(get("HANZO_K3S_VM_DISK_SIZE_MB")).filter(|&m| m >= 1024);
        let boot_cmd = get("HANZO_K3S_VM_BOOT_CMD")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let k3s_gogc = get("HANZO_K3S_GOGC")
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&g| (1..=1000).contains(&g))
            .unwrap_or(DEFAULT_K3S_GOGC);
        let k3s_gomemlimit = get("HANZO_K3S_GOMEMLIMIT")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_K3S_GOMEMLIMIT.to_string());
        let non_empty_path = |key: &str| {
            get(key)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        };
        let kernel = non_empty_path("HANZO_K3S_VM_KERNEL");
        let initrd = non_empty_path("HANZO_K3S_VM_INITRD");
        let rootfs = non_empty_path("HANZO_K3S_VM_ROOTFS");
        let tap = get("HANZO_K3S_VM_TAP")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let disks = parse_csv(get("HANZO_K3S_VM_DISKS"));
        let mounts = parse_csv(get("HANZO_K3S_VM_MOUNTS"));
        let expose_host = parse_csv(get("HANZO_K3S_VM_EXPOSE_HOST"));
        let ready_timeout = Duration::from_secs(
            get("HANZO_K3S_VM_READY_TIMEOUT_SECS")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&s| s >= 1)
                .unwrap_or(DEFAULT_READY_TIMEOUT_SECS),
        );
        let shutdown_grace = Duration::from_secs(
            get("HANZO_K3S_VM_SHUTDOWN_GRACE_SECS")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .filter(|&s| s >= 1)
                .unwrap_or(DEFAULT_SHUTDOWN_GRACE_SECS),
        );
        Self {
            enabled,
            name,
            cpus,
            memory_mb,
            headroom_mb,
            nested_virt,
            disk_size_mb,
            boot_cmd,
            k3s_gogc,
            k3s_gomemlimit,
            kernel,
            initrd,
            rootfs,
            tap,
            disks,
            mounts,
            expose_host,
            ready_timeout,
            shutdown_grace,
            initial_backoff: Duration::from_millis(DEFAULT_INITIAL_BACKOFF_MS),
            max_backoff: Duration::from_millis(DEFAULT_MAX_BACKOFF_MS),
        }
    }

    pub fn has_explicit_config(&self) -> bool {
        self.disk_size_mb.is_some()
            || self.boot_cmd.is_some()
            || self.kernel.is_some()
            || self.initrd.is_some()
            || self.rootfs.is_some()
            || self.tap.is_some()
            || !self.disks.is_empty()
            || !self.mounts.is_empty()
            || !self.expose_host.is_empty()
    }

    pub fn reserved_bytes(&self) -> usize {
        (self.memory_mb.saturating_add(VMM_OVERHEAD_MB) as usize).saturating_mul(1024 * 1024)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.cpus == 0 {
            return Err("HANZO_K3S_VM_CPUS must be >= 1".into());
        }
        if self.memory_mb < MIN_SYSTEM_VM_MEMORY_MB {
            return Err(format!(
                "HANZO_K3S_VM_MEMORY_MB must be >= {MIN_SYSTEM_VM_MEMORY_MB}"
            ));
        }
        if let Some(ref cmd) = self.boot_cmd {
            if cmd.chars().any(|c| c == '\0' || c == '\r' || c == '\n') {
                return Err("HANZO_K3S_VM_BOOT_CMD must be a single line without control characters".into());
            }
        }
        if !(1..=1000).contains(&self.k3s_gogc) {
            return Err("HANZO_K3S_GOGC must be between 1 and 1000".into());
        }
        if !valid_gomemlimit(&self.k3s_gomemlimit) {
            return Err(format!(
                "invalid HANZO_K3S_GOMEMLIMIT '{}' (expected <positive-int>[B|KiB|MiB|GiB|TiB] or off)",
                self.k3s_gomemlimit
            ));
        }
        if let Some(ref tap) = self.tap {
            if !valid_tap_spec(tap) {
                return Err(format!(
                    "invalid HANZO_K3S_VM_TAP '{tap}' (expected IFACE or IFACE:aa:bb:cc:dd:ee:ff)"
                ));
            }
        }
        for disk in &self.disks {
            if !valid_disk_spec(disk) {
                return Err(format!(
                    "invalid HANZO_K3S_VM_DISKS entry '{disk}' (expected PATH[:ro|:rw][:direct|:cached][:discard|:nodiscard])"
                ));
            }
        }
        for mount in &self.mounts {
            if !valid_mount_spec(mount) {
                return Err(format!(
                    "invalid HANZO_K3S_VM_MOUNTS entry '{mount}' (expected HOST:GUEST[:ro|:rw][:nocache|:cache=never|auto|always])"
                ));
            }
        }
        for exp in &self.expose_host {
            if !valid_expose_spec(exp) {
                return Err(format!(
                    "invalid HANZO_K3S_VM_EXPOSE_HOST entry '{exp}' (expected PORT or HOST:GUEST)"
                ));
            }
        }
        Ok(())
    }

    /// Build exact `hanzo-vm` CLI arguments for a daemon-owned `SystemVm`.
    pub fn build_args(&self) -> Vec<String> {
        let mut args = vec!["run".to_string(), "--stdio".to_string()];
        if self.name.is_empty() {
            args.push("--no-copy-rootfs".to_string());
        } else {
            args.push(format!("--persist={}", self.name));
        }
        args.extend([
            "--allow-absolute-mounts".to_string(),
            format!("--cpus={}", self.cpus),
            format!("--memory={}", self.memory_mb),
        ]);
        if self.nested_virt {
            args.push("--nested-virt".to_string());
        }
        if let Some(disk_mb) = self.disk_size_mb {
            args.push(format!("--disk-size={disk_mb}"));
        }
        if let Some(ref kernel) = self.kernel {
            args.push(format!("--kernel={}", kernel.display()));
        }
        if let Some(ref initrd) = self.initrd {
            args.push(format!("--initrd={}", initrd.display()));
        }
        if let Some(ref rootfs) = self.rootfs {
            args.push(format!("--rootfs={}", rootfs.display()));
        }
        if let Some(ref tap) = self.tap {
            args.push(format!("--net-tap={tap}"));
        }
        for disk in &self.disks {
            args.push(format!("--disk={disk}"));
        }
        let mut has_rw_mount = false;
        for mount in &self.mounts {
            if mount_is_rw(mount) {
                has_rw_mount = true;
            }
            args.push(format!("--mount={mount}"));
        }
        if has_rw_mount {
            args.push("--allow-host-writes".to_string());
        }
        if self.tap.is_none() {
            for exp in &self.expose_host {
                args.push(format!("--expose-host={exp}"));
            }
        }
        args
    }

    /// Render the guest shell command with Go heap bounds (`GOGC`, `GOMEMLIMIT`) and
    /// hardened k3s leader-election flags (`120s` lease / `90s` renew / `15s` retry).
    pub fn effective_boot_cmd(&self) -> Option<String> {
        self.boot_cmd
            .as_deref()
            .map(|cmd| stdio::wrap_boot_cmd(cmd, self.k3s_gogc, &self.k3s_gomemlimit))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemVmPhase {
    Stopped,
    Starting,
    Ready,
    Backoff,
    Stopping,
}

impl SystemVmPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Ready => "ready",
            Self::Backoff => "backoff",
            Self::Stopping => "stopping",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemVmStatus {
    pub enabled: bool,
    pub name: String,
    pub state: &'static str,
    pub ready: bool,
    pub pid: Option<u32>,
    pub restarts: u64,
    pub consecutive_failures: u32,
    pub backoff_ms: u64,
    pub cpus: u32,
    pub memory_mb: u64,
    pub headroom_mb: Option<u64>,
    pub disk_size_mb: Option<u64>,
    pub nested_virt: bool,
    pub reserved_bytes: usize,
    pub tap: Option<String>,
    pub disks: Vec<String>,
    pub mounts: Vec<String>,
    pub expose_host: Vec<String>,
    pub zap_endpoint: Option<String>,
    pub started_at_ms: Option<u64>,
    pub ready_at_ms: Option<u64>,
    pub last_error: Option<String>,
}

/// Host dependencies injected into `SystemVm` (local defaults in production, mocked in tests).
pub struct SystemVmHost {
    pub vmm: Arc<dyn Fn() -> Option<PathBuf> + Send + Sync>,
    pub reserve: Arc<dyn Fn(&str, usize) -> io::Result<JobReservation> + Send + Sync>,
    pub home: PathBuf,
    pub check_ownership: bool,
}

impl SystemVmHost {
    pub fn local() -> Self {
        let vm_home = std::env::var("HANZO_VM_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                dirs::home_dir()
                    .unwrap_or_else(|| PathBuf::from("/tmp"))
                    .join(".hanzo")
                    .join("vm")
            });
        let headroom_override = parse_size_mb(std::env::var("HANZO_K3S_VM_HEADROOM_MB").ok());
        Self {
            vmm: Arc::new(crate::research::discover_hanzo_vm),
            reserve: Arc::new(move |id, bytes| {
                let phys = PhysicalMemory::read_host()?;
                let headroom = effective_headroom_bytes(phys, headroom_override);
                memory_admission::reserve_job(id, bytes, headroom)
            }),
            home: vm_home.join("system"),
            check_ownership: true,
        }
    }
}

struct RuntimeState {
    config: SystemVmConfig,
    phase: SystemVmPhase,
    pid: Option<u32>,
    restarts: u64,
    consecutive_failures: u32,
    backoff_ms: u64,
    zap_endpoint: Option<String>,
    started_at_ms: Option<u64>,
    ready_at_ms: Option<u64>,
    last_error: Option<String>,
}

pub fn next_backoff(initial: Duration, max: Duration, consecutive_failures: u32) -> Duration {
    let exp = consecutive_failures.saturating_sub(1).min(16);
    let factor = 1u32.checked_shl(exp).unwrap_or(u32::MAX);
    initial.saturating_mul(factor).min(max)
}

pub struct SystemVm {
    ledger: Arc<Ledger>,
    host: Arc<SystemVmHost>,
    state: Arc<StdMutex<RuntimeState>>,
    supervisor: Mutex<Option<(watch::Sender<bool>, JoinHandle<()>)>>,
}

impl SystemVm {
    pub fn from_env(ledger: Arc<Ledger>) -> Arc<Self> {
        Self::with_host(ledger, SystemVmConfig::from_env(), SystemVmHost::local())
    }

    pub fn with_host(ledger: Arc<Ledger>, config: SystemVmConfig, host: SystemVmHost) -> Arc<Self> {
        Arc::new(Self {
            ledger,
            host: Arc::new(host),
            state: Arc::new(StdMutex::new(RuntimeState {
                config,
                phase: SystemVmPhase::Stopped,
                pid: None,
                restarts: 0,
                consecutive_failures: 0,
                backoff_ms: 0,
                zap_endpoint: None,
                started_at_ms: None,
                ready_at_ms: None,
                last_error: None,
            })),
            supervisor: Mutex::new(None),
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).config.enabled
    }

    pub fn has_explicit_config(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .has_explicit_config()
    }

    pub fn vmm_available(&self) -> bool {
        (self.host.vmm)().is_some()
    }

    pub fn is_ready(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).phase == SystemVmPhase::Ready
    }

    pub fn is_active(&self) -> bool {
        !matches!(
            self.state.lock().unwrap_or_else(|e| e.into_inner()).phase,
            SystemVmPhase::Stopped
        )
    }

    pub fn apply_overrides(&self, cpus: Option<u32>, memory_mb: Option<u64>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = cpus.filter(|&c| c >= 1) {
            st.config.cpus = c;
        }
        if let Some(m) = memory_mb.filter(|&m| m >= MIN_SYSTEM_VM_MEMORY_MB) {
            st.config.memory_mb = m;
        }
    }

    pub fn status(&self) -> SystemVmStatus {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        SystemVmStatus {
            enabled: st.config.enabled,
            name: st.config.name.clone(),
            state: st.phase.as_str(),
            ready: st.phase == SystemVmPhase::Ready,
            pid: st.pid,
            restarts: st.restarts,
            consecutive_failures: st.consecutive_failures,
            backoff_ms: st.backoff_ms,
            cpus: st.config.cpus,
            memory_mb: st.config.memory_mb,
            headroom_mb: st.config.headroom_mb,
            disk_size_mb: st.config.disk_size_mb,
            nested_virt: st.config.nested_virt,
            reserved_bytes: st.config.reserved_bytes(),
            tap: st.config.tap.clone(),
            disks: st.config.disks.clone(),
            mounts: st.config.mounts.clone(),
            expose_host: st.config.expose_host.clone(),
            zap_endpoint: st.zap_endpoint.clone(),
            started_at_ms: st.started_at_ms,
            ready_at_ms: st.ready_at_ms,
            last_error: st.last_error.clone(),
        }
    }

    /// Start the background `SystemVm` supervisor (idempotent if already running).
    pub async fn start(&self, who: &str) -> Result<SystemVmStatus, String> {
        let cfg = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.config.clone()
        };
        cfg.validate()?;

        let mut slot = self.supervisor.lock().await;
        if let Some((_, ref handle)) = *slot {
            if !handle.is_finished() {
                return Ok(self.status());
            }
        }

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.phase = SystemVmPhase::Starting;
            st.last_error = None;
            st.backoff_ms = 0;
        }

        let (stop_tx, stop_rx) = watch::channel(false);
        let ledger = self.ledger.clone();
        let host = self.host.clone();
        let state = self.state.clone();
        let who_owned = who.to_string();

        self.ledger.record(&who_owned, "system_vm.start", &cfg.name);
        let handle = tokio::spawn(async move {
            supervise_loop(ledger, host, state, stop_rx).await;
        });
        *slot = Some((stop_tx, handle));
        Ok(self.status())
    }

    /// Gracefully stop the supervised `SystemVm`, draining guest state and releasing RAM.
    pub async fn stop(&self, who: &str) -> SystemVmStatus {
        let taken = self.supervisor.lock().await.take();
        if let Some((stop_tx, handle)) = taken {
            {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.phase != SystemVmPhase::Stopped {
                    st.phase = SystemVmPhase::Stopping;
                }
            }
            let _ = stop_tx.send(true);
            let grace = {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.config.shutdown_grace.saturating_add(Duration::from_secs(5))
            };
            if tokio::time::timeout(grace, handle).await.is_err() {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.phase = SystemVmPhase::Stopped;
                st.pid = None;
                st.last_error = Some("system vm supervisor shutdown timed out".into());
            }
            self.ledger.record(who, "system_vm.stop", &self.status().name);
        } else {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.phase = SystemVmPhase::Stopped;
            st.pid = None;
        }
        self.status()
    }
}

#[cfg(unix)]
enum ReadyMode {
    Zap(VmZapClient),
    Stdio,
}

#[cfg(not(unix))]
enum ReadyMode {
    Stdio,
}

#[cfg(unix)]
async fn zap_control_shutdown(
    zap_client: Option<&mut VmZapClient>,
    zap_sock: &Path,
    timeout: Duration,
) -> Result<(), String> {
    if let Some(client) = zap_client {
        return client.shutdown(timeout).await;
    }
    if zap_sock.exists() {
        let mut fresh = VmZapClient::new(zap_sock.to_path_buf());
        return fresh.shutdown(timeout).await;
    }
    Err("native ZAP socket not present".into())
}

async fn wait_for_boot_exit(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    vm_name: &str,
    boot_pid: &mut Option<String>,
    timeout: Duration,
) {
    if boot_pid.is_none() || timeout.is_zero() {
        return;
    }
    let _ = tokio::time::timeout(timeout, async {
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if handle_stdio_event(vm_name, line.trim(), boot_pid).is_some() {
                        break;
                    }
                }
            }
        }
    })
    .await;
}

async fn graceful_shutdown_child(
    child: &mut Child,
    stdin: Option<ChildStdin>,
    #[cfg(unix)] mut zap_client: Option<VmZapClient>,
    #[cfg(not(unix))] _zap_client: Option<()>,
    zap_sock: &Path,
    grace: Duration,
) {
    #[cfg(unix)]
    let zap_signaled = if zap_client.is_some() || zap_sock.exists() {
        let _ = zap_control_shutdown(zap_client.as_mut(), zap_sock, Duration::from_secs(3)).await;
        true
    } else {
        false
    };
    #[cfg(not(unix))]
    let zap_signaled = {
        let _ = zap_sock;
        false
    };
    let signaled = zap_signaled || stdin.is_some();
    drop(stdin);
    if signaled {
        let soft_grace = (grace / 2).min(Duration::from_secs(15));
        if !soft_grace.is_zero()
            && matches!(tokio::time::timeout(soft_grace, child.wait()).await, Ok(Ok(_)))
        {
            return;
        }
        proc::terminate(child, grace.saturating_sub(soft_grace)).await;
    } else {
        proc::terminate(child, grace).await;
    }
}

/// Exclusive per-VM file lock held for the lifetime of a supervised `SystemVm`.
struct VmLock {
    #[cfg_attr(not(unix), allow(dead_code))]
    file: std::fs::File,
}

#[cfg(unix)]
impl VmLock {
    fn acquire(path: &Path) -> io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { file })
    }
}

#[cfg(unix)]
impl Drop for VmLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(not(unix))]
impl VmLock {
    fn acquire(path: &Path) -> io::Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)?;
        Ok(Self { file })
    }
}

/// Returns true if a NUL-separated `/proc/<pid>/cmdline` buffer belongs to a
/// `hanzo-vm run` invocation holding `--persist <target>` or `--persist=<target>`.
pub(crate) fn cmdline_holds_persist_disk(cmdline: &[u8], target: &str) -> bool {
    if target.is_empty() {
        return false;
    }
    let args: Vec<&str> = cmdline
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| std::str::from_utf8(s).ok())
        .collect();
    if args.len() < 3 {
        return false;
    }
    let is_hanzo_vm = Path::new(args[0])
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "hanzo-vm");
    if !is_hanzo_vm {
        return false;
    }
    // The existing-disk guard is a top-level CLI option. Both the joined
    // and split forms precede "run". Never search arbitrary guest argv for
    // a subcommand, and keep the ordinary unprefixed invocation recognized.
    let run = match args.as_slice() {
        [_, "run", ..] => 1,
        [_, flag, "run", ..] if flag.starts_with("--require-existing-persist=") => 2,
        [_, "--require-existing-persist", _, "run", ..] => 3,
        _ => return false,
    };
    let eq_flag = format!("--persist={target}");
    for i in run + 1..args.len() {
        if args[i] == eq_flag {
            return true;
        }
        if args[i] == "--persist" && args.get(i + 1).copied() == Some(target) {
            return true;
        }
    }
    false
}

/// Detect any external `hanzo-vm run` process already holding persistent disk `target`
/// (e.g. a legacy standalone `hanzo-vm-k3s.service` unit during cutover).
#[cfg(target_os = "linux")]
fn find_conflicting_persist_vm(target: &str) -> Option<u32> {
    if target.is_empty() {
        return None;
    }
    let own_pid = std::process::id();
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid == own_pid {
            continue;
        }
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if cmdline_holds_persist_disk(&cmdline, target) {
            return Some(pid);
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn find_conflicting_persist_vm(_target: &str) -> Option<u32> {
    None
}

fn ensure_private_dir(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

async fn sleep_or_stop(dur: Duration, stop_rx: &mut watch::Receiver<bool>) -> bool {
    if *stop_rx.borrow() {
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(dur) => *stop_rx.borrow(),
        _ = stop_rx.changed() => *stop_rx.borrow(),
    }
}

async fn wait_for_ready(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    zap_sock: &Path,
    timeout: Duration,
    stop_rx: &mut watch::Receiver<bool>,
) -> Result<Option<ReadyMode>, String> {
    let stdio_fut = async {
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader
                .read_line(&mut line)
                .await
                .map_err(|e| format!("read system vm stdout: {e}"))?;
            if n == 0 {
                return Err("hanzo-vm exited before signaling ready".to_string());
            }
            if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                if v.get("method").and_then(|m| m.as_str()) == Some("ready") {
                    return Ok(());
                }
            }
        }
    };

    #[cfg(unix)]
    let race_fut = async {
        tokio::select! {
            client = VmZapClient::wait_until_healthy(zap_sock.to_path_buf()) => {
                Ok(ReadyMode::Zap(client))
            }
            res = stdio_fut => {
                res?;
                if zap_sock.exists() {
                    let mut client = VmZapClient::new(zap_sock.to_path_buf());
                    if matches!(client.ping(Duration::from_millis(250)).await, Ok(true)) {
                        return Ok(ReadyMode::Zap(client));
                    }
                }
                Ok(ReadyMode::Stdio)
            }
        }
    };

    #[cfg(not(unix))]
    let race_fut = async {
        let _ = zap_sock;
        stdio_fut.await?;
        Ok(ReadyMode::Stdio)
    };

    tokio::select! {
        res = tokio::time::timeout(timeout, race_fut) => {
            match res {
                Ok(Ok(mode)) => Ok(Some(mode)),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(format!("timed out after {}s waiting for guest ready", timeout.as_secs())),
            }
        }
        _ = stop_rx.changed() => {
            if *stop_rx.borrow() {
                Ok(None)
            } else {
                Err("supervisor interrupted".into())
            }
        }
    }
}

async fn supervise_loop(
    ledger: Arc<Ledger>,
    host: Arc<SystemVmHost>,
    state: Arc<StdMutex<RuntimeState>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    loop {
        if *stop_rx.borrow() {
            break;
        }
        let cfg = {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            st.phase = SystemVmPhase::Starting;
            st.pid = None;
            st.config.clone()
        };

        let vm_bin = match (host.vmm)() {
            Some(p) => p,
            None => {
                let delay = record_failure(
                    &state,
                    &ledger,
                    &cfg,
                    "hanzo-vm binary not found on PATH or ~/.local/bin".into(),
                    false,
                );
                if sleep_or_stop(delay, &mut stop_rx).await {
                    break;
                }
                continue;
            }
        };
        if host.check_ownership {
            if let Err(e) = proc::owned_by_us_alone(&vm_bin) {
                let delay = record_failure(&state, &ledger, &cfg, format!("hanzo-vm ownership: {e}"), false);
                if sleep_or_stop(delay, &mut stop_rx).await {
                    break;
                }
                continue;
            }
            if let Some(pid) = find_conflicting_persist_vm(&cfg.name) {
                let delay = record_failure(
                    &state,
                    &ledger,
                    &cfg,
                    format!(
                        "another hanzo-vm process (pid={pid}) already holds persistent disk '{}'; stop it before starting system_vm",
                        cfg.name
                    ),
                    false,
                );
                if sleep_or_stop(delay, &mut stop_rx).await {
                    break;
                }
                continue;
            }
        }

        let vm_home = host.home.join(&cfg.name);
        if let Err(e) = ensure_private_dir(&vm_home) {
            let delay = record_failure(&state, &ledger, &cfg, format!("system vm home: {e}"), false);
            if sleep_or_stop(delay, &mut stop_rx).await {
                break;
            }
            continue;
        }
        let _vm_lock = match VmLock::acquire(&vm_home.join("vm.lock")) {
            Ok(lock) => lock,
            Err(e) => {
                let delay = record_failure(
                    &state,
                    &ledger,
                    &cfg,
                    format!("system vm lock busy for '{}': {e}", cfg.name),
                    false,
                );
                if sleep_or_stop(delay, &mut stop_rx).await {
                    break;
                }
                continue;
            }
        };

        let lease_key = format!("system-vm:{}", cfg.name);
        let reservation = match (host.reserve)(&lease_key, cfg.reserved_bytes()) {
            Ok(r) => r,
            Err(e) => {
                let delay = record_failure(
                    &state,
                    &ledger,
                    &cfg,
                    format!("memory admission denied: {e}"),
                    false,
                );
                if sleep_or_stop(delay, &mut stop_rx).await {
                    break;
                }
                continue;
            }
        };

        let zap_sock = vm_home.join("vm.zap.sock");
        let _ = std::fs::remove_file(&zap_sock);

        let args = cfg.build_args();
        let mut cmd = proc::bg_tokio_cmd(&vm_bin);
        cmd.env("HANZO_VM_ZAP_SOCKET", &zap_sock);
        cmd.args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                drop(reservation);
                let delay = record_failure(&state, &ledger, &cfg, format!("spawn hanzo-vm: {e}"), true);
                if sleep_or_stop(delay, &mut stop_rx).await {
                    break;
                }
                continue;
            }
        };
        // Record the live `hanzo-vm` child PID on the `job:system-vm:*` lease so
        // `hanzo-engine` credits the VM's resident RSS instead of `hanzod`'s PID.
        if let Some(child_pid) = child.id() {
            if let Err(e) = reservation.update_pid(child_pid) {
                eprintln!("hanzod system_vm: failed to update admission lease pid to {child_pid}: {e}");
            }
        }

        let (mut stdin, stdout) = match (child.stdin.take(), child.stdout.take()) {
            (Some(i), Some(o)) => (i, o),
            _ => {
                graceful_shutdown_child(&mut child, None, None, &zap_sock, cfg.shutdown_grace).await;
                drop(reservation);
                let delay = record_failure(&state, &ledger, &cfg, "hanzo-vm stdio unavailable".into(), true);
                if sleep_or_stop(delay, &mut stop_rx).await {
                    break;
                }
                continue;
            }
        };

        {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            st.pid = child.id();
            st.started_at_ms = Some(now_ms());
            st.zap_endpoint = Some(format!("zap+unix://{}", zap_sock.display()));
        }

        let mut reader = BufReader::new(stdout);
        #[cfg(unix)]
        let mut zap_client: Option<VmZapClient> = None;
        #[cfg(not(unix))]
        let zap_client: Option<()> = None;

        match wait_for_ready(&mut reader, &zap_sock, cfg.ready_timeout, &mut stop_rx).await {
            Ok(Some(mode)) => {
                #[cfg(unix)]
                if let ReadyMode::Zap(c) = mode {
                    zap_client = Some(c);
                }
                #[cfg(not(unix))]
                let _ = mode;
                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                st.phase = SystemVmPhase::Ready;
                st.ready_at_ms = Some(now_ms());
                st.consecutive_failures = 0;
                st.backoff_ms = 0;
                st.last_error = None;
                ledger.record("hanzod", "system_vm.ready", &cfg.name);
            }
            Ok(None) => {
                {
                    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                    st.phase = SystemVmPhase::Stopping;
                }
                graceful_shutdown_child(&mut child, Some(stdin), zap_client, &zap_sock, cfg.shutdown_grace).await;
                let _ = std::fs::remove_file(&zap_sock);
                drop(reservation);
                break;
            }
            Err(err) => {
                graceful_shutdown_child(&mut child, Some(stdin), zap_client, &zap_sock, cfg.shutdown_grace).await;
                let _ = std::fs::remove_file(&zap_sock);
                drop(reservation);
                let delay = record_failure(&state, &ledger, &cfg, err, true);
                if sleep_or_stop(delay, &mut stop_rx).await {
                    break;
                }
                continue;
            }
        }

        let mut stdio_boot_pid: Option<String> = None;
        #[cfg(unix)]
        let mut zap_boot_pid: Option<u32> = None;

        if let Some(effective_cmd) = cfg.effective_boot_cmd() {
            #[cfg(unix)]
            if let Some(ref mut zc) = zap_client {
                let argv = ["/bin/sh", "-lc", effective_cmd.as_str()];
                match zc.spawn(argv.iter().copied(), Duration::from_secs(10)).await {
                    Ok(pid) => {
                        zap_boot_pid = Some(pid);
                        ledger.record("hanzod", "system_vm.boot_spawned", &cfg.name);
                    }
                    Err(e) => {
                        graceful_shutdown_child(&mut child, Some(stdin), zap_client, &zap_sock, cfg.shutdown_grace).await;
                        let _ = std::fs::remove_file(&zap_sock);
                        drop(reservation);
                        let delay = record_failure(&state, &ledger, &cfg, format!("spawn boot_cmd over ZAP failed: {e}"), true);
                        if sleep_or_stop(delay, &mut stop_rx).await {
                            break;
                        }
                        continue;
                    }
                }
            } else {
                let line = format!("{}\n", build_spawn_request(1, &effective_cmd));
                if let Err(e) = async {
                    stdin.write_all(line.as_bytes()).await?;
                    stdin.flush().await
                }
                .await
                {
                    graceful_shutdown_child(&mut child, Some(stdin), zap_client, &zap_sock, cfg.shutdown_grace).await;
                    let _ = std::fs::remove_file(&zap_sock);
                    drop(reservation);
                    let delay = record_failure(&state, &ledger, &cfg, format!("spawn boot_cmd failed: {e}"), true);
                    if sleep_or_stop(delay, &mut stop_rx).await {
                        break;
                    }
                    continue;
                }
                stdio_boot_pid = Some("p1".to_string());
                ledger.record("hanzod", "system_vm.boot_spawned", &cfg.name);
            }

            #[cfg(not(unix))]
            {
                let line = format!("{}\n", build_spawn_request(1, &effective_cmd));
                if let Err(e) = async {
                    stdin.write_all(line.as_bytes()).await?;
                    stdin.flush().await
                }
                .await
                {
                    graceful_shutdown_child(&mut child, Some(stdin), zap_client, &zap_sock, cfg.shutdown_grace).await;
                    let _ = std::fs::remove_file(&zap_sock);
                    drop(reservation);
                    let delay = record_failure(&state, &ledger, &cfg, format!("spawn boot_cmd failed: {e}"), true);
                    if sleep_or_stop(delay, &mut stop_rx).await {
                        break;
                    }
                    continue;
                }
                stdio_boot_pid = Some("p1".to_string());
                ledger.record("hanzod", "system_vm.boot_spawned", &cfg.name);
            }
        }

        // Watchdog: monitor child exit, guest boot_cmd exit, or stop signal.
        let mut drained = String::new();
        let stopped_cleanly = loop {
            #[cfg(unix)]
            let has_zap_boot = zap_client.is_some() && zap_boot_pid.is_some();
            #[cfg(not(unix))]
            let has_zap_boot = false;

            if has_zap_boot {
                #[cfg(unix)]
                {
                    let pid = zap_boot_pid.expect("checked above");
                    tokio::select! {
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() {
                                {
                                    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                                    st.phase = SystemVmPhase::Stopping;
                                }
                                let stop_started = Instant::now();
                                if let Some(ref mut zc) = zap_client {
                                    let _ = zc.kill_pid(pid, Duration::from_secs(2)).await;
                                    let kill_wait = (cfg.shutdown_grace / 4).min(Duration::from_secs(10));
                                    let _ = zc
                                        .wait_pid(
                                            pid,
                                            false,
                                            kill_wait.as_millis().min(10_000) as u32,
                                            kill_wait.saturating_add(Duration::from_secs(1)),
                                        )
                                        .await;
                                }
                                let remaining = cfg.shutdown_grace.saturating_sub(stop_started.elapsed());
                                graceful_shutdown_child(&mut child, Some(stdin), zap_client, &zap_sock, remaining).await;
                                let _ = std::fs::remove_file(&zap_sock);
                                break true;
                            }
                        }
                        status = child.wait() => {
                            drop(stdin);
                            drop(zap_client);
                            let _ = std::fs::remove_file(&zap_sock);
                            let reason = match status {
                                Ok(s) => format!("hanzo-vm exited unexpectedly ({s})"),
                                Err(e) => format!("wait hanzo-vm failed: {e}"),
                            };
                            drop(reservation);
                            let delay = record_failure(&state, &ledger, &cfg, reason, true);
                            break sleep_or_stop(delay, &mut stop_rx).await;
                        }
                        wait_res = async {
                            let zc = zap_client.as_mut().expect("checked above");
                            zc.wait_pid(pid, false, 1000, Duration::from_secs(5)).await
                        } => {
                            match wait_res {
                                Ok(None) => continue,
                                Ok(Some(code)) => {
                                    let err = format!("guest boot_cmd exited with code {code}");
                                    graceful_shutdown_child(&mut child, Some(stdin), zap_client, &zap_sock, cfg.shutdown_grace).await;
                                    let _ = std::fs::remove_file(&zap_sock);
                                    drop(reservation);
                                    let delay = record_failure(&state, &ledger, &cfg, err, true);
                                    break sleep_or_stop(delay, &mut stop_rx).await;
                                }
                                Err(e) => {
                                    let err = format!("native ZAP boot_cmd wait failed: {e}");
                                    graceful_shutdown_child(&mut child, Some(stdin), zap_client, &zap_sock, cfg.shutdown_grace).await;
                                    let _ = std::fs::remove_file(&zap_sock);
                                    drop(reservation);
                                    let delay = record_failure(&state, &ledger, &cfg, err, true);
                                    break sleep_or_stop(delay, &mut stop_rx).await;
                                }
                            }
                        }
                    }
                }
            } else {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            {
                                let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
                                st.phase = SystemVmPhase::Stopping;
                            }
                            let stop_started = Instant::now();
                            if let Some(pid) = stdio_boot_pid.clone() {
                                let kill_req = format!("{}\n", json!({"jsonrpc":"2.0","id":2,"method":"kill","params":{"pid":pid}}));
                                let _ = stdin.write_all(kill_req.as_bytes()).await;
                                let _ = stdin.flush().await;
                                let kill_wait = (cfg.shutdown_grace / 4).min(Duration::from_secs(10));
                                wait_for_boot_exit(&mut reader, &cfg.name, &mut stdio_boot_pid, kill_wait).await;
                            }
                            let remaining = cfg.shutdown_grace.saturating_sub(stop_started.elapsed());
                            graceful_shutdown_child(&mut child, Some(stdin), zap_client, &zap_sock, remaining).await;
                            let _ = std::fs::remove_file(&zap_sock);
                            break true;
                        }
                    }
                    status = child.wait() => {
                        drop(stdin);
                        let _ = std::fs::remove_file(&zap_sock);
                        let reason = match status {
                            Ok(s) => format!("hanzo-vm exited unexpectedly ({s})"),
                            Err(e) => format!("wait hanzo-vm failed: {e}"),
                        };
                        drop(reservation);
                        let delay = record_failure(&state, &ledger, &cfg, reason, true);
                        break sleep_or_stop(delay, &mut stop_rx).await;
                    }
                    read_res = reader.read_line(&mut drained) => {
                        let msg = std::mem::take(&mut drained);
                        if matches!(read_res, Ok(0) | Err(_)) {
                            let status = child.wait().await;
                            drop(stdin);
                            let _ = std::fs::remove_file(&zap_sock);
                            let reason = match status {
                                Ok(s) => format!("hanzo-vm stdio closed ({s})"),
                                Err(e) => format!("hanzo-vm stdio error: {e}"),
                            };
                            drop(reservation);
                            let delay = record_failure(&state, &ledger, &cfg, reason, true);
                            if sleep_or_stop(delay, &mut stop_rx).await {
                                break true;
                            }
                            break false;
                        }
                        if let Some(err) = handle_stdio_event(&cfg.name, msg.trim(), &mut stdio_boot_pid) {
                            graceful_shutdown_child(&mut child, Some(stdin), zap_client, &zap_sock, cfg.shutdown_grace).await;
                            let _ = std::fs::remove_file(&zap_sock);
                            drop(reservation);
                            let delay = record_failure(&state, &ledger, &cfg, err, true);
                            break sleep_or_stop(delay, &mut stop_rx).await;
                        }
                    }
                }
            }
        };

        if stopped_cleanly {
            break;
        }
    }

    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    st.phase = SystemVmPhase::Stopped;
    st.pid = None;
    st.backoff_ms = 0;
}

fn record_failure(
    state: &Arc<StdMutex<RuntimeState>>,
    ledger: &Arc<Ledger>,
    cfg: &SystemVmConfig,
    reason: String,
    count_restart: bool,
) -> Duration {
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    st.pid = None;
    st.consecutive_failures = st.consecutive_failures.saturating_add(1);
    if count_restart {
        st.restarts = st.restarts.saturating_add(1);
    }
    let delay = next_backoff(cfg.initial_backoff, cfg.max_backoff, st.consecutive_failures);
    st.backoff_ms = delay.as_millis() as u64;
    st.phase = SystemVmPhase::Backoff;
    st.last_error = Some(reason.clone());
    ledger.record_with(
        "hanzod",
        "system_vm.backoff",
        &cfg.name,
        json!({
            "error": reason,
            "restarts": st.restarts,
            "consecutive_failures": st.consecutive_failures,
            "backoff_ms": st.backoff_ms,
        }),
    );
    delay
}


mod stdio;
pub use stdio::build_spawn_request;
use stdio::handle_stdio_event;

#[cfg(test)]
mod tests;

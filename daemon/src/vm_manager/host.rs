// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Host probes, admission helpers, caller identity checks, disk locking, and
//! request/plan types shared by `/v1/vm`.

use super::gpu::{detect_vm_gpu_profile, resolve_vm_gpu_mode, VmGpuProfile};
use crate::auth::Principal;
use crate::me::Owner;
use crate::memory_admission::{self, AdmissionPolicy, JobReservation, PhysicalMemory};
use crate::zap::Response;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(super) const DEFAULT_CPUS: u32 = 2;
pub(super) const DEFAULT_MEMORY_MB: u64 = 1024;
pub(super) const DEFAULT_DISK_MB: u64 = 8192;
pub(super) const MAX_CPUS: u32 = 4;
pub(super) const MIN_MEMORY_MB: u64 = 256;
pub(super) const MAX_MEMORY_MB: u64 = 8192;
pub(super) const MIN_DISK_MB: u64 = 1024;
pub(super) const MAX_DISK_MB: u64 = 32768;
/// Host memory a pure `/dev/kvm` microVM holds beyond the guest's RAM.
const VMM_OVERHEAD_MB: u64 = 64;
/// Guest ports one VM may publish.
pub(super) const MAX_PORTS: usize = 8;
/// Memory snapshots plus disk checkpoints one VM may hold on this host.
pub(super) const MAX_SNAPSHOTS: usize = 4;
/// Host ports a VM's published ports are allocated from: loopback only (the
/// VMM binds 127.0.0.1), above every privileged port, clear of hanzod's 3690,
/// k3s, etcd and the kubelet.
pub(super) const HOST_PORTS: RangeInclusive<u16> = 24000..=24255;
/// The fullest the host's disk may be once every VM disk has grown to its size
/// and a snapshot is written, in percent. The host's own rule is under 95%.
const MAX_DISK_USED_PERCENT: u64 = 90;
/// The most a stop waits for a command in flight before it answers 409.
pub(super) const BUSY: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmScope {
    User,
    Org,
}

impl VmScope {
    pub(super) fn parse(raw: Option<&str>) -> Result<Self, &'static str> {
        match raw.map(str::trim).unwrap_or("user") {
            "" | "user" => Ok(VmScope::User),
            "org" => Ok(VmScope::Org),
            _ => Err("scope must be 'user' or 'org'"),
        }
    }

    pub(super) fn as_str(self) -> &'static str {
        match self {
            VmScope::User => "user",
            VmScope::Org => "org",
        }
    }
}

/// Sanitize a caller-chosen snapshot name to `[a-z0-9-]`.
pub(super) fn sanitize_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(28));
    for ch in s.trim().chars() {
        if out.len() >= 28 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == '-' || ch == '_' || ch == '.') && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

/// The VM identifier for `key` in `scope`: a hash of the exact key, so no two
/// keys share one. `key` is the person's `sub` (user VM) or home org (org VM).
pub fn vm_id(scope: VmScope, key: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(scope.as_str().as_bytes());
    digest.update([0]);
    digest.update(key.as_bytes());
    let prefix = match scope {
        VmScope::User => "u",
        VmScope::Org => "o",
    };
    format!("{prefix}-{}", hex::encode(&digest.finalize()[..16]))
}

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(super) fn ms_since(t0: Instant) -> f64 {
    (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0
}

fn vm_home_dir() -> PathBuf {
    if let Ok(d) = std::env::var("HANZO_VM_HOME") {
        return PathBuf::from(d);
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(".hanzo")
        .join("vm")
}

pub(super) fn private_dir(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Host memory kept free when a VM boots — delegates to the one shared `AdmissionPolicy`.
pub(super) fn headroom(phys: PhysicalMemory) -> usize {
    AdmissionPolicy::for_host(phys).infra_reserve_bytes
}

/// What the manager asks of the machine it runs on.
pub struct Host {
    /// The person signed in on this machine.
    pub(super) owner: Arc<dyn Fn() -> Option<Owner> + Send + Sync>,
    /// The `hanzo-vm` binary.
    pub(super) vmm: Arc<dyn Fn() -> Option<PathBuf> + Send + Sync>,
    /// Detected host microVM + OS-native GPU profile.
    pub(super) gpu_profile: Arc<dyn Fn() -> VmGpuProfile + Send + Sync>,
    /// Reserve host memory for one VM, refusing when it would leave too little.
    pub(super) reserve: Arc<dyn Fn(&str, usize) -> io::Result<JobReservation> + Send + Sync>,
    /// Capacity of the filesystem under a path.
    pub(super) space: Arc<dyn Fn(&Path) -> io::Result<Space> + Send + Sync>,
    /// The VM data directory: the base image, and `tenants/` beside it.
    pub(super) home: PathBuf,
}

impl Host {
    pub fn local() -> Host {
        Host {
            owner: Arc::new(crate::me::owner),
            vmm: Arc::new(crate::research::discover_hanzo_vm),
            gpu_profile: Arc::new(detect_vm_gpu_profile),
            reserve: Arc::new(|vm_id, bytes| {
                let phys = PhysicalMemory::read_host()?;
                memory_admission::reserve_job(vm_id, bytes, headroom(phys))
            }),
            space: Arc::new(statvfs),
            home: vm_home_dir(),
        }
    }
}

/// Size and free space of one filesystem, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Space {
    pub(super) total: u64,
    pub(super) avail: u64,
}

/// Whether `need` more bytes leave the filesystem at or under
/// [`MAX_DISK_USED_PERCENT`] used.
pub(super) fn fits(space: Space, need: u64) -> bool {
    let used = space.total.saturating_sub(space.avail);
    space.total > 0
        && (used as u128 + need as u128) * 100
            <= space.total as u128 * MAX_DISK_USED_PERCENT as u128
}

#[cfg(unix)]
pub(super) fn statvfs(path: &Path) -> io::Result<Space> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let unit = st.f_frsize as u64;
    Ok(Space {
        total: st.f_blocks as u64 * unit,
        avail: st.f_bavail as u64 * unit,
    })
}

#[cfg(not(unix))]
pub(super) fn statvfs(_: &Path) -> io::Result<Space> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no disk accounting on this host",
    ))
}

/// Bytes a disk image holds on the host, as opposed to the size it presents.
pub(super) fn held(meta: &std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.blocks() * 512
    }
    #[cfg(not(unix))]
    {
        meta.len()
    }
}

/// How far a sparse disk image may still grow: its size less what it holds.
pub(super) fn unfilled(disk: &Path, size: u64) -> u64 {
    let held_now = std::fs::metadata(disk).map(|m| held(&m)).unwrap_or(0);
    size.saturating_sub(held_now)
}

pub(super) fn refuse(status: u16, why: &str) -> Response {
    Response::error(status, why)
}

/// Whether `p` was issued to IAM client `client`: its authorized party when it
/// names one (a client that minted it for somebody else is not the client), else
/// its audience.
fn issued_to(p: &Principal, client: &str) -> bool {
    if p.azp.is_empty() {
        p.aud.iter().any(|a| a == client)
    } else {
        p.azp == client
    }
}

/// Who is calling, once the owner check has passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Caller {
    /// `owner/name`, the address the ledger names a caller by.
    pub(super) label: String,
    pub(super) sub: String,
    /// The person's home org: who pays for what the VM uses.
    pub(super) home: String,
    /// Whether the home org is the org this machine is signed in under.
    pub(super) machine_org: bool,
    /// Whether the person is an admin or owner of the home org.
    pub(super) org_admin: bool,
}

impl Caller {
    /// The machine's own socket carries no bearer: the caller is the owner.
    pub(super) fn of_socket(label: &str, owner: &Owner) -> Caller {
        Caller {
            label: label.to_string(),
            sub: owner.sub.clone(),
            home: owner.org.clone(),
            machine_org: true,
            org_admin: false,
        }
    }

    /// A verified token is served only when it is an access token for the person
    /// who owns this machine, minted for the client they signed in through.
    pub(super) fn of_token(p: &Principal, owner: &Owner) -> Result<Caller, Response> {
        if p.token_type != "access-token" {
            return Err(refuse(401, "not an access token"));
        }
        if !p.class.is_empty() {
            return Err(refuse(403, "a machine credential cannot drive a VM"));
        }
        if p.imp {
            return Err(refuse(403, "an impersonated token cannot drive a VM"));
        }
        if p.acted {
            return Err(refuse(403, "a token minted for an actor cannot drive a VM"));
        }
        if p.scope.split_whitespace().any(|s| s == "ai:inference") {
            return Err(refuse(403, "a delegated inference token cannot drive a VM"));
        }
        if !issued_to(p, &owner.client) {
            return Err(refuse(
                403,
                "the token was not issued to this machine's sign-in client",
            ));
        }
        if p.sub.is_empty() || p.sub != owner.sub {
            return Err(refuse(
                403,
                "this machine's VMs serve the person signed in on it",
            ));
        }
        let Some(home) = p.home_org() else {
            return Err(refuse(403, "the token names no home org"));
        };
        Ok(Caller {
            label: p.label(),
            sub: p.sub.clone(),
            home: home.org.clone(),
            machine_org: home.org == owner.org,
            org_admin: home.role.eq_ignore_ascii_case("admin")
                || home.role.eq_ignore_ascii_case("owner"),
        })
    }

    pub(super) fn vm_id(&self, scope: VmScope) -> Result<String, Response> {
        match scope {
            VmScope::User => Ok(vm_id(scope, &self.sub)),
            VmScope::Org if self.machine_org => Ok(vm_id(scope, &self.home)),
            VmScope::Org => Err(refuse(
                403,
                "the org VM is for the org this machine is signed in under",
            )),
        }
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct EnsureReq {
    pub(super) scope: Option<String>,
    pub(super) cpus: Option<u32>,
    pub(super) memory_mb: Option<u64>,
    pub(super) disk_mb: Option<u64>,
    #[serde(default)]
    pub(super) allow_net: bool,
    /// Guest ports to publish; hanzod picks the host port of each.
    #[serde(default)]
    pub(super) ports: Vec<u16>,
    /// Optional OS-native GPU mode (`auto` | `none` | `metal` | `cuda` | `rocm` | `vulkan` | `wgpu` | `vfio`).
    pub(super) gpu: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct ScopeReq {
    pub(super) scope: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct ExecReq {
    pub(super) scope: Option<String>,
    #[serde(default)]
    pub(super) argv: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct SnapshotReq {
    pub(super) scope: Option<String>,
    pub(super) name: Option<String>,
}

pub(super) fn parse<T: DeserializeOwned + Default>(body: &[u8]) -> Result<T, Response> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    serde_json::from_slice(body).map_err(|e| refuse(400, &format!("invalid JSON: {e}")))
}

pub(super) fn scope_of(raw: Option<&str>) -> Result<VmScope, Response> {
    VmScope::parse(raw).map_err(|e| refuse(400, e))
}

/// A boot request inside the ceilings.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Plan {
    pub(super) cpus: u32,
    pub(super) memory_mb: u64,
    pub(super) disk_mb: u64,
    pub(super) allow_net: bool,
    pub(super) guest_ports: Vec<u16>,
    pub(super) gpu_mode: String,
    pub(super) gpu_bridge: String,
}

impl Plan {
    pub(super) fn of(req: &EnsureReq, gpu_profile: &VmGpuProfile) -> Result<Plan, String> {
        let cpus = req.cpus.unwrap_or(DEFAULT_CPUS);
        if !(1..=MAX_CPUS).contains(&cpus) {
            return Err(format!("cpus must be 1 to {MAX_CPUS}"));
        }
        let memory_mb = req.memory_mb.unwrap_or(DEFAULT_MEMORY_MB);
        if !(MIN_MEMORY_MB..=MAX_MEMORY_MB).contains(&memory_mb) {
            return Err(format!(
                "memory_mb must be {MIN_MEMORY_MB} to {MAX_MEMORY_MB}"
            ));
        }
        let disk_mb = req.disk_mb.unwrap_or(DEFAULT_DISK_MB);
        if !(MIN_DISK_MB..=MAX_DISK_MB).contains(&disk_mb) {
            return Err(format!("disk_mb must be {MIN_DISK_MB} to {MAX_DISK_MB}"));
        }
        if req.ports.len() > MAX_PORTS {
            return Err(format!("at most {MAX_PORTS} ports"));
        }
        let mut guest_ports = req.ports.clone();
        guest_ports.sort_unstable();
        guest_ports.dedup();
        if guest_ports.len() != req.ports.len() || guest_ports.first() == Some(&0) {
            return Err("ports must be distinct guest ports from 1 to 65535".into());
        }
        let resolved_gpu = resolve_vm_gpu_mode(req.gpu.as_deref(), gpu_profile)?;
        Ok(Plan {
            cpus,
            memory_mb,
            disk_mb,
            allow_net: req.allow_net,
            guest_ports,
            gpu_mode: resolved_gpu.mode,
            gpu_bridge: resolved_gpu.bridge,
        })
    }

    pub(super) fn reserved_bytes(&self) -> usize {
        ((self.memory_mb + VMM_OVERHEAD_MB) * 1024 * 1024) as usize
    }
}

/// The host ports handed to VMs. A port belongs to one VM until its lease drops.
pub(super) struct Ports {
    pub(super) taken: StdMutex<HashMap<u16, String>>,
}

pub(super) struct PortLease {
    registry: Arc<Ports>,
    /// `(host, guest)`.
    pub(super) pairs: Vec<(u16, u16)>,
}

impl Ports {
    pub(super) fn new() -> Arc<Ports> {
        Arc::new(Ports {
            taken: StdMutex::new(HashMap::new()),
        })
    }

    /// Give each guest port a host port from [`HOST_PORTS`] that no VM holds and
    /// `is_free` says nothing else has bound.
    pub(super) fn lease(
        self: &Arc<Self>,
        vm_id: &str,
        guest: &[u16],
        is_free: impl Fn(u16) -> bool,
    ) -> Result<PortLease, String> {
        let mut taken = self.taken.lock().unwrap_or_else(|e| e.into_inner());
        let mut pairs = Vec::with_capacity(guest.len());
        for &g in guest {
            let host = HOST_PORTS
                .clone()
                .find(|p| !taken.contains_key(p) && is_free(*p));
            let Some(host) = host else {
                for (h, _) in &pairs {
                    taken.remove(h);
                }
                return Err("no free host port".into());
            };
            taken.insert(host, vm_id.to_string());
            pairs.push((host, g));
        }
        Ok(PortLease {
            registry: self.clone(),
            pairs,
        })
    }
}

impl Drop for PortLease {
    fn drop(&mut self) {
        let mut taken = self
            .registry
            .taken
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (h, _) in &self.pairs {
            taken.remove(h);
        }
    }
}

pub(super) fn port_is_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// An exclusive lock on one VM's persistent disk, held by hanzod alone: no child
/// of the VMM inherits it. A VMM that outlives hanzod is found through its process
/// group instead ([`vmm_group_alive`]).
pub(super) struct DiskLock {
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) file: std::fs::File,
}

#[cfg(unix)]
impl DiskLock {
    pub(super) fn acquire(path: &Path) -> io::Result<DiskLock> {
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
        Ok(DiskLock { file })
    }
}

#[cfg(unix)]
impl Drop for DiskLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // Explicitly unlock the open file description before closing so a
        // concurrent fork()-before-execve() in another thread cannot hold the
        // flock across the drop boundary and trigger spurious 409s.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(not(unix))]
impl DiskLock {
    pub(super) fn acquire(_: &Path) -> io::Result<DiskLock> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the persistent-disk lock needs a unix host",
        ))
    }
}

/// Start timestamp of `pid` for PID-reuse detection (microseconds since epoch on macOS,
/// clock ticks since boot from `/proc/{pid}/stat` on Linux).
#[cfg(target_os = "macos")]
fn start_ticks(pid: u32) -> Option<u64> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let rc = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    if rc == size {
        Some(
            info.pbi_start_tvsec
                .saturating_mul(1_000_000)
                .saturating_add(info.pbi_start_tvusec),
        )
    } else {
        None
    }
}

#[cfg(not(target_os = "macos"))]
fn start_ticks(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.get(stat.rfind(')')? + 2..)?
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

/// Note which VMM holds the disk: its pid, which is also its process group (it
/// leads one), and when it started.
pub(super) fn record_vmm(tenant: &Path, pid: u32) -> io::Result<()> {
    let ticks = start_ticks(pid)
        .map(|t| format!(" {t}"))
        .unwrap_or_default();
    std::fs::write(tenant.join("vmm.pid"), format!("{pid}{ticks}"))
}

/// Whether a VMM recorded by [`record_vmm`], or anything it started, still runs.
/// The VMM's children share its process group, so the group outlives a killed
/// VMM that left them behind. A live leader with another start time is a stranger
/// that reused the pid.
#[cfg(unix)]
pub(super) fn vmm_group_alive(tenant: &Path) -> bool {
    let Ok(note) = std::fs::read_to_string(tenant.join("vmm.pid")) else {
        return false;
    };
    let mut fields = note.split_whitespace();
    let Some(pid) = fields
        .next()
        .and_then(|v| v.parse::<i32>().ok())
        .filter(|p| *p > 1)
    else {
        return false;
    };
    let recorded = fields.next().and_then(|v| v.parse::<u64>().ok());
    if unsafe { libc::kill(-pid, 0) } != 0
        && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    {
        return false;
    }
    match (start_ticks(pid as u32), recorded) {
        (Some(now), Some(then)) => now == then,
        _ => true,
    }
}

#[cfg(not(unix))]
pub(super) fn vmm_group_alive(_: &Path) -> bool {
    false
}

/// Wait for the process group led by `pid` to empty, for at most `limit`.
#[cfg(unix)]
pub(super) async fn group_gone(pid: u32, limit: Duration) {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        if unsafe { libc::kill(-(pid as i32), 0) } != 0
            && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(not(unix))]
pub(super) async fn group_gone(_: u32, _: Duration) {}

/// Memory snapshots and disk checkpoints a VM's home holds.
pub(super) fn snapshots_held(tenant: &Path) -> usize {
    ["snapshots", "checkpoints"]
        .iter()
        .map(|d| {
            std::fs::read_dir(tenant.join(d))
                .map(|r| r.count())
                .unwrap_or(0)
        })
        .sum()
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! `/v1/vm`: the machine owner's persistent microVMs.
//!
//! The VMM (`hanzo-vm`) is a host process (HIP-1146 §R6.1) and a guest belongs to
//! exactly one owner (§R1): `/v1/vm` serves the person signed in on this machine
//! and nobody else. A caller is served only when its verified token is an access
//! token for a person, minted for the owner's own sign-in client, whose `sub` is
//! the owner's `sub`. Any other principal, including another member of the same
//! org, is refused: serving a second tenant here would be a second sandbox path
//! that skips §R2 admission, which is what the `/v1/sandbox` lease is for.
//!
//! The owner has at most one user VM and one org VM, each keyed on a hash of an
//! IAM identifier that cannot alias: the person's `sub`, and the person's home
//! org (the first `orgs` entry; the `owner` claim names the org of the app the
//! token was minted through, not the person's). Each VM runs with its own
//! `HANZO_VM_HOME` at `<home>/tenants/<vm_id>`, so its disk, checkpoints and
//! snapshots live nowhere else and no name can reach another VM's files.

use crate::auth::Principal;
use crate::ledger::Ledger;
use crate::me::Owner;
use crate::memory_admission::{self, AdmissionPolicy, JobReservation, PhysicalMemory};
use crate::proc;
use crate::table::{Fut, Reply, Standing, Subsystem};
use crate::zap::{Request, Response};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::Mutex;

const DEFAULT_CPUS: u32 = 2;
const DEFAULT_MEMORY_MB: u64 = 1024;
const DEFAULT_DISK_MB: u64 = 8192;
const MAX_CPUS: u32 = 4;
const MIN_MEMORY_MB: u64 = 256;
const MAX_MEMORY_MB: u64 = 8192;
const MIN_DISK_MB: u64 = 1024;
const MAX_DISK_MB: u64 = 32768;
/// Host memory a VMM holds beyond the guest's RAM.
const VMM_OVERHEAD_MB: u64 = 256;
/// Guest ports one VM may publish.
const MAX_PORTS: usize = 8;
/// Memory snapshots plus disk checkpoints one VM may hold on this host.
const MAX_SNAPSHOTS: usize = 4;
/// Host ports a VM's published ports are allocated from: loopback only (the
/// VMM binds 127.0.0.1), above every privileged port, clear of hanzod's 3690,
/// k3s, etcd and the kubelet.
const HOST_PORTS: RangeInclusive<u16> = 24000..=24255;
/// The fullest the host's disk may be once every VM disk has grown to its size
/// and a snapshot is written, in percent. The host's own rule is under 95%.
const MAX_DISK_USED_PERCENT: u64 = 90;
/// The most a stop waits for a command in flight before it answers 409.
const BUSY: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmScope {
    User,
    Org,
}

impl VmScope {
    fn parse(raw: Option<&str>) -> Result<Self, &'static str> {
        match raw.map(str::trim).unwrap_or("user") {
            "" | "user" => Ok(VmScope::User),
            "org" => Ok(VmScope::Org),
            _ => Err("scope must be 'user' or 'org'"),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            VmScope::User => "user",
            VmScope::Org => "org",
        }
    }
}

/// Sanitize a caller-chosen snapshot name to `[a-z0-9-]`.
fn sanitize_segment(s: &str) -> String {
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

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn ms_since(t0: Instant) -> f64 {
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

fn private_dir(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Host memory kept free when a VM boots — delegates to the one shared `AdmissionPolicy`.
fn headroom(phys: PhysicalMemory) -> usize {
    AdmissionPolicy::for_host(phys).infra_reserve_bytes
}

/// What the manager asks of the machine it runs on.
pub struct Host {
    /// The person signed in on this machine.
    owner: Arc<dyn Fn() -> Option<Owner> + Send + Sync>,
    /// The `hanzo-vm` binary.
    vmm: Arc<dyn Fn() -> Option<PathBuf> + Send + Sync>,
    /// Reserve host memory for one VM, refusing when it would leave too little.
    reserve: Arc<dyn Fn(&str, usize) -> io::Result<JobReservation> + Send + Sync>,
    /// Capacity of the filesystem under a path.
    space: Arc<dyn Fn(&Path) -> io::Result<Space> + Send + Sync>,
    /// The VM data directory: the base image, and `tenants/` beside it.
    home: PathBuf,
}

impl Host {
    pub fn local() -> Host {
        Host {
            owner: Arc::new(crate::me::owner),
            vmm: Arc::new(crate::research::discover_hanzo_vm),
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
    total: u64,
    avail: u64,
}

/// Whether `need` more bytes leave the filesystem at or under
/// [`MAX_DISK_USED_PERCENT`] used.
fn fits(space: Space, need: u64) -> bool {
    let used = space.total.saturating_sub(space.avail);
    space.total > 0 && (used as u128 + need as u128) * 100 <= space.total as u128 * MAX_DISK_USED_PERCENT as u128
}

#[cfg(unix)]
fn statvfs(path: &Path) -> io::Result<Space> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let unit = st.f_frsize as u64;
    Ok(Space { total: st.f_blocks as u64 * unit, avail: st.f_bavail as u64 * unit })
}

#[cfg(not(unix))]
fn statvfs(_: &Path) -> io::Result<Space> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "no disk accounting on this host"))
}

/// Bytes a disk image holds on the host, as opposed to the size it presents.
fn held(meta: &std::fs::Metadata) -> u64 {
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
fn unfilled(disk: &Path, size: u64) -> u64 {
    let held_now = std::fs::metadata(disk).map(|m| held(&m)).unwrap_or(0);
    size.saturating_sub(held_now)
}

fn refuse(status: u16, why: &str) -> Response {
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
struct Caller {
    /// `owner/name`, the address the ledger names a caller by.
    label: String,
    sub: String,
    /// The person's home org: who pays for what the VM uses.
    home: String,
    /// Whether the home org is the org this machine is signed in under.
    machine_org: bool,
    /// Whether the person is an admin or owner of the home org.
    org_admin: bool,
}

impl Caller {
    /// The machine's own socket carries no bearer: the caller is the owner.
    fn of_socket(label: &str, owner: &Owner) -> Caller {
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
    fn of_token(p: &Principal, owner: &Owner) -> Result<Caller, Response> {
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
            return Err(refuse(403, "the token was not issued to this machine's sign-in client"));
        }
        if p.sub.is_empty() || p.sub != owner.sub {
            return Err(refuse(403, "this machine's VMs serve the person signed in on it"));
        }
        let Some(home) = p.home_org() else {
            return Err(refuse(403, "the token names no home org"));
        };
        Ok(Caller {
            label: p.label(),
            sub: p.sub.clone(),
            home: home.org.clone(),
            machine_org: home.org == owner.org,
            org_admin: home.role.eq_ignore_ascii_case("admin") || home.role.eq_ignore_ascii_case("owner"),
        })
    }

    fn vm_id(&self, scope: VmScope) -> Result<String, Response> {
        match scope {
            VmScope::User => Ok(vm_id(scope, &self.sub)),
            VmScope::Org if self.machine_org => Ok(vm_id(scope, &self.home)),
            VmScope::Org => Err(refuse(403, "the org VM is for the org this machine is signed in under")),
        }
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct EnsureReq {
    scope: Option<String>,
    cpus: Option<u32>,
    memory_mb: Option<u64>,
    disk_mb: Option<u64>,
    #[serde(default)]
    allow_net: bool,
    /// Guest ports to publish; hanzod picks the host port of each.
    #[serde(default)]
    ports: Vec<u16>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ScopeReq {
    scope: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ExecReq {
    scope: Option<String>,
    #[serde(default)]
    argv: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct SnapshotReq {
    scope: Option<String>,
    name: Option<String>,
}

fn parse<T: DeserializeOwned + Default>(body: &[u8]) -> Result<T, Response> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    serde_json::from_slice(body).map_err(|e| refuse(400, &format!("invalid JSON: {e}")))
}

fn scope_of(raw: Option<&str>) -> Result<VmScope, Response> {
    VmScope::parse(raw).map_err(|e| refuse(400, e))
}

/// A boot request inside the ceilings.
#[derive(Debug, PartialEq, Eq)]
struct Plan {
    cpus: u32,
    memory_mb: u64,
    disk_mb: u64,
    allow_net: bool,
    guest_ports: Vec<u16>,
}

impl Plan {
    fn of(req: &EnsureReq) -> Result<Plan, String> {
        let cpus = req.cpus.unwrap_or(DEFAULT_CPUS);
        if !(1..=MAX_CPUS).contains(&cpus) {
            return Err(format!("cpus must be 1 to {MAX_CPUS}"));
        }
        let memory_mb = req.memory_mb.unwrap_or(DEFAULT_MEMORY_MB);
        if !(MIN_MEMORY_MB..=MAX_MEMORY_MB).contains(&memory_mb) {
            return Err(format!("memory_mb must be {MIN_MEMORY_MB} to {MAX_MEMORY_MB}"));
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
        Ok(Plan { cpus, memory_mb, disk_mb, allow_net: req.allow_net, guest_ports })
    }

    fn reserved_bytes(&self) -> usize {
        ((self.memory_mb + VMM_OVERHEAD_MB) * 1024 * 1024) as usize
    }
}

/// The host ports handed to VMs. A port belongs to one VM until its lease drops.
struct Ports {
    taken: StdMutex<HashMap<u16, String>>,
}

struct PortLease {
    registry: Arc<Ports>,
    /// `(host, guest)`.
    pairs: Vec<(u16, u16)>,
}

impl Ports {
    fn new() -> Arc<Ports> {
        Arc::new(Ports { taken: StdMutex::new(HashMap::new()) })
    }

    /// Give each guest port a host port from [`HOST_PORTS`] that no VM holds and
    /// `is_free` says nothing else has bound.
    fn lease(
        self: &Arc<Self>,
        vm_id: &str,
        guest: &[u16],
        is_free: impl Fn(u16) -> bool,
    ) -> Result<PortLease, String> {
        let mut taken = self.taken.lock().unwrap_or_else(|e| e.into_inner());
        let mut pairs = Vec::with_capacity(guest.len());
        for &g in guest {
            let host = HOST_PORTS.clone().find(|p| !taken.contains_key(p) && is_free(*p));
            let Some(host) = host else {
                for (h, _) in &pairs {
                    taken.remove(h);
                }
                return Err("no free host port".into());
            };
            taken.insert(host, vm_id.to_string());
            pairs.push((host, g));
        }
        Ok(PortLease { registry: self.clone(), pairs })
    }
}

impl Drop for PortLease {
    fn drop(&mut self) {
        let mut taken = self.registry.taken.lock().unwrap_or_else(|e| e.into_inner());
        for (h, _) in &self.pairs {
            taken.remove(h);
        }
    }
}

fn port_is_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

/// An exclusive lock on one VM's persistent disk, held by hanzod alone: no child
/// of the VMM inherits it. A VMM that outlives hanzod is found through its process
/// group instead ([`vmm_group_alive`]).
struct DiskLock {
    #[cfg_attr(not(unix), allow(dead_code))]
    file: std::fs::File,
}

#[cfg(unix)]
impl DiskLock {
    fn acquire(path: &Path) -> io::Result<DiskLock> {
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
    fn acquire(_: &Path) -> io::Result<DiskLock> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "the persistent-disk lock needs a unix host"))
    }
}

/// Start time of `pid` in clock ticks since boot, where `/proc` says.
fn start_ticks(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.get(stat.rfind(')')? + 2..)?.split_whitespace().nth(19)?.parse().ok()
}

/// Note which VMM holds the disk: its pid, which is also its process group (it
/// leads one), and when it started.
fn record_vmm(tenant: &Path, pid: u32) -> io::Result<()> {
    let ticks = start_ticks(pid).map(|t| format!(" {t}")).unwrap_or_default();
    std::fs::write(tenant.join("vmm.pid"), format!("{pid}{ticks}"))
}

/// Whether a VMM recorded by [`record_vmm`], or anything it started, still runs.
/// The VMM's children share its process group, so the group outlives a killed
/// VMM that left them behind. A live leader with another start time is a stranger
/// that reused the pid.
#[cfg(unix)]
fn vmm_group_alive(tenant: &Path) -> bool {
    let Ok(note) = std::fs::read_to_string(tenant.join("vmm.pid")) else {
        return false;
    };
    let mut fields = note.split_whitespace();
    let Some(pid) = fields.next().and_then(|v| v.parse::<i32>().ok()).filter(|p| *p > 1) else {
        return false;
    };
    let recorded = fields.next().and_then(|v| v.parse::<u64>().ok());
    if unsafe { libc::kill(-pid, 0) } != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        return false;
    }
    match (start_ticks(pid as u32), recorded) {
        (Some(now), Some(then)) => now == then,
        _ => true,
    }
}

#[cfg(not(unix))]
fn vmm_group_alive(_: &Path) -> bool {
    false
}

/// Wait for the process group led by `pid` to empty, for at most `limit`.
#[cfg(unix)]
async fn group_gone(pid: u32, limit: Duration) {
    let end = Instant::now() + limit;
    while unsafe { libc::kill(-(pid as i32), 0) } == 0 && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[cfg(not(unix))]
async fn group_gone(_: u32, _: Duration) {}

struct ManagedVm {
    vm_id: String,
    scope: VmScope,
    cpus: u32,
    memory_mb: u64,
    disk_mb: u64,
    allow_net: bool,
    ports: PortLease,
    state: String,
    created_at_ms: u64,
    last_used_ms: u64,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_rpc_id: u64,
    _disk: DiskLock,
    _memory: JobReservation,
}

impl ManagedVm {
    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    async fn rpc(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value, String> {
        let id = self.next_rpc_id;
        self.next_rpc_id += 1;
        let line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))
        .map_err(|e| format!("serialize rpc: {e}"))?;

        self.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| format!("write vm stdin: {e}"))?;
        self.stdin
            .write_all(b"\n")
            .await
            .map_err(|e| format!("write vm newline: {e}"))?;
        self.stdin
            .flush()
            .await
            .map_err(|e| format!("flush vm stdin: {e}"))?;

        let read_fut = async {
            let mut buf = String::new();
            loop {
                buf.clear();
                let n = self
                    .stdout
                    .read_line(&mut buf)
                    .await
                    .map_err(|e| format!("read vm stdout: {e}"))?;
                if n == 0 {
                    return Err("vm closed stdio unexpectedly".into());
                }
                let Ok(v) = serde_json::from_str::<Value>(buf.trim()) else {
                    continue;
                };
                if v.get("id").and_then(|x| x.as_u64()) == Some(id) {
                    if let Some(err) = v.get("error") {
                        let msg = err
                            .get("message")
                            .and_then(|m| m.as_str())
                            .unwrap_or("vm rpc error");
                        return Err(msg.to_string());
                    }
                    return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                }
            }
        };

        let res = tokio::time::timeout(timeout, read_fut)
            .await
            .map_err(|_| format!("vm rpc '{method}' timed out"))??;
        self.last_used_ms = now_ms();
        Ok(res)
    }

    fn summary(&self) -> Value {
        let ports: Vec<Value> = self
            .ports
            .pairs
            .iter()
            .map(|(host, guest)| json!({ "addr": "127.0.0.1", "host": host, "guest": guest }))
            .collect();
        json!({
            "vm_id": self.vm_id,
            "scope": self.scope.as_str(),
            "state": self.state,
            "cpus": self.cpus,
            "memory_mb": self.memory_mb,
            "disk_mb": self.disk_mb,
            "allow_net": self.allow_net,
            "ports": ports,
            "created_at_ms": self.created_at_ms,
            "last_used_ms": self.last_used_ms,
            "pid": self.child.id(),
        })
    }

    /// Close the VMM's stdio and wait for it to exit, killing its whole process
    /// group after five seconds, then wait for the group to empty. Its disk lock,
    /// host ports and memory are released after it is gone.
    async fn shutdown(mut self) {
        let pid = self.child.id();
        drop(self.stdin);
        if tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await.is_err() {
            // The leader is not yet reaped, so its pid cannot belong to anyone else.
            #[cfg(unix)]
            if let Some(pid) = pid {
                unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
            }
            let _ = self.child.kill().await;
        }
        if let Some(pid) = pid {
            group_gone(pid, Duration::from_secs(3)).await;
        }
    }
}

/// The one place a VM id's VMM lives. Its lock is held across boot, every command
/// and stop, so two requests for one VM never run a VMM each.
struct Slot {
    sub: String,
    vm: Mutex<Option<ManagedVm>>,
    /// The last summary, for a listing while a command holds the lock.
    last: StdMutex<Value>,
}

/// The running VM in `g`, dropping one whose VMM has exited.
fn live(g: &mut Option<ManagedVm>) -> Option<&mut ManagedVm> {
    if g.as_mut().is_some_and(|v| !v.is_alive()) {
        *g = None;
    }
    g.as_mut()
}

pub struct VmManager {
    ledger: Arc<Ledger>,
    host: Host,
    ports: Arc<Ports>,
    slots: StdMutex<HashMap<String, Arc<Slot>>>,
}

impl VmManager {
    pub fn new(ledger: Arc<Ledger>) -> Arc<Self> {
        Self::on(ledger, Host::local())
    }

    fn on(ledger: Arc<Ledger>, host: Host) -> Arc<Self> {
        Arc::new(Self {
            ledger,
            host,
            ports: Ports::new(),
            slots: StdMutex::new(HashMap::new()),
        })
    }

    fn slot(&self, vm_id: &str, sub: &str) -> Arc<Slot> {
        let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        slots
            .entry(vm_id.to_string())
            .or_insert_with(|| {
                Arc::new(Slot { sub: sub.to_string(), vm: Mutex::new(None), last: StdMutex::new(Value::Null) })
            })
            .clone()
    }

    fn find(&self, vm_id: &str) -> Option<Arc<Slot>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner()).get(vm_id).cloned()
    }

    fn tenant_home(&self, vm_id: &str) -> PathBuf {
        self.host.home.join("tenants").join(vm_id)
    }

    /// Record usage: `who` is the caller's address, `owner` the person whose usage
    /// it is and `payer` the home org that pays for it.
    fn usage(&self, caller: &Caller, action: &str, vm_id: &str, scope: VmScope, extra: Value) {
        let mut detail = json!({ "owner": caller.sub, "payer": caller.home, "scope": scope.as_str() });
        if let (Some(d), Value::Object(e)) = (detail.as_object_mut(), extra) {
            d.extend(e);
        }
        self.ledger.record_with(&caller.label, action, vm_id, detail);
    }

    /// Refuse `need` more bytes of disk when they would leave the host's root
    /// filesystem, or the one under `tenant`, more than [`MAX_DISK_USED_PERCENT`] used.
    fn room(&self, tenant: &Path, need: u64) -> Result<(), Response> {
        let mut at = vec![tenant];
        if cfg!(unix) {
            at.push(Path::new("/"));
        }
        for path in at {
            let space = (self.host.space)(path).map_err(|e| refuse(503, &format!("host disk: {e}")))?;
            if !fits(space, need) {
                return Err(refuse(507, "the host disk would pass its fill limit"));
            }
        }
        Ok(())
    }

    /// The most the VM disks on this host may still grow by: this VM's image at
    /// `size` (its present size when `None`) plus every other VM's image.
    fn growth(&self, vm_id: &str, size: Option<u64>) -> u64 {
        let image = |id: &str| self.tenant_home(id).join("disks").join(format!("{id}.ext4"));
        let mine = image(vm_id);
        let present = std::fs::metadata(&mine).map(|m| m.len()).unwrap_or(0);
        let own = unfilled(&mine, size.unwrap_or(0).max(present));
        let others: u64 = std::fs::read_dir(self.host.home.join("tenants"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|id| id != vm_id)
            .map(|id| {
                let img = image(&id);
                let len = std::fs::metadata(&img).map(|m| m.len()).unwrap_or(0);
                unfilled(&img, len)
            })
            .sum();
        own.saturating_add(others)
    }

    /// Stop every VM that belongs to somebody other than `sub`: the machine has
    /// changed hands and a VM belongs to its owner alone.
    async fn reap_strangers(&self, sub: &str) {
        let strangers: Vec<Arc<Slot>> = self
            .slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| s.sub != sub)
            .cloned()
            .collect();
        for s in strangers {
            if let Ok(mut g) = tokio::time::timeout(Duration::from_secs(5), s.vm.lock()).await {
                if let Some(vm) = g.take() {
                    let id = vm.vm_id.clone();
                    let ran_ms = now_ms().saturating_sub(vm.created_at_ms);
                    vm.shutdown().await;
                    self.ledger.record_with(&s.sub, "vm.reap", &id, json!({ "owner": s.sub, "ran_ms": ran_ms }));
                }
            }
        }
    }

    /// Leave a running VM for `vm_id` in `g`, booting it when there is none.
    /// Every boot, whoever asks (ensure or exec), passes the same admission.
    async fn up(
        &self,
        g: &mut Option<ManagedVm>,
        caller: &Caller,
        scope: VmScope,
        vm_id: &str,
        req: &EnsureReq,
    ) -> Result<Value, Response> {
        let plan = Plan::of(req).map_err(|e| refuse(400, &e))?;
        if let Some(vm) = live(g) {
            let mut meta;
            if vm.state == "paused" {
                let t0 = Instant::now();
                vm.rpc("resume", json!({}), Duration::from_secs(5))
                    .await
                    .map_err(|e| refuse(500, &format!("resume failed: {e}")))?;
                vm.state = "running".into();
                meta = vm.summary();
                meta["resumed"] = json!(true);
                meta["resume_ms"] = json!(ms_since(t0));
            } else {
                meta = vm.summary();
                meta["resumed"] = json!(false);
            }
            meta["reused"] = json!(true);
            return Ok(meta);
        }

        let kernel = self.host.home.join("Image");
        let rootfs = self.host.home.join("rootfs.ext4");
        if !kernel.is_file() || !rootfs.is_file() {
            return Err(refuse(503, "the hanzo-vm base image is not installed (run `hanzo-vm init`)"));
        }
        let Some(vm_bin) = (self.host.vmm)() else {
            return Err(refuse(503, "hanzo-vm binary not found on PATH or ~/.local/bin"));
        };
        if let Err(e) = proc::owned_by_us_alone(&vm_bin) {
            return Err(refuse(403, &e.to_string()));
        }
        self.reap_strangers(&caller.sub).await;

        let tenant = self.tenant_home(vm_id);
        private_dir(&self.host.home.join("tenants"))
            .and_then(|_| private_dir(&tenant))
            .map_err(|e| refuse(500, &format!("vm home: {e}")))?;
        let disk = DiskLock::acquire(&tenant.join("disk.lock")).map_err(|e| match e.kind() {
            io::ErrorKind::WouldBlock => refuse(409, "another process holds this VM's disk"),
            _ => refuse(503, &format!("vm disk lock: {e}")),
        })?;
        if vmm_group_alive(&tenant) {
            return Err(refuse(409, "a VMM from an earlier run still holds this VM's disk"));
        }
        self.room(&tenant, self.growth(vm_id, Some(plan.disk_mb * 1024 * 1024)))?;
        let ports = self
            .ports
            .lease(vm_id, &plan.guest_ports, port_is_free)
            .map_err(|e| refuse(409, &e))?;
        let memory = (self.host.reserve)(vm_id, plan.reserved_bytes())
            .map_err(|e| refuse(503, &format!("host memory: {e}")))?;

        let t0 = Instant::now();
        let mut cmd = proc::bg_tokio_cmd(&vm_bin);
        cmd.env("HANZO_VM_HOME", &tenant);
        cmd.args(["run", "--stdio"]);
        cmd.arg(format!("--persist={vm_id}"));
        cmd.arg(format!("--cpus={}", plan.cpus));
        cmd.arg(format!("--memory={}", plan.memory_mb));
        cmd.arg(format!("--disk-size={}", plan.disk_mb));
        cmd.arg(format!("--kernel={}", kernel.display()));
        cmd.arg(format!("--rootfs={}", rootfs.display()));
        if plan.allow_net {
            cmd.arg("--allow-net");
        }
        for (host, guest) in &ports.pairs {
            cmd.arg(format!("--port={host}:{guest}"));
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|e| refuse(500, &format!("spawn hanzo-vm: {e}")))?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill().await;
            return Err(refuse(500, "hanzo-vm stdio unavailable"));
        };
        if let Some(pid) = child.id() {
            if let Err(e) = record_vmm(&tenant, pid) {
                #[cfg(unix)]
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
                let _ = child.kill().await;
                return Err(refuse(500, &format!("vm record: {e}")));
            }
        }
        let mut reader = BufReader::new(stdout);

        // Wait for guest `ready` notification over stdio JSON-RPC.
        let ready_fut = async {
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader
                    .read_line(&mut line)
                    .await
                    .map_err(|e| format!("read ready: {e}"))?;
                if n == 0 {
                    return Err("hanzo-vm exited before ready".to_string());
                }
                if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                    if v.get("method").and_then(|m| m.as_str()) == Some("ready") {
                        return Ok(());
                    }
                }
            }
        };
        if let Err(e) = tokio::time::timeout(Duration::from_secs(30), ready_fut)
            .await
            .map_err(|_| "hanzo-vm timed out waiting for guest ready".to_string())
            .and_then(|r| r)
        {
            let _ = child.kill().await;
            return Err(refuse(500, &e));
        }

        let now = now_ms();
        let vm = ManagedVm {
            vm_id: vm_id.to_string(),
            scope,
            cpus: plan.cpus,
            memory_mb: plan.memory_mb,
            disk_mb: plan.disk_mb,
            allow_net: plan.allow_net,
            ports,
            state: "running".into(),
            created_at_ms: now,
            last_used_ms: now,
            child,
            stdin,
            stdout: reader,
            next_rpc_id: 1,
            _disk: disk,
            _memory: memory,
        };
        let mut meta = vm.summary();
        meta["reused"] = json!(false);
        meta["resumed"] = json!(false);
        meta["boot_ms"] = json!(ms_since(t0));
        *g = Some(vm);
        self.usage(
            caller,
            "vm.ensure",
            vm_id,
            scope,
            json!({ "cpus": plan.cpus, "memory_mb": plan.memory_mb, "disk_mb": plan.disk_mb }),
        );
        Ok(meta)
    }

    async fn ensure(&self, caller: &Caller, req: &Request) -> Result<Value, Response> {
        let body: EnsureReq = parse(&req.body)?;
        let scope = scope_of(body.scope.as_deref())?;
        let id = caller.vm_id(scope)?;
        let slot = self.slot(&id, &caller.sub);
        let mut g = slot.vm.lock().await;
        let meta = self.up(&mut g, caller, scope, &id, &body).await?;
        *slot.last.lock().unwrap_or_else(|e| e.into_inner()) = meta.clone();
        Ok(json!({ "ok": true, "vm": meta }))
    }

    async fn exec(&self, caller: &Caller, req: &Request) -> Result<Value, Response> {
        let body: ExecReq = parse(&req.body)?;
        if body.argv.is_empty() {
            return Err(refuse(400, "argv must not be empty"));
        }
        let scope = scope_of(body.scope.as_deref())?;
        let id = caller.vm_id(scope)?;
        let slot = self.slot(&id, &caller.sub);
        let mut g = slot.vm.lock().await;
        let meta = self.up(&mut g, caller, scope, &id, &EnsureReq::default()).await?;
        let Some(vm) = g.as_mut() else {
            return Err(refuse(500, "vm is not running"));
        };
        let t0 = Instant::now();
        let res = vm
            .rpc("exec", json!({ "argv": body.argv }), Duration::from_secs(300))
            .await
            .map_err(|e| refuse(500, &e))?;
        let exec_ms = ms_since(t0);
        self.usage(
            caller,
            "vm.exec",
            &id,
            scope,
            json!({ "exec_ms": exec_ms, "cmd": body.argv[0], "cpus": vm.cpus, "memory_mb": vm.memory_mb }),
        );
        Ok(json!({
            "ok": true,
            "vm_id": id,
            "reused": meta["reused"],
            "resumed": meta["resumed"],
            "exec_ms": exec_ms,
            "result": res,
        }))
    }

    async fn pause_or_resume(&self, caller: &Caller, req: &Request, pause: bool) -> Result<Value, Response> {
        let body: ScopeReq = parse(&req.body)?;
        let scope = scope_of(body.scope.as_deref())?;
        let id = caller.vm_id(scope)?;
        let Some(slot) = self.find(&id) else {
            return Err(refuse(404, "vm is not running"));
        };
        let mut g = slot.vm.lock().await;
        let Some(vm) = live(&mut g) else {
            return Err(refuse(404, "vm is not running"));
        };
        let (method, state, action) = if pause {
            ("pause", "paused", "vm.pause")
        } else {
            ("resume", "running", "vm.resume")
        };
        let t0 = Instant::now();
        vm.rpc(method, json!({}), Duration::from_secs(5)).await.map_err(|e| refuse(500, &e))?;
        vm.state = state.into();
        let ms = ms_since(t0);
        self.usage(caller, action, &id, scope, json!({}));
        let key = if pause { "pause_ms" } else { "resume_ms" };
        Ok(json!({ "ok": true, "vm_id": id, "state": state, key: ms }))
    }

    async fn snapshot(&self, caller: &Caller, req: &Request) -> Result<Value, Response> {
        let body: SnapshotReq = parse(&req.body)?;
        let scope = scope_of(body.scope.as_deref())?;
        let id = caller.vm_id(scope)?;
        let Some(slot) = self.find(&id) else {
            return Err(refuse(404, "vm is not running"));
        };
        let mut g = slot.vm.lock().await;
        let Some(vm) = live(&mut g) else {
            return Err(refuse(404, "vm is not running"));
        };
        let tenant = self.tenant_home(&id);
        if snapshots_held(&tenant) >= MAX_SNAPSHOTS {
            return Err(refuse(409, &format!("a VM holds at most {MAX_SNAPSHOTS} snapshots and checkpoints; delete the VM to clear them")));
        }
        let image = tenant.join("disks").join(format!("{id}.ext4"));
        let image_held = std::fs::metadata(&image).map(|m| held(&m)).unwrap_or(0);
        let snapshot = (vm.memory_mb * 1024 * 1024).max(image_held);
        self.room(&tenant, snapshot.saturating_add(self.growth(&id, None)))?;
        let name = body
            .name
            .as_deref()
            .map(sanitize_segment)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| now_ms().to_string());
        let snap_dir = tenant.join("snapshots").join(&name);
        private_dir(&tenant.join("snapshots")).map_err(|e| refuse(500, &format!("snapshots dir: {e}")))?;
        let t0 = Instant::now();
        // Live memory+device snapshot where the backend has one; disk checkpoint otherwise.
        let kind = match vm
            .rpc("snapshot", json!({ "dir": snap_dir.display().to_string() }), Duration::from_secs(30))
            .await
        {
            Ok(_) => {
                let _ = vm.rpc("resume", json!({}), Duration::from_secs(5)).await;
                vm.state = "running".into();
                "memory+device"
            }
            Err(_) => {
                vm.rpc("checkpoint", json!({ "name": name }), Duration::from_secs(60))
                    .await
                    .map_err(|e| refuse(500, &e))?;
                "disk-checkpoint"
            }
        };
        let ms = ms_since(t0);
        self.usage(caller, "vm.snapshot", &id, scope, json!({ "name": name, "kind": kind }));
        Ok(json!({ "ok": true, "vm_id": id, "snapshot": name, "kind": kind, "snapshot_ms": ms }))
    }

    async fn stop(&self, caller: &Caller, req: &Request) -> Result<Value, Response> {
        let body: ScopeReq = parse(&req.body)?;
        let scope = scope_of(body.scope.as_deref())?;
        let id = caller.vm_id(scope)?;
        if let Some(slot) = self.find(&id) {
            let mut g = tokio::time::timeout(BUSY, slot.vm.lock())
                .await
                .map_err(|_| refuse(409, "a command is still running in the VM; stop it again when it ends"))?;
            if let Some(vm) = g.take() {
                let ran_ms = now_ms().saturating_sub(vm.created_at_ms);
                vm.shutdown().await;
                self.usage(caller, "vm.stop", &id, scope, json!({ "ran_ms": ran_ms }));
            }
        }
        Ok(json!({ "ok": true, "vm_id": id, "state": "stopped", "disk_preserved": true }))
    }

    /// Remove a VM and everything it holds: its disk, memory snapshots and
    /// checkpoints. The user VM is its person's to delete; the org VM, an admin's.
    async fn delete(&self, caller: &Caller, req: &Request) -> Result<Value, Response> {
        let body: ScopeReq = parse(&req.body)?;
        let scope = scope_of(body.scope.as_deref())?;
        let id = caller.vm_id(scope)?;
        if scope == VmScope::Org && !caller.org_admin {
            return Err(refuse(403, "only an org admin may delete the org VM"));
        }
        let slot = self.slot(&id, &caller.sub);
        let mut g = tokio::time::timeout(BUSY, slot.vm.lock())
            .await
            .map_err(|_| refuse(409, "a command is still running in the VM; delete it again when it ends"))?;
        if let Some(vm) = g.take() {
            vm.shutdown().await;
        }
        let tenant = self.tenant_home(&id);
        let existed = tenant.exists();
        if existed {
            let held = DiskLock::acquire(&tenant.join("disk.lock")).map_err(|e| match e.kind() {
                io::ErrorKind::WouldBlock => refuse(409, "another process holds this VM's disk"),
                _ => refuse(500, &format!("vm disk lock: {e}")),
            })?;
            std::fs::remove_dir_all(&tenant).map_err(|e| refuse(500, &format!("delete vm: {e}")))?;
            drop(held);
        }
        *slot.last.lock().unwrap_or_else(|e| e.into_inner()) = Value::Null;
        self.usage(caller, "vm.delete", &id, scope, json!({ "existed": existed }));
        Ok(json!({ "ok": true, "vm_id": id, "deleted": existed }))
    }

    async fn list(&self, caller: &Caller) -> Value {
        let mut items = Vec::new();
        for scope in [VmScope::User, VmScope::Org] {
            let Ok(id) = caller.vm_id(scope) else { continue };
            let Some(slot) = self.find(&id) else { continue };
            let held = slot.vm.try_lock();
            match held {
                Ok(mut g) => {
                    if let Some(vm) = live(&mut g) {
                        items.push(vm.summary());
                    }
                }
                Err(_) => {
                    let mut last = slot.last.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    if !last.is_null() {
                        last["state"] = json!("busy");
                        items.push(last);
                    }
                }
            };
        }
        json!({
            "ok": true,
            "hanzo_vm_installed": (self.host.vmm)().is_some(),
            "principal": caller.label,
            "vms": items,
        })
    }

    /// Who may call: the person signed in on this machine, nobody else.
    async fn admit(&self, who: &str, standing: &Standing<'_>) -> Result<Caller, Response> {
        if matches!(standing, Standing::Open) {
            return Err(refuse(401, "a bearer is required for VM operations"));
        }
        let owner = self.host.owner.clone();
        let owner = tokio::task::spawn_blocking(move || owner()).await.ok().flatten();
        let Some(owner) = owner else {
            return Err(refuse(403, "nobody is signed in on this machine; /v1/vm serves the person who is"));
        };
        match standing {
            Standing::Token(p) => Caller::of_token(p, &owner),
            Standing::Socket => Ok(Caller::of_socket(who, &owner)),
            Standing::Open => unreachable!("an open request is refused above"),
        }
    }

    async fn serve(&self, who: &str, standing: Standing<'_>, req: Request) -> Response {
        let path = req.path().to_string();
        let method = req.method.to_ascii_uppercase();

        if method == "GET" && path == "/v1/vm/health" {
            return Response::json(
                200,
                &json!({
                    "ok": true,
                    "hanzo_vm_installed": (self.host.vmm)().is_some(),
                    "kvm_available": Path::new("/dev/kvm").exists(),
                }),
            );
        }

        let caller = match self.admit(who, &standing).await {
            Ok(c) => c,
            Err(r) => {
                self.ledger.record_with(who, "vm.denied", &path, json!({ "status": r.status }));
                return r;
            }
        };

        let out = match (method.as_str(), path.as_str()) {
            ("GET", "/v1/vm") => Ok(self.list(&caller).await),
            ("POST", "/v1/vm/ensure") => self.ensure(&caller, &req).await,
            ("POST", "/v1/vm/exec") => self.exec(&caller, &req).await,
            ("POST", "/v1/vm/pause") => self.pause_or_resume(&caller, &req, true).await,
            ("POST", "/v1/vm/resume") => self.pause_or_resume(&caller, &req, false).await,
            ("POST", "/v1/vm/snapshot") => self.snapshot(&caller, &req).await,
            ("POST", "/v1/vm/stop") => self.stop(&caller, &req).await,
            ("DELETE", "/v1/vm") => self.delete(&caller, &req).await,
            _ => Err(refuse(
                404,
                "no such /v1/vm route (use GET /v1/vm, POST /v1/vm/{ensure,exec,pause,resume,snapshot,stop}, DELETE /v1/vm)",
            )),
        };
        match out {
            Ok(v) => Response::json(200, &v),
            Err(r) => r,
        }
    }
}

/// Memory snapshots and disk checkpoints a VM's home holds.
fn snapshots_held(tenant: &Path) -> usize {
    ["snapshots", "checkpoints"]
        .iter()
        .map(|d| std::fs::read_dir(tenant.join(d)).map(|r| r.count()).unwrap_or(0))
        .sum()
}

impl Subsystem for VmManager {
    fn name(&self) -> &'static str {
        "vm"
    }

    fn prefix(&self) -> &'static str {
        "/v1/vm"
    }

    fn resident(&self) -> bool {
        true
    }

    fn start(&self) -> Fut<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn stop(&self) -> Fut<'_, ()> {
        Box::pin(async {
            let all: Vec<Arc<Slot>> = self
                .slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect();
            for slot in all {
                if let Ok(mut g) = tokio::time::timeout(Duration::from_secs(5), slot.vm.lock()).await {
                    if let Some(vm) = g.take() {
                        vm.shutdown().await;
                    }
                }
            }
        })
    }

    /// A label alone does not say who stands behind a request; `/v1/vm` decides
    /// on the token's claims and answers only through `frame_for`.
    fn frame<'a>(&'a self, _who: &'a str, _req: Request) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async { Ok(Reply::Whole(refuse(401, "a verified principal is required for VM operations"))) })
    }

    fn frame_for<'a>(
        &'a self,
        who: &'a str,
        standing: Standing<'a>,
        req: Request,
    ) -> Fut<'a, io::Result<Reply>> {
        Box::pin(async move { Ok(Reply::Whole(self.serve(who, standing, req).await)) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> Owner {
        Owner { sub: "user-1".into(), org: "hanzo".into(), client: "hanzo-cli".into() }
    }

    fn person(sub: &str, owner_claim: &str, name: &str, home: &str, role: &str) -> Principal {
        Principal {
            owner: owner_claim.into(),
            name: name.into(),
            sub: sub.into(),
            aud: vec!["hanzo-cli".into()],
            azp: "hanzo-cli".into(),
            token_type: "access-token".into(),
            class: String::new(),
            scope: "openid".into(),
            imp: false,
            acted: false,
            orgs: vec![crate::auth::OrgRef { org: home.into(), role: role.into() }],
        }
    }

    fn the_owner() -> Principal {
        person("user-1", "hanzo", "z", "hanzo", "member")
    }

    fn status(r: Result<Caller, Response>) -> u16 {
        r.unwrap_err().status
    }

    #[test]
    fn user_vms_key_on_the_subject_and_never_on_the_label() {
        // Two people who share the label `lux/alice` through a shared app.
        let a = person("sub-a", "lux", "alice", "acme", "member");
        let b = person("sub-b", "lux", "alice", "zoo", "member");
        assert_eq!(a.label(), b.label());
        let (ca, cb) = (
            Caller::of_token(&a, &Owner { sub: "sub-a".into(), org: "acme".into(), client: "hanzo-cli".into() }).unwrap(),
            Caller::of_token(&b, &Owner { sub: "sub-b".into(), org: "zoo".into(), client: "hanzo-cli".into() }).unwrap(),
        );
        assert_ne!(ca.vm_id(VmScope::User).unwrap(), cb.vm_id(VmScope::User).unwrap());
        // The same person under another label is the same VM.
        assert_eq!(vm_id(VmScope::User, "sub-a"), ca.vm_id(VmScope::User).unwrap());
        // A user VM is never an org VM, and an org VM keys on the org alone.
        assert_ne!(vm_id(VmScope::User, "acme"), vm_id(VmScope::Org, "acme"));
        assert_ne!(vm_id(VmScope::Org, "acme"), vm_id(VmScope::Org, "acme-x"));
        assert_ne!(vm_id(VmScope::Org, "acme-x"), vm_id(VmScope::Org, "ACME-X"));
        let id = vm_id(VmScope::User, "sub-a");
        assert!(id.starts_with("u-") && id.len() == 34 && id[2..].chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn only_the_person_who_owns_the_machine_is_served() {
        assert!(Caller::of_token(&the_owner(), &owner()).is_ok());
        // Another person, even in the owner's own org.
        assert_eq!(status(Caller::of_token(&person("user-2", "hanzo", "z", "hanzo", "admin"), &owner())), 403);
        // The owner's label under another subject (a namesake from another org).
        assert_eq!(status(Caller::of_token(&person("user-9", "hanzo", "z", "acme", "owner"), &owner())), 403);
        // No subject at all.
        assert_eq!(status(Caller::of_token(&person("", "hanzo", "z", "hanzo", "member"), &Owner { sub: "".into(), ..owner() })), 403);
    }

    #[test]
    fn a_token_must_be_a_person_access_token_for_the_owners_client() {
        let mut p = the_owner();
        p.token_type = "id-token".into();
        assert_eq!(status(Caller::of_token(&p, &owner())), 401);
        p.token_type = String::new();
        assert_eq!(status(Caller::of_token(&p, &owner())), 401);

        for class in ["application", "service-account"] {
            let mut m = the_owner();
            m.class = class.into();
            assert_eq!(status(Caller::of_token(&m, &owner())), 403, "{class}");
        }

        let mut imp = the_owner();
        imp.imp = true;
        assert_eq!(status(Caller::of_token(&imp, &owner())), 403);

        let mut acted = the_owner();
        acted.acted = true;
        assert_eq!(status(Caller::of_token(&acted, &owner())), 403);

        let mut confined = the_owner();
        confined.scope = "openid ai:inference".into();
        assert_eq!(status(Caller::of_token(&confined, &owner())), 403);

        let mut other_client = the_owner();
        other_client.aud = vec!["some-third-party-app".into()];
        other_client.azp = String::new();
        assert_eq!(status(Caller::of_token(&other_client, &owner())), 403);
        // A third party's token minted with the owner's client as its resource.
        let mut minted_by_another = the_owner();
        minted_by_another.azp = "some-third-party-app".into();
        assert_eq!(status(Caller::of_token(&minted_by_another, &owner())), 403);
        let mut no_aud = the_owner();
        no_aud.aud = vec![];
        no_aud.azp = String::new();
        assert_eq!(status(Caller::of_token(&no_aud, &owner())), 403);
        // Without an authorized party the audience decides.
        let mut by_aud = the_owner();
        by_aud.azp = String::new();
        assert!(Caller::of_token(&by_aud, &owner()).is_ok());

        let mut homeless = the_owner();
        homeless.orgs = vec![];
        assert_eq!(status(Caller::of_token(&homeless, &owner())), 403);
    }

    #[test]
    fn the_org_vm_is_the_home_org_of_the_machine_and_not_the_apps_org() {
        // The `owner` claim is the app's org: it does not make the org VM.
        let via_shared_app = person("user-1", "lux", "z", "acme", "member");
        let c = Caller::of_token(&via_shared_app, &owner()).unwrap();
        assert_eq!(c.home, "acme");
        assert_eq!(c.vm_id(VmScope::Org).unwrap_err().status, 403);
        assert!(c.vm_id(VmScope::User).is_ok());

        // Home org equal to the machine's org: an org VM, with no pooled-org list.
        let c = Caller::of_token(&the_owner(), &owner()).unwrap();
        assert_eq!(c.vm_id(VmScope::Org).unwrap(), vm_id(VmScope::Org, "hanzo"));
        let admin_org = Owner { org: "admin".into(), ..owner() };
        let c = Caller::of_token(&person("user-1", "admin", "z", "admin", "owner"), &admin_org).unwrap();
        assert!(c.vm_id(VmScope::Org).is_ok());
    }

    #[test]
    fn the_socket_and_a_token_resolve_to_the_same_home_org_and_payer() {
        // Signed in through a shared `lux` app, the person's home org is `acme`:
        // the vault yields `acme`, as the token's `orgs[0]` does.
        let o = Owner { sub: "user-1".into(), org: "acme".into(), client: "lux-cli".into() };
        let mut p = person("user-1", "lux", "z", "acme", "member");
        p.aud = vec!["lux-cli".into()];
        p.azp = "lux-cli".into();
        let by_token = Caller::of_token(&p, &o).unwrap();
        let by_socket = Caller::of_socket("lux/z", &o);
        assert_eq!((by_token.home.as_str(), by_token.machine_org), ("acme", true));
        assert_eq!((by_socket.home.clone(), by_socket.machine_org), (by_token.home.clone(), by_token.machine_org));
        assert_eq!(by_socket.vm_id(VmScope::Org).unwrap(), by_token.vm_id(VmScope::Org).unwrap());
        assert_ne!(by_socket.vm_id(VmScope::Org).unwrap(), vm_id(VmScope::Org, "lux"));
    }

    #[test]
    fn only_an_org_admin_claim_makes_an_org_admin() {
        let admin = |role: &str| Caller::of_token(&person("user-1", "hanzo", "z", "hanzo", role), &owner()).unwrap().org_admin;
        assert!(admin("admin") && admin("Owner"));
        assert!(!admin("member") && !admin(""));
        // The bare socket carries no token, so no admin claim.
        assert!(!Caller::of_socket("hanzo/z", &owner()).org_admin);
    }

    #[test]
    fn a_boot_request_stays_inside_the_ceilings() {
        let plan = Plan::of(&EnsureReq::default()).unwrap();
        assert_eq!((plan.cpus, plan.memory_mb, plan.disk_mb), (2, 1024, 8192));
        let ask = |f: &dyn Fn(&mut EnsureReq)| {
            let mut r = EnsureReq::default();
            f(&mut r);
            Plan::of(&r)
        };
        assert!(ask(&|r| r.cpus = Some(4)).is_ok());
        assert!(ask(&|r| r.cpus = Some(5)).is_err());
        assert!(ask(&|r| r.cpus = Some(0)).is_err());
        assert!(ask(&|r| r.memory_mb = Some(8192)).is_ok());
        assert!(ask(&|r| r.memory_mb = Some(16384)).is_err());
        assert!(ask(&|r| r.disk_mb = Some(32768)).is_ok());
        assert!(ask(&|r| r.disk_mb = Some(131072)).is_err());
        assert!(ask(&|r| r.ports = vec![1, 2, 3, 4, 5, 6, 7, 8, 9]).is_err());
        assert!(ask(&|r| r.ports = vec![80, 80]).is_err());
        assert!(ask(&|r| r.ports = vec![0]).is_err());
        assert!(ask(&|r| r.ports = vec![80, 8080]).is_ok());
    }

    #[test]
    fn one_caller_can_name_two_vms_and_no_more() {
        let c = Caller::of_token(&the_owner(), &owner()).unwrap();
        let ids: Vec<String> = [VmScope::User, VmScope::Org].iter().map(|s| c.vm_id(*s).unwrap()).collect();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn a_disk_fits_while_it_stays_at_or_under_ninety_percent() {
        let gib = 1u64 << 30;
        let s = Space { total: 100 * gib, avail: 20 * gib };
        assert!(fits(s, 10 * gib));
        assert!(!fits(s, 10 * gib + 1));
        assert!(!fits(Space { total: 100 * gib, avail: 5 * gib }, 0));
        assert!(!fits(Space { total: 0, avail: 0 }, 0));
        assert!(fits(Space { total: 100 * gib, avail: 100 * gib }, 90 * gib));
        assert!(!fits(Space { total: 100 * gib, avail: 100 * gib }, 90 * gib + 1));
        assert!(!fits(s, u64::MAX), "no overflow into a pass");
    }

    #[test]
    fn the_host_reports_the_space_under_a_path() {
        let d = tempfile::tempdir().unwrap();
        let s = statvfs(d.path()).unwrap();
        assert!(s.total > 0 && s.avail <= s.total);
        assert!(statvfs(&d.path().join("missing")).is_err());
    }

    #[test]
    fn a_sparse_disk_may_still_grow_by_what_it_does_not_hold() {
        let d = tempfile::tempdir().unwrap();
        let img = d.path().join("x.ext4");
        let f = std::fs::File::create(&img).unwrap();
        f.set_len(8 << 30).unwrap();
        let grow = unfilled(&img, 8 << 30);
        assert!(grow > (8 << 30) - (1 << 20), "{grow}");
        assert_eq!(unfilled(&d.path().join("none"), 5), 5);
    }

    #[test]
    fn headroom_matches_shared_admission_policy() {
        let p = PhysicalMemory {
            total_bytes: 64 << 30,
            available_bytes: 64 << 30,
            swap_used_bytes: 0,
        };
        assert_eq!(headroom(p), AdmissionPolicy::for_host(p).infra_reserve_bytes);
        let z = PhysicalMemory {
            total_bytes: 0,
            available_bytes: 0,
            swap_used_bytes: 0,
        };
        assert_eq!(headroom(z), 0);
    }

    #[test]
    fn host_ports_are_loopback_service_free_and_never_privileged() {
        assert!(*HOST_PORTS.start() >= 1024);
        for known in [22u16, 80, 443, 2379, 2380, 3690, 6443, 8080, 10250, 10255, 36930] {
            assert!(!HOST_PORTS.contains(&known), "{known} is a service port");
        }
        assert!(HOST_PORTS.count() >= 2 * MAX_PORTS);
    }

    #[test]
    fn host_ports_are_allocated_not_chosen_and_never_shared() {
        let reg = Ports::new();
        let a = reg.lease("u-a", &[8080, 3000], |_| true).unwrap();
        let b = reg.lease("o-b", &[8080], |_| true).unwrap();
        let hosts: Vec<u16> = a.pairs.iter().chain(&b.pairs).map(|p| p.0).collect();
        let mut uniq = hosts.clone();
        uniq.sort_unstable();
        uniq.dedup();
        assert_eq!(uniq.len(), 3);
        assert!(hosts.iter().all(|h| HOST_PORTS.contains(h)));
        // The guest port is the caller's; the host port never is.
        assert_eq!(a.pairs.iter().map(|p| p.1).collect::<Vec<_>>(), [8080, 3000]);

        // A port something else holds is skipped.
        let first = *HOST_PORTS.start();
        let c = reg.lease("u-c", &[1], |p| p != first + 3).unwrap();
        assert!(!c.pairs.iter().any(|p| p.0 == first + 3));

        // A lease that cannot be filled takes nothing, and a dropped lease frees its ports.
        let before = reg.taken.lock().unwrap().len();
        assert!(reg.lease("u-d", &[1, 2], |_| false).is_err());
        assert_eq!(reg.taken.lock().unwrap().len(), before);
        drop(a);
        assert_eq!(reg.taken.lock().unwrap().len(), before - 2);
    }

    #[test]
    fn a_port_already_bound_on_loopback_is_not_free() {
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = held.local_addr().unwrap().port();
        assert!(!port_is_free(port));
        drop(held);
        assert!(port_is_free(port));
    }

    #[test]
    fn the_disk_lock_refuses_a_second_holder_and_no_child_inherits_it() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("disk.lock");
        let first = DiskLock::acquire(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let flags = unsafe { libc::fcntl(first.file.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0 && (flags & libc::FD_CLOEXEC) != 0, "disk.lock fd must carry FD_CLOEXEC");
        }
        assert_eq!(DiskLock::acquire(&path).err().unwrap().kind(), io::ErrorKind::WouldBlock);

        // A child started while the lock is held does not keep it.
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let mut cmd = proc::bg_tokio_cmd("sleep");
            cmd.arg("30").kill_on_drop(true);
            let mut child = cmd.spawn().unwrap();
            drop(first);
            assert!(DiskLock::acquire(&path).is_ok(), "the child inherited the disk lock");
            child.kill().await.unwrap();
        });
    }

    /// A process group left running, and the note a VMM would have left for it.
    fn leave_group(dir: &Path, leader_exits: bool) -> std::process::Child {
        let mut cmd = proc::bg_std_cmd("sh");
        cmd.args(["-c", if leader_exits { "sleep 30 &" } else { "sleep 30 & wait" }]);
        let mut child = cmd.spawn().unwrap();
        record_vmm(dir, child.id()).unwrap();
        if leader_exits {
            child.wait().unwrap();
        }
        // Give the shell time to start its child.
        std::thread::sleep(Duration::from_millis(200));
        child
    }

    fn end_group(mut leader: std::process::Child) {
        let pid = leader.id() as i32;
        unsafe { libc::kill(-pid, libc::SIGKILL) };
        let _ = leader.wait();
        for _ in 0..250 {
            if unsafe { libc::kill(-pid, 0) } != 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_vmm_group_left_running_is_found_whether_or_not_its_leader_lives() {
        let d = tempfile::tempdir().unwrap();
        assert!(!vmm_group_alive(d.path()), "no note, no VMM");

        // The leader is gone and its child runs on.
        let leader = leave_group(d.path(), true);
        assert!(vmm_group_alive(d.path()));
        end_group(leader);
        assert!(!vmm_group_alive(d.path()));

        // The leader and its child both run.
        let leader = leave_group(d.path(), false);
        assert!(vmm_group_alive(d.path()));
        end_group(leader);
        assert!(!vmm_group_alive(d.path()));

        // A live process that merely has the recorded pid, started at another time, is a stranger.
        let leader = leave_group(d.path(), false);
        std::fs::write(d.path().join("vmm.pid"), format!("{} 1", leader.id())).unwrap();
        assert!(!vmm_group_alive(d.path()));
        end_group(leader);

        std::fs::write(d.path().join("vmm.pid"), "garbage").unwrap();
        assert!(!vmm_group_alive(d.path()));
    }

    #[test]
    fn a_requested_checkpoint_name_cannot_leave_the_vm() {
        assert_eq!(sanitize_segment("../../u-victim-main"), "u-victim-main");
        assert_eq!(sanitize_segment("a/b"), "ab");
    }

    #[test]
    fn from_is_not_a_field() {
        let r: Result<EnsureReq, _> = serde_json::from_str(r#"{"from":"u-0123-main"}"#);
        assert!(r.is_err());
        let r: Result<EnsureReq, _> = serde_json::from_str(r#"{"ports":["8080:80"]}"#);
        assert!(r.is_err(), "a caller names a guest port, never a host port");
    }

    // The tests below run the manager against a stand-in VMM: a script that speaks
    // the stdio protocol and boots nothing.
    mod running {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        const FAKE_VMM: &str = r#"#!/bin/sh
printf '%s\n' "$$" >> "$HANZO_VM_HOME/boots"
printf '%s\n' "$@" > "$HANZO_VM_HOME/argv"
printf '%s\n' '{"jsonrpc":"2.0","method":"ready"}'
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  printf '{"jsonrpc":"2.0","id":%s,"result":{}}\n' "$id"
done
"#;

        struct Rig {
            _dir: tempfile::TempDir,
            home: PathBuf,
            mgr: Arc<VmManager>,
            owner: Arc<StdMutex<Owner>>,
            ledger_path: PathBuf,
            memory_ok: Arc<std::sync::atomic::AtomicBool>,
            space: Arc<StdMutex<Space>>,
        }

        fn rig() -> Rig {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().join("vm");
            std::fs::create_dir_all(&home).unwrap();
            std::fs::write(home.join("Image"), b"k").unwrap();
            std::fs::write(home.join("rootfs.ext4"), b"r").unwrap();
            let vmm = dir.path().join("hanzo-vm");
            std::fs::write(&vmm, FAKE_VMM).unwrap();
            std::fs::set_permissions(&vmm, std::fs::Permissions::from_mode(0o700)).unwrap();
            let owner = Arc::new(StdMutex::new(super::owner()));
            let memory_ok = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let memory_ledger = dir.path().join("memory.json");
            let space = Arc::new(StdMutex::new(Space { total: 1 << 40, avail: 900 << 30 }));
            let (o, ok, sp) = (owner.clone(), memory_ok.clone(), space.clone());
            let host = Host {
                owner: Arc::new(move || Some(o.lock().unwrap().clone())),
                vmm: Arc::new(move || Some(vmm.clone())),
                reserve: Arc::new(move |id, bytes| {
                    if !ok.load(std::sync::atomic::Ordering::SeqCst) {
                        return Err(io::Error::new(io::ErrorKind::OutOfMemory, "headroom"));
                    }
                    memory_admission::reserve_job_at(memory_ledger.clone(), id, bytes, 0, None)
                }),
                space: Arc::new(move |_| Ok(*sp.lock().unwrap())),
                home: home.clone(),
            };
            let ledger_path = dir.path().join("ledger");
            let mgr = VmManager::on(Arc::new(Ledger::open(ledger_path.clone())), host);
            Rig { _dir: dir, home, mgr, owner, ledger_path, memory_ok, space }
        }

        fn call(m: &str, path: &str, body: Value) -> Request {
            Request {
                method: m.into(),
                target: path.into(),
                headers: vec![],
                body: if body.is_null() { vec![] } else { serde_json::to_vec(&body).unwrap() },
            }
        }

        async fn send(mgr: &VmManager, p: &Principal, m: &str, path: &str, body: Value) -> (u16, Value) {
            let who = p.label();
            let Reply::Whole(r) = mgr.frame_for(&who, Standing::Token(p), call(m, path, body)).await.unwrap() else {
                panic!("whole reply")
            };
            (r.status, serde_json::from_slice(&r.body).unwrap_or(Value::Null))
        }

        fn pid_alive(pid: i64) -> bool {
            unsafe { libc::kill(pid as i32, 0) == 0 }
        }

        fn boots(home: &Path, vm_id: &str) -> usize {
            std::fs::read_to_string(home.join("tenants").join(vm_id).join("boots"))
                .map(|s| s.lines().count())
                .unwrap_or(0)
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn concurrent_ensures_boot_one_vmm_with_its_own_home_and_no_from() {
            let r = rig();
            let p = the_owner();
            let id = vm_id(VmScope::User, "user-1");
            let ask = || send(&r.mgr, &p, "POST", "/v1/vm/ensure", json!({ "ports": [8080] }));
            let (a, b, c) = tokio::join!(ask(), ask(), ask());
            for (status, _) in [&a, &b, &c] {
                assert_eq!(*status, 200);
            }
            assert_eq!(boots(&r.home, &id), 1, "three ensures, one VMM");
            let pids: Vec<i64> = [&a, &b, &c].iter().map(|x| x.1["vm"]["pid"].as_i64().unwrap()).collect();
            assert!(pids.iter().all(|p| *p == pids[0]));
            assert_eq!([&a, &b, &c].iter().filter(|x| x.1["vm"]["reused"] == false).count(), 1);

            let argv = std::fs::read_to_string(r.home.join("tenants").join(&id).join("argv")).unwrap();
            assert!(argv.contains(&format!("--persist={id}")));
            assert!(!argv.contains("--from"));
            let host = a.1["vm"]["ports"][0]["host"].as_u64().unwrap() as u16;
            assert!(HOST_PORTS.contains(&host));
            assert!(argv.contains(&format!("--port={host}:8080")));
            assert!(argv.contains(&format!("--kernel={}", r.home.join("Image").display())));
            assert_eq!(a.1["vm"]["ports"][0]["addr"], "127.0.0.1");

            send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn from_is_refused_before_anything_boots() {
            let r = rig();
            let (s, body) = send(&r.mgr, &the_owner(), "POST", "/v1/vm/ensure", json!({ "from": "u-victim-main" })).await;
            assert_eq!(s, 400, "{body}");
            assert!(!r.home.join("tenants").exists());
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn stop_returns_only_when_the_vmm_has_exited() {
            let r = rig();
            let p = the_owner();
            let (_, up) = send(&r.mgr, &p, "POST", "/v1/vm/ensure", Value::Null).await;
            let pid = up["vm"]["pid"].as_i64().unwrap();
            assert!(pid_alive(pid));
            let (s, _) = send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
            assert_eq!(s, 200);
            assert!(!pid_alive(pid), "stop answered while the VMM still ran");
            // Stopping again is a no-op, and the next ensure boots a fresh VMM on the same disk.
            assert_eq!(send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await.0, 200);
            let (s, again) = send(&r.mgr, &p, "POST", "/v1/vm/ensure", Value::Null).await;
            assert_eq!(s, 200);
            assert_eq!(again["vm"]["reused"], false);
            send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_second_process_on_the_same_disk_is_refused() {
            let r = rig();
            let id = vm_id(VmScope::User, "user-1");
            let tenant = r.home.join("tenants").join(&id);
            std::fs::create_dir_all(&tenant).unwrap();
            let _held = DiskLock::acquire(&tenant.join("disk.lock")).unwrap();
            let (s, _) = send(&r.mgr, &the_owner(), "POST", "/v1/vm/ensure", Value::Null).await;
            assert_eq!(s, 409);
            assert_eq!(boots(&r.home, &id), 0);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn exec_boots_inside_the_same_admission_as_ensure() {
            let r = rig();
            let p = the_owner();
            r.memory_ok.store(false, std::sync::atomic::Ordering::SeqCst);
            let (s, body) = send(&r.mgr, &p, "POST", "/v1/vm/exec", json!({ "argv": ["true"] })).await;
            assert_eq!(s, 503, "{body}");
            assert!(body["error"].as_str().unwrap().contains("host memory"));
            assert_eq!(boots(&r.home, &vm_id(VmScope::User, "user-1")), 0);

            r.memory_ok.store(true, std::sync::atomic::Ordering::SeqCst);
            let (s, body) = send(&r.mgr, &p, "POST", "/v1/vm/exec", json!({ "argv": ["true"] })).await;
            assert_eq!(s, 200, "{body}");
            let (s, _) = send(&r.mgr, &p, "POST", "/v1/vm/ensure", json!({ "cpus": 16 })).await;
            assert_eq!(s, 400, "the ceiling holds whether or not the VM is up");
            send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn nobody_but_the_owner_reaches_a_vm_and_the_refusal_is_recorded() {
            let r = rig();
            for who in [
                person("user-2", "hanzo", "z", "hanzo", "admin"),
                person("user-9", "lux", "z", "hanzo", "owner"),
            ] {
                let (s, _) = send(&r.mgr, &who, "POST", "/v1/vm/ensure", Value::Null).await;
                assert_eq!(s, 403);
                let (s, _) = send(&r.mgr, &who, "GET", "/v1/vm", Value::Null).await;
                assert_eq!(s, 403);
            }
            let mut machine = the_owner();
            machine.class = "application".into();
            assert_eq!(send(&r.mgr, &machine, "POST", "/v1/vm/exec", json!({ "argv": ["id"] })).await.0, 403);
            assert!(!r.home.join("tenants").exists());
            let log = std::fs::read_to_string(&r.ledger_path).unwrap();
            assert!(log.lines().filter(|l| l.contains("vm.denied")).count() >= 5);

            // Without a bearer on loopback HTTP: refused, never the owner.
            let Reply::Whole(open) = r.mgr.frame_for("hanzo/z", Standing::Open, call("POST", "/v1/vm/ensure", Value::Null)).await.unwrap() else { panic!() };
            assert_eq!(open.status, 401);
            // The label-only door answers nothing.
            let Reply::Whole(bare) = r.mgr.frame("hanzo/z", call("GET", "/v1/vm", Value::Null)).await.unwrap() else { panic!() };
            assert_eq!(bare.status, 401);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn nobody_signed_in_serves_nobody() {
            let r = rig();
            let host_none = Host {
                owner: Arc::new(|| None),
                vmm: r.mgr.host.vmm.clone(),
                reserve: r.mgr.host.reserve.clone(),
                space: r.mgr.host.space.clone(),
                home: r.home.clone(),
            };
            let mgr = VmManager::on(Arc::new(Ledger::open(r.ledger_path.clone())), host_none);
            let (s, _) = send(&mgr, &the_owner(), "POST", "/v1/vm/ensure", Value::Null).await;
            assert_eq!(s, 403);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_vm_whose_owner_has_changed_is_stopped_before_the_next_boots() {
            let r = rig();
            let (_, up) = send(&r.mgr, &the_owner(), "POST", "/v1/vm/ensure", Value::Null).await;
            let pid = up["vm"]["pid"].as_i64().unwrap();
            assert!(pid_alive(pid));

            *r.owner.lock().unwrap() = Owner { sub: "user-2".into(), org: "acme".into(), client: "hanzo-cli".into() };
            let next = person("user-2", "acme", "bob", "acme", "member");
            let (s, _) = send(&r.mgr, &next, "POST", "/v1/vm/ensure", Value::Null).await;
            assert_eq!(s, 200);
            assert!(!pid_alive(pid), "the previous owner's VMM outlived the hand-over");
            let (_, list) = send(&r.mgr, &next, "GET", "/v1/vm", Value::Null).await;
            assert_eq!(list["vms"].as_array().unwrap().len(), 1);
            send(&r.mgr, &next, "POST", "/v1/vm/stop", Value::Null).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn delete_removes_the_disk_snapshots_and_checkpoints_and_the_org_vm_needs_an_admin() {
            let r = rig();
            let member = the_owner();
            let admin = person("user-1", "hanzo", "z", "hanzo", "admin");
            let user_id = vm_id(VmScope::User, "user-1");
            let org_id = vm_id(VmScope::Org, "hanzo");

            for scope in ["user", "org"] {
                let (s, body) = send(&r.mgr, &member, "POST", "/v1/vm/ensure", json!({ "scope": scope })).await;
                assert_eq!(s, 200, "{body}");
            }
            for id in [&user_id, &org_id] {
                let t = r.home.join("tenants").join(id);
                std::fs::create_dir_all(t.join("snapshots/s1")).unwrap();
                std::fs::create_dir_all(t.join("checkpoints")).unwrap();
                std::fs::write(t.join("checkpoints/c1.ext4"), b"x").unwrap();
                std::fs::create_dir_all(t.join("disks")).unwrap();
                std::fs::write(t.join("disks").join(format!("{id}.ext4")), b"d").unwrap();
            }

            // A member may delete their own user VM, not the org's.
            let (s, _) = send(&r.mgr, &member, "DELETE", "/v1/vm", json!({ "scope": "org" })).await;
            assert_eq!(s, 403);
            assert!(r.home.join("tenants").join(&org_id).join("snapshots/s1").exists());
            let (s, body) = send(&r.mgr, &member, "DELETE", "/v1/vm", json!({ "scope": "user" })).await;
            assert_eq!((s, &body["deleted"]), (200, &json!(true)));
            assert!(!r.home.join("tenants").join(&user_id).exists());
            // The other VM's files are untouched by that delete.
            assert!(r.home.join("tenants").join(&org_id).join("disks").exists());

            let (s, _) = send(&r.mgr, &admin, "DELETE", "/v1/vm", json!({ "scope": "org" })).await;
            assert_eq!(s, 200);
            assert!(!r.home.join("tenants").join(&org_id).exists());
            // Deleting what is not there says so.
            let (_, body) = send(&r.mgr, &member, "DELETE", "/v1/vm", Value::Null).await;
            assert_eq!(body["deleted"], false);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn snapshots_land_under_the_vm_and_are_counted() {
            let r = rig();
            let p = the_owner();
            let id = vm_id(VmScope::User, "user-1");
            send(&r.mgr, &p, "POST", "/v1/vm/ensure", Value::Null).await;
            let (s, body) = send(&r.mgr, &p, "POST", "/v1/vm/snapshot", json!({ "name": "../../u-victim-main" })).await;
            assert_eq!(s, 200, "{body}");
            assert_eq!(body["snapshot"], "u-victim-main");
            let tenant = r.home.join("tenants").join(&id);
            for i in 0..MAX_SNAPSHOTS {
                std::fs::create_dir_all(tenant.join("snapshots").join(format!("held-{i}"))).unwrap();
            }
            let (s, _) = send(&r.mgr, &p, "POST", "/v1/vm/snapshot", Value::Null).await;
            assert_eq!(s, 409);
            send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn usage_names_the_owner_and_the_payer_and_exec_is_recorded() {
            let r = rig();
            let p = person("user-1", "lux", "z", "hanzo", "member");
            send(&r.mgr, &p, "POST", "/v1/vm/exec", json!({ "argv": ["make", "-j4", "secret-arg"] })).await;
            send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
            let lines: Vec<Value> = std::fs::read_to_string(&r.ledger_path)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            let actions: Vec<&str> = lines.iter().map(|l| l["action"].as_str().unwrap()).collect();
            assert_eq!(actions, ["vm.ensure", "vm.exec", "vm.stop"]);
            for l in &lines {
                assert_eq!(l["owner"], "user-1");
                assert_eq!(l["payer"], "hanzo");
                assert_eq!(l["who"], "lux/z");
            }
            assert_eq!(lines[1]["cmd"], "make");
            assert!(lines[1]["exec_ms"].is_number());
            assert!(lines[2]["ran_ms"].is_number());
            assert!(!lines.iter().any(|l| l.to_string().contains("secret-arg")), "arguments are never recorded");
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_vmm_left_by_an_earlier_run_refuses_a_second_boot_until_it_ends() {
            let r = rig();
            let id = vm_id(VmScope::User, "user-1");
            let tenant = r.home.join("tenants").join(&id);
            std::fs::create_dir_all(&tenant).unwrap();
            let orphan = leave_group(&tenant, true);
            let (s, body) = send(&r.mgr, &the_owner(), "POST", "/v1/vm/ensure", Value::Null).await;
            assert_eq!(s, 409, "{body}");
            assert_eq!(boots(&r.home, &id), 0);
            end_group(orphan);
            let (s, body) = send(&r.mgr, &the_owner(), "POST", "/v1/vm/ensure", Value::Null).await;
            assert_eq!(s, 200, "{body}");
            // The VMM is recorded as the one holding the disk.
            let note = std::fs::read_to_string(tenant.join("vmm.pid")).unwrap();
            assert_eq!(note.split_whitespace().next().unwrap(), body["vm"]["pid"].to_string());
            send(&r.mgr, &the_owner(), "POST", "/v1/vm/stop", Value::Null).await;
            assert!(!vmm_group_alive(&tenant));
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_boot_that_would_fill_the_host_disk_is_refused() {
            let r = rig();
            let p = the_owner();
            let gib = 1u64 << 30;
            // 100 GiB filesystem, 12 GiB free: an 8 GiB disk would take it to 96% used.
            *r.space.lock().unwrap() = Space { total: 100 * gib, avail: 12 * gib };
            let (s, body) = send(&r.mgr, &p, "POST", "/v1/vm/ensure", json!({ "disk_mb": 8192 })).await;
            assert_eq!(s, 507, "{body}");
            assert_eq!(boots(&r.home, &vm_id(VmScope::User, "user-1")), 0);
            // 1 GiB of disk fits: 88 + 1 is 89% used.
            let (s, body) = send(&r.mgr, &p, "POST", "/v1/vm/ensure", json!({ "disk_mb": 1024 })).await;
            assert_eq!(s, 200, "{body}");
            send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;

            // An unreadable filesystem is not a passing one.
            let unreadable = Host {
                owner: r.mgr.host.owner.clone(),
                vmm: r.mgr.host.vmm.clone(),
                reserve: r.mgr.host.reserve.clone(),
                space: Arc::new(|_| Err(io::Error::other("no statvfs"))),
                home: r.home.clone(),
            };
            let mgr = VmManager::on(Arc::new(Ledger::open(r.ledger_path.clone())), unreadable);
            assert_eq!(send(&mgr, &p, "POST", "/v1/vm/ensure", Value::Null).await.0, 503);
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn growing_a_persisted_disk_and_other_vms_disks_count_against_the_host() {
            let r = rig();
            let p = the_owner();
            let gib = 1u64 << 30;
            let id = vm_id(VmScope::User, "user-1");
            let sparse = |vm: &str, size: u64| {
                let dir = r.home.join("tenants").join(vm).join("disks");
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::File::create(dir.join(format!("{vm}.ext4"))).unwrap().set_len(size).unwrap();
            };
            // 100 GiB filesystem, 50 GiB used. This VM's disk is an 8 GiB sparse image.
            *r.space.lock().unwrap() = Space { total: 100 * gib, avail: 50 * gib };
            sparse(&id, 8 * gib);
            // The same size again needs the 8 GiB it has not yet filled: 58% used.
            let (s, body) = send(&r.mgr, &p, "POST", "/v1/vm/ensure", json!({ "disk_mb": 8192 })).await;
            assert_eq!(s, 200, "{body}");
            send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
            // Growing it to 32 GiB needs 32 GiB: 82% used, still fine.
            assert_eq!(send(&r.mgr, &p, "POST", "/v1/vm/ensure", json!({ "disk_mb": 32768 })).await.0, 200);
            send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
            // The org VM's image may still grow by 30 GiB: this boot now takes it to 90% plus.
            sparse(&vm_id(VmScope::Org, "hanzo"), 30 * gib);
            let (s, _) = send(&r.mgr, &p, "POST", "/v1/vm/ensure", json!({ "disk_mb": 32768 })).await;
            assert_eq!(s, 507);
            let (s, _) = send(&r.mgr, &p, "POST", "/v1/vm/ensure", json!({ "disk_mb": 8192 })).await;
            assert_eq!(s, 200, "a smaller disk still fits beside it");
            send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_snapshot_that_would_fill_the_host_disk_is_refused() {
            let r = rig();
            let p = the_owner();
            let gib = 1u64 << 30;
            send(&r.mgr, &p, "POST", "/v1/vm/ensure", json!({ "memory_mb": 4096 })).await;
            // 4 GiB of guest memory would be written: 100 GiB filesystem at 87 GiB used goes to 91%.
            *r.space.lock().unwrap() = Space { total: 100 * gib, avail: 13 * gib };
            let (s, body) = send(&r.mgr, &p, "POST", "/v1/vm/snapshot", Value::Null).await;
            assert_eq!(s, 507, "{body}");
            *r.space.lock().unwrap() = Space { total: 100 * gib, avail: 20 * gib };
            let (s, body) = send(&r.mgr, &p, "POST", "/v1/vm/snapshot", Value::Null).await;
            assert_eq!(s, 200, "{body}");
            send(&r.mgr, &p, "POST", "/v1/vm/stop", Value::Null).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_token_minted_for_an_actor_is_refused() {
            let r = rig();
            let mut p = the_owner();
            p.acted = true;
            let (s, _) = send(&r.mgr, &p, "POST", "/v1/vm/ensure", Value::Null).await;
            assert_eq!(s, 403);
            assert!(!r.home.join("tenants").exists());
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn a_malformed_body_never_falls_back_to_the_user_vm() {
            let r = rig();
            let who = the_owner().label();
            let p = the_owner();
            let req = Request {
                method: "POST".into(),
                target: "/v1/vm/stop".into(),
                headers: vec![],
                body: br#"{"scope":"org""#.to_vec(),
            };
            let Reply::Whole(resp) = r.mgr.frame_for(&who, Standing::Token(&p), req).await.unwrap() else { panic!() };
            assert_eq!(resp.status, 400);
        }
    }
}

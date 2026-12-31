// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Persistent PID/identity manifest, PID-reuse-safe adoption verification,
//! drift detection, and quorum-gated rolling upgrade policy for detached
//! `SystemVm` (`k3s-node`) instances across zero-downtime `hanzod` restarts.

use crate::pins;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;
use std::path::{Path, PathBuf};

/// Schema version for on-disk `SystemVmStateManifest` files.
pub const STATE_SCHEMA_VERSION: u32 = 1;

/// Canonical production state directory for detached VM manifests on Linux.
#[allow(dead_code)]
pub const CANONICAL_STATE_DIR: &str = "/var/lib/hanzo/vm";

/// On-disk state manifest written atomically when `hanzod` spawns a `SystemVm`
/// (e.g. `/var/lib/hanzo/vm/k3s-node.state.json`) so the next `hanzod` process
/// can verify process identity (`pid` + Linux `start_ticks`) and adopt the live
/// VM in-place with zero downtime to k3s or running pods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemVmStateManifest {
    pub version: u32,
    pub name: String,
    pub pid: u32,
    /// Linux `/proc/<pid>/stat` field 22 (`starttime` in clock ticks) to defeat PID reuse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_ticks: Option<u64>,
    pub vm_binary_path: PathBuf,
    pub vm_binary_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k3s_version: Option<String>,
    pub args_hash: String,
    pub socket_path: PathBuf,
    pub started_at_ms: u64,
    #[serde(default)]
    pub detached: bool,
}

#[cfg(target_os = "linux")]
fn dir_writable(dir: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    if let Ok(c) = CString::new(dir.as_os_str().as_bytes()) {
        return unsafe { libc::access(c.as_ptr(), libc::W_OK | libc::X_OK) == 0 };
    }
    false
}

/// Resolve the manifest file path for `name`.
///
/// Precedence:
/// 1. Explicit `HANZO_K3S_VM_STATE_FILE` override (when non-empty).
/// 2. Canonical `/var/lib/hanzo/vm/<name>.state.json` on Linux production hosts
///    when `home` is the default system-VM directory and `/var/lib/hanzo` (or
///    `/var/lib/hanzo/vm`) is writable by this user.
/// 3. `<home>/<name>.state.json` (used in unit tests, macOS, and unprivileged user mode).
pub fn state_manifest_path(home: &Path, name: &str) -> PathBuf {
    if let Ok(raw) = std::env::var("HANZO_K3S_VM_STATE_FILE") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(target_os = "linux")]
    {
        let is_default_home = home
            .to_str()
            .is_some_and(|s| s.ends_with("/.hanzo/vm/system"));
        if is_default_home {
            let vm_dir = Path::new(CANONICAL_STATE_DIR);
            let var_lib = Path::new("/var/lib/hanzo");
            if (vm_dir.is_dir() && dir_writable(vm_dir))
                || (var_lib.is_dir() && dir_writable(var_lib))
            {
                return vm_dir.join(format!("{name}.state.json"));
            }
        }
    }
    home.join(format!("{name}.state.json"))
}

/// Atomically persist `manifest` with `0o600` permissions and `sync_all`.
pub fn write_manifest_atomic(path: &Path, manifest: &SystemVmStateManifest) -> io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
    }
    let bytes = serde_json::to_vec_pretty(manifest).map_err(io::Error::other)?;
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = path.with_file_name(tmp_name);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let res = (|| {
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(&bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Read a persisted state manifest, returning `Ok(None)` when absent.
pub fn read_manifest(path: &Path) -> io::Result<Option<SystemVmStateManifest>> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let parsed: SystemVmStateManifest = serde_json::from_slice(&bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(Some(parsed))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Best-effort removal of a state manifest file.
pub fn remove_manifest(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// Parse `(process_state, start_ticks)` from a Linux `/proc/<pid>/stat` line.
///
/// Correctly handles arbitrary `comm` strings containing spaces or parentheses
/// by slicing after the last `')'`. After `')'`, field 0 is process state
/// (`R`/`S`/`D`/`Z`/`X`) and field 19 is `starttime` (1-based proc(5) field 22).
#[allow(dead_code)]
pub fn parse_proc_stat_start_ticks(stat_text: &str) -> Option<(char, u64)> {
    let rparen = stat_text.rfind(')')?;
    let rest = stat_text.get(rparen + 1..)?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let start_ticks = fields.nth(18)?.parse::<u64>().ok()?;
    Some((state, start_ticks))
}

/// Read `(process_state, start_ticks)` for `pid` from `/proc/<pid>/stat` on Linux.
#[cfg(target_os = "linux")]
pub fn read_proc_stat_start_ticks(pid: u32) -> Option<(char, u64)> {
    if pid == 0 {
        return None;
    }
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_start_ticks(&raw)
}

#[cfg(not(target_os = "linux"))]
pub fn read_proc_stat_start_ticks(_pid: u32) -> Option<(char, u64)> {
    None
}

/// Verify that a NUL-separated `/proc/<pid>/cmdline` belongs to the recorded VM
/// (either a direct `hanzo-vm run --persist=<name>` ELF invocation or a script
/// wrapper invoking `vm_binary_path` with `--persist=<name>`).
#[allow(dead_code)]
pub fn cmdline_matches_vm(cmdline: &[u8], expected_name: &str, vm_binary_path: &Path) -> bool {
    if super::cmdline_holds_persist_disk(cmdline, expected_name) {
        return true;
    }
    let args: Vec<&str> = cmdline
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| std::str::from_utf8(s).ok())
        .collect();
    if args.is_empty() {
        return false;
    }
    let expected_bin = vm_binary_path.to_str().unwrap_or("");
    let expected_base = vm_binary_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let matches_binary = args.iter().take(2).any(|a| {
        (!expected_bin.is_empty() && *a == expected_bin)
            || (!expected_base.is_empty()
                && Path::new(a)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|b| b == expected_base || b == "hanzo-vm" || b == "hanzo-vm.bin"))
    });
    if !matches_binary {
        return false;
    }
    if expected_name.is_empty() {
        return args.iter().any(|a| *a == "--no-copy-rootfs");
    }
    let eq_flag = format!("--persist={expected_name}");
    args.iter().enumerate().any(|(i, a)| {
        *a == eq_flag || (*a == "--persist" && args.get(i + 1).copied() == Some(expected_name))
    })
}

/// Result of checking whether a persisted manifest corresponds to a live,
/// adoptable `k3s-node` VM process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdoptionCheck {
    /// Process is alive, non-zombie, `start_ticks` matches, and cmdline matches.
    Alive,
    /// PID does not exist (process exited or never existed).
    Dead,
    /// Process is a zombie/dead (`Z`/`X`/`x`) awaiting reap.
    Zombie,
    /// PID was reused by a different process (`start_ticks` differs).
    StartTicksMismatch { expected: u64, actual: u64 },
    /// Process command line does not match the recorded VM binary/persist name.
    CmdlineMismatch,
}

/// Pure identity verification against `/proc/<pid>/stat` and `/proc/<pid>/cmdline`.
#[allow(dead_code)]
pub fn verify_adoption_identity(
    manifest: &SystemVmStateManifest,
    actual_stat: Option<&str>,
    actual_cmdline: Option<&[u8]>,
) -> AdoptionCheck {
    if manifest.pid == 0 {
        return AdoptionCheck::Dead;
    }
    let Some(stat) = actual_stat else {
        return AdoptionCheck::Dead;
    };
    let Some((state_ch, actual_ticks)) = parse_proc_stat_start_ticks(stat) else {
        return AdoptionCheck::Dead;
    };
    if matches!(state_ch, 'Z' | 'X' | 'x') {
        return AdoptionCheck::Zombie;
    }
    if let Some(expected) = manifest.start_ticks {
        if actual_ticks != expected {
            return AdoptionCheck::StartTicksMismatch {
                expected,
                actual: actual_ticks,
            };
        }
    }
    if let Some(cmdline) = actual_cmdline {
        if !cmdline.is_empty()
            && !cmdline_matches_vm(cmdline, &manifest.name, &manifest.vm_binary_path)
        {
            return AdoptionCheck::CmdlineMismatch;
        }
    }
    AdoptionCheck::Alive
}

/// Live check of whether `manifest` still refers to a healthy running VM process.
pub fn verify_live_manifest(manifest: &SystemVmStateManifest) -> AdoptionCheck {
    if manifest.pid == 0 {
        return AdoptionCheck::Dead;
    }
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", manifest.pid)).ok();
        let cmdline = std::fs::read(format!("/proc/{}/cmdline", manifest.pid)).ok();
        verify_adoption_identity(manifest, stat.as_deref(), cmdline.as_deref())
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        if crate::proc::process_alive(manifest.pid) {
            AdoptionCheck::Alive
        } else {
            AdoptionCheck::Dead
        }
    }
    #[cfg(not(unix))]
    {
        AdoptionCheck::Dead
    }
}

/// Configuration or binary drift between an adopted live VM and current host binaries/config.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct VmDrift {
    pub binary_changed: bool,
    pub k3s_changed: bool,
    pub args_changed: bool,
}

impl VmDrift {
    pub fn compute(
        manifest: &SystemVmStateManifest,
        current_vm_sha256: &str,
        current_k3s_version: Option<&str>,
        current_args_hash: &str,
    ) -> Self {
        let binary_changed = !manifest.vm_binary_sha256.is_empty()
            && !current_vm_sha256.is_empty()
            && !manifest
                .vm_binary_sha256
                .eq_ignore_ascii_case(current_vm_sha256);
        let k3s_changed = match (&manifest.k3s_version, current_k3s_version) {
            (Some(old), Some(cur)) => old != cur,
            _ => false,
        };
        let args_changed = !manifest.args_hash.is_empty()
            && !current_args_hash.is_empty()
            && manifest.args_hash != current_args_hash;
        Self {
            binary_changed,
            k3s_changed,
            args_changed,
        }
    }

    pub fn any(self) -> bool {
        self.binary_changed || self.k3s_changed || self.args_changed
    }

    pub fn requires_upgrade(self) -> bool {
        self.binary_changed || self.k3s_changed
    }
}

/// Decision for admitting a controlled rolling VM/k3s upgrade on this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmUpgradeGate {
    Admitted,
    DeniedQuorumUnhealthy { reason: String },
    DeniedLockHeldByOther { holder: String },
}

/// Pure quorum + single-node admission gate for rolling VM upgrades.
pub fn evaluate_vm_upgrade_gate(
    quorum_healthy: bool,
    active_lock_holder: Option<&str>,
    local_node_id: &str,
) -> VmUpgradeGate {
    if !quorum_healthy {
        return VmUpgradeGate::DeniedQuorumUnhealthy {
            reason: "HA cluster quorum is not healthy; refusing rolling VM upgrade".into(),
        };
    }
    if let Some(holder) = active_lock_holder.map(str::trim).filter(|s| !s.is_empty()) {
        if holder != local_node_id.trim() {
            return VmUpgradeGate::DeniedLockHeldByOther {
                holder: holder.to_string(),
            };
        }
    }
    VmUpgradeGate::Admitted
}

/// Stable SHA-256 hex digest of the VM command line + effective boot command.
pub fn compute_args_hash(args: &[String], boot_cmd: Option<&str>) -> String {
    let mut hasher = Sha256::new();
    for a in args {
        hasher.update(a.as_bytes());
        hasher.update([0u8]);
    }
    hasher.update([0xffu8]);
    if let Some(cmd) = boot_cmd {
        hasher.update(cmd.as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Compute lowercase hex SHA-256 of a binary file (empty string on read error).
pub fn sha256_file_hex(path: &Path) -> String {
    pins::sha256_file(path).unwrap_or_default()
}

/// Detect the current k3s version/digest for drift tracking across `hanzod` restarts.
/// Prefers explicit `HANZO_K3S_VERSION`; otherwise digests the host stage3 or
/// `/usr/local/bin/k3s` binary (zero subprocess forks).
pub fn detect_k3s_version(cfg: &super::SystemVmConfig) -> Option<String> {
    if let Ok(v) = std::env::var("HANZO_K3S_VERSION") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    for mount in &cfg.mounts {
        if let Some((host, guest)) = mount.split_once(':') {
            let guest_path = guest.split(':').next().unwrap_or("");
            if guest_path == "/opt/hanzo-stage3" {
                candidates.push(PathBuf::from(host).join("k3s-vm-amd64"));
                candidates.push(PathBuf::from(host).join("k3s-vm-arm64"));
                candidates.push(PathBuf::from(host).join("k3s"));
            }
        }
    }
    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join(".hanzo/stage3/k3s-vm-amd64"));
        candidates.push(home.join(".hanzo/stage3/k3s-vm-arm64"));
    }
    candidates.push(PathBuf::from("/usr/local/bin/k3s"));
    for cand in candidates {
        if cand.is_file() {
            if let Ok(sha) = pins::sha256_file(&cand) {
                return Some(format!("sha256:{}", &sha[..16.min(sha.len())]));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_stat(pid: u32, comm: &str, state: char, start_ticks: u64) -> String {
        // proc(5): fields 3..=21 (19 fields before starttime at field 22):
        // state(1) + 18 placeholder numeric fields + starttime(22) + vsize(23)
        let pad = "0 ".repeat(18);
        format!("{pid} ({comm}) {state} {pad}{start_ticks} 4096")
    }

    fn sample_manifest() -> SystemVmStateManifest {
        SystemVmStateManifest {
            version: STATE_SCHEMA_VERSION,
            name: "k3s-node".into(),
            pid: 4242,
            start_ticks: Some(987_654_321),
            vm_binary_path: PathBuf::from("/usr/local/bin/hanzo-vm"),
            vm_binary_sha256: "a".repeat(64),
            k3s_version: Some("v1.32.3+k3s1".into()),
            args_hash: "b".repeat(64),
            socket_path: PathBuf::from("/home/hanzo/.hanzo/vm/system/k3s-node/vm.zap.sock"),
            started_at_ms: 1_767_000_000_000,
            detached: true,
        }
    }

    #[test]
    fn state_manifest_json_round_trip_and_atomic_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vm").join("k3s-node.state.json");
        let manifest = sample_manifest();
        write_manifest_atomic(&path, &manifest).unwrap();
        assert!(!path.with_file_name("k3s-node.state.json.tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let loaded = read_manifest(&path).unwrap().expect("manifest present");
        assert_eq!(loaded, manifest);

        remove_manifest(&path);
        assert_eq!(read_manifest(&path).unwrap(), None);
    }

    #[test]
    fn parse_proc_stat_handles_spaces_and_parens_in_comm() {
        for comm in ["hanzo-vm", "hanzo vm (k3s)", "a) S 1 2 )"] {
            let line = fake_stat(1234, comm, 'S', 555_123);
            assert_eq!(parse_proc_stat_start_ticks(&line), Some(('S', 555_123)));
        }
        assert_eq!(parse_proc_stat_start_ticks("malformed"), None);
    }

    #[test]
    fn adoption_verification_accepts_matching_pid_and_start_ticks() {
        let m = sample_manifest();
        let stat = fake_stat(4242, "hanzo-vm", 'S', 987_654_321);
        let cmdline = b"/usr/local/bin/hanzo-vm\0run\0--persist=k3s-node\0--cpus=8\0";
        assert_eq!(
            verify_adoption_identity(&m, Some(&stat), Some(cmdline)),
            AdoptionCheck::Alive
        );
    }

    #[test]
    fn adoption_verification_rejects_stale_reused_pid_and_zombies() {
        let m = sample_manifest();
        let cmdline = b"/usr/local/bin/hanzo-vm\0run\0--persist=k3s-node\0";

        // Recycled PID has a newer starttime tick -> MUST reject!
        let reused_stat = fake_stat(4242, "hanzo-vm", 'S', 999_999_999);
        assert_eq!(
            verify_adoption_identity(&m, Some(&reused_stat), Some(cmdline)),
            AdoptionCheck::StartTicksMismatch {
                expected: 987_654_321,
                actual: 999_999_999,
            }
        );

        // Zombie process -> MUST reject!
        let zombie_stat = fake_stat(4242, "hanzo-vm", 'Z', 987_654_321);
        assert_eq!(
            verify_adoption_identity(&m, Some(&zombie_stat), Some(cmdline)),
            AdoptionCheck::Zombie
        );

        // Missing /proc/<pid>/stat -> Dead!
        assert_eq!(
            verify_adoption_identity(&m, None, Some(cmdline)),
            AdoptionCheck::Dead
        );

        // Unrelated process with matching ticks -> CmdlineMismatch!
        let matching_stat = fake_stat(4242, "sleep", 'S', 987_654_321);
        let other_cmd = b"/usr/bin/sleep\09999\0";
        assert_eq!(
            verify_adoption_identity(&m, Some(&matching_stat), Some(other_cmd)),
            AdoptionCheck::CmdlineMismatch
        );
    }

    #[test]
    fn drift_detection_tracks_binary_k3s_and_args_changes() {
        let m = sample_manifest();
        let clean = VmDrift::compute(&m, &"a".repeat(64), Some("v1.32.3+k3s1"), &"b".repeat(64));
        assert!(!clean.any());
        assert!(!clean.requires_upgrade());

        let bin_drift =
            VmDrift::compute(&m, &"c".repeat(64), Some("v1.32.3+k3s1"), &"b".repeat(64));
        assert!(bin_drift.binary_changed);
        assert!(!bin_drift.k3s_changed);
        assert!(bin_drift.requires_upgrade());

        let k3s_drift =
            VmDrift::compute(&m, &"a".repeat(64), Some("v1.33.0+k3s1"), &"b".repeat(64));
        assert!(k3s_drift.k3s_changed);
        assert!(k3s_drift.requires_upgrade());
    }

    #[test]
    fn vm_upgrade_gate_requires_quorum_and_single_node_lock() {
        assert_eq!(
            evaluate_vm_upgrade_gate(true, None, "evo"),
            VmUpgradeGate::Admitted
        );
        assert_eq!(
            evaluate_vm_upgrade_gate(true, Some("evo"), "evo"),
            VmUpgradeGate::Admitted
        );
        assert!(matches!(
            evaluate_vm_upgrade_gate(false, None, "evo"),
            VmUpgradeGate::DeniedQuorumUnhealthy { .. }
        ));
        assert_eq!(
            evaluate_vm_upgrade_gate(true, Some("dgx"), "evo"),
            VmUpgradeGate::DeniedLockHeldByOther {
                holder: "dgx".into()
            }
        );
    }
}

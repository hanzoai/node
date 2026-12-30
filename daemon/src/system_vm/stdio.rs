// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Stdio JSON-RPC guest lifecycle and out-of-the-box host auto-discovery for `SystemVm`.

use crate::memory_admission::PhysicalMemory;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use std::path::Path;

pub const DEFAULT_TAP_IFACE: &str = "hanzo-k3s0";
pub const DEFAULT_DISK_SIZE_MB: u64 = 32_768;

/// Auto-size guest vCPUs for the host (25% of cores, clamped to 4..=8).
pub(super) fn auto_cpus() -> u32 {
    let host = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(4);
    (host / 4).clamp(4, 8)
}

/// Auto-size guest RAM: 25% (4..=16 GiB) on GPU hosts so accelerators keep headroom,
/// 50% (4..=32 GiB) on CPU-only cluster nodes so K3s pods have full scheduling headroom.
pub(super) fn auto_memory_mb() -> u64 {
    let host_mb = PhysicalMemory::read_host()
        .map(|p| (p.total_bytes / (1024 * 1024)) as u64)
        .unwrap_or(8192);
    let has_gpu = Path::new("/dev/nvidia0").exists() || Path::new("/dev/kfd").exists();
    if has_gpu {
        (host_mb / 4).clamp(4096, 16_384)
    } else {
        (host_mb / 2).clamp(4096, 32_768)
    }
}

/// Auto-discover host TAP interface, stage3 bundle/boot script, and node data mounts.
pub(super) fn auto_discover_host(
    home: &Path,
) -> (Option<String>, Vec<String>, Option<String>) {
    let tap = Path::new("/sys/class/net")
        .join(DEFAULT_TAP_IFACE)
        .exists()
        .then(|| DEFAULT_TAP_IFACE.to_string());

    let mut mounts = Vec::new();
    let stage3 = home.join(".hanzo/stage3");
    let mut boot_cmd = None;
    if stage3.is_dir() {
        mounts.push(format!("{}:/opt/hanzo-stage3:ro", stage3.display()));
        if stage3.join("boot-k3s-node.sh").is_file() {
            boot_cmd = Some("/opt/hanzo-stage3/boot-k3s-node.sh".to_string());
        }
    }
    let local_prod = home.join("local-prod");
    if local_prod.is_dir() {
        mounts.push(format!("{}:{}:rw", local_prod.display(), local_prod.display()));
    }
    // Canonical S3 data directory (maps host storage path to guest /data/hanzo-s3).
    for s3_host in [
        Path::new("/mnt/nvme0/hanzo-s3").to_path_buf(),
        Path::new("/data/hanzo-s3").to_path_buf(),
        home.join("hanzo-s3"),
    ] {
        if s3_host.is_dir() {
            mounts.push(format!("{}:/data/hanzo-s3:rw", s3_host.display()));
            break;
        }
    }
    // A node keeps its volumes where it has them: a folder left out here would
    // start its workloads on empty volumes.
    for host_path in [
        "/var/lib/hanzo/storage",
        "/var/lib/rancher/k3s/storage",
        "/var/lib/hanzo-chains",
    ] {
        if Path::new(host_path).is_dir() {
            mounts.push(format!("{host_path}:{host_path}:rw"));
        }
    }
    let local_bin = home.join(".local/bin");
    if local_bin.is_dir() {
        mounts.push(format!("{}:{}:ro", local_bin.display(), local_bin.display()));
    }
    if Path::new("/data/models").is_dir() {
        mounts.push("/data/models:/data/models:ro".to_string());
    }
    (tap, mounts, boot_cmd)
}

/// Return true when `boot_cmd` is a single simple k3s server invocation (either direct
/// `k3s server ...` or `/opt/hanzo-stage3/boot-k3s-node.sh ...` outside `--smoke-test`)
/// that forwards trailing CLI flags to `k3s server` and does not already override leader election.
fn accepts_k3s_leader_elect_flags(boot_cmd: &str) -> bool {
    if boot_cmd.contains("leader-elect-lease-duration=")
        || boot_cmd.contains(';')
        || boot_cmd.contains('|')
        || boot_cmd.contains('&')
        || boot_cmd.contains('\n')
    {
        return false;
    }
    let mut parts = boot_cmd.split_whitespace();
    let Some(first) = parts.next() else {
        return false;
    };
    let bin = Path::new(first)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(first);
    let rest: Vec<&str> = parts.collect();
    if bin == "boot-k3s-node.sh" {
        return !rest.contains(&"--smoke-test");
    }
    (bin == "k3s" || bin.starts_with("k3s-")) && rest.first().copied() == Some("server")
}

/// Wrap `boot_cmd` with Go heap bounds (`GOGC`, `GOMEMLIMIT`) and, for direct k3s server
/// commands, hardened Quasar-tolerant leader-election flags (`120s` / `90s` / `15s`).
pub fn wrap_boot_cmd(boot_cmd: &str, gogc: u32, gomemlimit: &str) -> String {
    let trimmed = boot_cmd.trim();
    if accepts_k3s_leader_elect_flags(trimmed) {
        let flags = crate::vm_node::render::k3s_leader_elect_cli_args().join(" ");
        format!("export GOGC={gogc} GOMEMLIMIT={gomemlimit}; {trimmed} {flags}")
    } else {
        format!("export GOGC={gogc} GOMEMLIMIT={gomemlimit}; {trimmed}")
    }
}

/// Build a stdio JSON-RPC `spawn` frame to launch `boot_cmd` inside a ready guest VM.
pub fn build_spawn_request(id: u64, boot_cmd: &str) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "spawn",
        "params": { "argv": ["/bin/sh", "-lc", boot_cmd] }
    })
    .to_string()
}

/// Process one stdout JSON-RPC line from `hanzo-vm --stdio`.
/// Returns `Some(reason)` when the guest `boot_cmd` fails to spawn or exits unexpectedly.
pub(super) fn handle_stdio_event(
    vm_name: &str,
    raw: &str,
    boot_pid: &mut Option<String>,
) -> Option<String> {
    let v = serde_json::from_str::<Value>(raw).ok()?;
    if v.get("id").and_then(|x| x.as_u64()) == Some(1) {
        if let Some(pid) = v.pointer("/result/pid").and_then(|p| p.as_str()) {
            *boot_pid = Some(pid.to_string());
        } else if let Some(err) = v.pointer("/error/message").and_then(|m| m.as_str()) {
            return Some(format!("boot_cmd spawn error: {err}"));
        }
    } else if v.get("method").and_then(|m| m.as_str()) == Some("output") {
        if let Some(data) = v.pointer("/params/data").and_then(|d| d.as_str()) {
            let decoded = B64
                .decode(data)
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .unwrap_or_else(|_| data.to_string());
            for line in decoded.lines().filter(|l| !l.trim().is_empty()) {
                eprintln!("[system_vm:{vm_name}] {line}");
            }
        }
    } else if v.get("method").and_then(|m| m.as_str()) == Some("exit")
        && boot_pid.is_some()
        && v.pointer("/params/pid").and_then(|p| p.as_str()) == boot_pid.as_deref()
    {
        let code = v.pointer("/params/code").and_then(|c| c.as_i64()).unwrap_or(-1);
        return Some(format!("boot_cmd exited (code {code})"));
    }
    None
}

/// Apply smart out-of-the-box host defaults for any unset `SystemVmConfig` fields.
pub(super) fn apply_host_defaults(cfg: &mut super::SystemVmConfig) {
    if std::env::var("HANZO_K3S_VM_CPUS").is_err() {
        cfg.cpus = auto_cpus();
    }
    if std::env::var("HANZO_K3S_VM_MEMORY_MB").is_err() {
        cfg.memory_mb = auto_memory_mb();
    }
    if let Some(home) = dirs::home_dir() {
        if cfg.kernel.is_none() {
            for rel in [".hanzo/vm/k3s-vmlinux", ".hanzo/vm/Image"] {
                let k = home.join(rel);
                if k.is_file() {
                    cfg.kernel = Some(k);
                    break;
                }
            }
        }
        let (tap, mounts, boot_cmd) = auto_discover_host(&home);
        if cfg.tap.is_none() {
            cfg.tap = tap;
        }
        if cfg.mounts.is_empty() {
            cfg.mounts = mounts;
        }
        if cfg.boot_cmd.is_none() {
            cfg.boot_cmd = boot_cmd;
        }
    }
    if cfg.disk_size_mb.is_none() && cfg.has_explicit_config() {
        let existing_mb = dirs::home_dir()
            .and_then(|home| {
                let disks_dir = home.join(".hanzo/vm/disks");
                [
                    disks_dir.join(format!("{}.ext4", cfg.name)),
                    disks_dir.join(format!("{}.img", cfg.name)),
                ]
                .into_iter()
                .find_map(|p| std::fs::metadata(p).ok())
                .map(|m| m.len().div_ceil(1024 * 1024))
            })
            .unwrap_or(0);
        cfg.disk_size_mb = Some(existing_mb.max(DEFAULT_DISK_SIZE_MB));
    }
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Headroom admission shared by the queue worker and the `hanzod admit` command.
//!
//! A workload fits when, after it takes what it declares, the host still has
//! `min_free_memory_gb` of available physical memory and (when a disk floor is
//! set) `min_free_disk_gb` free on the data mount. The floors keep co-resident
//! production services clear of the kernel's and kubelet's eviction thresholds.

use crate::memory_admission::PhysicalMemory;
use crate::storage_admission;

const GIB: u64 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floors {
    pub min_free_memory_gb: u64,
    pub min_free_disk_gb: Option<u64>,
}

/// Pure decision: `Err(reason)` when the workload would breach a floor.
pub fn decide(
    avail_mem: u64,
    avail_disk: u64,
    need_mem_gb: u64,
    need_disk_gb: u64,
    f: Floors,
) -> Result<(), String> {
    let need_mem = need_mem_gb.saturating_mul(GIB);
    let keep_mem = f.min_free_memory_gb.saturating_mul(GIB);
    if avail_mem < need_mem.saturating_add(keep_mem) {
        return Err(format!(
            "memory: {} GiB available, needs {need_mem_gb} GiB plus {} GiB headroom",
            avail_mem / GIB,
            f.min_free_memory_gb
        ));
    }
    if let Some(min_disk) = f.min_free_disk_gb {
        let need_disk = need_disk_gb.saturating_mul(GIB);
        if avail_disk < need_disk.saturating_add(min_disk.saturating_mul(GIB)) {
            return Err(format!(
                "disk: {} GiB free, needs {need_disk_gb} GiB plus {min_disk} GiB headroom",
                avail_disk / GIB
            ));
        }
    }
    Ok(())
}

/// Reads the live host and decides. Fails closed when telemetry is missing.
pub fn check(need_mem_gb: u64, need_disk_gb: u64, f: Floors) -> Result<(), String> {
    let mem = PhysicalMemory::read_host().map_err(|e| format!("memory telemetry: {e}"))?;
    let disk = storage_admission::sample_host_metrics(&storage_admission::default_mount_path())
        .map_err(|e| format!("disk telemetry: {e}"))?;
    decide(
        mem.available_bytes as u64,
        disk.available_bytes,
        need_mem_gb,
        need_disk_gb,
        f,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    const F: Floors = Floors { min_free_memory_gb: 24, min_free_disk_gb: Some(150) };

    #[test]
    fn memory_waits_without_headroom() {
        assert!(decide(40 * GIB, 400 * GIB, 16, 0, F).is_ok());
        assert!(decide(40 * GIB, 400 * GIB, 17, 0, F).is_err());
    }

    #[test]
    fn disk_floor_counts_the_jobs_own_writes() {
        assert!(decide(80 * GIB, 214 * GIB, 0, 64, F).is_ok());
        assert!(decide(80 * GIB, 214 * GIB, 0, 65, F).is_err());
        assert!(decide(80 * GIB, 149 * GIB, 0, 0, F).is_err());
    }

    #[test]
    fn no_disk_floor_means_no_disk_gate() {
        let f = Floors { min_free_memory_gb: 24, min_free_disk_gb: None };
        assert!(decide(30 * GIB, 0, 0, 500, f).is_ok());
    }
}

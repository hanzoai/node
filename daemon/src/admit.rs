// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Headroom admission shared by the queue worker and the `hanzod admit` command.
//!
//! Availability is measured, never taken from a declaration: kernel-available
//! memory, less what admitted jobs have yet to touch, capped by what the GPU's
//! pinned pages leave on unified-memory parts. A workload fits when, after it
//! takes what it declares, the host still has `min_free_memory_gb` (production
//! and its co-resident services: class P0, never admitted against) and, for any
//! class but P1, a further `p1_reserve_gb` held back so release qualification
//! always has room. A disk floor works the same way.

use crate::storage_admission;

const GIB: u64 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floors {
    pub min_free_memory_gb: u64,
    pub min_free_disk_gb: Option<u64>,
    /// Extra memory only P1 (release qualification) may use.
    pub p1_reserve_gb: u64,
}

/// Pure decision: `Err(reason)` when the workload would breach a floor.
pub fn decide(
    avail_mem: u64,
    avail_disk: u64,
    need_mem_gb: u64,
    need_disk_gb: u64,
    f: Floors,
    is_p1: bool,
) -> Result<(), String> {
    let need_mem = need_mem_gb.saturating_mul(GIB);
    let held = if is_p1 { 0 } else { f.p1_reserve_gb };
    let keep_mem = f
        .min_free_memory_gb
        .saturating_add(held)
        .saturating_mul(GIB);
    if avail_mem < need_mem.saturating_add(keep_mem) {
        return Err(format!(
            "memory: {} GiB available, needs {need_mem_gb} GiB plus {} GiB headroom",
            avail_mem / GIB,
            keep_mem / GIB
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
pub fn check(need_mem_gb: u64, need_disk_gb: u64, f: Floors, is_p1: bool) -> Result<(), String> {
    check_at(
        &crate::memory_admission::default_ledger_path(),
        need_mem_gb,
        need_disk_gb,
        f,
        is_p1,
        0,
    )
}

/// Reads the live host against an explicit `ledger_path` and adds `extra_reclaimable_bytes`
/// (e.g. RAM recoverable by unloading an idle daemon-managed resident engine).
pub fn check_at(
    ledger_path: &std::path::Path,
    need_mem_gb: u64,
    need_disk_gb: u64,
    f: Floors,
    is_p1: bool,
    extra_reclaimable_bytes: u64,
) -> Result<(), String> {
    let avail = (crate::memory_admission::measured_available_at(ledger_path)
        .map_err(|e| format!("memory telemetry: {e}"))? as u64)
        .saturating_add(extra_reclaimable_bytes);
    let disk = storage_admission::sample_host_metrics(&storage_admission::default_mount_path())
        .map_err(|e| format!("disk telemetry: {e}"))?;
    decide(
        avail,
        disk.available_bytes,
        need_mem_gb,
        need_disk_gb,
        f,
        is_p1,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    const F: Floors = Floors {
        min_free_memory_gb: 24,
        min_free_disk_gb: Some(150),
        p1_reserve_gb: 0,
    };

    #[test]
    fn memory_waits_without_headroom() {
        assert!(decide(40 * GIB, 400 * GIB, 16, 0, F, false).is_ok());
        assert!(decide(40 * GIB, 400 * GIB, 17, 0, F, false).is_err());
    }

    #[test]
    fn p1_may_use_the_reserve_the_others_may_not() {
        let f = Floors {
            p1_reserve_gb: 10,
            ..F
        };
        // 60 free: others keep 24+10, P1 keeps 24.
        assert!(decide(60 * GIB, 400 * GIB, 26, 0, f, false).is_ok());
        assert!(decide(60 * GIB, 400 * GIB, 27, 0, f, false).is_err());
        assert!(decide(60 * GIB, 400 * GIB, 36, 0, f, true).is_ok());
        assert!(decide(60 * GIB, 400 * GIB, 37, 0, f, true).is_err());
    }

    #[test]
    fn disk_floor_counts_the_jobs_own_writes() {
        assert!(decide(80 * GIB, 214 * GIB, 0, 64, F, false).is_ok());
        assert!(decide(80 * GIB, 214 * GIB, 0, 65, F, false).is_err());
        assert!(decide(80 * GIB, 149 * GIB, 0, 0, F, false).is_err());
    }

    #[test]
    fn no_disk_floor_means_no_disk_gate() {
        let f = Floors {
            min_free_disk_gb: None,
            ..F
        };
        assert!(decide(30 * GIB, 0, 0, 500, f, false).is_ok());
    }
}

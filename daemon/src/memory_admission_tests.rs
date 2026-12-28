// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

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
    check_admission_math(
        "Qwen4-35B-A3B",
        32 * GIB,
        34 * GIB,
        phys,
        policy,
        &[],
        |_| 0,
    )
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
        infra_reserve_bytes: 8 * GIB,
        host_budget_bytes: 96 * GIB,
        max_concurrent_large_models: 1,
    };
    assert_eq!(p.within(None), p);
    assert_eq!(p.within(Some(48 * GIB)).host_budget_bytes, 48 * GIB);
    assert_eq!(p.within(Some(200 * GIB)).host_budget_bytes, 96 * GIB);
}

fn lease(id: &str, pid: u32, weights_gib: usize, total_gib: usize) -> MemoryLeaseRecord {
    MemoryLeaseRecord {
        lease_id: id.into(),
        pid,
        process_start_ticks: None,
        model_id: id.into(),
        weights_bytes: weights_gib * GIB,
        kv_bytes: 0,
        overhead_bytes: total_gib.saturating_sub(weights_gib) * GIB,
        total_bytes: total_gib * GIB,
        updated_at_unix: 1,
    }
}

#[test]
fn os_safety_floor_does_not_double_count_host_infra() {
    assert_eq!(default_os_safety_floor_bytes(128 * GIB), 8 * GIB);
    assert_eq!(default_os_safety_floor_bytes(121 * GIB), 8 * GIB);
    assert_eq!(default_os_safety_floor_bytes(64 * GIB), 8 * GIB);
    assert_eq!(default_os_safety_floor_bytes(32 * GIB), 4 * GIB);
    assert_eq!(default_os_safety_floor_bytes(16 * GIB), 4 * GIB);
    assert_eq!(default_os_safety_floor_bytes(8 * GIB), 2 * GIB);
    let phys = PhysicalMemory {
        total_bytes: 121 * GIB,
        available_bytes: 96 * GIB,
        swap_used_bytes: 0,
    };
    let policy = AdmissionPolicy {
        infra_reserve_bytes: default_os_safety_floor_bytes(phys.total_bytes),
        host_budget_bytes: 102 * GIB,
        max_concurrent_large_models: 1,
    };
    check_admission_math("zen7-88g", 86 * GIB, 88 * GIB, phys, policy, &[], |_| 0)
        .expect("88 GiB fits in 96 GiB MemAvailable with 8 GiB OS safety floor");
}

#[test]
fn system_vm_lease_credits_materialized_vm_rss_without_double_subtracting_from_memavailable() {
    // Live `dgx` shape: 120 GiB host, 18 GiB MemAvailable (already excludes the
    // ~46.6 GiB resident VM and ~1.3 GiB supervisor RSS), VM lease pid = hanzod
    // supervisor PID (RSS 1.3 GiB) and `hanzo-vm` child PID (RSS 46.6 GiB).
    let vm_total = 48 * GIB + (GIB / 4);
    let leases = vec![MemoryLeaseRecord {
        lease_id: "job-system-vm:dgx-k3s-1".into(),
        pid: 4000,
        process_start_ticks: None,
        model_id: "job:system-vm:dgx-k3s".into(),
        weights_bytes: 0,
        kv_bytes: 0,
        overhead_bytes: vm_total,
        total_bytes: vm_total,
        updated_at_unix: 1,
    }];

    // Zero RSS reported for both supervisor and VM child -> still-pending VM
    // reserves the FULL amount (admission never oversells a starting VM).
    assert_eq!(
        outstanding_bytes_with(&leases, |_| 0, |_| vec![4001]),
        vm_total
    );

    // Unmaterialized remainder is small (~0.35 GiB), not the entire 48.25 GiB.
    let rss_map = |pid: u32| match pid {
        4000 => (13 * GIB) / 10,
        4001 => (466 * GIB) / 10,
        _ => 0,
    };
    let out = outstanding_bytes_with(&leases, rss_map, |_| vec![4001]);
    assert!(out <= (GIB / 2), "unmaterialized remainder should be small, got {out}");
    assert_eq!(out, vm_total.saturating_sub((13 * GIB) / 10 + (466 * GIB) / 10));

    let phys = PhysicalMemory {
        total_bytes: 120 * GIB,
        available_bytes: 18 * GIB,
        swap_used_bytes: 0,
    };
    let eff = effective_available_with(phys, &leases, rss_map, |_| vec![4001]);
    assert!(eff > 17 * GIB, "effective_available must not collapse to 0: {eff}");

    // Even if measured RSS exceeds reservation, outstanding never goes negative
    // or exceeds total_bytes.
    assert_eq!(
        outstanding_bytes_with(&leases, |_| 200 * GIB, |_| vec![4001]),
        0
    );
}

#[test]
fn system_vm_lease_with_direct_vm_pid_credits_its_own_rss() {
    let leases = vec![MemoryLeaseRecord {
        lease_id: "job-system-vm:direct".into(),
        pid: 4001,
        process_start_ticks: None,
        model_id: "job:system-vm:direct".into(),
        weights_bytes: 0,
        kv_bytes: 0,
        overhead_bytes: 48 * GIB,
        total_bytes: 48 * GIB,
        updated_at_unix: 1,
    }];
    let mut called = Vec::new();
    let out = outstanding_bytes_with(
        &leases,
        |pid| {
            called.push(pid);
            46 * GIB
        },
        |_| Vec::new(),
    );
    assert_eq!(out, 2 * GIB);
    assert_eq!(called, vec![4001]);
}

#[test]
fn unrelated_descendant_rss_is_not_credited_to_system_vm_lease() {
    // `vm_descendants` closure only supplies VM children; a non-VM lease keeps
    // its full reservation and never touches supervisor RSS.
    let leases = vec![MemoryLeaseRecord {
        lease_id: "job-batch".into(),
        pid: 5000,
        process_start_ticks: None,
        model_id: "job:batch".into(),
        weights_bytes: 0,
        kv_bytes: 0,
        overhead_bytes: 8 * GIB,
        total_bytes: 8 * GIB,
        updated_at_unix: 1,
    }];
    assert_eq!(
        outstanding_bytes_with(&leases, |_| 100 * GIB, |_| vec![5001]),
        8 * GIB
    );
}

#[test]
fn unmanaged_large_model_filter_excludes_managed_pid_and_small_sidecars() {
    let leases = vec![
        lease("managed", 4242, 28, 32),
        lease("peer-large", 9999, 24, 28),
        lease("peer-small", 8888, 2, 3),
    ];
    let unmanaged = filter_unmanaged_large_models(&leases, Some(4242));
    assert_eq!(unmanaged.len(), 1);
    assert_eq!(unmanaged[0].lease_id, "peer-large");
    assert_eq!(filter_unmanaged_large_models(&leases, None).len(), 2);
}

/// The words the system VM reports when it may not start: they lead to the file.
#[cfg(unix)]
#[test]
fn a_refused_reservation_names_the_file_in_the_way() {
    use std::os::unix::fs::PermissionsExt;
    if unsafe { libc::geteuid() } == 0 {
        return; // root is refused nothing
    }
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("memory-admission.json");
    let lock = dir.path().join("memory-admission.json.lock");
    fs::write(&lock, "").unwrap();
    let mode = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();

    mode(&lock, 0o000);
    let e = reserve_job_at(ledger.clone(), "system-vm:k3s-node", 1, 0, None).err().unwrap();
    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    assert!(e.to_string().contains(&lock.display().to_string()), "{e}");

    // The lock opens, but the folder takes no new file.
    mode(&lock, 0o600);
    mode(dir.path(), 0o500);
    let e = reserve_job_at(ledger.clone(), "system-vm:k3s-node", 1, 0, None).err().unwrap();
    mode(dir.path(), 0o700);
    assert!(e.to_string().contains("memory-admission.tmp"), "{e}");

    assert!(reserve_job_at(ledger, "system-vm:k3s-node", 1, 0, None).is_ok());
}

#[test]
fn dgx_zen7_mini_admitted_alongside_resident_system_vm_lease() {
    // Reproduces dgx (121.69 GiB GB10) with 57 GiB MemAvailable and a resident
    // 48.25 GiB `job:system-vm:dgx-k3s` lease supervised by hanzod (pid 764892)
    // with child `hanzo-vm` (pid 765137). Only unmaterialized VM bytes are
    // subtracted from MemAvailable so Zen7-Mini-35B-A3B-PTQ1_0 (19.64 GiB total
    // incl. 8 GiB OS floor) is admitted rather than falsely collapsing to ~9.8 GiB.
    let vm_total = 48 * GIB + (GIB / 4);
    let leases = vec![MemoryLeaseRecord {
        lease_id: "job-system-vm:dgx-k3s-764892".into(),
        pid: 764892,
        process_start_ticks: None,
        model_id: "job:system-vm:dgx-k3s".into(),
        weights_bytes: 0,
        kv_bytes: 0,
        overhead_bytes: vm_total,
        total_bytes: vm_total,
        updated_at_unix: 0,
    }];
    let phys = PhysicalMemory {
        total_bytes: 121 * GIB + (706 * MIB),
        available_bytes: 57 * GIB,
        swap_used_bytes: 0,
    };
    let policy = AdmissionPolicy {
        infra_reserve_bytes: 8 * GIB,
        host_budget_bytes: 103 * GIB,
        max_concurrent_large_models: 1,
    };
    let rss_map = |pid: u32| match pid {
        764892 => 900 * MIB,
        765137 => 46 * GIB + 512 * MIB,
        _ => 0,
    };
    let weights = 9 * GIB + 655 * MIB; // ~9.64 GiB PTQ1_0 core
    let requested = weights + DEFAULT_RUNTIME_OVERHEAD_BYTES; // ~11.64 GiB (+ 8 GiB = 19.64 GiB)
    check_admission_math_with(
        "Zen7-Mini-35B-A3B-PTQ1_0",
        weights,
        requested,
        phys,
        policy,
        &leases,
        rss_map,
        |p| if p == 764892 { vec![765137] } else { vec![] },
        0,
    )
    .expect("Zen7-Mini must be admitted when dgx-k3s RAM is already resident in MemAvailable");
}

#[test]
fn dgx_zen7_mini_denied_when_system_vm_swapped_out_leaves_insufficient_physical_ram() {
    // Reproduces the 2026-12-27T23:07Z dgx receipt: 34.51 GiB MemAvailable,
    // 17.24 GiB swap used, hanzo-vm only 25.81 GiB resident in RAM (rest swapped).
    // Swap must NEVER be credited as materialized physical RAM, so unmaterialized
    // remains ~21.54 GiB and effective_avail ~12.97 GiB < 19.64 GiB -> safely denied.
    let vm_total = 51_808_043_008; // 48.25 GiB
    let leases = vec![MemoryLeaseRecord {
        lease_id: "job-system-vm:dgx-k3s-764892".into(),
        pid: 764892,
        process_start_ticks: None,
        model_id: "job:system-vm:dgx-k3s".into(),
        weights_bytes: 0,
        kv_bytes: 0,
        overhead_bytes: vm_total,
        total_bytes: vm_total,
        updated_at_unix: 0,
    }];
    let phys = PhysicalMemory {
        total_bytes: 130_660_753_408,
        available_bytes: 37_058_777_088, // 34.51 GiB
        swap_used_bytes: 18_514_534_400, // 17.24 GiB
    };
    let policy = AdmissionPolicy {
        infra_reserve_bytes: 8 * GIB,
        host_budget_bytes: 111_061_640_396,
        max_concurrent_large_models: 1,
    };
    let rss_map = |pid: u32| match pid {
        764892 => 900 * MIB,
        765137 => 25 * GIB + 840 * MIB, // swapped guest pages excluded from VmRSS
        _ => 0,
    };
    let weights = 9 * GIB + 655 * MIB;
    let requested = weights + DEFAULT_RUNTIME_OVERHEAD_BYTES;
    let err = check_admission_math_with(
        "Zen7-Mini-35B-A3B-PTQ1_0",
        weights,
        requested,
        phys,
        policy,
        &leases,
        rss_map,
        |p| if p == 764892 { vec![765137] } else { vec![] },
        0,
    )
    .expect_err("swapped-out VM pages must not be credited as free physical RAM")
    .to_string();
    assert!(err.contains("ERR_UNIFIED_MEMORY_ADMISSION_DENIED"), "{err}");
    assert!(err.contains("MemAvailable 34.51 GiB"), "{err}");
    assert!(err.contains("unmaterialized leases"), "{err}");
}

#[test]
fn multiple_system_vm_leases_on_same_supervisor_never_double_credit_vm_rss() {
    // Two system-VM leases supervised by the same hanzod PID (4000):
    // VM A (48 GiB) is resident (46 GiB RSS), VM B (16 GiB) is still booting (0 RSS).
    // Grouping by supervisor PID + deduplicating credited PIDs ensures VM A's 46 GiB
    // RSS is credited ONCE (leaving 17 GiB unmaterialized), NOT twice (which would
    // falsely erase VM B's 16 GiB startup reservation).
    let leases = vec![
        MemoryLeaseRecord {
            lease_id: "job-system-vm:k3s-4000".into(),
            pid: 4000,
            process_start_ticks: None,
            model_id: "job:system-vm:k3s".into(),
            weights_bytes: 0,
            kv_bytes: 0,
            overhead_bytes: 48 * GIB,
            total_bytes: 48 * GIB,
            updated_at_unix: 1,
        },
        MemoryLeaseRecord {
            lease_id: "job-system-vm:aux-4000".into(),
            pid: 4000,
            process_start_ticks: None,
            model_id: "job:system-vm:aux".into(),
            weights_bytes: 0,
            kv_bytes: 0,
            overhead_bytes: 16 * GIB,
            total_bytes: 16 * GIB,
            updated_at_unix: 1,
        },
    ];
    let mut rss_queries = std::collections::BTreeMap::<u32, usize>::new();
    let out = outstanding_bytes_with(
        &leases,
        |pid| {
            *rss_queries.entry(pid).or_default() += 1;
            match pid {
                4000 => GIB,
                4001 => 46 * GIB,
                4002 => 0,
                _ => 0,
            }
        },
        |_| vec![4001, 4002],
    );
    assert_eq!(out, 17 * GIB, "must reserve 64 - (1 + 46) = 17 GiB, never double-credit");
    assert_eq!(rss_queries.get(&4000), Some(&1));
    assert_eq!(rss_queries.get(&4001), Some(&1));
    assert_eq!(rss_queries.get(&4002), Some(&1));
}

#[test]
fn check_admission_math_respects_gtt_pinned_memory_cap() {
    let phys = PhysicalMemory {
        total_bytes: 122 * GIB,
        available_bytes: 60 * GIB,
        swap_used_bytes: 0,
    };
    let policy = AdmissionPolicy {
        infra_reserve_bytes: 8 * GIB,
        host_budget_bytes: 103 * GIB,
        max_concurrent_large_models: 1,
    };
    // 105 GiB pinned in AMD GTT leaves only 17 GiB of physical total, even though
    // MemAvailable reports 60 GiB -> 19 GiB request (11 + 8) must be denied.
    let err = check_admission_math_with(
        "zen7-mini",
        9 * GIB,
        11 * GIB,
        phys,
        policy,
        &[],
        |_| 0,
        |_| vec![],
        105 * GIB,
    )
    .expect_err("pinned GTT cap must be enforced by check_spawn_admission")
    .to_string();
    assert!(err.contains("ERR_UNIFIED_MEMORY_ADMISSION_DENIED"), "{err}");
}

#[test]
fn job_reservation_update_pid_records_child_pid_and_cleans_up_on_drop() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("memory-admission.json");
    let res = reserve_job_at(ledger.clone(), "system-vm:dgx-k3s", 1024 * 1024, 0, None).unwrap();
    assert_eq!(res.model_id(), "job:system-vm:dgx-k3s");

    // Initially recorded under hanzod's own PID.
    let before = read_ledger(&ledger);
    assert_eq!(before.leases.len(), 1);
    assert_eq!(before.leases[0].pid, std::process::id());
    assert_eq!(before.leases[0].model_id, "job:system-vm:dgx-k3s");

    // Once the child spawns, update_pid replaces the PID in-place without changing lease_id.
    let fake_child_pid = std::process::id().wrapping_add(1).max(2);
    res.lease_handle().update_pid(fake_child_pid).unwrap();
    let after = read_ledger(&ledger);
    assert_eq!(after.leases.len(), 1);
    assert_eq!(after.leases[0].lease_id, res.lease_id());
    assert_eq!(after.leases[0].pid, fake_child_pid);
    assert_eq!(after.leases[0].model_id, "job:system-vm:dgx-k3s");

    // Dropping the reservation still removes the record by lease_id even though pid changed.
    drop(res);
    let final_ledger = read_ledger(&ledger);
    assert!(final_ledger.leases.is_empty());
}

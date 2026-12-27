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
        shared_inodes: Vec::new(),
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
    let pending = outstanding_bytes(&leases, |lease| {
        assert_eq!(lease.pid, 101);
        calls += 1;
        17 * GIB
    });
    assert_eq!(calls, 1);
    assert_eq!(pending, 48 * GIB);
}

#[test]
fn charges_only_unmaterialized_guest_pages_once() {
    let mut vm = lease("job:system-vm:k3s", 101, 0, 48);
    assert_eq!(
        outstanding_bytes(std::slice::from_ref(&vm), |_| panic!("unbound")),
        48 * GIB
    );
    vm.process_start_ticks = Some(42);
    for (resident, expected) in [(0, 48), (15, 33), (48, 0), (49, 0)] {
        assert_eq!(
            outstanding_bytes(std::slice::from_ref(&vm), |_| resident * GIB),
            expected * GIB
        );
    }
    assert_eq!(outstanding_bytes(&[vm.clone(), vm], |_| 15 * GIB), 81 * GIB);
}

#[test]
fn vm_reservation_preserves_engine_weight_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("memory-admission.json");
    let mut engine = lease("engine", std::process::id(), 0, 0);
    engine.total_bytes = 4096;
    engine.weights_bytes = 4096;
    engine.shared_inodes.push(serde_json::json!({
        "dev": 1, "ino": 42, "bytes": 4096
    }));
    let ledger = AdmissionLedgerFile {
        leases: vec![engine.clone()],
        ..Default::default()
    };
    write_ledger(&path, &ledger).unwrap();
    let held = reserve_job_at(path.clone(), "system-vm:tiny", 1, 0, None).unwrap();
    #[cfg(target_os = "linux")]
    held.bind_system_vm(std::process::id()).unwrap();
    drop(held);
    assert_eq!(active_leases_at(&path).unwrap(), vec![engine]);
}

#[test]
fn unreadable_ledger_never_grants_capacity_or_loses_existing_leases() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("memory-admission.json");
    let held = reserve_job_at(path.clone(), "original", 1, 0, None).unwrap();
    fs::write(&path, b"{").unwrap();
    assert!(measured_available_at(&path).is_err());
    assert!(reserve_job_at(path.clone(), "other", 1, 0, None).is_err());
    drop(held);
    assert_eq!(fs::read(&path).unwrap(), b"{");
}

#[test]
#[cfg(target_os = "linux")]
fn system_vm_credits_only_a_verified_resident_child() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("memory-admission.json");
    let held = reserve_job_at(path.clone(), "system-vm:tiny", 1, 0, None).unwrap();
    let pending = |lease: &MemoryLeaseRecord| {
        outstanding_bytes(std::slice::from_ref(lease), resident_bytes)
    };
    let read = || active_leases_at(&path).unwrap().pop().unwrap();
    assert_eq!(pending(&read()), 1);
    assert!(held.bind_system_vm(0).is_err());
    assert_eq!(pending(&read()), 1);

    held.bind_system_vm(std::process::id()).unwrap();
    let mut vm = read();
    assert_eq!(vm.total_bytes, 1);
    assert_eq!(pending(&vm), 0);
    vm.model_id = "job:ordinary".into();
    assert_eq!(pending(&vm), 1);
    vm.model_id = "job:system-vm:tiny".into();
    vm.process_start_ticks = Some(u64::MAX);
    assert_eq!(pending(&vm), 1);
    vm.pid = u32::MAX;
    assert_eq!(pending(&vm), 1);

    // The full VM reservation still counts against the capacity ceiling.
    assert!(reserve_job_at(path.clone(), "other", 1, 0, Some(1)).is_err());
    drop(held);
    assert!(active_leases_at(&path).unwrap().is_empty());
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
        shared_inodes: Vec::new(),
    }];
    let err = check_admission_math(
        "Qwen4-35B-A3B-bench",
        32 * GIB,
        34 * GIB,
        phys,
        policy,
        &active,
        outstanding_bytes(&active, |_| 38 * GIB),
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
        outstanding_bytes(&active, |_| 38 * GIB),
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
        0,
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
        shared_inodes: Vec::new(),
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
    check_admission_math("zen7-88g", 86 * GIB, 88 * GIB, phys, policy, &[], 0)
        .expect("88 GiB fits in 96 GiB MemAvailable with 8 GiB OS safety floor");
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

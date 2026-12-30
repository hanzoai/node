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
    assert_eq!(outstanding_bytes_with(&leases, |_| 0, |_| Vec::new()), 57 * GIB);
    assert_eq!(outstanding_bytes_with(&leases, |_| 17 * GIB, |_| Vec::new()), 40 * GIB);
    assert_eq!(outstanding_bytes_with(&leases, |_| 60 * GIB, |_| Vec::new()), 0);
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
    let pending = outstanding_bytes_with(&leases, |pid| {
        assert_eq!(pid, 101);
        calls += 1;
        17 * GIB
    }, |_| Vec::new());
    assert_eq!(calls, 1);
    assert_eq!(pending, 48 * GIB);
}

#[test]
fn the_ceiling_an_engine_reads_follows_the_policy_and_keeps_the_leases() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.json");
    let held = reserve_job_at(ledger.clone(), "j", GIB, 0, None).unwrap();
    for ceiling in [Some(32 * GIB), Some(48 * GIB), None] {
        publish_ceiling_at(&ledger, ceiling).unwrap();
        let now = read_ledger(&ledger);
        assert_eq!(now.ceiling_bytes, ceiling);
        assert_eq!(now.leases.len(), 1);
    }
    drop(held);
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
fn a_macs_active_file_cache_is_available_memory() {
    // Captured on a 128 GiB Mac that refused work with 92% of its memory free.
    let text = "Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                                    23474.
Pages active:                                3826634.
Pages inactive:                              3831910.
Pages speculative:                               244.
Pages wired down:                             390057.
Pages purgeable:                                4106.
File-backed pages:                           6764952.
Anonymous pages:                              893836.
";
    assert_eq!(
        PhysicalMemory::parse_vm_stat(text),
        (23474 + 6764952 + 4106) * 16384
    );
}

#[test]
fn a_job_is_counted_once_and_settles_to_what_it_uses() {
    // A 128 GiB Mac: a training job asked for 80, takes 42, peaked at 47.
    let gib = |n: f64| (n * GIB as f64) as usize;
    let usage = Usage {
        used: gib(42.0),
        peak: gib(47.0),
    };
    let phys = PhysicalMemory {
        total_bytes: gib(128.0),
        available_bytes: gib(128.0 - 42.0),
        swap_used_bytes: 0,
    };
    let lease = |owed: usize| MemoryLeaseRecord {
        lease_id: "job-train".into(),
        pid: std::process::id(),
        process_start_ticks: None,
        model_id: "job:train".into(),
        weights_bytes: 0,
        kv_bytes: 0,
        overhead_bytes: owed,
        total_bytes: owed,
        updated_at_unix: 0,
    };
    let free = |owed| effective_available_with_gtt(phys, &[lease(owed)], |_| 0, |_| Vec::new(), 0);

    let early = still_owed(gib(80.0), usage, Duration::from_secs(60));
    assert_eq!(early, gib(80.0) - gib(42.0));
    assert_eq!(free(early), gib(128.0 - 80.0));

    let settled = still_owed(gib(80.0), usage, Duration::from_secs(601));
    assert_eq!(settled, gib(47.0) + gib(47.0) / 100 * 15 - gib(42.0));
    assert!(free(settled) >= gib(39.24) + default_os_safety_floor_bytes(phys.total_bytes));

    // Growth past what was asked is followed, not cut.
    let grown = Usage {
        used: gib(90.0),
        peak: gib(95.0),
    };
    assert_eq!(
        still_owed(gib(80.0), grown, Duration::from_secs(900)),
        gib(5.0)
    );
    // A job never seen keeps what it asked for.
    let unseen = Usage::default();
    assert_eq!(
        still_owed(gib(80.0), unseen, Duration::from_secs(900)),
        gib(80.0)
    );
}

#[test]
fn a_leases_file_entry_carries_only_what_is_still_owed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.json");
    let held = reserve_job_at(path.clone(), "meter", 4 * MIB, 0, None).unwrap();
    let usage = Usage {
        used: 3 * MIB,
        peak: 3 * MIB,
    };
    held.lease().account(usage).unwrap();
    // Linux engines take the job's resident memory off themselves.
    let carried = if cfg!(target_os = "linux") {
        4 * MIB
    } else {
        MIB
    };
    assert_eq!(active_leases_at(&path).unwrap()[0].total_bytes, carried);
    drop(held);
    assert!(active_leases_at(&path).unwrap().is_empty());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_trees_memory_counts_the_children() {
    use std::os::unix::process::CommandExt;
    let mut parent = crate::proc::bg_std_cmd("sh")
        .args(["-c", "sleep 30 & wait"])
        .process_group(0)
        .spawn()
        .unwrap();
    let group = parent.id();
    let mut seen = 0;
    for _ in 0..200 {
        seen = tree_pids(&[group], &process_table()).len();
        if seen >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let usage = tree_usage(&[group]);
    // SAFETY: signals the group this test started.
    unsafe { libc::kill(-(group as libc::pid_t), libc::SIGKILL) };
    let _ = parent.wait();
    assert!(seen >= 2, "{seen}");
    assert!(usage.used > 0 && usage.peak >= usage.used, "{usage:?}");
}

#[test]
fn gtt_is_counted_once_a_client() {
    let entry = |id: u32| format!("drm-client-id:\t{id}\ndrm-memory-gtt:\t2048 KiB\n");
    assert_eq!(gtt_of(&[entry(1), entry(1), entry(2)]), 4 * MIB);
}

#[test]
fn only_a_process_that_maps_a_gpu_is_asked_for_its_files() {
    let heap = "aaaad0000000-aaaad0021000 rw-p 00000000 00:00 0 [heap]\n";
    assert!(!maps_a_gpu(heap));
    assert!(!maps_a_gpu(""));
    for device in ["/dev/dri/renderD128", "/dev/kfd"] {
        let line = format!("7f10a0000000-7f10a0200000 rw-s 100000000 00:06 412 {device}\n");
        assert!(maps_a_gpu(&format!("{heap}{line}")), "{device}");
    }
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

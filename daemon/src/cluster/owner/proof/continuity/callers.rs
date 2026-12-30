// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Disposable observer-roll rehearsal only. All samples and receipts are
//! synthetic. Never takes live input or authorizes a daemon change.

use super::{sample, Observation};

#[derive(Clone, Copy)]
struct Checkpoint {
    worker: Observation,
    // Immutable fixture identities: direct DGX owner, boot, PG epoch.
    dgx: [u64; 3],
    // Pod, container and open stream on the independent worker.
    caller: [u64; 3],
    pg_renewed: u64,
    revision: u64,
    completed: u64,
    errors: u64,
    outstanding: u64,
}

// Baseline pair, new observer, rollback observer. A synthetic client
// pipelines one request across every transition, completing one per sample.
fn rehearsal(points: [Checkpoint; 4]) -> bool {
    let first = points[0];
    if first.dgx.contains(&0) || first.caller.contains(&0) || first.revision == 0 {
        return false;
    }
    for (i, now) in points.iter().enumerate() {
        if now.dgx != first.dgx
            || now.caller != first.caller
            || now.errors != 0
            || now.outstanding != 1
            || now.pg_renewed == 0
            || now.pg_renewed > now.worker.observed
            || now.worker.observed - now.pg_renewed >= 20
        {
            return false;
        }
        if i == 0 {
            continue;
        }
        let last = points[i - 1];
        if !now.worker.follows(last.worker)
            || now.revision <= last.revision
            || now.pg_renewed <= last.worker.observed
            || now.worker.observed - last.pg_renewed >= 30
            || last.completed.checked_add(1) != Some(now.completed)
        {
            return false;
        }
        let same_pid = |p: &Checkpoint| p.worker.observer == now.worker.observer;
        let same_invocation =
            |p: &Checkpoint| p.worker.observer_invocation == now.worker.observer_invocation;
        if i == 1 {
            if !same_pid(&first) || !same_invocation(&first) {
                return false;
            }
        } else if points[..i]
            .iter()
            .any(|p| same_pid(p) || same_invocation(p))
        {
            return false;
        }
    }
    true
}

fn fixture() -> [Checkpoint; 4] {
    std::array::from_fn(|i| {
        let observer = i.saturating_sub(1);
        let t = 100 + 5 * i as u64;
        Checkpoint {
            worker: sample(10 + observer as i32, [3 + observer as u8; 16], t),
            dgx: [45, 6, 3],
            pg_renewed: t - 2,
            revision: 1000 + i as u64,
            caller: [12, 13, 14],
            completed: 10 + i as u64,
            errors: 0,
            outstanding: 1,
        }
    })
}

#[test]
fn fresh_worker_leases_cannot_hide_a_caller_gap_or_writer_change() {
    let trace = fixture();
    assert!(rehearsal(trace));
    let failures: &[fn(&mut Checkpoint)] = &[
        |p| p.dgx[0] += 1,
        |p| p.dgx[1] += 1,
        |p| p.dgx[2] += 1,
        |p| p.pg_renewed -= 10,
        |p| p.revision -= 1,
        |p| p.caller[0] += 1,
        |p| p.caller[1] += 1,
        |p| p.caller[2] += 1,
        |p| p.completed += 1,
        |p| p.errors += 1,
        |p| p.outstanding = 0,
    ];
    for i in 1..4 {
        for (case, change) in failures.iter().enumerate() {
            let mut broken = trace;
            change(&mut broken[i]);
            assert!(broken[i].worker.follows(broken[i - 1].worker));
            assert!(!rehearsal(broken), "step {i} case {case}");
        }
    }
}

#[test]
fn reject_direct_worker_and_replayed_observer_on_rollback() {
    let mut direct = fixture();
    for p in &mut direct {
        p.worker.vm_parent = p.worker.observer;
    }
    assert!(!rehearsal(direct));
    let mut replay = fixture();
    replay[3].worker.observer_invocation = replay[0].worker.observer_invocation;
    assert!(replay[3].worker.follows(replay[2].worker));
    assert!(!rehearsal(replay));
}

// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Disposable Linux subprocess rehearsal. Never grants production eligibility.
#![forbid(unsafe_code)]

#[path = "../../daemon/src/cluster/owner/proof/continuity.rs"]
mod continuity;
mod peer;
mod process;

use continuity::{Guest, Observation};
use peer::{Peer, FIRST, HEARTBEAT, NEW, OLD, START};
use process::{digest, pipes, verify, Group};
use std::time::Instant;

fn main() {
    if let Some(role) = std::env::args().nth(1) {
        return peer::serve(&role);
    }
    rehearse();
    println!(
        "PASS fixture only: baseline, upgrade, rollback, stream continuity, both cgroups removed"
    );
}

fn rehearse() {
    let path = std::env::current_exe().unwrap();
    assert_eq!(path.file_name().unwrap(), "old");
    let old = digest(&path);
    let new = digest(path.with_file_name("new"));
    assert_ne!(old, new);

    let owner = Group::create(false);
    let observers = Group::create(true);
    assert_eq!(owner.path.parent(), observers.path.parent());
    assert_ne!(owner.path, observers.path);
    let mut supervisor = Peer::spawn("supervisor", false, Some(&owner));
    let worker = u32::try_from(supervisor.request(START)).unwrap();
    let parent = std::process::id();

    // A peer in the worker's group is ineligible even with the right image.
    let mut shared = Peer::spawn("observer", false, Some(&owner));
    assert_eq!(shared.request(START), OLD);
    assert!(verify(shared.pid(), parent, &owner, old).is_some());
    assert!(verify(shared.pid(), parent, &observers, old).is_none());
    assert!(verify(shared.pid(), parent, &owner, new).is_none());
    assert!(verify(worker, shared.pid(), &owner, old).is_none());
    assert!(pipes(worker, shared.pid(), supervisor.pid()).is_none());
    assert!(pipes(worker, supervisor.pid(), supervisor.pid()).is_none());
    shared.stop();
    let clock = Instant::now();
    let tick = || u64::try_from(clock.elapsed().as_nanos()).unwrap();
    let mut sequence = 0;
    let mut renew = |supervisor: &mut Peer| {
        sequence += 1;
        assert_eq!(supervisor.request(HEARTBEAT), sequence);
        tick()
    };

    let mut prior: Option<Observation> = None;
    let mut stream = None;
    let mut observer: Option<Peer> = None;
    let mut seen = Vec::new();
    for (step, expected) in [OLD, OLD, NEW, OLD].into_iter().enumerate() {
        let open = FIRST + step as u64 * 2;
        assert_eq!(supervisor.request(open), open);
        if step != 1 {
            if let Some(old_peer) = observer.take() {
                old_peer.stop();
                // Progress on the open request's stream with no observer alive.
                renew(&mut supervisor);
            }
            let mut next = Peer::spawn("observer", expected == NEW, Some(&observers));
            assert_eq!(next.request(START), expected);
            assert!(!seen.contains(&next.pid()));
            seen.push(next.pid());
            observer = Some(next);
        }
        let observer_pid = observer.as_ref().unwrap().pid();
        let owner_proc = verify(supervisor.pid(), parent, &owner, old).unwrap();
        let worker_proc = verify(worker, supervisor.pid(), &owner, old).unwrap();
        let reader = verify(
            observer_pid,
            parent,
            &observers,
            if expected == NEW { new } else { old },
        )
        .unwrap();
        let current = pipes(worker, supervisor.pid(), observer_pid).unwrap();
        assert_eq!(stream.get_or_insert_with(|| current.clone()), &current);

        let renewed = renew(&mut supervisor);
        assert_eq!(supervisor.request(open + 1), open + 1);
        let point = Observation {
            guest: Guest {
                supervisor: owner_proc.pid as i32,
                supervisor_invocation: owner_proc.id(),
                vm: worker as i32,
                vm_start_ticks: worker_proc.start,
                boot: worker_proc.id(),
                node: [1; 16],
            },
            observer: reader.pid as i32,
            observer_invocation: reader.id(),
            vm_parent: worker_proc.parent as i32,
            stdio_owner: supervisor.pid() as i32,
            independent_units: Some(true), // Fixture siblings verified above.
            observed: tick(),
            renewed,
            duration: 5_000_000_000,
        };
        if let Some(before) = prior {
            assert!(point.follows(before));
            assert_eq!(
                before.observer_invocation == point.observer_invocation,
                step == 1
            );
        }
        prior = Some(point);
    }
    observer.unwrap().stop();
    supervisor.stop();
    assert_eq!(sequence, 6);
}

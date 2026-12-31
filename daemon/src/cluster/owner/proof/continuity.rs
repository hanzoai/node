// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Synthetic, read-only observations for the external-owner rehearsal.
//! No process discovery or decisions about live services. The fixture models
//! a dedicated system unit whose main process owns exactly one child VM.

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Guest {
    pub(super) supervisor: i32,
    pub(super) supervisor_invocation: [u8; 16],
    pub(super) vm: i32,
    pub(super) vm_start_ticks: u64,
    pub(super) boot: [u8; 16],
    pub(super) node: [u8; 16],
}

#[derive(Clone, Copy)]
pub(super) struct Observation {
    pub(super) guest: Guest,
    pub(super) observer: i32,
    pub(super) observer_invocation: [u8; 16],
    pub(super) vm_parent: i32,
    pub(super) stdio_owner: i32,
    // Manager must prove separate unit lifecycle and disjoint control
    // groups, including ancestry. Unknown, shared or nested is a hold.
    pub(super) independent_units: Option<bool>,
    // Same trusted clock and actual Node lease interval for every sample.
    pub(super) observed: u64,
    pub(super) renewed: u64,
    pub(super) duration: u64,
}

impl Observation {
    fn independent(self) -> bool {
        let g = self.guest;
        self.independent_units == Some(true)
            && self.observer > 1
            && self.observer_invocation != [0; 16]
            && g.supervisor > 1
            && g.supervisor != self.observer
            && g.supervisor_invocation != [0; 16]
            && g.supervisor_invocation != self.observer_invocation
            && g.vm > 1
            && g.vm != self.observer
            && g.vm != g.supervisor
            && g.vm_start_ticks != 0
            && self.vm_parent == g.supervisor
            && self.stdio_owner == g.supervisor
            && g.boot != [0; 16]
            && g.node != [0; 16]
            && self.renewed > 0
            && self.renewed <= self.observed
            && self.observed - self.renewed < self.duration
    }

    // Two advancing samples are required even before an observer change.
    pub(super) fn follows(self, prior: Self) -> bool {
        self.independent()
            && prior.independent()
            && self.guest == prior.guest
            && self.duration == prior.duration
            && self.renewed > prior.observed
            && self.observed - prior.renewed < prior.duration
    }
}

#[cfg(test)]
pub(super) fn sample(observer: i32, observer_invocation: [u8; 16], observed: u64) -> Observation {
    Observation {
        guest: Guest {
            supervisor: i32::MAX - 1,
            supervisor_invocation: [8; 16],
            vm: i32::MAX,
            vm_start_ticks: 42,
            boot: [1; 16],
            node: [2; 16],
        },
        observer,
        observer_invocation,
        vm_parent: i32::MAX - 1,
        stdio_owner: i32::MAX - 1,
        independent_units: Some(true),
        observed,
        renewed: observed - 1,
        duration: 30,
    }
}

#[test]
fn direct_and_ambiguous_ownership_hold_even_with_a_fresh_lease() {
    let prior = sample(10, [3; 16], 100);
    let next = sample(10, [3; 16], 105);
    assert!(next.follows(prior));
    for invalid in [
        Observation {
            vm_parent: 10,
            ..next
        },
        Observation {
            stdio_owner: 10,
            ..next
        },
        Observation {
            independent_units: None,
            ..next
        },
        Observation {
            independent_units: Some(false),
            ..next
        },
        Observation {
            renewed: 99,
            ..next
        },
        Observation {
            renewed: 106,
            ..next
        },
        sample(10, [3; 16], 129),
    ] {
        assert!(!invalid.follows(prior));
    }
}

#[test]
fn forward_and_rollback_preserve_one_guest_and_lease_sequence() {
    let old = sample(10, [3; 16], 100);
    let new = sample(11, [4; 16], 105);
    let rollback = sample(12, [5; 16], 110);
    assert!(new.follows(old));
    assert!(rollback.follows(new));
    let g = new.guest;
    for changed in [
        Guest {
            supervisor_invocation: [9; 16],
            ..g
        },
        Guest {
            vm_start_ticks: 43,
            ..g
        },
        Guest { boot: [6; 16], ..g },
        Guest { node: [7; 16], ..g },
    ] {
        assert!(!Observation {
            guest: changed,
            ..rollback
        }
        .follows(new));
    }
}

#[cfg(test)]
#[path = "continuity/callers.rs"]
mod callers;

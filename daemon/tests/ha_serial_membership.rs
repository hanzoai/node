// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Offline prerequisites only. Intersection does not prove that a peer
//! durably committed an epoch, replayed its log or owns a ready engine.
use hanzod_ffi::ha::promoter::{eligible, majority_quorum, PositionRecord};

const CORE: u8 = 0b00111; // Van, Evo, DGX
const FOUR: u8 = 0b01111; // plus Isis
const FIVE: u8 = 0b11111; // plus Ra

fn majority(voters: u8, acknowledgements: u8) -> bool {
    (voters & acknowledgements).count_ones() as usize
        >= majority_quorum(voters.count_ones() as usize)
}

#[test]
fn serial_additions_intersect_but_cannot_skip_the_durable_middle_epoch() {
    for (old, new, must_intersect) in [(CORE, FOUR, true), (FOUR, FIVE, true), (CORE, FIVE, false)]
    {
        let mut disjoint = false;
        let mut joint = 0;
        for a in 0..=new {
            if majority(old, a) && majority(new, a) {
                joint += 1;
            }
            for b in 0..=new {
                if majority(old, a) && majority(new, b) && (a & old) & b == 0 {
                    disjoint = true;
                }
            }
        }
        assert_eq!(!disjoint, must_intersect);
        assert!(joint > 0);
    }
    // Two surviving old voters suffice in three, but not in four.
    assert!(majority(CORE, 0b00011));
    assert!(!majority(FOUR, 0b00011));
    // A new majority with one old host plus both additions cannot
    // authorize a transition out of the intermediate configuration.
    assert!(majority(FIVE, 0b11100));
    assert!(!majority(FOUR, 0b11100));
}

#[test]
fn consensus_only_additions_do_not_supply_engine_quorum_during_a_drain() {
    let ids = ["van", "evo", "dgx", "isis", "ra"].map(str::to_owned);
    for cohort in [CORE, FOUR, FIVE] {
        let voters = &ids[..cohort.count_ones() as usize];
        for lost in 0..=cohort {
            let alive = cohort & !lost;
            for placement in [CORE, cohort] {
                let positions = voters
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| placement & (1 << i) != 0)
                    .map(|(i, node)| {
                        (
                            PositionRecord {
                                node: node.clone(),
                                role: "replica".into(),
                                ready: true,
                                timeline: Some(2),
                                position: 101 + i as u64,
                                fenced_epoch: 5,
                                reseeded: Some(true),
                                physical_arch: None,
                                updated_at: String::new(),
                            },
                            alive & (1 << i) != 0,
                        )
                    })
                    .collect::<Vec<_>>();
                let winners = voters
                    .iter()
                    .filter(|id| eligible(id, "van", 5, voters, &positions).is_ok())
                    .count();
                assert_eq!(winners, usize::from(majority(cohort, alive & placement)));
                if cohort != CORE && placement == CORE && lost.count_ones() == 1 && lost & CORE != 0
                {
                    assert!(majority(cohort, alive));
                    assert_eq!(winners, 0);
                }
            }
        }
    }
}

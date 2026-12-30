// Copyright (C) 2025-2026, Lux Industries Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

use super::{native_genesis_tip, Error, NativeChainCore};

#[test]
fn validator_hold_rejects_local_commit_and_external_blocks() {
    for (name, code) in [("B", b'B'), ("M", b'M')] {
        let genesis = native_genesis_tip(name);
        let mut fixture = NativeChainCore::new_in_memory(name, code, genesis);
        let block = fixture.commit_block("fixture", vec![], [1; 32], 0, [0; 32], 0).unwrap();
        let mut held = NativeChainCore::new_in_memory(name, code, genesis);
        held.validator_hold = true;
        assert!(matches!(held.parse_into_pending(&block.marshal()), Err(Error::Unavailable(_))));
        assert!(held.pending.is_empty());
        assert!(matches!(held.accept_block(block), Err(Error::Unavailable(_))));
        assert!(matches!(
            held.commit_block("fixture", vec![], [1; 32], 0, [0; 32], 0),
            Err(Error::Unavailable(_))
        ));
        assert_eq!(held.tip_hash, genesis);
        assert_eq!(held.tip_height, 0);
        assert!(held.blocks_by_height.is_empty());
    }
}

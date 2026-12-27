// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Persist-before-broadcast outbox discipline for on-chain settlement relay.
//!
//! Kept free of network/transport types so the exact ordering contract can be
//! unit-tested against real fsync + rename + directory-fsync persistence and
//! mock broadcast closures without a live chain.

use super::{DurableSettlementStore, SettlementState};
use sha3::{Digest, Keccak256};
use std::path::PathBuf;
use std::sync::Mutex;

/// Computes the deterministic EIP-2718 transaction hash `keccak256(raw_tx_bytes)`.
pub(super) fn local_keccak_tx_hash(raw_tx_hex: &str) -> Result<String, String> {
    let trimmed = raw_tx_hex.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_part.len() % 2 != 0 {
        return Err("raw tx hex has odd length".to_string());
    }
    let mut raw = Vec::with_capacity(hex_part.len() / 2);
    for pair in hex_part.as_bytes().chunks_exact(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex in raw tx".to_string())?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex in raw tx".to_string())?;
        raw.push(((hi << 4) | lo) as u8);
    }
    Ok(format!("0x{:x}", Keccak256::digest(&raw)))
}

/// Persists `submitted_state` durably (file `sync_all` + atomic `rename` + parent
/// dir fsync + `0600`) BEFORE calling `broadcast`. On broadcast `Err` or panic the
/// durable `Submitted` entry remains for reconciliation by expected `tx_hash`
/// instead of double-sending with a new nonce. If `persist` fails, `broadcast` is
/// never called.
pub(super) fn persist_then_broadcast_with<F>(
    store: &Mutex<DurableSettlementStore>,
    state_path: Option<&PathBuf>,
    store_load_error: Option<&str>,
    submitted_state: SettlementState,
    broadcast: F,
) -> Result<String, String>
where
    F: FnOnce() -> Result<String, String>,
{
    if let Some(e) = store_load_error {
        return Err(format!(
            "settlement store load failed closed (no settlement broadcast): {e}"
        ));
    }
    let expected_tx_hash = submitted_state.tx_hash().to_ascii_lowercase();
    {
        let mut guard = store.lock().unwrap();
        if let Some(existing) = guard.by_idempotency_key(submitted_state.idempotency_key()) {
            if matches!(
                existing,
                SettlementState::Submitted { .. } | SettlementState::Finalized { .. }
            ) {
                return Err(format!(
                    "settlement {} already has durable outbox entry {}; refusing duplicate broadcast with a new nonce",
                    submitted_state.settlement_id(),
                    existing.tx_hash()
                ));
            }
        }
        guard.upsert(submitted_state);
        guard.persist(state_path)?;
    }
    // Durable entry is on stable storage BEFORE any broadcast closure runs.
    let _rpc_hash = broadcast()?;
    // Broadcast accepted: confirm outbox state durably on disk.
    let guard = store.lock().unwrap();
    guard.persist(state_path)?;
    Ok(expected_tx_hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    fn test_submitted(idem: &str, sid: &str, tx_hash: &str) -> SettlementState {
        SettlementState::Submitted {
            settlement_id: sid.to_string(),
            idempotency_key: idem.to_string(),
            receipt_id: "rcpt-outbox00000001".into(),
            tx_hash: tx_hash.to_string(),
            chain_id: 36963,
            kind: super::super::SettlementKind::SiCredit,
            payload_sha256: "ab".repeat(32),
            included_block: None,
            to: Some("0x0300000000000000000000000000000000000000".into()),
            sender: Some("0x1111111111111111111111111111111111111111".into()),
            expected_calldata: Some("0x07000000".into()),
            relayer_nonce: Some(7),
            claim_id: Some(sid.to_string()),
        }
    }

    #[test]
    fn keccak_matches_known_ethereum_empty_hash() {
        assert_eq!(
            local_keccak_tx_hash("0x").unwrap(),
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        assert_eq!(
            local_keccak_tx_hash("0x50abcdef").unwrap(),
            local_keccak_tx_hash("50abcdef").unwrap()
        );
    }

    #[test]
    fn persist_before_broadcast_order_and_failure_modes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("outbox.json");
        let store = Mutex::new(DurableSettlementStore::default());
        let h1 = format!("0x{}", "11".repeat(32));

        // Persist failure prevents broadcast closure from running at all.
        let blocker = dir.path().join("plain-file");
        std::fs::write(&blocker, b"x").unwrap();
        let bad_path = Some(blocker.join("outbox.json"));
        assert!(DurableSettlementStore::load(bad_path.as_ref()).is_err());
        let fresh_store = Mutex::new(DurableSettlementStore::default());
        let called = Arc::new(AtomicBool::new(false));
        let called_c = Arc::clone(&called);
        let h_bad = h1.clone();
        assert!(persist_then_broadcast_with(
            &fresh_store,
            bad_path.as_ref(),
            None,
            test_submitted("idem-0", "stl-0", &h_bad),
            move || {
                called_c.store(true, Ordering::SeqCst);
                Ok(h_bad)
            },
        )
        .is_err());
        assert!(!called.load(Ordering::SeqCst));

        // Broadcast closure sees durable entry on disk before it runs.
        let p_c = path.clone();
        let h_c = h1.clone();
        persist_then_broadcast_with(
            &store,
            Some(&path),
            None,
            test_submitted("idem-1", "stl-1", &h1),
            move || {
                let raw = std::fs::read(&p_c).expect("persisted file before broadcast");
                let text = String::from_utf8(raw).unwrap();
                assert!(text.contains(&h_c) && text.contains("submitted"), "{text}");
                Ok(h_c)
            },
        )
        .unwrap();

        // RPC failure leaves durable Submitted entry.
        let h2 = format!("0x{}", "22".repeat(32));
        assert!(persist_then_broadcast_with(
            &store,
            Some(&path),
            None,
            test_submitted("idem-2", "stl-2", &h2),
            || Err("rpc timeout".into()),
        )
        .is_err());
        let on_disk = DurableSettlementStore::load(Some(&path)).unwrap();
        assert!(on_disk.by_idempotency_key("idem-2").is_some());

        // Crash/panic between broadcast and post-broadcast persist -> reload survives.
        let h3 = format!("0x{}", "33".repeat(32));
        let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = persist_then_broadcast_with(
                &store,
                Some(&path),
                None,
                test_submitted("idem-3", "stl-3", &h3),
                || -> Result<String, String> { panic!("simulated crash after send"); },
            );
        }));
        assert!(crashed.is_err());
        let reloaded = DurableSettlementStore::load(Some(&path)).unwrap();
        for (k, h) in [("idem-1", &h1), ("idem-2", &h2), ("idem-3", &h3)] {
            assert!(
                matches!(reloaded.by_idempotency_key(k), Some(SettlementState::Submitted { tx_hash, .. }) if tx_hash == h),
                "entry {k} missing after crash reload"
            );
        }

        // Duplicate Submitted idempotency key refused without running broadcast again.
        let called2 = Arc::new(AtomicBool::new(false));
        let called2_c = Arc::clone(&called2);
        let h_dup = format!("0x{}", "44".repeat(32));
        assert!(persist_then_broadcast_with(
            &store,
            Some(&path),
            None,
            test_submitted("idem-1", "stl-1-dup", &h_dup),
            move || {
                called2_c.store(true, Ordering::SeqCst);
                Ok(h_dup)
            },
        )
        .is_err());
        assert!(!called2.load(Ordering::SeqCst));
    }
}

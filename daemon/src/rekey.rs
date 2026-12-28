// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Waits for the machine key file to be replaced, on the file system's own events.

use notify::{EventKind, RecursiveMode, Watcher};
use std::path::Path;

/// Returns once the key at `key` reads as a key other than `old`. The directory is
/// watched, so a key written in place and one renamed over the old one both count,
/// and it is watched before the first read, so no change is missed.
pub async fn replaced(key: &Path, old: &str) -> Result<(), String> {
    let dir = key
        .parent()
        .ok_or_else(|| format!("{} has no directory", key.display()))?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut watcher = notify::recommended_watcher(move |event: notify::Result<notify::Event>| {
        // Reading the key below is an access; only a change is a reason to read again.
        if event.is_ok_and(|e| !matches!(e.kind, EventKind::Access(_))) {
            let _ = tx.send(());
        }
    })
    .map_err(|e| e.to_string())?;
    watcher
        .watch(dir, RecursiveMode::NonRecursive)
        .map_err(|e| format!("watching {}: {e}", dir.display()))?;
    while crate::machine::fingerprint_at(key).is_none_or(|now| now == old) {
        rx.recv().await.ok_or("the watch ended")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn a_key_renamed_over_the_old_one_wakes_the_wait() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("source-key.ed25519");
        let next = dir.path().join("next.ed25519");
        let old = crate::machine::fingerprint(&crate::machine::load_or_create_keypair(&key).unwrap());
        let waiting = {
            let (key, old) = (key.clone(), old.clone());
            tokio::spawn(async move { replaced(&key, &old).await })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished(), "woke with the old key in place");
        crate::machine::load_or_create_keypair(&next).unwrap();
        std::fs::rename(&next, &key).unwrap();
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .expect("the new key woke nothing")
            .unwrap()
            .unwrap();
    }
}

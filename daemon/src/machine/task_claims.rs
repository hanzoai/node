// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Active assignment acknowledgements for signed device heartbeats. Keep
//! only opaque, server-issued references in process. Never pass a lease,
//! job input, owner, or model to the device inventory.

use std::sync::{Arc, Mutex, Weak};

// One GPU slot plus the worker's maximum of 64 CPU slots.
const MAX_ACTIVE: usize = 65;
static ACTIVE: Mutex<Vec<Weak<Assignment>>> = Mutex::new(Vec::new());

pub(crate) struct Assignment {
    api: String,
    device: String,
    digest: String,
}

// The execution future owns the only strong reference. Completing,
// aborting, or dropping that future removes its claim from the next beat.
pub(crate) fn enter(api: &str, device: &str, digest: &str) -> Option<Arc<Assignment>> {
    let api = api.trim_end_matches('/');
    if api.is_empty()
        || device.is_empty()
        || digest.len() != 64
        || !digest.bytes().all(|c| matches!(c, b'0'..=b'9'|b'a'..=b'f'))
    {
        return None;
    }
    let mut active = ACTIVE.lock().ok()?;
    active.retain(|item| item.strong_count() != 0);
    if active.len() >= MAX_ACTIVE {
        return None;
    }
    let item = Arc::new(Assignment {
        api: api.to_owned(),
        device: device.to_owned(),
        digest: digest.to_owned(),
    });
    active.push(Arc::downgrade(&item));
    Some(item)
}

pub(crate) fn current(api: &str, device: &str) -> Vec<String> {
    let api = api.trim_end_matches('/');
    let Ok(active) = ACTIVE.lock() else {
        return Vec::new();
    };
    let mut refs: Vec<_> = active
        .iter()
        .filter_map(Weak::upgrade)
        .filter(|item| item.api == api && item.device == device)
        .map(|item| item.digest.clone())
        .collect();
    refs.sort_unstable();
    refs.dedup();
    refs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifetime_and_device_scope() {
        let reference = "b".repeat(64);
        let handle = enter("service/", "device", &reference).unwrap();
        assert_eq!(current("service", "device"), vec![reference]);
        assert!(current("other", "device").is_empty());
        assert!(current("service", "another").is_empty());
        drop(handle);
        assert!(current("service", "device").is_empty());
    }

    #[test]
    fn refuses_metadata_and_malformed_references() {
        for bad in ["", "worker", "id/job", &"G".repeat(64), &"0".repeat(65)] {
            assert!(enter("service", "node", bad).is_none());
        }
    }
}

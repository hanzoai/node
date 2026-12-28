// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Active assignment acknowledgements for signed device heartbeats. Keep
//! only opaque, server-issued references in process. Never pass a lease,
//! job input, owner, or model to the device inventory.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::{sleep, Instant};

// One GPU slot plus the worker's maximum of 64 CPU slots.
const MAX_ACTIVE: usize = 65;
static ACTIVE: Mutex<Vec<Weak<Assignment>>> = Mutex::new(Vec::new());
static STARTED: Notify = Notify::const_new();
// The registry rejects device beats less than 10s apart (device/store.go).
const MIN_INTERVAL: Duration = Duration::from_secs(10);

// Describes process layout only. Neither a mode nor a Tasks heartbeat
// constitutes an acknowledgement by the signed device.
pub(crate) fn mode(queue_only: bool) -> &'static str {
    if queue_only {
        "unsupported_queue_only"
    } else {
        "embedded"
    }
}

pub(crate) struct Assignment {
    api: String,
    device: String,
    digest: String,
    pending: AtomicBool,
}

// The execution future owns the only strong reference. Completing,
// aborting, or dropping that future removes its claim from the next beat.
pub(crate) fn enter(
    queue_only: bool,
    api: &str,
    device: &str,
    digest: &str,
) -> Option<Arc<Assignment>> {
    // A standalone worker has no SyncCore. A different process must never
    // acknowledge its jobs solely because it happens to share a host.
    if queue_only {
        return None;
    }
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
        pending: AtomicBool::new(true),
    });
    active.push(Arc::downgrade(&item));
    drop(active);
    STARTED.notify_one();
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
        .map(|item| {
            // The next periodic beat still includes the assignment even
            // if this send fails. This flag only coalesces early wakeups.
            item.pending.store(false, Ordering::Relaxed);
            item.digest.clone()
        })
        .collect();
    refs.sort_unstable();
    refs.dedup();
    refs
}

fn pending(api: &str, device: &str) -> bool {
    let api = api.trim_end_matches('/');
    ACTIVE.lock().is_ok_and(|active| {
        active.iter().filter_map(Weak::upgrade).any(|item| {
            item.api == api && item.device == device && item.pending.load(Ordering::Relaxed)
        })
    })
}

/// Wake the existing signed heartbeat loop when a lease starts. Never
/// create a second writer or shorten a disabled/failed link's retry delay.
pub(crate) async fn wait_for_heartbeat(
    interval_secs: u64,
    api: &str,
    registered_device: Option<&str>,
    stopped: impl Fn() -> bool,
) {
    let period = Duration::from_secs(interval_secs).max(MIN_INTERVAL);
    let started = Instant::now();
    while !stopped() {
        let elapsed = started.elapsed();
        if elapsed >= period {
            return;
        }
        let chunk = (period - elapsed).min(Duration::from_secs(5));
        if let Some(id) = registered_device.filter(|_| elapsed >= MIN_INTERVAL) {
            if pending(api, id) {
                return;
            }
            // A stored permit covers a start between checking and waiting.
            // Recheck scope and lifetime even when the permit was pending.
            tokio::select! {
                _ = STARTED.notified() => {},
                _ = sleep(chunk) => {},
            }
        } else {
            sleep(chunk).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifetime_and_device_scope() {
        let reference = "b".repeat(64);
        let handle = enter(false, "service/", "device", &reference).unwrap();
        assert!(pending("service", "device"));
        assert!(!pending("service", "another"));
        assert!(!pending("other", "device"));
        assert_eq!(current("service", "device"), vec![reference]);
        assert!(!pending("service", "device"));
        assert_eq!(current("service", "device").len(), 1);
        assert!(current("other", "device").is_empty());
        assert!(current("service", "another").is_empty());
        drop(handle);
        assert!(current("service", "device").is_empty());
    }

    #[test]
    fn refuses_metadata_and_malformed_references() {
        for bad in ["", "worker", "id/job", &"G".repeat(64), &"0".repeat(65)] {
            assert!(enter(false, "service", "node", bad).is_none());
        }
    }

    #[test]
    fn standalone_registration_cannot_create_a_signed_assignment() {
        assert_eq!(mode(true), "unsupported_queue_only");
        assert_eq!(mode(false), "embedded");
        assert!(enter(true, "service", "standalone", &"c".repeat(64)).is_none());
        assert!(!pending("service", "standalone"));
        assert!(current("service", "standalone").is_empty());
    }

    #[test]
    fn finished_work_does_not_wake_or_appear_in_a_later_beat() {
        let handle = enter(false, "service", "short", &"d".repeat(64)).unwrap();
        assert!(pending("service", "short"));
        drop(handle);
        assert!(!pending("service", "short"));
        assert!(current("service", "short").is_empty());
    }

    #[tokio::test]
    async fn starts_coalesce_at_the_first_allowed_device_beat() {
        let service = "lease-service";
        let id = "bounded";
        let start = Instant::now();
        let a = enter(false, service, id, &"a".repeat(64)).unwrap();
        let b = enter(false, service, id, &"b".repeat(64)).unwrap();
        tokio::time::timeout(
            Duration::from_secs(20),
            wait_for_heartbeat(30, service, Some(id), || false),
        )
        .await
        .expect("a pending assignment should advance the 30s beat");
        assert!(start.elapsed() >= MIN_INTERVAL);
        assert_eq!(current(service, id), [a.digest.clone(), b.digest.clone()]);
        assert!(!pending(service, id));
    }
}

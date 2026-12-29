// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! The restart guard: one server at a time, and never the last good copy.
//!
//! Three records in the quorum, beside the writer leases:
//! - `/hanzo/ha/host/node/<node>`: each daemon's heartbeat: when it started and
//!   which writer services it coordinates.
//! - `/hanzo/ha/host/drain/<node>`: until when that node gives up the writer
//!   leases it names. Its electors stop renewing them, which fences the engine
//!   through the hook, and a peer promotes through the usual election. The order
//!   lapses by itself, so an abandoned drain returns to normal election.
//! - `/hanzo/ha/host/restart`: the one server that may be restarting.
//!
//! Nothing here is a second failover path: [`check`] reads, [`guard`] orders,
//! and the lease coordinator moves the writer.

pub mod check;
pub mod cli;
pub mod dropin;
pub mod guard;
pub mod live;
pub mod snapshot;
#[cfg(test)]
mod tests;

use crate::ha::backend::StorageBackend;
use crate::ha::lease_coordinator::{parse_rfc3339_utc, system_time_to_rfc3339};
use crate::ledger::Ledger;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::sync::Arc;
use std::time::SystemTime;

pub const NODE_PREFIX: &str = "/hanzo/ha/host/node/";
pub const DRAIN_PREFIX: &str = "/hanzo/ha/host/drain/";
pub const RESTART_KEY: &str = "/hanzo/ha/host/restart";

/// A writer service a daemon coordinates.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Declared {
    pub name: String,
    pub key: String,
    /// An engine hook publishes positions for it.
    pub hooked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostRecord {
    pub node: String,
    pub started_at: String,
    pub updated_at: String,
    pub services: Vec<Declared>,
}

/// The single cluster-wide right to restart a server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestartLock {
    pub holder: String,
    /// Who asked: user, agent session, origin.
    pub by: String,
    pub why: String,
    /// The check lines as they stood when the lock was last written.
    pub checks: Vec<String>,
    pub until: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DrainOrder {
    pub services: Vec<String>,
    pub until: String,
}

/// Whether a deadline written by [`system_time_to_rfc3339`] is still ahead.
/// One that does not parse is taken as ahead: an unreadable hold holds.
pub fn pending(until: &str, now: SystemTime) -> bool {
    parse_rfc3339_utc(until).is_none_or(|t| now < t)
}

async fn read<T: DeserializeOwned>(backend: &Arc<dyn StorageBackend>, key: &str) -> Option<T> {
    let (_, kv) = backend.get(key, 0, false).await.ok()?;
    serde_json::from_slice(&kv?.value).ok()
}

/// Whether `node` is ordered to give up the writer lease of `service`.
pub(crate) async fn yielding(backend: &Arc<dyn StorageBackend>, node: &str, service: &str, now: SystemTime) -> bool {
    read::<DrainOrder>(backend, &format!("{DRAIN_PREFIX}{node}"))
        .await
        .is_some_and(|o| pending(&o.until, now) && o.services.iter().any(|s| s == service))
}

/// Whether another server holds the right to restart.
pub(crate) async fn restart_held_by_other(backend: &Arc<dyn StorageBackend>, node: &str, now: SystemTime) -> bool {
    read::<RestartLock>(backend, RESTART_KEY).await.is_some_and(|l| l.holder != node && pending(&l.until, now))
}

async fn put(backend: &Arc<dyn StorageBackend>, key: &str, value: Vec<u8>) -> bool {
    match backend.get(key, 0, false).await {
        Ok((_, None)) => backend.create(key, value, 0).await.is_ok(),
        Ok((_, Some(kv))) => backend.update(key, value, kv.mod_revision, 0).await.is_ok_and(|(_, _, ok)| ok),
        Err(_) => false,
    }
}

/// One heartbeat of `node`.
pub(crate) async fn publish(
    backend: &Arc<dyn StorageBackend>,
    node: &str,
    services: &[Declared],
    started: SystemTime,
    now: SystemTime,
) -> bool {
    let rec = HostRecord {
        node: node.into(),
        started_at: system_time_to_rfc3339(started),
        updated_at: system_time_to_rfc3339(now),
        services: services.to_vec(),
    };
    match serde_json::to_vec(&rec) {
        Ok(v) => put(backend, &format!("{NODE_PREFIX}{node}"), v).await,
        Err(_) => false,
    }
}

/// Writes this daemon's start into the operator ledger: the guarded restart that
/// caused it, or that there was none.
pub(crate) async fn record_start(backend: &Arc<dyn StorageBackend>, ledger: &Ledger, node: &str, now: SystemTime) {
    let lock = read::<RestartLock>(backend, RESTART_KEY).await.filter(|l| l.holder == node && pending(&l.until, now));
    match lock {
        Some(l) => {
            eprintln!("hanzod host: started by a guarded restart: {} ({})", l.by, l.why);
            ledger.record(&l.by, "ha.host.restart", &format!("{node}: {}; checks: {}", l.why, l.checks.join("; ")));
        }
        None => {
            eprintln!("hanzod host: started with no guarded restart on record");
            ledger.record("hanzod", "ha.host.start", &format!("{node}: no guarded restart on record"));
        }
    }
}

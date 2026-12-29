// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! One reading of everything the restart check judges, and the few things the
//! guard does to the world.

use super::{Declared, DrainOrder, HostRecord, RestartLock, DRAIN_PREFIX, NODE_PREFIX, RESTART_KEY};
use crate::ha::lease_coordinator::{
    ha_config_key, HaWriterLease, ServiceHaPolicy, CANONICAL_BASE_WRITER_KEY, CANONICAL_CHAIN_LEADER_KEY,
    CANONICAL_CLOUD_LEADER_KEY, CANONICAL_DATASTORE_WRITER_KEY, CANONICAL_KV_MASTER_KEY, CANONICAL_PG_WRITER_KEY,
    CANONICAL_PUBSUB_LEADER_KEY, CANONICAL_S3_MASTER_KEY,
};
use crate::ha::promoter::{positions_prefix, unfenced_prefix, PositionRecord};
use crate::ha::state_ledger::canonical_service_name;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime};

/// The writer leases a server can hold. `git` is taken by the git pod through
/// the lease API, not by a coordinator of this daemon.
pub const LEASES: &[(&str, &str)] = &[
    ("pg", CANONICAL_PG_WRITER_KEY),
    ("kv", CANONICAL_KV_MASTER_KEY),
    ("git", "/hanzo/ha/git/writer"),
    ("s3", CANONICAL_S3_MASTER_KEY),
    ("pubsub", CANONICAL_PUBSUB_LEADER_KEY),
    ("datastore", CANONICAL_DATASTORE_WRITER_KEY),
    ("base", CANONICAL_BASE_WRITER_KEY),
    ("cloud", CANONICAL_CLOUD_LEADER_KEY),
    ("chain", CANONICAL_CHAIN_LEADER_KEY),
];

/// The lease service as this server's daemon reports it.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Health {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default)]
    pub alive_peers: Vec<String>,
    #[serde(default)]
    pub has_quorum: bool,
    #[serde(default)]
    pub quorum: usize,
}

/// What the guard reads and does. The live one talks to the local daemon and
/// systemd; tests drive real electors.
#[allow(async_fn_in_trait)]
pub trait Cluster {
    async fn health(&self) -> Result<Health, String>;
    /// The record at `key` and its revision.
    async fn read(&self, key: &str) -> Result<Option<(i64, Value)>, String>;
    /// The keys under `prefix`.
    async fn keys(&self, prefix: &str) -> Result<Vec<String>, String>;
    /// Create (`rev` is `None`) or compare-and-swap; false when another writer got there.
    async fn write(&self, key: &str, value: &Value, rev: Option<i64>) -> Result<bool, String>;
    /// Why a rolling upgrade is in flight, if one is.
    async fn upgrade(&self) -> Result<Option<String>, String>;
    /// A permit is lifting the unit's refusal.
    fn permit_open(&self) -> bool;
    fn now(&self) -> SystemTime;
    async fn sleep(&self, d: Duration);
    /// Changes each time the service's process is replaced.
    fn service_marker(&self) -> Result<String, String>;
    async fn restart_service(&self) -> Result<(), String>;
    fn journal(&self, line: &str);
}

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub health: Health,
    pub hosts: BTreeMap<String, HostRecord>,
    pub lock: Option<RestartLock>,
    pub drains: BTreeMap<String, DrainOrder>,
    pub leases: BTreeMap<String, HaWriterLease>,
    /// By (service, node).
    pub positions: BTreeMap<(String, String), PositionRecord>,
    pub policies: BTreeMap<String, ServiceHaPolicy>,
    /// The keys of the records of engines not confirmed fenced.
    pub unfenced: Vec<String>,
    pub upgrade: Option<String>,
    pub permit: bool,
}

async fn get<T: DeserializeOwned, C: Cluster>(c: &C, key: &str) -> Result<Option<T>, String> {
    match c.read(key).await.map_err(|e| format!("cannot read {key}: {e}"))? {
        None => Ok(None),
        Some((_, v)) => serde_json::from_value(v).map(Some).map_err(|e| format!("cannot read {key}: {e}")),
    }
}

impl Snapshot {
    /// Any record that is there and cannot be read fails the whole reading.
    pub async fn take<C: Cluster>(c: &C) -> Result<Snapshot, String> {
        let health = c.health().await.map_err(|e| format!("cannot read the lease service: {e}"))?;
        let mut s = Snapshot {
            lock: get(c, RESTART_KEY).await?,
            upgrade: c.upgrade().await.map_err(|e| format!("cannot read the upgrade state: {e}"))?,
            health,
            permit: c.permit_open(),
            ..Default::default()
        };
        for n in &s.health.members {
            if let Some(h) = get(c, &format!("{NODE_PREFIX}{n}")).await? {
                s.hosts.insert(n.clone(), h);
            }
            if let Some(d) = get(c, &format!("{DRAIN_PREFIX}{n}")).await? {
                s.drains.insert(n.clone(), d);
            }
        }
        for (name, key) in LEASES {
            if let Some(l) = get(c, key).await? {
                s.leases.insert((*name).into(), l);
            }
        }
        for d in s.declared().into_values() {
            let policy = ha_config_key(&canonical_service_name(&d.name));
            if let Some(p) = get(c, &policy).await? {
                s.policies.insert(d.name.clone(), p);
            }
            if !d.hooked {
                continue;
            }
            for n in &s.health.members {
                if let Some(p) = get(c, &format!("{}{n}", positions_prefix(&d.key))).await? {
                    s.positions.insert((d.name.clone(), n.clone()), p);
                }
            }
        }
        // Every record under a writer's directory counts, whoever wrote it: a
        // member since removed still holds elections.
        let mut writers: BTreeSet<String> = [CANONICAL_PG_WRITER_KEY, CANONICAL_KV_MASTER_KEY].map(String::from).into();
        writers.extend(s.declared().into_values().filter(|d| d.hooked).map(|d| d.key));
        for key in writers {
            let prefix = unfenced_prefix(&key);
            let found = c.keys(&prefix).await.map_err(|e| format!("cannot read {prefix}: {e}"))?;
            s.unfenced.extend(found);
        }
        Ok(s)
    }

    /// Every service any member says it coordinates.
    pub fn declared(&self) -> BTreeMap<String, Declared> {
        let mut out = BTreeMap::<String, Declared>::new();
        for d in self.hosts.values().flat_map(|h| &h.services) {
            let e = out.entry(d.name.clone()).or_insert_with(|| d.clone());
            e.hooked |= d.hooked;
        }
        out
    }
}

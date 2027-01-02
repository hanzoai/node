// Copyright (C) 2026, Hanzo AI, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause-Eco

//! Quasar-coordinated, quorum-gated rolling upgrade state machine for `hanzod`.
//!
//! Models `luxd`-style safe cluster rollouts using Quasar consensus as the single
//! coordination plane — 100% Pure-PQ ZAP native on the wire (all node-to-node
//! state replication and CAS locks travel exclusively over Quasar's Pure-PQ ZAP
//! peer transport, with zero inter-node HTTP/JSON RPCs and zero gRPC):
//! - `/hanzo/ha/upgrade/plan` — desired [`ClusterUpgradePlan`] with per-target
//!   (`<os>-<arch>`) URLs and mandatory SHA-256 digests.
//! - `/hanzo/ha/upgrade/lock` — distributed TTL-leased CAS lock (`create_revision == 0`)
//!   ensuring strictly ONE node at a time downloads, swaps, and reloads.
//! - `/hanzo/ha/upgrade/nodes/<node_id>` — per-node reported [`NodeUpgradeStatus`].
//!
//! Safety invariants:
//! 1. **Quorum gate**: refuses to upgrade when HA quorum is degraded or taking one
//!    node offline would risk quorum loss (`voters - 1 < quorum` for N >= 2).
//! 2. **Followers first, leader strictly last**: deterministic roll order sorts
//!    non-leader followers by `node_id` and places the Quasar writer/leader last.
//!    The leader never takes its turn until every follower is alive, healthy, and
//!    reports `binary_sha256 == target_sha256`.
//! 3. **Fail-closed verification**: exact SHA-256 verification, executable +
//!    `--version` sanity check, and zero-gap atomic swap preserving a rollback
//!    copy inside hidden `.hanzo-rollback/` (never `.new`/`.old` clutter in `PATH`).
//! 4. **Clean leadership handoff**: before reloading, the leader releases the
//!    upgrade lock and invokes `backend.step_down()` so a healthy follower takes
//!    over seamlessly.

use crate::ha::backend::{BackendError, BackendStatus, StorageBackend};
use crate::ha::lease_coordinator::{
    parse_rfc3339_utc, system_time_to_rfc3339, HaWriterLease, LeaseCoordinatorHandle,
};
use crate::ha::promoter::PositionRecord;
use crate::ha::state_ledger::now_timestamp_ms;
use crate::pins;
use crate::sync::{
    atomic_swap_binary, component_bin_path, default_bin_dir, download_and_verify_to_staging,
    resolve_bearer_token, restore_rollback_binary, rollback_path_for, sanity_check_executable,
    schedule_self_reload, ReleaseArtifact,
};
use crate::system_vm::SystemVm;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;

/// Canonical Quasar key storing the cluster-wide [`ClusterUpgradePlan`].
pub const UPGRADE_PLAN_KEY: &str = "/hanzo/ha/upgrade/plan";
/// Canonical Quasar key storing the single-flight TTL-leased [`UpgradeLock`].
pub const UPGRADE_LOCK_KEY: &str = "/hanzo/ha/upgrade/lock";
/// Canonical Quasar prefix for per-node [`NodeUpgradeStatus`] records.
pub const UPGRADE_NODES_PREFIX: &str = "/hanzo/ha/upgrade/nodes/";
/// Exclusive range end for listing `/hanzo/ha/upgrade/nodes/*`.
pub const UPGRADE_NODES_END: &str = "/hanzo/ha/upgrade/nodes0";
/// Prefix / exclusive end for scanning active HA service leases under `/hanzo/ha/`.
const HA_LEASES_SCAN_PREFIX: &str = "/hanzo/ha/";
const HA_LEASES_SCAN_END: &str = "/hanzo/ha0";

/// Maximum boot attempts for a newly swapped binary before automatic rollback
/// restores `.hanzo-rollback/<name>.prev`.
pub const MAX_POST_RELOAD_BOOT_ATTEMPTS: u32 = 1;
/// Duration a stepped-down local lease coordinator yields while handing off to a standby.
const LEASE_STEP_DOWN_YIELD: Duration = Duration::from_secs(20);
/// Brief pause after stepping down held service leases so standbys observe expiry cleanly.
const LEASE_STEP_DOWN_SETTLE: Duration = Duration::from_millis(250);

/// Default TTL (seconds) on `/hanzo/ha/upgrade/lock` so a crashed node never
/// deadlocks cluster rolling upgrades indefinitely.
pub const DEFAULT_UPGRADE_LOCK_TTL_SECS: i64 = 180;
/// Default polling cadence for the rolling upgrade coordinator.
pub const DEFAULT_UPGRADE_POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Interval between periodic node status heartbeats while a plan is active.
const STATUS_HEARTBEAT_INTERVAL_MS: u64 = 15_000;
/// Settle pause after leader step-down before exiting to reload.
const LEADER_STEP_DOWN_SETTLE: Duration = Duration::from_millis(500);

/// Canonical Quasar key for a single node's reported upgrade status.
pub fn upgrade_node_key(node_id: &str) -> String {
    format!("{UPGRADE_NODES_PREFIX}{node_id}")
}

/// Validates a canonical `<os>-<arch>` platform key (e.g. `linux-amd64`, `linux-arm64`, `darwin-arm64`).
pub fn is_valid_target_key(target: &str) -> bool {
    let Some((os, arch)) = target.split_once('-') else {
        return false;
    };
    !os.is_empty()
        && !arch.is_empty()
        && !arch.contains('-')
        && os.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && arch.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Validates a 64-character hexadecimal SHA-256 digest.
pub fn is_valid_sha256(raw: &str) -> bool {
    let s = raw.trim();
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validates an auxiliary tool binary name for `tool_artifacts` (e.g. `hanzo`, `hanzo-engine`).
/// Rejects `hanzod` and `hanzo-vm` since they have dedicated canonical top-level fields.
pub fn is_valid_tool_name(raw: &str) -> bool {
    let name = raw.trim();
    !name.is_empty()
        && name.len() <= 64
        && !matches!(name, "hanzod" | "hanzo-vm")
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// Target-specific downloadable artifact for a [`ClusterUpgradePlan`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeArtifact {
    pub url: String,
    pub sha256: String,
}

impl UpgradeArtifact {
    pub fn validate(&self, target: &str) -> Result<(), String> {
        let url = self.url.trim();
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(format!(
                "artifact for target {target:?} must have an http:// or https:// url"
            ));
        }
        if !is_valid_sha256(&self.sha256) {
            return Err(format!(
                "artifact for target {target:?} must specify a 64-hex-char sha256"
            ));
        }
        Ok(())
    }

    pub fn normalized(&self) -> Self {
        Self {
            url: self.url.trim().to_string(),
            sha256: self.sha256.trim().to_ascii_lowercase(),
        }
    }
}

/// Cluster-wide desired rolling upgrade plan stored at `/hanzo/ha/upgrade/plan`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClusterUpgradePlan {
    #[serde(default)]
    pub id: String,
    pub version: String,
    /// Map keyed by `<os>-<arch>` (e.g. `linux-amd64`, `linux-arm64`, `darwin-arm64`) for `hanzod`.
    #[serde(default)]
    pub artifacts: BTreeMap<String, UpgradeArtifact>,
    /// Optional map keyed by `<os>-<arch>` for `hanzo-vm` rolling upgrades.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vm_artifacts: BTreeMap<String, UpgradeArtifact>,
    /// Optional map of auxiliary tool binaries (`"hanzo"`, etc.) -> `<os>-<arch>` -> artifact.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tool_artifacts: BTreeMap<String, BTreeMap<String, UpgradeArtifact>>,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub cancelled: bool,
}

impl ClusterUpgradePlan {
    pub fn has_any_artifacts(&self) -> bool {
        !self.artifacts.is_empty()
            || !self.vm_artifacts.is_empty()
            || !self.tool_artifacts.is_empty()
    }

    /// Normalize fields (filling defaults for `id`, `created_at_ms`, `created_by`,
    /// lowercasing target keys and SHA-256 digests) and validate strictly.
    pub fn normalize_and_validate(mut self, actor: &str) -> Result<Self, String> {
        self.version = self.version.trim().to_string();
        if self.version.is_empty() {
            return Err("upgrade plan 'version' must not be empty".into());
        }
        if self.created_at_ms == 0 {
            self.created_at_ms = now_timestamp_ms();
        }
        if self.id.trim().is_empty() {
            self.id = format!("upg-{}", self.created_at_ms);
        } else {
            self.id = self.id.trim().to_string();
        }
        if self.id.len() > 128
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err("upgrade plan 'id' must be 1..=128 chars of [A-Za-z0-9._-]".into());
        }
        if self.created_by.trim().is_empty() {
            self.created_by = actor.to_string();
        } else {
            self.created_by = self.created_by.trim().to_string();
        }
        if !self.has_any_artifacts() && !self.cancelled {
            return Err(
                "upgrade plan must contain at least one <os>-<arch> entry in 'artifacts', 'vm_artifacts', or 'tool_artifacts'"
                    .into(),
            );
        }
        let mut normalized = BTreeMap::new();
        for (raw_target, art) in self.artifacts {
            let target = raw_target.trim().to_ascii_lowercase();
            if !is_valid_target_key(&target) {
                return Err(format!(
                    "invalid artifact target key {raw_target:?}; expected <os>-<arch> (e.g. linux-amd64)"
                ));
            }
            art.validate(&target)?;
            normalized.insert(target, art.normalized());
        }
        self.artifacts = normalized;

        let mut normalized_vm = BTreeMap::new();
        for (raw_target, art) in self.vm_artifacts {
            let target = raw_target.trim().to_ascii_lowercase();
            if !is_valid_target_key(&target) {
                return Err(format!(
                    "invalid vm_artifact target key {raw_target:?}; expected <os>-<arch> (e.g. linux-amd64)"
                ));
            }
            art.validate(&target)?;
            normalized_vm.insert(target, art.normalized());
        }
        self.vm_artifacts = normalized_vm;

        let mut normalized_tools = BTreeMap::new();
        for (raw_tool, targets) in self.tool_artifacts {
            let tool = raw_tool.trim().to_ascii_lowercase();
            if !is_valid_tool_name(&tool) {
                return Err(format!(
                    "invalid tool_artifacts name {raw_tool:?}; expected 1..=64 [a-z0-9_-] (excluding hanzod/hanzo-vm)"
                ));
            }
            if targets.is_empty() {
                return Err(format!(
                    "tool_artifacts[{tool:?}] must contain at least one <os>-<arch> entry"
                ));
            }
            let mut norm_targets = BTreeMap::new();
            for (raw_target, art) in targets {
                let target = raw_target.trim().to_ascii_lowercase();
                if !is_valid_target_key(&target) {
                    return Err(format!(
                        "invalid tool_artifacts[{tool:?}] target key {raw_target:?}; expected <os>-<arch>"
                    ));
                }
                art.validate(&target)?;
                norm_targets.insert(target, art.normalized());
            }
            normalized_tools.insert(tool, norm_targets);
        }
        self.tool_artifacts = normalized_tools;

        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() {
            return Err("upgrade plan 'id' must not be empty".into());
        }
        if self.version.trim().is_empty() {
            return Err("upgrade plan 'version' must not be empty".into());
        }
        if !self.has_any_artifacts() && !self.cancelled {
            return Err(
                "upgrade plan must contain at least one entry in 'artifacts', 'vm_artifacts', or 'tool_artifacts'"
                    .into(),
            );
        }
        for (target, art) in &self.artifacts {
            if !is_valid_target_key(target) {
                return Err(format!("invalid artifact target key {target:?}"));
            }
            art.validate(target)?;
        }
        for (target, art) in &self.vm_artifacts {
            if !is_valid_target_key(target) {
                return Err(format!("invalid vm_artifact target key {target:?}"));
            }
            art.validate(target)?;
        }
        for (tool, targets) in &self.tool_artifacts {
            if !is_valid_tool_name(tool) {
                return Err(format!("invalid tool_artifacts name {tool:?}"));
            }
            if targets.is_empty() {
                return Err(format!("tool_artifacts[{tool:?}] must not be empty"));
            }
            for (target, art) in targets {
                if !is_valid_target_key(target) {
                    return Err(format!(
                        "invalid tool_artifacts[{tool:?}] target key {target:?}"
                    ));
                }
                art.validate(target)?;
            }
        }
        Ok(())
    }
}

/// Distributed TTL-leased rolling lock stored at `/hanzo/ha/upgrade/lock`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpgradeLock {
    pub node_id: String,
    pub plan_id: String,
    pub acquired_at_ms: u64,
    pub lease_id: i64,
}

/// Active HA service lease observed under `/hanzo/ha/<service>/{writer,master,leader}`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveServiceLease {
    pub key: String,
    pub service: String,
    pub holder: String,
    pub epoch: u64,
    #[serde(default, skip_serializing)]
    pub mod_revision: i64,
    pub has_healthy_standby: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standby_nodes: Vec<String>,
}

/// Local `SystemVm` (`k3s-node`) health snapshot for pre-flight gating.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalVmHealth {
    pub enabled: bool,
    pub active: bool,
    pub ready: bool,
    pub phase: String,
    pub vm_binary_sha256: Option<String>,
}

/// Workload & multi-component pre-flight inputs passed to [`evaluate_upgrade_turn_with_preflight`].
#[derive(Debug, Clone, Default)]
pub struct UpgradePreflightContext {
    pub local_vm_binary_sha256: Option<String>,
    pub local_vm_health: Option<LocalVmHealth>,
    pub local_tool_sha256s: BTreeMap<String, String>,
    pub active_leases: Vec<ActiveServiceLease>,
}

/// Per-node reported upgrade status stored at `/hanzo/ha/upgrade/nodes/<node_id>`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeUpgradeStatus {
    pub node_id: String,
    pub version: String,
    pub binary_sha256: String,
    pub is_leader: bool,
    pub phase: String,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_binary_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_ready: Option<bool>,
}

/// Pure decision returned by [`evaluate_upgrade_turn`] / [`evaluate_upgrade_turn_with_preflight`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum UpgradeTurnDecision {
    NoPlan,
    Paused,
    Cancelled,
    NoArtifactForTarget {
        target: String,
    },
    AlreadyUpToDate,
    QuorumDegraded {
        reason: String,
    },
    ServiceDegraded {
        reason: String,
    },
    LockHeldByOther {
        holder: String,
        plan_id: String,
    },
    WaitingForPeer {
        waiting_on: Vec<String>,
        roll_order: Vec<String>,
    },
    WaitingForPeersBeforeLeader {
        pending_peers: Vec<String>,
        roll_order: Vec<String>,
    },
    Proceed {
        #[serde(skip_serializing_if = "Option::is_none")]
        artifact: Option<UpgradeArtifact>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vm_artifact: Option<UpgradeArtifact>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        tool_artifacts: BTreeMap<String, UpgradeArtifact>,
        is_leader: bool,
        roll_order: Vec<String>,
    },
}

/// Computes deterministic rolling order: all non-leader followers first (sorted
/// lexicographically by `node_id`), followed strictly LAST by the Quasar leader.
pub fn compute_roll_order(members: &[String], leader_id: &str) -> Vec<String> {
    let unique: BTreeSet<String> = members
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let mut order: Vec<String> = unique
        .iter()
        .filter(|id| id.as_str() != leader_id)
        .cloned()
        .collect();
    if !leader_id.is_empty() && unique.contains(leader_id) {
        order.push(leader_id.to_string());
    }
    order
}

// Quasar can change its membership and quorum at runtime. Liveness alone
// never adds a voter. Use startup membership only for backends without a list.
fn rollout_voters(
    status: &BackendStatus,
    configured: &[String],
    quorum: usize,
    local: &str,
) -> (Vec<String>, usize) {
    let (mut voters, threshold) = if status.members.is_empty() {
        let mut members = configured.to_vec();
        members.push(local.to_string());
        (members, quorum)
    } else {
        (status.members.clone(), status.quorum)
    };
    voters.sort();
    voters.dedup();
    let required = threshold.max(crate::ha::promoter::majority_quorum(voters.len()));
    (voters, required)
}

// All coordinators since the initial release report plan_id, target and phase.
// A report acknowledges participation only. It cannot attest a staged TLS mode.
fn peer_ready(
    st: &NodeUpgradeStatus,
    id: &str,
    plan: &ClusterUpgradePlan,
    must_complete: bool,
) -> bool {
    if st.node_id != id
        || st.plan_id.as_deref() != Some(plan.id.as_str())
        || st.last_error.is_some()
        || st.vm_ready == Some(false)
        || !is_valid_sha256(&st.binary_sha256)
    {
        return false;
    }
    let Some(target) = st.target.as_ref().map(|t| t.trim().to_ascii_lowercase()) else {
        return false;
    };
    let hanzod_art = plan.artifacts.get(&target);
    let vm_art = plan.vm_artifacts.get(&target);
    let has_tool_art = plan.tool_artifacts.values().any(|m| m.contains_key(&target));
    if hanzod_art.is_none() && vm_art.is_none() && !has_tool_art {
        return false;
    }
    match st.phase.as_str() {
        "complete" => {
            if let Some(art) = hanzod_art {
                if !art.sha256.eq_ignore_ascii_case(st.binary_sha256.trim()) {
                    return false;
                }
            }
            if let Some(vm) = vm_art {
                let matches_vm = st
                    .vm_binary_sha256
                    .as_deref()
                    .is_some_and(|sha| vm.sha256.eq_ignore_ascii_case(sha.trim()));
                if !matches_vm {
                    return false;
                }
            }
            true
        }
        "waiting" => !must_complete,
        _ => false,
    }
}

/// Pure, deterministic quorum-gated turn evaluator for Quasar rolling upgrades.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_upgrade_turn(
    plan: &ClusterUpgradePlan,
    local_node_id: &str,
    local_target: &str,
    local_binary_sha256: &str,
    status: &BackendStatus,
    expected_members: &[String],
    quorum_size: usize,
    node_statuses: &BTreeMap<String, NodeUpgradeStatus>,
    active_lock: Option<&UpgradeLock>,
) -> UpgradeTurnDecision {
    evaluate_upgrade_turn_with_preflight(
        plan,
        local_node_id,
        local_target,
        local_binary_sha256,
        status,
        expected_members,
        quorum_size,
        node_statuses,
        active_lock,
        &UpgradePreflightContext::default(),
    )
}

/// Pure, deterministic quorum- and service-health-gated turn evaluator supporting
/// `hanzod`, `hanzo-vm`, auxiliary tools, active HA service leases, and `SystemVm` readiness.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_upgrade_turn_with_preflight(
    plan: &ClusterUpgradePlan,
    local_node_id: &str,
    local_target: &str,
    local_binary_sha256: &str,
    status: &BackendStatus,
    expected_members: &[String],
    quorum_size: usize,
    node_statuses: &BTreeMap<String, NodeUpgradeStatus>,
    active_lock: Option<&UpgradeLock>,
    preflight: &UpgradePreflightContext,
) -> UpgradeTurnDecision {
    if plan.cancelled {
        return UpgradeTurnDecision::Cancelled;
    }
    if plan.paused {
        return UpgradeTurnDecision::Paused;
    }
    let target_key = local_target.trim().to_ascii_lowercase();
    let hanzod_art = plan.artifacts.get(&target_key);
    let vm_art = plan.vm_artifacts.get(&target_key);
    let mut matching_tools = BTreeMap::new();
    for (tool, targets) in &plan.tool_artifacts {
        if let Some(art) = targets.get(&target_key) {
            matching_tools.insert(tool.clone(), art.clone());
        }
    }
    if hanzod_art.is_none() && vm_art.is_none() && matching_tools.is_empty() {
        return UpgradeTurnDecision::NoArtifactForTarget { target: target_key };
    }

    let pending_hanzod = hanzod_art
        .filter(|art| {
            local_binary_sha256.trim().is_empty()
                || !local_binary_sha256
                    .trim()
                    .eq_ignore_ascii_case(art.sha256.trim())
        })
        .cloned();
    let pending_vm = vm_art
        .filter(|art| {
            let cur = preflight
                .local_vm_binary_sha256
                .as_deref()
                .unwrap_or("")
                .trim();
            cur.is_empty() || !cur.eq_ignore_ascii_case(art.sha256.trim())
        })
        .cloned();
    let mut pending_tools = BTreeMap::new();
    for (tool, art) in matching_tools {
        let up_to_date = preflight
            .local_tool_sha256s
            .get(&tool)
            .is_some_and(|sha| !sha.trim().is_empty() && sha.trim().eq_ignore_ascii_case(art.sha256.trim()));
        if !up_to_date {
            pending_tools.insert(tool, art);
        }
    }
    if pending_hanzod.is_none() && pending_vm.is_none() && pending_tools.is_empty() {
        return UpgradeTurnDecision::AlreadyUpToDate;
    }

    let (all_members, effective_quorum) =
        rollout_voters(status, expected_members, quorum_size, local_node_id);
    let total_members = all_members.len();

    // 1. Quorum & cluster health gate — NEVER roll on a degraded cluster!
    if !status.has_quorum {
        return UpgradeTurnDecision::QuorumDegraded {
            reason: "Quasar reports has_quorum=false".into(),
        };
    }
    let alive_set: BTreeSet<&str> = status
        .alive_peers
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if alive_set.len() != total_members
        || !all_members.iter().any(|id| id == local_node_id)
        || all_members
            .iter()
            .any(|id| !alive_set.contains(id.as_str()))
        || (total_members > 1 && !all_members.contains(&status.writer_id))
    {
        return UpgradeTurnDecision::QuorumDegraded {
            reason: "waiting for all Quasar voters and an elected member writer".into(),
        };
    }
    if total_members > 1 && total_members - 1 < effective_quorum {
        return UpgradeTurnDecision::QuorumDegraded {
            reason: format!(
                "taking {local_node_id} offline would risk quorum ({effective_quorum})"
            ),
        };
    }

    // 2. Active single-flight rolling lock check.
    if let Some(lock) = active_lock {
        if lock.node_id != local_node_id {
            return UpgradeTurnDecision::LockHeldByOther {
                holder: lock.node_id.clone(),
                plan_id: lock.plan_id.clone(),
            };
        }
    }

    // 3. Deterministic roll order: followers first (sorted), leader strictly last.
    let leader_id = status.writer_id.trim();
    let roll_order = compute_roll_order(&all_members, leader_id);
    let is_leader = !leader_id.is_empty() && local_node_id == leader_id;

    let mut preceding = true;
    let mut waiting_on = Vec::new();
    for id in &roll_order {
        if id == local_node_id {
            preceding = false;
        } else if !node_statuses
            .get(id)
            .is_some_and(|st| peer_ready(st, id, plan, preceding))
        {
            waiting_on.push(id.clone());
        }
    }
    if !waiting_on.is_empty() {
        return if is_leader {
            UpgradeTurnDecision::WaitingForPeersBeforeLeader {
                pending_peers: waiting_on,
                roll_order,
            }
        } else {
            UpgradeTurnDecision::WaitingForPeer {
                waiting_on,
                roll_order,
            }
        };
    }

    // 4. Workload / service health pre-flight gate (runs once it is this node's turn).
    if let Some(vm) = &preflight.local_vm_health {
        if vm.enabled && vm.active && !vm.ready {
            return UpgradeTurnDecision::ServiceDegraded {
                reason: format!(
                    "local system_vm (k3s-node) is not ready (phase={})",
                    vm.phase
                ),
            };
        }
    }
    if total_members > 1 {
        for (peer_id, st) in node_statuses {
            if peer_id != local_node_id && st.vm_ready == Some(false) {
                return UpgradeTurnDecision::ServiceDegraded {
                    reason: format!("peer {peer_id} reports system_vm (k3s-node) not ready"),
                };
            }
        }
        for lease in &preflight.active_leases {
            if !alive_set.contains(lease.holder.as_str()) {
                return UpgradeTurnDecision::ServiceDegraded {
                    reason: format!(
                        "active service lease {} ({}) is held by unreachable node {}",
                        lease.key, lease.service, lease.holder
                    ),
                };
            }
            if lease.holder == local_node_id && !lease.has_healthy_standby {
                return UpgradeTurnDecision::ServiceDegraded {
                    reason: format!(
                        "active service lease {} ({}) held by {} has no healthy standby peer",
                        lease.key, lease.service, local_node_id
                    ),
                };
            }
        }
    }

    UpgradeTurnDecision::Proceed {
        artifact: pending_hanzod,
        vm_artifact: pending_vm,
        tool_artifacts: pending_tools,
        is_leader,
        roll_order,
    }
}

/// Snapshot returned by `GET /v1/ha/upgrade`.
#[derive(Debug, Clone, Serialize)]
pub struct UpgradeStatusSnapshot {
    pub ok: bool,
    pub node_id: String,
    pub target: String,
    pub local_version: String,
    pub local_binary_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_vm_binary_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_vm_ready: Option<bool>,
    pub standalone: bool,
    pub has_quorum: bool,
    pub writer_id: String,
    pub alive_peers: Vec<String>,
    pub required_quorum: usize,
    pub roll_order: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_leases: Vec<ActiveServiceLease>,
    pub plan: Option<ClusterUpgradePlan>,
    pub lock: Option<UpgradeLock>,
    pub nodes: BTreeMap<String, NodeUpgradeStatus>,
    pub local_decision: UpgradeTurnDecision,
}

/// Marker persisted beside `.hanzo-rollback/<name>.prev` right after swapping `hanzod`.
/// Checked on startup so a broken binary that crashes or fails readiness restores
/// the previous known-good binary automatically instead of bricking the host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingUpgradeMarker {
    pub plan_id: String,
    pub target_version: String,
    pub target_sha256: String,
    pub previous_sha256: String,
    pub swapped_at_ms: u64,
    #[serde(default)]
    pub boot_attempts: u32,
}

/// Boot-time outcome of inspecting [`PendingUpgradeMarker`] on startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostReloadBootAction {
    /// No upgrade verification pending.
    None,
    /// First boot of newly swapped binary; verify readiness then call [`confirm_post_reload_healthy`].
    Verify(PendingUpgradeMarker),
    /// Newly swapped binary failed previous boot(s) before becoming ready;
    /// previous binary was atomically restored from `.hanzo-rollback/`.
    RolledBack {
        marker: PendingUpgradeMarker,
        reason: String,
    },
    /// Rollback was needed but could not restore the backup binary.
    RollbackFailed {
        marker: PendingUpgradeMarker,
        error: String,
    },
}

/// Path to the hidden post-reload verification marker for `dest`.
pub fn pending_marker_path_for(dest: &Path) -> PathBuf {
    let rb = rollback_path_for(dest);
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("binary");
    rb.parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!("{name}.pending.json"))
}

/// Atomically persist `marker` under `.hanzo-rollback/<name>.pending.json` (`0600` on Unix).
pub fn write_pending_upgrade_marker(
    dest: &Path,
    marker: &PendingUpgradeMarker,
) -> Result<PathBuf, String> {
    let path = pending_marker_path_for(dest);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("creating {}: {e}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    let bytes = serde_json::to_vec_pretty(marker)
        .map_err(|e| format!("marshal pending upgrade marker: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &bytes).map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("installing {}: {e}", path.display())
    })?;
    Ok(path)
}

/// Read an active [`PendingUpgradeMarker`] for `dest`, if present and valid.
pub fn read_pending_upgrade_marker(dest: &Path) -> Option<PendingUpgradeMarker> {
    let bytes = std::fs::read(pending_marker_path_for(dest)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Mark a post-reload upgrade verified and remove its pending marker.
pub fn confirm_post_reload_healthy(dest: &Path) {
    let _ = std::fs::remove_file(pending_marker_path_for(dest));
}

/// Atomically restore `dest` from `.hanzo-rollback/<name>.prev` and clear the pending marker.
pub fn rollback_pending_upgrade(dest: &Path, _reason: &str) -> Result<PathBuf, String> {
    let backup = restore_rollback_binary(dest)?;
    let _ = std::fs::remove_file(pending_marker_path_for(dest));
    Ok(backup)
}

/// Evaluate a pending upgrade marker at daemon startup.
/// - On first boot (`boot_attempts == 0`), increments to `1` and returns `Verify(marker)`.
/// - On subsequent crash-loop boot (`boot_attempts >= MAX_POST_RELOAD_BOOT_ATTEMPTS`),
///   atomically restores `.hanzo-rollback/<name>.prev` and returns `RolledBack`.
pub fn begin_post_reload_check(dest: &Path) -> PostReloadBootAction {
    let Some(mut marker) = read_pending_upgrade_marker(dest) else {
        return PostReloadBootAction::None;
    };
    let current_sha = pins::sha256_file(dest).unwrap_or_default();
    if current_sha.is_empty() || !current_sha.eq_ignore_ascii_case(marker.target_sha256.trim()) {
        confirm_post_reload_healthy(dest);
        return PostReloadBootAction::None;
    }
    marker.boot_attempts = marker.boot_attempts.saturating_add(1);
    if marker.boot_attempts > MAX_POST_RELOAD_BOOT_ATTEMPTS {
        let reason = format!(
            "upgraded binary {} failed to reach ready state in {} previous boot attempt(s)",
            marker.target_version,
            marker.boot_attempts.saturating_sub(1)
        );
        return match rollback_pending_upgrade(dest, &reason) {
            Ok(_) => PostReloadBootAction::RolledBack { marker, reason },
            Err(error) => PostReloadBootAction::RollbackFailed { marker, error },
        };
    }
    let _ = write_pending_upgrade_marker(dest, &marker);
    PostReloadBootAction::Verify(marker)
}

/// Pluggable local binary inspection, download/verify/swap, VM restart, lease
/// step-down, and reload hooks so tests can verify the entire rolling upgrade
/// workflow without terminating the test runner process.
#[async_trait::async_trait]
pub trait UpgradeInstallOps: Send + Sync {
    fn target(&self) -> String;
    fn current_version(&self) -> String;
    fn current_binary_sha256(&self) -> String;
    fn download_verify_and_swap(
        &self,
        plan: &ClusterUpgradePlan,
        artifact: &UpgradeArtifact,
    ) -> Result<String, String>;
    fn schedule_self_reload(&self) -> bool;

    /// Current `hanzo-vm` binary SHA-256 (running VM manifest SHA if active, else on-disk SHA).
    fn current_vm_binary_sha256(&self) -> Option<String> {
        None
    }

    /// Local `SystemVm` (`k3s-node`) health snapshot if configured on this host.
    fn local_vm_health(&self) -> Option<LocalVmHealth> {
        None
    }

    /// Current SHA-256 of an auxiliary tool binary (`"hanzo"`, etc.) if installed.
    fn current_tool_sha256(&self, _tool: &str) -> Option<String> {
        None
    }

    /// Download, verify SHA-256 + `--version`, and atomically swap `hanzo-vm`.
    fn download_verify_and_swap_vm(
        &self,
        _plan: &ClusterUpgradePlan,
        _artifact: &UpgradeArtifact,
    ) -> Result<String, String> {
        Err("hanzo-vm upgrade not supported by this ops provider".into())
    }

    /// Restore `hanzo-vm` from `.hanzo-rollback/hanzo-vm.prev`.
    fn rollback_vm_binary(&self) -> Result<(), String> {
        Err("hanzo-vm rollback not supported by this ops provider".into())
    }

    /// Cleanly restart the host's `k3s-node` `SystemVm` and wait until it rejoins `Ready`.
    async fn restart_and_verify_vm(&self, _local_node_id: &str) -> Result<bool, String> {
        Ok(false)
    }

    /// Download, verify SHA-256 + `--version`, and atomically swap an auxiliary tool binary.
    fn download_verify_and_swap_tool(
        &self,
        _plan: &ClusterUpgradePlan,
        _tool: &str,
        _artifact: &UpgradeArtifact,
    ) -> Result<String, String> {
        Err("tool upgrade not supported by this ops provider".into())
    }

    /// Cleanly step down a locally coordinated service lease before swapping/reloading.
    async fn step_down_local_service(&self, _service: &str) -> Result<bool, String> {
        Ok(false)
    }

    /// Persist [`PendingUpgradeMarker`] immediately after swapping `hanzod`.
    fn record_pending_reload(&self, _marker: &PendingUpgradeMarker) -> Result<(), String> {
        Ok(())
    }
}

/// Production [`UpgradeInstallOps`] using `sync.rs` atomic staging/SHA-256/sanity-check/swap,
/// optional `SystemVm` rolling restart, and optional `LeaseCoordinatorHandle` lease step-down.
#[derive(Clone, Default)]
pub struct DefaultUpgradeInstallOps {
    system_vm: Arc<StdMutex<Option<Arc<SystemVm>>>>,
    lease_coord: Arc<StdMutex<Option<Arc<LeaseCoordinatorHandle>>>>,
}

impl DefaultUpgradeInstallOps {
    pub(crate) fn new(
        system_vm: Arc<StdMutex<Option<Arc<SystemVm>>>>,
        lease_coord: Arc<StdMutex<Option<Arc<LeaseCoordinatorHandle>>>>,
    ) -> Self {
        Self {
            system_vm,
            lease_coord,
        }
    }

    fn resolve_vm_binary_path(&self) -> PathBuf {
        let from_vm = self
            .system_vm
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|vm| vm.vmm_binary_path());
        from_vm
            .or_else(crate::research::discover_hanzo_vm)
            .unwrap_or_else(|| component_bin_path(&default_bin_dir(), "hanzo-vm"))
    }
}

#[async_trait::async_trait]
impl UpgradeInstallOps for DefaultUpgradeInstallOps {
    fn target(&self) -> String {
        pins::target()
    }

    fn current_version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    fn current_binary_sha256(&self) -> String {
        std::env::current_exe()
            .ok()
            .and_then(|p| pins::sha256_file(&p).ok())
            .unwrap_or_default()
    }

    fn download_verify_and_swap(
        &self,
        plan: &ClusterUpgradePlan,
        artifact: &UpgradeArtifact,
    ) -> Result<String, String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("resolving current hanzod executable: {e}"))?;
        download_verify_sanity_check_and_swap_path(
            plan,
            artifact,
            &exe,
            resolve_bearer_token().as_deref(),
        )
    }

    fn schedule_self_reload(&self) -> bool {
        schedule_self_reload()
    }

    fn current_vm_binary_sha256(&self) -> Option<String> {
        if let Some(vm) = self.system_vm.lock().unwrap().clone() {
            if vm.is_active() {
                if let Some(sha) = vm.status().vm_binary_sha256.filter(|s| !s.trim().is_empty()) {
                    return Some(sha);
                }
            }
        }
        let path = self.resolve_vm_binary_path();
        if path.is_file() {
            pins::sha256_file(&path).ok()
        } else {
            None
        }
    }

    fn local_vm_health(&self) -> Option<LocalVmHealth> {
        let vm = self.system_vm.lock().unwrap().clone()?;
        if !vm.is_enabled() && !vm.is_active() {
            return None;
        }
        let st = vm.status();
        Some(LocalVmHealth {
            enabled: st.enabled,
            active: vm.is_active(),
            ready: st.ready,
            phase: st.state.to_string(),
            vm_binary_sha256: st.vm_binary_sha256,
        })
    }

    fn current_tool_sha256(&self, tool: &str) -> Option<String> {
        let path = component_bin_path(&default_bin_dir(), tool);
        if path.is_file() {
            pins::sha256_file(&path).ok()
        } else {
            None
        }
    }

    fn download_verify_and_swap_vm(
        &self,
        plan: &ClusterUpgradePlan,
        artifact: &UpgradeArtifact,
    ) -> Result<String, String> {
        let dest = self.resolve_vm_binary_path();
        download_verify_sanity_check_and_swap_named(
            "hanzo-vm",
            plan,
            artifact,
            &dest,
            resolve_bearer_token().as_deref(),
        )
    }

    fn rollback_vm_binary(&self) -> Result<(), String> {
        let dest = self.resolve_vm_binary_path();
        restore_rollback_binary(&dest).map(|_| ())
    }

    async fn restart_and_verify_vm(&self, local_node_id: &str) -> Result<bool, String> {
        let vm = { self.system_vm.lock().unwrap().clone() };
        let Some(vm) = vm else {
            return Ok(false);
        };
        if !vm.is_enabled() && !vm.is_active() {
            return Ok(false);
        }
        vm.rolling_upgrade("ha.upgrade", true, Some(local_node_id), local_node_id)
            .await
            .map_err(|(_, msg)| msg)?;
        let timeout = vm.ready_timeout().max(Duration::from_secs(30));
        vm.wait_until_ready(timeout).await?;
        Ok(true)
    }

    fn download_verify_and_swap_tool(
        &self,
        plan: &ClusterUpgradePlan,
        tool: &str,
        artifact: &UpgradeArtifact,
    ) -> Result<String, String> {
        let dest = component_bin_path(&default_bin_dir(), tool);
        download_verify_sanity_check_and_swap_named(
            tool,
            plan,
            artifact,
            &dest,
            resolve_bearer_token().as_deref(),
        )
    }

    async fn step_down_local_service(&self, service: &str) -> Result<bool, String> {
        let lc = { self.lease_coord.lock().unwrap().clone() };
        let Some(lc) = lc else {
            return Ok(false);
        };
        lc.step_down_for_upgrade(service, LEASE_STEP_DOWN_YIELD)
            .await
    }

    fn record_pending_reload(&self, marker: &PendingUpgradeMarker) -> Result<(), String> {
        let exe = std::env::current_exe()
            .map_err(|e| format!("resolving current hanzod executable: {e}"))?;
        write_pending_upgrade_marker(&exe, marker).map(|_| ())
    }
}

/// Downloads `artifact` for `name`, verifies exact SHA-256 (fail-closed), verifies
/// the staged binary is executable and passes `--version`, and atomically swaps it
/// into `dest` while preserving a rollback copy under `.hanzo-rollback/`.
pub fn download_verify_sanity_check_and_swap_named(
    name: &str,
    plan: &ClusterUpgradePlan,
    artifact: &UpgradeArtifact,
    dest: &Path,
    bearer: Option<&str>,
) -> Result<String, String> {
    let release_art = ReleaseArtifact {
        name: name.into(),
        version: plan.version.clone(),
        revision: plan.id.clone(),
        url: artifact.url.clone(),
        sha256: artifact.sha256.clone(),
        format: "raw".into(),
    };
    let (staged, verified_sha) = download_and_verify_to_staging(&release_art, dest, bearer)?;
    if let Err(e) = sanity_check_executable(&staged) {
        let _ = std::fs::remove_file(&staged);
        return Err(format!("sanity check failed for staged {name} binary: {e}"));
    }
    atomic_swap_binary(&staged, dest, true)?;
    Ok(verified_sha)
}

/// Downloads `artifact` for `hanzod`, verifies exact SHA-256 (fail-closed), verifies
/// the staged binary is executable and passes `--version`, and atomically swaps it
/// into `dest` while preserving a rollback copy under `.hanzo-rollback/`.
pub fn download_verify_sanity_check_and_swap_path(
    plan: &ClusterUpgradePlan,
    artifact: &UpgradeArtifact,
    dest: &Path,
    bearer: Option<&str>,
) -> Result<String, String> {
    download_verify_sanity_check_and_swap_named("hanzod", plan, artifact, dest, bearer)
}

/// Configuration for [`ClusterUpgradeCoordinator`].
#[derive(Debug, Clone)]
pub struct ClusterUpgradeConfig {
    pub node_id: String,
    pub expected_members: Vec<String>,
    pub quorum_size: usize,
    pub lock_ttl_secs: i64,
    pub poll_interval: Duration,
    pub leader_step_down_settle: Duration,
}

impl ClusterUpgradeConfig {
    pub fn from_ha(node_id: String, peers: &str, quorum: u32) -> Self {
        let expected_members: Vec<String> = peers
            .split(',')
            .filter_map(|p| p.split('@').next())
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty())
            .collect();
        Self {
            node_id,
            expected_members,
            quorum_size: quorum.max(1) as usize,
            lock_ttl_secs: DEFAULT_UPGRADE_LOCK_TTL_SECS,
            poll_interval: DEFAULT_UPGRADE_POLL_INTERVAL,
            leader_step_down_settle: LEADER_STEP_DOWN_SETTLE,
        }
    }
}

/// Core Quasar rolling-upgrade state machine & storage helpers.
pub struct ClusterUpgradeCoordinator {
    cfg: ClusterUpgradeConfig,
    backend: Arc<dyn StorageBackend>,
    ops: Arc<dyn UpgradeInstallOps>,
    holds_lock: Arc<AtomicBool>,
    last_reported: StdMutex<Option<NodeUpgradeStatus>>,
    failed_attempt: StdMutex<Option<(String, String, String)>>, // (plan_id, target_sha, err)
    reload_triggered: AtomicBool,
}

impl ClusterUpgradeCoordinator {
    pub fn new(
        cfg: ClusterUpgradeConfig,
        backend: Arc<dyn StorageBackend>,
        ops: Arc<dyn UpgradeInstallOps>,
    ) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            backend,
            ops,
            holds_lock: Arc::new(AtomicBool::new(false)),
            last_reported: StdMutex::new(None),
            failed_attempt: StdMutex::new(None),
            reload_triggered: AtomicBool::new(false),
        })
    }

    pub fn holds_lock_locally(&self) -> bool {
        self.holds_lock.load(Ordering::Acquire)
    }

    pub async fn read_plan(
        backend: &Arc<dyn StorageBackend>,
    ) -> Result<Option<(i64, ClusterUpgradePlan)>, BackendError> {
        match backend.get(UPGRADE_PLAN_KEY, 0, false).await? {
            (_, Some(kv)) => {
                let plan = serde_json::from_slice::<ClusterUpgradePlan>(&kv.value)
                    .map_err(|e| BackendError::Internal(format!("corrupt upgrade plan: {e}")))?;
                Ok(Some((kv.mod_revision, plan)))
            }
            (_, None) => Ok(None),
        }
    }

    pub async fn write_plan(
        backend: &Arc<dyn StorageBackend>,
        plan: &ClusterUpgradePlan,
    ) -> Result<i64, BackendError> {
        let payload = serde_json::to_vec(plan)
            .map_err(|e| BackendError::Internal(format!("marshal upgrade plan: {e}")))?;
        upsert_key(backend, UPGRADE_PLAN_KEY, payload).await
    }

    pub async fn cancel_plan(
        backend: &Arc<dyn StorageBackend>,
        who: &str,
    ) -> Result<Option<ClusterUpgradePlan>, BackendError> {
        let Some((rev, mut plan)) = Self::read_plan(backend).await? else {
            return Ok(None);
        };
        plan.cancelled = true;
        plan.paused = false;
        if plan.created_by.is_empty() {
            plan.created_by = who.to_string();
        }
        let payload = serde_json::to_vec(&plan)
            .map_err(|e| BackendError::Internal(format!("marshal cancelled plan: {e}")))?;
        let (_, _, ok) = backend.update(UPGRADE_PLAN_KEY, payload.clone(), rev, 0).await?;
        if !ok {
            let _ = upsert_key(backend, UPGRADE_PLAN_KEY, payload).await?;
        }
        Ok(Some(plan))
    }

    pub async fn read_lock(
        backend: &Arc<dyn StorageBackend>,
    ) -> Result<Option<(i64, UpgradeLock)>, BackendError> {
        match backend.get(UPGRADE_LOCK_KEY, 0, false).await? {
            (_, Some(kv)) => {
                let lock = serde_json::from_slice::<UpgradeLock>(&kv.value)
                    .map_err(|e| BackendError::Internal(format!("corrupt upgrade lock: {e}")))?;
                Ok(Some((kv.mod_revision, lock)))
            }
            (_, None) => Ok(None),
        }
    }

    pub async fn list_nodes(
        backend: &Arc<dyn StorageBackend>,
    ) -> Result<BTreeMap<String, NodeUpgradeStatus>, BackendError> {
        Self::nodes_since(backend, 0).await
    }

    // A plan ID may be reused. Compare committed revisions, not peer clocks.
    async fn nodes_since(
        backend: &Arc<dyn StorageBackend>,
        plan_revision: i64,
    ) -> Result<BTreeMap<String, NodeUpgradeStatus>, BackendError> {
        let (_, kvs) = backend
            .list(UPGRADE_NODES_PREFIX, UPGRADE_NODES_END, 0, 0, false)
            .await?;
        let mut nodes = BTreeMap::new();
        for kv in kvs {
            if let Ok(st) = serde_json::from_slice::<NodeUpgradeStatus>(&kv.value) {
                if kv.mod_revision > plan_revision && kv.key == upgrade_node_key(&st.node_id) {
                    nodes.insert(st.node_id.clone(), st);
                }
            }
        }
        Ok(nodes)
    }

    pub async fn write_node_status(
        backend: &Arc<dyn StorageBackend>,
        st: &NodeUpgradeStatus,
    ) -> Result<i64, BackendError> {
        let key = upgrade_node_key(&st.node_id);
        let payload = serde_json::to_vec(st)
            .map_err(|e| BackendError::Internal(format!("marshal node upgrade status: {e}")))?;
        upsert_key(backend, &key, payload).await
    }

    /// Build a complete cluster rolling upgrade snapshot for `GET /v1/ha/upgrade`.
    pub async fn status_snapshot(
        backend: &Arc<dyn StorageBackend>,
        local_node_id: &str,
        expected_members: &[String],
        quorum_size: usize,
        ops: &dyn UpgradeInstallOps,
    ) -> Result<UpgradeStatusSnapshot, BackendError> {
        let bstat = backend.status();
        let node_id = if bstat.node_id.is_empty() {
            local_node_id.to_string()
        } else {
            bstat.node_id.clone()
        };
        let target = ops.target();
        let local_version = ops.current_version();
        let local_sha = ops.current_binary_sha256();
        let local_vm_sha = ops.current_vm_binary_sha256();
        let local_vm_health = ops.local_vm_health();
        let local_vm_ready = local_vm_health.as_ref().map(|v| v.ready);
        let (revision, plan) = Self::read_plan(backend)
            .await?
            .map_or((0, None), |(revision, plan)| (revision, Some(plan)));
        let lock = Self::read_lock(backend).await?.map(|(_, l)| l);
        let nodes = Self::nodes_since(backend, revision).await?;
        let (all_members, required_quorum) =
            rollout_voters(&bstat, expected_members, quorum_size, &node_id);
        let roll_order = compute_roll_order(&all_members, bstat.writer_id.trim());
        let active_leases =
            scan_active_service_leases(backend, &all_members, &bstat.alive_peers, &nodes).await;

        let local_decision = match &plan {
            Some(p) => {
                let mut local_tool_sha256s = BTreeMap::new();
                for tool in p.tool_artifacts.keys() {
                    if let Some(sha) = ops.current_tool_sha256(tool) {
                        local_tool_sha256s.insert(tool.clone(), sha);
                    }
                }
                let preflight = UpgradePreflightContext {
                    local_vm_binary_sha256: local_vm_sha.clone(),
                    local_vm_health,
                    local_tool_sha256s,
                    active_leases: active_leases.clone(),
                };
                evaluate_upgrade_turn_with_preflight(
                    p,
                    &node_id,
                    &target,
                    &local_sha,
                    &bstat,
                    expected_members,
                    quorum_size,
                    &nodes,
                    lock.as_ref(),
                    &preflight,
                )
            }
            None => UpgradeTurnDecision::NoPlan,
        };

        Ok(UpgradeStatusSnapshot {
            ok: true,
            node_id,
            target,
            local_version,
            local_binary_sha256: local_sha,
            local_vm_binary_sha256: local_vm_sha,
            local_vm_ready,
            standalone: false,
            has_quorum: bstat.has_quorum,
            writer_id: bstat.writer_id,
            alive_peers: bstat.alive_peers,
            required_quorum,
            roll_order,
            active_leases,
            plan,
            lock,
            nodes,
            local_decision,
        })
    }

    async fn report_node_status(
        &self,
        node_id: &str,
        is_leader: bool,
        phase: &str,
        plan_id: Option<&str>,
        last_error: Option<String>,
        force: bool,
    ) {
        let now = now_timestamp_ms();
        let st = NodeUpgradeStatus {
            node_id: node_id.to_string(),
            version: self.ops.current_version(),
            binary_sha256: self.ops.current_binary_sha256(),
            is_leader,
            phase: phase.to_string(),
            updated_at_ms: now,
            last_error,
            target: Some(self.ops.target()),
            plan_id: plan_id.map(str::to_string),
            vm_binary_sha256: self.ops.current_vm_binary_sha256(),
            vm_ready: self.ops.local_vm_health().map(|v| v.ready),
        };
        let should_write = force || {
            let prev = self.last_reported.lock().unwrap();
            match prev.as_ref() {
                None => true,
                Some(p) => {
                    p.phase != st.phase
                        || p.binary_sha256 != st.binary_sha256
                        || p.version != st.version
                        || p.is_leader != st.is_leader
                        || p.last_error != st.last_error
                        || p.plan_id != st.plan_id
                        || p.vm_binary_sha256 != st.vm_binary_sha256
                        || p.vm_ready != st.vm_ready
                        || now.saturating_sub(p.updated_at_ms) >= STATUS_HEARTBEAT_INTERVAL_MS
                }
            }
        };
        if !should_write {
            return;
        }
        if Self::write_node_status(&self.backend, &st).await.is_ok() {
            *self.last_reported.lock().unwrap() = Some(st);
        }
    }

    /// Execute one evaluation + optional upgrade step. Callable directly in tests.
    pub async fn tick_once(&self) -> UpgradeTurnDecision {
        if self.reload_triggered.load(Ordering::Acquire) {
            return UpgradeTurnDecision::NoPlan;
        }
        let (revision, plan) = match Self::read_plan(&self.backend).await {
            Ok(Some(entry)) => entry,
            Ok(None) => return UpgradeTurnDecision::NoPlan,
            Err(_) => return UpgradeTurnDecision::NoPlan,
        };

        let bstat = self.backend.status();
        let node_id = if bstat.node_id.is_empty() {
            self.cfg.node_id.clone()
        } else {
            bstat.node_id.clone()
        };
        let is_leader = !bstat.writer_id.is_empty() && bstat.writer_id == node_id;
        let target = self.ops.target();
        let local_sha = self.ops.current_binary_sha256();

        let lock = Self::read_lock(&self.backend).await.ok().flatten();
        let nodes = Self::nodes_since(&self.backend, revision)
            .await
            .unwrap_or_default();
        let (all_members, _) = rollout_voters(
            &bstat,
            &self.cfg.expected_members,
            self.cfg.quorum_size,
            &node_id,
        );
        let active_leases =
            scan_active_service_leases(&self.backend, &all_members, &bstat.alive_peers, &nodes)
                .await;
        let mut local_tool_sha256s = BTreeMap::new();
        for tool in plan.tool_artifacts.keys() {
            if let Some(sha) = self.ops.current_tool_sha256(tool) {
                local_tool_sha256s.insert(tool.clone(), sha);
            }
        }
        let preflight = UpgradePreflightContext {
            local_vm_binary_sha256: self.ops.current_vm_binary_sha256(),
            local_vm_health: self.ops.local_vm_health(),
            local_tool_sha256s,
            active_leases: active_leases.clone(),
        };

        let decision = evaluate_upgrade_turn_with_preflight(
            &plan,
            &node_id,
            &target,
            &local_sha,
            &bstat,
            &self.cfg.expected_members,
            self.cfg.quorum_size,
            &nodes,
            lock.as_ref().map(|(_, l)| l),
            &preflight,
        );

        match &decision {
            UpgradeTurnDecision::AlreadyUpToDate => {
                *self.failed_attempt.lock().unwrap() = None;
                self.report_node_status(
                    &node_id,
                    is_leader,
                    "complete",
                    Some(&plan.id),
                    None,
                    false,
                )
                .await;
                return decision;
            }
            UpgradeTurnDecision::Cancelled => {
                self.report_node_status(&node_id, is_leader, "idle", Some(&plan.id), None, false)
                    .await;
                return decision;
            }
            UpgradeTurnDecision::QuorumDegraded { reason }
            | UpgradeTurnDecision::ServiceDegraded { reason } => {
                self.report_node_status(
                    &node_id,
                    is_leader,
                    "blocked",
                    Some(&plan.id),
                    Some(reason.clone()),
                    false,
                )
                .await;
                return decision;
            }
            UpgradeTurnDecision::Paused
            | UpgradeTurnDecision::NoArtifactForTarget { .. }
            | UpgradeTurnDecision::LockHeldByOther { .. }
            | UpgradeTurnDecision::WaitingForPeer { .. }
            | UpgradeTurnDecision::WaitingForPeersBeforeLeader { .. } => {
                let prev_err = self.failed_attempt.lock().unwrap().as_ref().and_then(
                    |(pid, _, err)| {
                        if pid == &plan.id {
                            Some(err.clone())
                        } else {
                            None
                        }
                    },
                );
                let phase = if prev_err.is_some() { "error" } else { "waiting" };
                self.report_node_status(
                    &node_id,
                    is_leader,
                    phase,
                    Some(&plan.id),
                    prev_err,
                    false,
                )
                .await;
                return decision;
            }
            UpgradeTurnDecision::NoPlan => return decision,
            UpgradeTurnDecision::Proceed {
                artifact,
                vm_artifact,
                tool_artifacts,
                is_leader: proceed_is_leader,
                roll_order,
            } => {
                let leader_flag = *proceed_is_leader;
                let multi_node = roll_order.len() > 1;
                let fingerprint = attempt_fingerprint(
                    artifact.as_ref(),
                    vm_artifact.as_ref(),
                    tool_artifacts,
                );
                // If this exact (plan_id, component-set) already failed locally, do not
                // spin-loop hammering the download URL or lock; wait for operator to update
                // or cancel the plan.
                let already_failed = {
                    let g = self.failed_attempt.lock().unwrap();
                    g.as_ref()
                        .is_some_and(|(pid, fp, _)| pid == &plan.id && fp == &fingerprint)
                };
                if already_failed {
                    return decision;
                }

                // Acquire distributed TTL-leased rolling lock via CAS (create_revision == 0).
                let lock_ttl = self.cfg.lock_ttl_secs.max(10);
                let acquired_at_ms = now_timestamp_ms();
                let lease_id = (acquired_at_ms as i64).max(1);
                let my_lock = UpgradeLock {
                    node_id: node_id.clone(),
                    plan_id: plan.id.clone(),
                    acquired_at_ms,
                    lease_id,
                };
                let lock_bytes = match serde_json::to_vec(&my_lock) {
                    Ok(b) => b,
                    Err(_) => return decision,
                };
                let lock_rev = match self
                    .backend
                    .create(UPGRADE_LOCK_KEY, lock_bytes, lock_ttl)
                    .await
                {
                    Ok(rev) => rev,
                    Err(BackendError::KeyExists) => {
                        self.report_node_status(
                            &node_id,
                            leader_flag,
                            "waiting",
                            Some(&plan.id),
                            None,
                            false,
                        )
                        .await;
                        return decision;
                    }
                    Err(e) => {
                        crate::proc::rate_limited_eprintln(
                            "ha.upgrade.lock",
                            &format!("hanzod ha upgrade[{node_id}]: acquire lock failed: {e}"),
                        );
                        return decision;
                    }
                };

                self.holds_lock.store(true, Ordering::Release);

                // Multi-node: cleanly step down / release any active data or service leases
                // held by this node before swapping binaries or restarting VMs.
                let held_leases: Vec<ActiveServiceLease> = if multi_node {
                    active_leases
                        .into_iter()
                        .filter(|l| l.holder == node_id)
                        .collect()
                } else {
                    Vec::new()
                };
                if !held_leases.is_empty() {
                    self.report_node_status(
                        &node_id,
                        leader_flag,
                        "draining",
                        Some(&plan.id),
                        None,
                        true,
                    )
                    .await;
                    if let Err(err) = step_down_held_leases(
                        &self.backend,
                        self.ops.as_ref(),
                        &node_id,
                        &held_leases,
                    )
                    .await
                    {
                        crate::proc::rate_limited_eprintln(
                            "ha.upgrade.drain",
                            &format!("hanzod ha upgrade[{node_id}]: lease drain failed closed: {err}"),
                        );
                        self.report_node_status(
                            &node_id,
                            leader_flag,
                            "blocked",
                            Some(&plan.id),
                            Some(err),
                            true,
                        )
                        .await;
                        let _ = self.backend.delete(UPGRADE_LOCK_KEY, lock_rev).await;
                        self.holds_lock.store(false, Ordering::Release);
                        return decision;
                    }
                }

                self.report_node_status(
                    &node_id,
                    leader_flag,
                    "downloading",
                    Some(&plan.id),
                    None,
                    true,
                )
                .await;

                let node_id_ref = node_id.as_str();
                let plan_id_ref = plan.id.as_str();
                let install_res = execute_upgrade_components(
                    &self.ops,
                    &plan,
                    node_id_ref,
                    artifact.as_ref(),
                    vm_artifact.as_ref(),
                    tool_artifacts,
                    |phase: &'static str| async move {
                        self.report_node_status(
                            node_id_ref,
                            leader_flag,
                            phase,
                            Some(plan_id_ref),
                            None,
                            true,
                        )
                        .await;
                    },
                )
                .await;

                match install_res {
                    Ok(outcome) => {
                        if outcome.needs_reload {
                            self.report_node_status(
                                &node_id,
                                leader_flag,
                                "reloading",
                                Some(&plan.id),
                                None,
                                true,
                            )
                            .await;
                            // Release rolling upgrade lock cleanly before reload.
                            let _ = self.backend.delete(UPGRADE_LOCK_KEY, lock_rev).await;
                            self.holds_lock.store(false, Ordering::Release);

                            // If Quasar leader in a multi-node cluster, yield leadership cleanly
                            // before reloading so a healthy upgraded follower assumes writer duties.
                            if leader_flag && multi_node {
                                let _ = self.backend.step_down().await;
                                if !self.cfg.leader_step_down_settle.is_zero() {
                                    tokio::time::sleep(self.cfg.leader_step_down_settle).await;
                                }
                            }

                            self.reload_triggered.store(true, Ordering::Release);
                            let _ = self.ops.schedule_self_reload();
                        } else {
                            // VM-only or tool-only upgrade: verified healthy in-place with zero
                            // hanzod reload; report complete before releasing the rolling lock.
                            {
                                *self.failed_attempt.lock().unwrap() = None;
                            }
                            self.report_node_status(
                                &node_id,
                                leader_flag,
                                "complete",
                                Some(&plan.id),
                                None,
                                true,
                            )
                            .await;
                            let _ = self.backend.delete(UPGRADE_LOCK_KEY, lock_rev).await;
                            self.holds_lock.store(false, Ordering::Release);
                        }
                    }
                    Err(err) => {
                        crate::proc::rate_limited_eprintln(
                            "ha.upgrade.install",
                            &format!("hanzod ha upgrade[{node_id}]: failed closed: {err}"),
                        );
                        {
                            *self.failed_attempt.lock().unwrap() =
                                Some((plan.id.clone(), fingerprint, err.clone()));
                        }
                        self.report_node_status(
                            &node_id,
                            leader_flag,
                            "error",
                            Some(&plan.id),
                            Some(err),
                            true,
                        )
                        .await;
                        let _ = self.backend.delete(UPGRADE_LOCK_KEY, lock_rev).await;
                        self.holds_lock.store(false, Ordering::Release);
                    }
                }
                decision
            }
        }
    }
}

fn attempt_fingerprint(
    artifact: Option<&UpgradeArtifact>,
    vm_artifact: Option<&UpgradeArtifact>,
    tool_artifacts: &BTreeMap<String, UpgradeArtifact>,
) -> String {
    let mut parts = Vec::new();
    if let Some(a) = artifact {
        parts.push(format!("hanzod:{}", a.sha256));
    }
    if let Some(v) = vm_artifact {
        parts.push(format!("hanzo-vm:{}", v.sha256));
    }
    for (tool, a) in tool_artifacts {
        parts.push(format!("{tool}:{}", a.sha256));
    }
    parts.join("|")
}

struct InstallOutcome {
    needs_reload: bool,
}

async fn execute_upgrade_components<F, Fut>(
    ops: &Arc<dyn UpgradeInstallOps>,
    plan: &ClusterUpgradePlan,
    node_id: &str,
    artifact: Option<&UpgradeArtifact>,
    vm_artifact: Option<&UpgradeArtifact>,
    tool_artifacts: &BTreeMap<String, UpgradeArtifact>,
    report_phase: F,
) -> Result<InstallOutcome, String>
where
    F: Fn(&'static str) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    // 1. Auxiliary tool binaries (no daemon restart required).
    for (tool, tool_art) in tool_artifacts {
        let ops_c = Arc::clone(ops);
        let plan_c = plan.clone();
        let tool_c = tool.clone();
        let art_c = tool_art.clone();
        tokio::task::spawn_blocking(move || {
            ops_c.download_verify_and_swap_tool(&plan_c, &tool_c, &art_c)
        })
        .await
        .map_err(|e| format!("tool upgrade task join ({tool}): {e}"))??;
    }

    // 2. `hanzo-vm` binary + controlled `k3s-node` VM restart & health verification
    //    (with automatic rollback to `.hanzo-rollback/hanzo-vm.prev` if the new VM fails).
    if let Some(vm_art) = vm_artifact {
        let ops_c = Arc::clone(ops);
        let plan_c = plan.clone();
        let art_c = vm_art.clone();
        tokio::task::spawn_blocking(move || ops_c.download_verify_and_swap_vm(&plan_c, &art_c))
            .await
            .map_err(|e| format!("vm upgrade task join: {e}"))??;

        report_phase("restarting_vm").await;
        if let Err(vm_err) = ops.restart_and_verify_vm(node_id).await {
            let ops_rb = Arc::clone(ops);
            let rb_res = tokio::task::spawn_blocking(move || ops_rb.rollback_vm_binary())
                .await
                .map_err(|e| format!("vm rollback task join: {e}"))
                .and_then(|r| r);
            if rb_res.is_ok() {
                let _ = ops.restart_and_verify_vm(node_id).await;
                return Err(format!(
                    "hanzo-vm restart failed ({vm_err}); restored previous hanzo-vm from .hanzo-rollback"
                ));
            }
            return Err(format!(
                "hanzo-vm restart failed ({vm_err}); rollback also failed ({})",
                rb_res.unwrap_err()
            ));
        }
    }

    // 3. `hanzod` binary swap + pending post-reload verification marker.
    if let Some(hanzod_art) = artifact {
        let prev_sha = ops.current_binary_sha256();
        let ops_c = Arc::clone(ops);
        let plan_c = plan.clone();
        let art_c = hanzod_art.clone();
        let verified_sha =
            tokio::task::spawn_blocking(move || ops_c.download_verify_and_swap(&plan_c, &art_c))
                .await
                .map_err(|e| format!("upgrade install task join: {e}"))??;

        let marker = PendingUpgradeMarker {
            plan_id: plan.id.clone(),
            target_version: plan.version.clone(),
            target_sha256: verified_sha,
            previous_sha256: prev_sha,
            swapped_at_ms: now_timestamp_ms(),
            boot_attempts: 0,
        };
        ops.record_pending_reload(&marker)?;
        return Ok(InstallOutcome { needs_reload: true });
    }

    Ok(InstallOutcome {
        needs_reload: false,
    })
}

/// Scan Quasar for active HA service leases (`/hanzo/ha/<service>/{writer,master,leader}`)
/// and evaluate whether each lease has at least one healthy standby peer.
pub async fn scan_active_service_leases(
    backend: &Arc<dyn StorageBackend>,
    all_members: &[String],
    alive_peers: &[String],
    node_statuses: &BTreeMap<String, NodeUpgradeStatus>,
) -> Vec<ActiveServiceLease> {
    let Ok((_, kvs)) = backend
        .list(HA_LEASES_SCAN_PREFIX, HA_LEASES_SCAN_END, 0, 0, false)
        .await
    else {
        return Vec::new();
    };
    let now = SystemTime::now();
    let alive_set: BTreeSet<&str> = alive_peers
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    let mut raw_leases: Vec<(String, String, i64, HaWriterLease)> = Vec::new();
    let mut positions_by_service: BTreeMap<String, Vec<PositionRecord>> = BTreeMap::new();

    for kv in kvs {
        let Some(rest) = kv.key.strip_prefix(HA_LEASES_SCAN_PREFIX) else {
            continue;
        };
        let parts: Vec<&str> = rest.split('/').collect();
        match parts.as_slice() {
            [service, role]
                if matches!(*role, "writer" | "master" | "leader")
                    && !matches!(*service, "upgrade" | "config" | "engines" | "ledger") =>
            {
                if let Ok(lease) = serde_json::from_slice::<HaWriterLease>(&kv.value) {
                    if !lease.node.trim().is_empty() && !lease.is_expired(now) {
                        raw_leases.push((
                            kv.key.clone(),
                            (*service).to_ascii_lowercase(),
                            kv.mod_revision,
                            lease,
                        ));
                    }
                }
            }
            [service, "position", _node]
                if !matches!(*service, "upgrade" | "config" | "engines" | "ledger") =>
            {
                if let Ok(rec) = serde_json::from_slice::<PositionRecord>(&kv.value) {
                    positions_by_service
                        .entry((*service).to_ascii_lowercase())
                        .or_default()
                        .push(rec);
                }
            }
            _ => {}
        }
    }

    let mut out = Vec::with_capacity(raw_leases.len());
    for (key, service, mod_revision, lease) in raw_leases {
        let holder = lease.node.trim().to_string();
        let other_alive: Vec<String> = all_members
            .iter()
            .filter(|m| m.as_str() != holder && alive_set.contains(m.as_str()))
            .cloned()
            .collect();

        let standby_nodes: Vec<String> = if let Some(recs) = positions_by_service.get(&service) {
            let max_age = Duration::from_secs(lease.ttl_seconds.saturating_mul(2).max(60));
            other_alive
                .into_iter()
                .filter(|peer| {
                    recs.iter().any(|r| {
                        r.node == *peer
                            && r.ready
                            && r.reseeded != Some(false)
                            && !(r.role == "primary" && r.fenced_epoch < lease.epoch)
                            && parse_rfc3339_utc(&r.updated_at).is_some_and(|t| {
                                now.duration_since(t).unwrap_or_default() <= max_age
                            })
                    })
                })
                .collect()
        } else {
            other_alive
                .into_iter()
                .filter(|peer| {
                    node_statuses.get(peer).map_or(true, |st| {
                        st.phase != "error"
                            && st.last_error.is_none()
                            && st.vm_ready != Some(false)
                    })
                })
                .collect()
        };

        let has_healthy_standby = !standby_nodes.is_empty();
        out.push(ActiveServiceLease {
            key,
            service,
            holder,
            epoch: lease.epoch,
            mod_revision,
            has_healthy_standby,
            standby_nodes,
        });
    }
    out
}

async fn expire_external_lease(
    backend: &Arc<dyn StorageBackend>,
    lease_info: &ActiveServiceLease,
    local_node_id: &str,
) -> Result<(), String> {
    let (_, current) = backend
        .get(&lease_info.key, 0, false)
        .await
        .map_err(|e| format!("reading {} for step-down: {e}", lease_info.key))?;
    let Some(kv) = current else {
        return Ok(());
    };
    let mut lease: HaWriterLease = serde_json::from_slice(&kv.value)
        .map_err(|e| format!("parsing {} for step-down: {e}", lease_info.key))?;
    if lease.node.trim() != local_node_id {
        return Ok(());
    }
    let now = SystemTime::now();
    let expired_at = now
        .checked_sub(Duration::from_secs(1))
        .unwrap_or(UNIX_EPOCH);
    lease.expires_at = system_time_to_rfc3339(expired_at);
    lease.updated_at = system_time_to_rfc3339(now);
    let payload = serde_json::to_vec(&lease)
        .map_err(|e| format!("marshal {} for step-down: {e}", lease_info.key))?;
    backend
        .update(&lease_info.key, payload, kv.mod_revision, 0)
        .await
        .map_err(|e| format!("CAS step-down for {}: {e}", lease_info.key))?;
    Ok(())
}

async fn step_down_held_leases(
    backend: &Arc<dyn StorageBackend>,
    ops: &dyn UpgradeInstallOps,
    local_node_id: &str,
    held_leases: &[ActiveServiceLease],
) -> Result<(), String> {
    for lease in held_leases {
        let handled = ops.step_down_local_service(&lease.service).await?;
        if !handled {
            expire_external_lease(backend, lease, local_node_id).await?;
        }
    }
    if !held_leases.is_empty() {
        tokio::time::sleep(LEASE_STEP_DOWN_SETTLE).await;
    }
    Ok(())
}

struct StandaloneUpgradeState {
    mod_rev: i64,
    plan: Option<ClusterUpgradePlan>,
    lock: Option<UpgradeLock>,
    node_status: Option<NodeUpgradeStatus>,
    failed_attempt: Option<(String, String, String)>,
}

/// Safe single-node `/v1/ha/upgrade` manager for standalone hosts where clustered
/// HA is disabled (`peers.is_empty()` / `quorum == 1`). Reuses the exact same
/// `ClusterUpgradePlan`, SHA-256 + `--version` verification, `.hanzo-rollback/`,
/// `hanzo-vm` restart/rollback, and post-reload verification marker pipeline.
pub struct StandaloneUpgradeManager {
    node_id: String,
    ops: Arc<dyn UpgradeInstallOps>,
    state: StdMutex<StandaloneUpgradeState>,
    exec_lock: AsyncMutex<()>,
}

impl StandaloneUpgradeManager {
    pub fn new(node_id: String, ops: Arc<dyn UpgradeInstallOps>) -> Arc<Self> {
        Arc::new(Self {
            node_id,
            ops,
            state: StdMutex::new(StandaloneUpgradeState {
                mod_rev: 0,
                plan: None,
                lock: None,
                node_status: None,
                failed_attempt: None,
            }),
            exec_lock: AsyncMutex::new(()),
        })
    }

    fn synthetic_status(&self) -> BackendStatus {
        BackendStatus {
            backend: "standalone".into(),
            storage_engine: "local".into(),
            node_id: self.node_id.clone(),
            writer_id: self.node_id.clone(),
            has_quorum: true,
            term: 1,
            current_revision: self.state.lock().unwrap().mod_rev,
            compact_revision: 0,
            alive_peers: vec![self.node_id.clone()],
            members: vec![self.node_id.clone()],
            quorum: 1,
            db_size: 0,
            last_sync_error: String::new(),
            sync_failures: 0,
        }
    }

    fn set_phase(&self, phase: &str, plan_id: Option<&str>, last_error: Option<String>) {
        let st = NodeUpgradeStatus {
            node_id: self.node_id.clone(),
            version: self.ops.current_version(),
            binary_sha256: self.ops.current_binary_sha256(),
            is_leader: true,
            phase: phase.to_string(),
            updated_at_ms: now_timestamp_ms(),
            last_error,
            target: Some(self.ops.target()),
            plan_id: plan_id.map(str::to_string),
            vm_binary_sha256: self.ops.current_vm_binary_sha256(),
            vm_ready: self.ops.local_vm_health().map(|v| v.ready),
        };
        self.state.lock().unwrap().node_status = Some(st);
    }

    pub fn status_snapshot(&self) -> UpgradeStatusSnapshot {
        let bstat = self.synthetic_status();
        let target = self.ops.target();
        let local_version = self.ops.current_version();
        let local_sha = self.ops.current_binary_sha256();
        let local_vm_sha = self.ops.current_vm_binary_sha256();
        let local_vm_health = self.ops.local_vm_health();
        let local_vm_ready = local_vm_health.as_ref().map(|v| v.ready);

        let (plan, lock, nodes) = {
            let st = self.state.lock().unwrap();
            let mut nodes = BTreeMap::new();
            if let Some(ns) = st.node_status.clone() {
                nodes.insert(ns.node_id.clone(), ns);
            }
            (st.plan.clone(), st.lock.clone(), nodes)
        };

        let local_decision = match &plan {
            Some(p) => {
                let mut local_tool_sha256s = BTreeMap::new();
                for tool in p.tool_artifacts.keys() {
                    if let Some(sha) = self.ops.current_tool_sha256(tool) {
                        local_tool_sha256s.insert(tool.clone(), sha);
                    }
                }
                let preflight = UpgradePreflightContext {
                    local_vm_binary_sha256: local_vm_sha.clone(),
                    local_vm_health,
                    local_tool_sha256s,
                    active_leases: Vec::new(),
                };
                evaluate_upgrade_turn_with_preflight(
                    p,
                    &self.node_id,
                    &target,
                    &local_sha,
                    &bstat,
                    &[],
                    1,
                    &nodes,
                    lock.as_ref(),
                    &preflight,
                )
            }
            None => UpgradeTurnDecision::NoPlan,
        };

        UpgradeStatusSnapshot {
            ok: true,
            node_id: self.node_id.clone(),
            target,
            local_version,
            local_binary_sha256: local_sha,
            local_vm_binary_sha256: local_vm_sha,
            local_vm_ready,
            standalone: true,
            has_quorum: true,
            writer_id: self.node_id.clone(),
            alive_peers: vec![self.node_id.clone()],
            required_quorum: 1,
            roll_order: vec![self.node_id.clone()],
            active_leases: Vec::new(),
            plan,
            lock,
            nodes,
            local_decision,
        }
    }

    pub fn submit_plan(self: &Arc<Self>, plan: ClusterUpgradePlan) -> (i64, ClusterUpgradePlan) {
        let rev = {
            let mut st = self.state.lock().unwrap();
            st.mod_rev += 1;
            st.plan = Some(plan.clone());
            st.failed_attempt = None;
            st.mod_rev
        };
        let phase = if plan.cancelled { "idle" } else { "waiting" };
        self.set_phase(phase, Some(&plan.id), None);
        if !plan.paused && !plan.cancelled {
            let mgr = Arc::clone(self);
            tokio::spawn(async move {
                let _ = mgr.execute_once().await;
            });
        }
        (rev, plan)
    }

    pub fn cancel_plan(&self) -> Option<ClusterUpgradePlan> {
        let mut st = self.state.lock().unwrap();
        let plan = st.plan.as_mut()?;
        plan.cancelled = true;
        plan.paused = false;
        let out = plan.clone();
        st.mod_rev += 1;
        drop(st);
        self.set_phase("idle", Some(&out.id), None);
        Some(out)
    }

    /// Execute one standalone upgrade evaluation & install step. Callable directly in tests.
    pub async fn execute_once(&self) -> UpgradeTurnDecision {
        let _guard = self.exec_lock.lock().await;
        let plan = { self.state.lock().unwrap().plan.clone() };
        let Some(plan) = plan else {
            return UpgradeTurnDecision::NoPlan;
        };
        let snap = self.status_snapshot();
        let decision = snap.local_decision;
        match &decision {
            UpgradeTurnDecision::AlreadyUpToDate => {
                {
                    self.state.lock().unwrap().failed_attempt = None;
                }
                self.set_phase("complete", Some(&plan.id), None);
                decision
            }
            UpgradeTurnDecision::Cancelled => {
                self.set_phase("idle", Some(&plan.id), None);
                decision
            }
            UpgradeTurnDecision::QuorumDegraded { reason }
            | UpgradeTurnDecision::ServiceDegraded { reason } => {
                self.set_phase("blocked", Some(&plan.id), Some(reason.clone()));
                decision
            }
            UpgradeTurnDecision::Proceed {
                artifact,
                vm_artifact,
                tool_artifacts,
                ..
            } => {
                let fp = attempt_fingerprint(
                    artifact.as_ref(),
                    vm_artifact.as_ref(),
                    tool_artifacts,
                );
                let already_failed = {
                    let st = self.state.lock().unwrap();
                    st.failed_attempt
                        .as_ref()
                        .is_some_and(|(pid, f, _)| pid == &plan.id && f == &fp)
                };
                if already_failed {
                    return decision;
                }
                let acquired_at_ms = now_timestamp_ms();
                {
                    self.state.lock().unwrap().lock = Some(UpgradeLock {
                        node_id: self.node_id.clone(),
                        plan_id: plan.id.clone(),
                        acquired_at_ms,
                        lease_id: (acquired_at_ms as i64).max(1),
                    });
                }
                self.set_phase("downloading", Some(&plan.id), None);

                let plan_id_ref = plan.id.as_str();
                let install_res = execute_upgrade_components(
                    &self.ops,
                    &plan,
                    &self.node_id,
                    artifact.as_ref(),
                    vm_artifact.as_ref(),
                    tool_artifacts,
                    |phase: &'static str| async move {
                        self.set_phase(phase, Some(plan_id_ref), None);
                    },
                )
                .await;

                {
                    self.state.lock().unwrap().lock = None;
                }
                match install_res {
                    Ok(outcome) => {
                        if outcome.needs_reload {
                            self.set_phase("reloading", Some(&plan.id), None);
                            let _ = self.ops.schedule_self_reload();
                        } else {
                            {
                                self.state.lock().unwrap().failed_attempt = None;
                            }
                            self.set_phase("complete", Some(&plan.id), None);
                        }
                    }
                    Err(err) => {
                        {
                            self.state.lock().unwrap().failed_attempt =
                                Some((plan.id.clone(), fp, err.clone()));
                        }
                        self.set_phase("error", Some(&plan.id), Some(err));
                    }
                }
                decision
            }
            _ => decision,
        }
    }
}

/// Handle owning the background [`ClusterUpgradeCoordinator`] loop.
pub struct ClusterUpgradeHandle {
    coordinator: Arc<ClusterUpgradeCoordinator>,
    stopped: Arc<AtomicBool>,
    wake: Arc<Notify>,
    task: StdMutex<Option<JoinHandle<()>>>,
}

impl ClusterUpgradeHandle {
    pub fn start(
        cfg: ClusterUpgradeConfig,
        backend: Arc<dyn StorageBackend>,
        rt_handle: &tokio::runtime::Handle,
    ) -> Self {
        Self::start_with_ops(
            cfg,
            backend,
            rt_handle,
            Arc::new(DefaultUpgradeInstallOps::default()),
        )
    }

    pub fn start_with_ops(
        cfg: ClusterUpgradeConfig,
        backend: Arc<dyn StorageBackend>,
        rt_handle: &tokio::runtime::Handle,
        ops: Arc<dyn UpgradeInstallOps>,
    ) -> Self {
        let poll = cfg.poll_interval.max(Duration::from_millis(50));
        let coordinator = ClusterUpgradeCoordinator::new(cfg, backend, ops);
        let stopped = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(Notify::new());

        let coord_bg = Arc::clone(&coordinator);
        let stopped_bg = Arc::clone(&stopped);
        let wake_bg = Arc::clone(&wake);
        let task = rt_handle.spawn(async move {
            loop {
                if stopped_bg.load(Ordering::Acquire) {
                    return;
                }
                let _ = coord_bg.tick_once().await;
                if stopped_bg.load(Ordering::Acquire) {
                    return;
                }
                let notified = wake_bg.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if stopped_bg.load(Ordering::Acquire) {
                    return;
                }
                tokio::select! {
                    _ = notified => {}
                    _ = tokio::time::sleep(poll) => {}
                }
            }
        });

        Self {
            coordinator,
            stopped,
            wake,
            task: StdMutex::new(Some(task)),
        }
    }

    pub fn notify(&self) {
        self.wake.notify_waiters();
    }

    pub fn holds_lock_locally(&self) -> bool {
        self.coordinator.holds_lock_locally()
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.wake.notify_waiters();
        if let Some(t) = self.task.lock().unwrap().take() {
            t.abort();
        }
    }
}

impl Drop for ClusterUpgradeHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn upsert_key(
    backend: &Arc<dyn StorageBackend>,
    key: &str,
    payload: Vec<u8>,
) -> Result<i64, BackendError> {
    for _ in 0..4 {
        match backend.get(key, 0, false).await? {
            (_, None) => match backend.create(key, payload.clone(), 0).await {
                Ok(rev) => return Ok(rev),
                Err(BackendError::KeyExists) => continue,
                Err(e) => return Err(e),
            },
            (_, Some(kv)) => {
                let (rev, _, ok) = backend
                    .update(key, payload.clone(), kv.mod_revision, 0)
                    .await?;
                if ok {
                    return Ok(rev);
                }
            }
        }
    }
    Err(BackendError::Internal(format!(
        "concurrent contention updating {key}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::cluster::{parse_quasar_dsn, QuasarBackend};
    use crate::ha::Ha;
    use crate::ledger::Ledger;
    use crate::table::{Standing, Subsystem};
    use crate::zap::Request;
    use sha2::{Digest, Sha256};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn upgrade_lock_never_authorizes_direct_manifest_updates() {
        let (sync, dir) = crate::sync::tests::test_core();
        assert!(!sync.ha_blocks_direct_hanzod_reload());
        let ledger = Arc::new(Ledger::open(dir.path().join("ha-ledger")));
        let mut env = std::collections::HashMap::new();
        let standalone = crate::ha::HaConfig::from_sources(&serde_json::Value::Null, &env);
        sync.attach_ha(Ha::with_config(ledger.clone(), standalone));
        assert!(!sync.ha_blocks_direct_hanzod_reload());

        let peers = "a@192.0.2.1:9999,b@192.0.2.2:9999,c@192.0.2.3:9999";
        env.insert("HANZO_HA_NODE_ID".into(), "a".into());
        env.insert("HANZO_HA_PEERS".into(), peers.into());
        let cfg = crate::ha::HaConfig::from_sources(&serde_json::Value::Null, &env);
        let ha = Ha::with_config(ledger, cfg);
        sync.attach_ha(ha.clone());

        // Exercise the same local lock bit the coordinator sets during a swap.
        // No listener, download, swap, or background polling is needed here.
        let dsn = format!("quasar://{}?node-id=a&sync=false", dir.path().join("db").display());
        let backend = QuasarBackend::open_with_overrides(parse_quasar_dsn(&dsn).unwrap(), Default::default())
            .await
            .unwrap();
        let coordinator = ClusterUpgradeCoordinator::new(
            ClusterUpgradeConfig::from_ha("a".into(), peers, 2),
            Arc::new(backend),
            Arc::new(DefaultUpgradeInstallOps::default()),
        );
        *ha.upgrade_ref.lock().unwrap() = Some(Arc::new(ClusterUpgradeHandle {
            coordinator: coordinator.clone(),
            stopped: Arc::new(AtomicBool::new(false)),
            wake: Arc::new(Notify::new()),
            task: StdMutex::new(None),
        }));
        for held in [false, true, false] {
            coordinator.holds_lock.store(held, Ordering::Release);
            assert_eq!(ha.holds_local_upgrade_lock(), held);
            assert!(sync.ha_blocks_direct_hanzod_reload());
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn make_plan(id: &str, version: &str, amd64_sha: &str, arm64_sha: &str) -> ClusterUpgradePlan {
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "linux-amd64".into(),
            UpgradeArtifact {
                url: "https://hanzo.sh/hanzod-linux-amd64".into(),
                sha256: amd64_sha.into(),
            },
        );
        artifacts.insert(
            "linux-arm64".into(),
            UpgradeArtifact {
                url: "https://hanzo.sh/hanzod-linux-arm64".into(),
                sha256: arm64_sha.into(),
            },
        );
        ClusterUpgradePlan {
            id: id.into(),
            version: version.into(),
            artifacts,
            vm_artifacts: BTreeMap::new(),
            tool_artifacts: BTreeMap::new(),
            created_at_ms: 1_700_000_000_000,
            created_by: "admin".into(),
            paused: false,
            cancelled: false,
        }
    }

    fn make_status(
        node_id: &str,
        writer_id: &str,
        has_quorum: bool,
        alive_peers: &[&str],
    ) -> BackendStatus {
        BackendStatus {
            backend: "quasar".into(),
            storage_engine: "zapdb-3".into(),
            node_id: node_id.into(),
            writer_id: writer_id.into(),
            has_quorum,
            term: 3,
            current_revision: 10,
            compact_revision: 0,
            alive_peers: alive_peers.iter().map(|s| s.to_string()).collect(),
            members: alive_peers.iter().map(|s| s.to_string()).collect(),
            quorum: crate::ha::promoter::majority_quorum(alive_peers.len().max(1)),
            db_size: 4096,
            last_sync_error: String::new(),
            sync_failures: 0,
        }
    }

    fn node_st(
        node_id: &str,
        sha: &str,
        target: &str,
        is_leader: bool,
        phase: &str,
        err: Option<&str>,
    ) -> NodeUpgradeStatus {
        NodeUpgradeStatus {
            node_id: node_id.into(),
            version: "0.6.21".into(),
            binary_sha256: sha.into(),
            is_leader,
            phase: phase.into(),
            updated_at_ms: 1_700_000_000_000,
            last_error: err.map(str::to_string),
            target: Some(target.into()),
            plan_id: Some("upg-1".into()),
            vm_binary_sha256: None,
            vm_ready: None,
        }
    }

    #[test]
    fn roll_order_places_followers_sorted_and_leader_strictly_last() {
        let members = vec!["van".into(), "dgx".into(), "evo".into()];
        assert_eq!(
            compute_roll_order(&members, "dgx"),
            vec!["evo", "van", "dgx"]
        );
        assert_eq!(
            compute_roll_order(&members, "evo"),
            vec!["dgx", "van", "evo"]
        );
        assert_eq!(
            compute_roll_order(&members, "van"),
            vec!["dgx", "evo", "van"]
        );
    }

    #[test]
    fn upgrade_requires_evidence_from_actual_voters() {
        let old = "0".repeat(64);
        let new = "1".repeat(64);
        let plan = make_plan("upg-1", "test", &new, &new);
        let mut status = make_status("a", "c", true, &["a", "b", "c"]);
        let peers = status.members.clone();
        let mut reports = BTreeMap::new();
        let turn = |s: &BackendStatus, nodes: &BTreeMap<String, NodeUpgradeStatus>| {
            evaluate_upgrade_turn(&plan, "a", "linux-amd64", &old, s, &peers, 2, nodes, None)
        };
        assert!(matches!(
            turn(&status, &reports),
            UpgradeTurnDecision::WaitingForPeer { .. }
        ));
        for id in ["b", "c"] {
            reports.insert(
                id.to_string(),
                node_st(id, &old, "linux-amd64", id == "c", "waiting", None),
            );
        }
        assert!(matches!(
            turn(&status, &reports),
            UpgradeTurnDecision::Proceed { .. }
        ));
        // A cached non-voter heartbeat cannot stand in for a missing voter.
        status.alive_peers[1] = "retired".into();
        assert!(matches!(
            turn(&status, &reports),
            UpgradeTurnDecision::QuorumDegraded { .. }
        ));
        status.alive_peers = peers.clone();
        status.quorum = 3;
        assert!(matches!(
            turn(&status, &reports),
            UpgradeTurnDecision::QuorumDegraded { .. }
        ));
        status = make_status("a", "c", true, &["a", "c"]);
        assert!(matches!(
            turn(&status, &reports),
            UpgradeTurnDecision::QuorumDegraded { .. }
        ));
        // The non-clustered backend can still update without remote acknowledgements.
        status = make_status("a", "a", true, &["a"]);
        status.members.clear();
        assert!(matches!(
            evaluate_upgrade_turn(
                &plan,
                "a",
                "linux-amd64",
                &old,
                &status,
                &[],
                1,
                &BTreeMap::new(),
                None
            ),
            UpgradeTurnDecision::Proceed { .. }
        ));
    }

    #[test]
    fn completion_requires_the_correct_plan_phase_and_platform_digest() {
        let new = "a".repeat(64);
        let plan = make_plan("upg-1", "test", &new, &"b".repeat(64));
        let mut st = node_st("a", &new, "linux-amd64", false, "complete", None);
        assert!(peer_ready(&st, "a", &plan, true));
        assert!(!peer_ready(&st, "b", &plan, true));
        st.plan_id = Some("previous".into());
        assert!(!peer_ready(&st, "a", &plan, true));
        st.plan_id = Some(plan.id.clone());
        st.phase = "waiting".into();
        assert!(!peer_ready(&st, "a", &plan, true));
        st.phase = "complete".into();
        st.target = Some("linux-arm64".into());
        assert!(!peer_ready(&st, "a", &plan, true));
        st.target = None;
        assert!(!peer_ready(&st, "a", &plan, true));
    }

    #[tokio::test]
    async fn reused_plan_requires_a_new_committed_report() {
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!(
            "quasar://{}?node-id=a&sync=false",
            dir.path().join("db").display()
        );
        let db =
            QuasarBackend::open_with_overrides(parse_quasar_dsn(&dsn).unwrap(), Default::default())
                .await
                .unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(db);
        backend.start().await.unwrap();
        let new = "a".repeat(64);
        let plan = make_plan("upg-1", "test", &new, &new);
        let st = node_st("a", &new, "linux-amd64", false, "complete", None);
        type Coord = ClusterUpgradeCoordinator;
        Coord::write_plan(&backend, &plan).await.unwrap();
        Coord::write_node_status(&backend, &st).await.unwrap();
        let revision = Coord::write_plan(&backend, &plan).await.unwrap();
        assert!(Coord::nodes_since(&backend, revision)
            .await
            .unwrap()
            .is_empty());
        Coord::write_node_status(&backend, &st).await.unwrap();
        assert_eq!(
            Coord::nodes_since(&backend, revision)
                .await
                .unwrap()
                .get("a"),
            Some(&st)
        );
        backend.stop().await;
    }

    #[test]
    fn quorum_degraded_refuses_upgrade_when_cluster_lost_peer() {
        let new_sha = "a".repeat(64);
        let old_sha = "b".repeat(64);
        let plan = make_plan("upg-1", "0.6.21", &new_sha, &new_sha);
        let members = vec!["dgx".into(), "evo".into(), "van".into()];
        let nodes = BTreeMap::new();

        // 3-node cluster with quorum=2, only 2 alive -> taking 1 offline drops to 1 (< quorum 2)!
        let degraded = make_status("evo", "dgx", true, &["dgx", "evo"]);
        let dec = evaluate_upgrade_turn(
            &plan,
            "evo",
            "linux-amd64",
            &old_sha,
            &degraded,
            &members,
            2,
            &nodes,
            None,
        );
        assert!(
            matches!(dec, UpgradeTurnDecision::QuorumDegraded { .. }),
            "expected QuorumDegraded, got {dec:?}"
        );

        // has_quorum = false -> must refuse even with 3 listed peers.
        let no_q = make_status("evo", "dgx", false, &["dgx", "evo", "van"]);
        let dec2 = evaluate_upgrade_turn(
            &plan,
            "evo",
            "linux-amd64",
            &old_sha,
            &no_q,
            &members,
            2,
            &nodes,
            None,
        );
        assert!(matches!(dec2, UpgradeTurnDecision::QuorumDegraded { .. }));
    }

    #[test]
    fn followers_roll_strictly_one_at_a_time_and_leader_rolls_strictly_last() {
        let amd64_sha = "a".repeat(64);
        let arm64_sha = "c".repeat(64);
        let old_sha = "0".repeat(64);
        let plan = make_plan("upg-1", "0.6.21", &amd64_sha, &arm64_sha);
        let members = vec!["dgx".into(), "evo".into(), "van".into()];
        let mut nodes = BTreeMap::new();
        nodes.insert(
            "dgx".into(),
            node_st("dgx", &old_sha, "linux-arm64", true, "waiting", None),
        );
        nodes.insert(
            "evo".into(),
            node_st("evo", &old_sha, "linux-amd64", false, "waiting", None),
        );
        nodes.insert(
            "van".into(),
            node_st("van", &old_sha, "linux-amd64", false, "waiting", None),
        );

        // Step 1: evo goes first; van waits on evo; dgx (leader) waits on evo & van.
        let st_evo = make_status("evo", "dgx", true, &["dgx", "evo", "van"]);
        let st_van = make_status("van", "dgx", true, &["dgx", "evo", "van"]);
        let st_dgx = make_status("dgx", "dgx", true, &["dgx", "evo", "van"]);

        assert!(matches!(
            evaluate_upgrade_turn(&plan, "evo", "linux-amd64", &old_sha, &st_evo, &members, 2, &nodes, None),
            UpgradeTurnDecision::Proceed { is_leader: false, .. }
        ));
        assert_eq!(
            evaluate_upgrade_turn(&plan, "van", "linux-amd64", &old_sha, &st_van, &members, 2, &nodes, None),
            UpgradeTurnDecision::WaitingForPeer {
                waiting_on: vec!["evo".into()],
                roll_order: vec!["evo".into(), "van".into(), "dgx".into()],
            }
        );
        assert_eq!(
            evaluate_upgrade_turn(&plan, "dgx", "linux-arm64", &old_sha, &st_dgx, &members, 2, &nodes, None),
            UpgradeTurnDecision::WaitingForPeersBeforeLeader {
                pending_peers: vec!["evo".into(), "van".into()],
                roll_order: vec!["evo".into(), "van".into(), "dgx".into()],
            }
        );

        // Step 2: evo finishes and reports amd64_sha + complete -> van proceeds; dgx still waits on van.
        nodes.insert(
            "evo".into(),
            node_st("evo", &amd64_sha, "linux-amd64", false, "complete", None),
        );
        assert_eq!(
            evaluate_upgrade_turn(&plan, "evo", "linux-amd64", &amd64_sha, &st_evo, &members, 2, &nodes, None),
            UpgradeTurnDecision::AlreadyUpToDate
        );
        assert!(matches!(
            evaluate_upgrade_turn(&plan, "van", "linux-amd64", &old_sha, &st_van, &members, 2, &nodes, None),
            UpgradeTurnDecision::Proceed { is_leader: false, .. }
        ));
        assert_eq!(
            evaluate_upgrade_turn(&plan, "dgx", "linux-arm64", &old_sha, &st_dgx, &members, 2, &nodes, None),
            UpgradeTurnDecision::WaitingForPeersBeforeLeader {
                pending_peers: vec!["van".into()],
                roll_order: vec!["evo".into(), "van".into(), "dgx".into()],
            }
        );

        // Step 3: van finishes and reports amd64_sha + complete -> dgx (leader) finally proceeds!
        nodes.insert(
            "van".into(),
            node_st("van", &amd64_sha, "linux-amd64", false, "complete", None),
        );
        assert!(matches!(
            evaluate_upgrade_turn(&plan, "dgx", "linux-arm64", &old_sha, &st_dgx, &members, 2, &nodes, None),
            UpgradeTurnDecision::Proceed { is_leader: true, .. }
        ));
    }

    #[test]
    fn paused_cancelled_and_lock_held_block_upgrade() {
        let new_sha = "a".repeat(64);
        let old_sha = "b".repeat(64);
        let members = vec!["dgx".into(), "evo".into(), "van".into()];
        let st = make_status("evo", "dgx", true, &["dgx", "evo", "van"]);
        let nodes = BTreeMap::new();

        let mut paused = make_plan("upg-1", "0.6.21", &new_sha, &new_sha);
        paused.paused = true;
        assert_eq!(
            evaluate_upgrade_turn(&paused, "evo", "linux-amd64", &old_sha, &st, &members, 2, &nodes, None),
            UpgradeTurnDecision::Paused
        );

        let mut cancelled = make_plan("upg-1", "0.6.21", &new_sha, &new_sha);
        cancelled.cancelled = true;
        assert_eq!(
            evaluate_upgrade_turn(&cancelled, "evo", "linux-amd64", &old_sha, &st, &members, 2, &nodes, None),
            UpgradeTurnDecision::Cancelled
        );

        let active = make_plan("upg-1", "0.6.21", &new_sha, &new_sha);
        let lock = UpgradeLock {
            node_id: "van".into(),
            plan_id: "upg-1".into(),
            acquired_at_ms: 1,
            lease_id: 1,
        };
        assert_eq!(
            evaluate_upgrade_turn(&active, "evo", "linux-amd64", &old_sha, &st, &members, 2, &nodes, Some(&lock)),
            UpgradeTurnDecision::LockHeldByOther {
                holder: "van".into(),
                plan_id: "upg-1".into(),
            }
        );
    }

    /// Wrapper around a real QuasarBackend that presents per-node `status()` views
    /// and records `step_down()` calls for multi-node rolling upgrade simulation.
    struct NodeBackendView {
        inner: Arc<dyn StorageBackend>,
        node_id: String,
        writer_id: Arc<StdMutex<String>>,
        alive_peers: Arc<StdMutex<Vec<String>>>,
        step_down_calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl StorageBackend for NodeBackendView {
        async fn start(&self) -> Result<(), BackendError> {
            self.inner.start().await
        }
        async fn stop(&self) {
            self.inner.stop().await
        }
        async fn current_revision(&self) -> Result<i64, BackendError> {
            self.inner.current_revision().await
        }
        async fn get(
            &self,
            key: &str,
            revision: i64,
            keys_only: bool,
        ) -> Result<(i64, Option<crate::ha::backend::KeyValue>), BackendError> {
            self.inner.get(key, revision, keys_only).await
        }
        async fn list(
            &self,
            key: &str,
            end: &str,
            limit: i64,
            revision: i64,
            keys_only: bool,
        ) -> Result<(i64, Vec<crate::ha::backend::KeyValue>), BackendError> {
            self.inner.list(key, end, limit, revision, keys_only).await
        }
        async fn count(&self, key: &str, end: &str, revision: i64) -> Result<(i64, i64), BackendError> {
            self.inner.count(key, end, revision).await
        }
        async fn create(&self, key: &str, value: Vec<u8>, lease: i64) -> Result<i64, BackendError> {
            self.inner.create(key, value, lease).await
        }
        async fn update(
            &self,
            key: &str,
            value: Vec<u8>,
            revision: i64,
            lease: i64,
        ) -> Result<(i64, Option<crate::ha::backend::KeyValue>, bool), BackendError> {
            self.inner.update(key, value, revision, lease).await
        }
        async fn delete(
            &self,
            key: &str,
            revision: i64,
        ) -> Result<(i64, Option<crate::ha::backend::KeyValue>, bool), BackendError> {
            self.inner.delete(key, revision).await
        }
        async fn compact(&self, revision: i64) -> Result<i64, BackendError> {
            self.inner.compact(revision).await
        }
        async fn watch(&self, revision: i64) -> crate::ha::backend::WatchResult {
            self.inner.watch(revision).await
        }
        async fn db_size(&self) -> Result<i64, BackendError> {
            self.inner.db_size().await
        }
        async fn step_down(&self) -> Result<bool, BackendError> {
            self.step_down_calls.fetch_add(1, Ordering::SeqCst);
            let mut w = self.writer_id.lock().unwrap();
            if *w == self.node_id {
                *w = "evo".into();
            }
            Ok(true)
        }
        fn status(&self) -> BackendStatus {
            let mut s = self.inner.status();
            s.node_id = self.node_id.clone();
            s.writer_id = self.writer_id.lock().unwrap().clone();
            s.alive_peers = self.alive_peers.lock().unwrap().clone();
            s.members = vec!["dgx".into(), "evo".into(), "van".into()];
            s.quorum = 2;
            s.has_quorum = s.alive_peers.len() >= 2;
            s
        }
    }

    struct TempExeOps {
        target: String,
        exe_path: PathBuf,
        version: StdMutex<String>,
        reloads: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl UpgradeInstallOps for TempExeOps {
        fn target(&self) -> String {
            self.target.clone()
        }
        fn current_version(&self) -> String {
            self.version.lock().unwrap().clone()
        }
        fn current_binary_sha256(&self) -> String {
            pins::sha256_file(&self.exe_path).unwrap_or_default()
        }
        fn download_verify_and_swap(
            &self,
            plan: &ClusterUpgradePlan,
            artifact: &UpgradeArtifact,
        ) -> Result<String, String> {
            let sha = download_verify_sanity_check_and_swap_path(
                plan,
                artifact,
                &self.exe_path,
                None,
            )?;
            *self.version.lock().unwrap() = plan.version.clone();
            Ok(sha)
        }
        fn schedule_self_reload(&self) -> bool {
            self.reloads.fetch_add(1, Ordering::SeqCst);
            true
        }
        fn record_pending_reload(&self, marker: &PendingUpgradeMarker) -> Result<(), String> {
            write_pending_upgrade_marker(&self.exe_path, marker).map(|_| ())
        }
    }

    fn spawn_artifact_server(payload: Vec<u8>, requests: usize) -> (String, std::thread::JoinHandle<()>) {
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for _ in 0..requests {
                let Ok((mut stream, _)) = ln.accept() else {
                    break;
                };
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&payload);
            }
        });
        (format!("http://{addr}/hanzod"), handle)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn full_three_node_quasar_rolling_upgrade_followers_then_leader_with_step_down() {
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!("quasar://{}?node-id=shared&sync=false", dir.path().join("db").display());
        let qcfg = parse_quasar_dsn(&dsn).unwrap();
        let shared_backend: Arc<dyn StorageBackend> = Arc::new(QuasarBackend::open(qcfg).await.unwrap());
        shared_backend.start().await.unwrap();

        let new_bin = b"#!/bin/sh\necho 'hanzod 0.6.21'\n".to_vec();
        let old_bin = b"#!/bin/sh\necho 'hanzod 0.6.20'\n".to_vec();
        let new_sha = sha256_hex(&new_bin);

        let (url, srv) = spawn_artifact_server(new_bin.clone(), 3);
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "linux-amd64".into(),
            UpgradeArtifact {
                url: url.clone(),
                sha256: new_sha.clone(),
            },
        );
        artifacts.insert(
            "linux-arm64".into(),
            UpgradeArtifact {
                url,
                sha256: new_sha.clone(),
            },
        );
        let plan = ClusterUpgradePlan {
            id: "upg-roll-3".into(),
            version: "0.6.21".into(),
            artifacts,
            vm_artifacts: BTreeMap::new(),
            tool_artifacts: BTreeMap::new(),
            created_at_ms: now_timestamp_ms(),
            created_by: "admin".into(),
            paused: false,
            cancelled: false,
        };
        ClusterUpgradeCoordinator::write_plan(&shared_backend, &plan)
            .await
            .unwrap();

        let writer_id = Arc::new(StdMutex::new("dgx".to_string()));
        let alive_peers = Arc::new(StdMutex::new(vec![
            "dgx".to_string(),
            "evo".to_string(),
            "van".to_string(),
        ]));
        let step_down_calls = Arc::new(AtomicUsize::new(0));
        let members = vec!["dgx".into(), "evo".into(), "van".into()];

        let make_node = |id: &str, target: &str| {
            let exe = dir.path().join(format!("hanzod-{id}"));
            std::fs::write(&exe, &old_bin).unwrap();
            let reloads = Arc::new(AtomicUsize::new(0));
            let ops = Arc::new(TempExeOps {
                target: target.into(),
                exe_path: exe.clone(),
                version: StdMutex::new("0.6.20".into()),
                reloads: Arc::clone(&reloads),
            });
            let view: Arc<dyn StorageBackend> = Arc::new(NodeBackendView {
                inner: Arc::clone(&shared_backend),
                node_id: id.into(),
                writer_id: Arc::clone(&writer_id),
                alive_peers: Arc::clone(&alive_peers),
                step_down_calls: Arc::clone(&step_down_calls),
            });
            let cfg = ClusterUpgradeConfig {
                node_id: id.into(),
                expected_members: members.clone(),
                quorum_size: 2,
                lock_ttl_secs: 60,
                poll_interval: Duration::from_secs(5),
                leader_step_down_settle: Duration::from_millis(10),
            };
            (
                ClusterUpgradeCoordinator::new(cfg, view, ops),
                exe,
                reloads,
            )
        };

        let (dgx, dgx_exe, dgx_reloads) = make_node("dgx", "linux-arm64");
        let (evo, evo_exe, evo_reloads) = make_node("evo", "linux-amd64");
        let (van, van_exe, van_reloads) = make_node("van", "linux-amd64");

        // Round 1: dgx (leader) and van MUST wait while evo upgrades first.
        assert!(matches!(
            dgx.tick_once().await,
            UpgradeTurnDecision::WaitingForPeersBeforeLeader { .. }
        ));
        assert!(matches!(
            van.tick_once().await,
            UpgradeTurnDecision::WaitingForPeer { .. }
        ));
        assert_eq!(dgx_reloads.load(Ordering::SeqCst), 0);
        assert_eq!(van_reloads.load(Ordering::SeqCst), 0);

        // evo takes its turn: downloads, verifies SHA-256 + --version, swaps (preserving .old), reloads.
        assert!(matches!(
            evo.tick_once().await,
            UpgradeTurnDecision::Proceed { is_leader: false, .. }
        ));
        assert_eq!(evo_reloads.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read(&evo_exe).unwrap(), new_bin);
        assert_eq!(
            std::fs::read(crate::sync::rollback_path_for(&evo_exe)).unwrap(),
            old_bin
        );
        assert!(!evo_exe.with_extension("old").exists());
        assert!(!evo_exe.with_extension("new").exists());
        assert!(ClusterUpgradeCoordinator::read_lock(&shared_backend)
            .await
            .unwrap()
            .is_none());

        // Simulate evo restarted cleanly on new binary (fresh coordinator instance).
        let evo_post = ClusterUpgradeCoordinator::new(
            ClusterUpgradeConfig {
                node_id: "evo".into(),
                expected_members: members.clone(),
                quorum_size: 2,
                lock_ttl_secs: 60,
                poll_interval: Duration::from_secs(5),
                leader_step_down_settle: Duration::from_millis(10),
            },
            Arc::new(NodeBackendView {
                inner: Arc::clone(&shared_backend),
                node_id: "evo".into(),
                writer_id: Arc::clone(&writer_id),
                alive_peers: Arc::clone(&alive_peers),
                step_down_calls: Arc::clone(&step_down_calls),
            }),
            Arc::new(TempExeOps {
                target: "linux-amd64".into(),
                exe_path: evo_exe.clone(),
                version: StdMutex::new("0.6.21".into()),
                reloads: Arc::new(AtomicUsize::new(0)),
            }),
        );
        assert_eq!(evo_post.tick_once().await, UpgradeTurnDecision::AlreadyUpToDate);

        // Round 2: dgx (leader) still waits for van; van now upgrades!
        assert!(matches!(
            dgx.tick_once().await,
            UpgradeTurnDecision::WaitingForPeersBeforeLeader { .. }
        ));
        assert!(matches!(
            van.tick_once().await,
            UpgradeTurnDecision::Proceed { is_leader: false, .. }
        ));
        assert_eq!(van_reloads.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read(&van_exe).unwrap(), new_bin);
        assert_eq!(
            std::fs::read(crate::sync::rollback_path_for(&van_exe)).unwrap(),
            old_bin
        );
        assert!(!van_exe.with_extension("old").exists());
        assert!(!van_exe.with_extension("new").exists());

        // Simulate van restarted cleanly on new binary.
        let van_post = ClusterUpgradeCoordinator::new(
            ClusterUpgradeConfig {
                node_id: "van".into(),
                expected_members: members.clone(),
                quorum_size: 2,
                lock_ttl_secs: 60,
                poll_interval: Duration::from_secs(5),
                leader_step_down_settle: Duration::from_millis(10),
            },
            Arc::new(NodeBackendView {
                inner: Arc::clone(&shared_backend),
                node_id: "van".into(),
                writer_id: Arc::clone(&writer_id),
                alive_peers: Arc::clone(&alive_peers),
                step_down_calls: Arc::clone(&step_down_calls),
            }),
            Arc::new(TempExeOps {
                target: "linux-amd64".into(),
                exe_path: van_exe.clone(),
                version: StdMutex::new("0.6.21".into()),
                reloads: Arc::new(AtomicUsize::new(0)),
            }),
        );
        assert_eq!(van_post.tick_once().await, UpgradeTurnDecision::AlreadyUpToDate);

        // Round 3: all followers report new_sha + complete -> dgx (leader) upgrades LAST and calls step_down()!
        assert_eq!(step_down_calls.load(Ordering::SeqCst), 0);
        assert!(matches!(
            dgx.tick_once().await,
            UpgradeTurnDecision::Proceed { is_leader: true, .. }
        ));
        assert_eq!(dgx_reloads.load(Ordering::SeqCst), 1);
        assert_eq!(step_down_calls.load(Ordering::SeqCst), 1);
        assert_eq!(writer_id.lock().unwrap().as_str(), "evo");
        assert_eq!(std::fs::read(&dgx_exe).unwrap(), new_bin);
        assert_eq!(
            std::fs::read(crate::sync::rollback_path_for(&dgx_exe)).unwrap(),
            old_bin
        );
        assert!(!dgx_exe.with_extension("old").exists());
        assert!(!dgx_exe.with_extension("new").exists());

        let _ = srv.join();
        shared_backend.stop().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sha256_mismatch_and_bad_binary_fail_closed_and_release_lock() {
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!("quasar://{}?node-id=evo&sync=false", dir.path().join("db").display());
        let qcfg = parse_quasar_dsn(&dsn).unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(QuasarBackend::open(qcfg).await.unwrap());
        backend.start().await.unwrap();

        let bad_script = b"#!/bin/sh\nexit 1\n".to_vec();
        let bad_sha = sha256_hex(&bad_script);
        let (url, srv) = spawn_artifact_server(bad_script, 2);

        let exe = dir.path().join("hanzod-evo");
        std::fs::write(&exe, b"original-good-binary").unwrap();
        let reloads = Arc::new(AtomicUsize::new(0));
        let ops = Arc::new(TempExeOps {
            target: "linux-amd64".into(),
            exe_path: exe.clone(),
            version: StdMutex::new("0.6.20".into()),
            reloads: Arc::clone(&reloads),
        });
        let cfg = ClusterUpgradeConfig {
            node_id: "evo".into(),
            expected_members: vec!["evo".into()],
            quorum_size: 1,
            lock_ttl_secs: 60,
            poll_interval: Duration::from_secs(5),
            leader_step_down_settle: Duration::ZERO,
        };
        let coord = ClusterUpgradeCoordinator::new(cfg, Arc::clone(&backend), ops);

        // 1. SHA-256 mismatch fails closed, releases lock, leaves binary untouched.
        let mut arts1 = BTreeMap::new();
        arts1.insert(
            "linux-amd64".into(),
            UpgradeArtifact {
                url: url.clone(),
                sha256: "f".repeat(64),
            },
        );
        let plan1 = ClusterUpgradePlan {
            id: "upg-bad-sha".into(),
            version: "0.6.21".into(),
            artifacts: arts1,
            vm_artifacts: BTreeMap::new(),
            tool_artifacts: BTreeMap::new(),
            created_at_ms: now_timestamp_ms(),
            created_by: "admin".into(),
            paused: false,
            cancelled: false,
        };
        ClusterUpgradeCoordinator::write_plan(&backend, &plan1)
            .await
            .unwrap();
        let _ = coord.tick_once().await;
        assert_eq!(reloads.load(Ordering::SeqCst), 0);
        assert_eq!(std::fs::read(&exe).unwrap(), b"original-good-binary");
        assert!(ClusterUpgradeCoordinator::read_lock(&backend)
            .await
            .unwrap()
            .is_none());
        let nodes = ClusterUpgradeCoordinator::list_nodes(&backend).await.unwrap();
        assert_eq!(nodes["evo"].phase, "error");
        assert!(nodes["evo"]
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("sha256 mismatch"));

        // 2. Valid SHA-256 but failing `--version` sanity check ALSO fails closed and releases lock!
        let mut arts2 = BTreeMap::new();
        arts2.insert(
            "linux-amd64".into(),
            UpgradeArtifact {
                url,
                sha256: bad_sha,
            },
        );
        let plan2 = ClusterUpgradePlan {
            id: "upg-bad-bin".into(),
            version: "0.6.22".into(),
            artifacts: arts2,
            vm_artifacts: BTreeMap::new(),
            tool_artifacts: BTreeMap::new(),
            created_at_ms: now_timestamp_ms(),
            created_by: "admin".into(),
            paused: false,
            cancelled: false,
        };
        ClusterUpgradeCoordinator::write_plan(&backend, &plan2)
            .await
            .unwrap();
        let _ = coord.tick_once().await;
        assert_eq!(reloads.load(Ordering::SeqCst), 0);
        assert_eq!(std::fs::read(&exe).unwrap(), b"original-good-binary");
        assert!(ClusterUpgradeCoordinator::read_lock(&backend)
            .await
            .unwrap()
            .is_none());
        let nodes2 = ClusterUpgradeCoordinator::list_nodes(&backend).await.unwrap();
        assert_eq!(nodes2["evo"].phase, "error");
        assert!(nodes2["evo"]
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("sanity check failed"));

        let _ = srv.join();
        backend.stop().await;
    }

    #[tokio::test]
    async fn http_upgrade_endpoints_get_post_delete_and_admin_guard() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Ledger::open(dir.path().join("ledger")));
        let mut env = std::collections::HashMap::new();
        let grpc_port = crate::proc::free_port().unwrap();
        env.insert("HANZO_HA_NODE_ID".into(), "dgx".into());
        env.insert(
            "HANZO_HA_LISTEN_ADDRESS".into(),
            format!("127.0.0.1:{grpc_port}"),
        );
        env.insert("HANZO_HA_METRICS_BIND_ADDRESS".into(), "0".into());
        env.insert(
            "HANZO_HA_DATA_DIR".into(),
            dir.path().join("ha-data").display().to_string(),
        );
        let cfg = crate::ha::HaConfig::from_sources(&serde_json::Value::Null, &env);
        let ha = Ha::with_config(ledger, cfg);
        assert!(ha.ensure_running().await.unwrap());

        let mk_req = |method: &str, target: &str, body: Vec<u8>| Request {
            method: method.into(),
            target: target.into(),
            headers: Vec::new(),
            body,
        };

        // GET /v1/ha/upgrade before any plan
        let get_req = mk_req("GET", "/v1/ha/upgrade", Vec::new());
        let reply = ha.frame_for("test", Standing::Socket, get_req).await.unwrap();
        let resp = match reply {
            crate::table::Reply::Whole(r) => r,
            _ => panic!("expected whole reply"),
        };
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["ok"], true);
        assert!(body["plan"].is_null());

        // Unauthenticated POST /v1/ha/upgrade must be rejected with 401.
        let unauth_post = mk_req("POST", "/v1/ha/upgrade", b"{}".to_vec());
        let unauth_reply = ha
            .frame_for("anon", Standing::Open, unauth_post)
            .await
            .unwrap();
        let unauth_resp = match unauth_reply {
            crate::table::Reply::Whole(r) => r,
            _ => panic!("expected whole reply"),
        };
        assert_eq!(unauth_resp.status, 401);

        // Authorized POST /v1/ha/upgrade (paused=true so background coordinator doesn't reload test runner)
        let post_req = mk_req(
            "POST",
            "/v1/ha/upgrade",
            serde_json::to_vec(&serde_json::json!({
                "id": "upg-test-1",
                "version": "0.6.21",
                "paused": true,
                "artifacts": {
                    "linux-amd64": {
                        "url": "https://hanzo.sh/hanzod-linux-amd64",
                        "sha256": "a".repeat(64)
                    }
                }
            }))
            .unwrap(),
        );
        let post_reply = ha
            .frame_for("admin", Standing::Socket, post_req)
            .await
            .unwrap();
        let post_resp = match post_reply {
            crate::table::Reply::Whole(r) => r,
            _ => panic!("expected whole reply"),
        };
        assert_eq!(post_resp.status, 200, "{}", String::from_utf8_lossy(&post_resp.body));
        let post_body: serde_json::Value = serde_json::from_slice(&post_resp.body).unwrap();
        assert_eq!(post_body["plan"]["id"], "upg-test-1");
        assert_eq!(post_body["plan"]["paused"], true);

        // DELETE /v1/ha/upgrade cancels the plan
        let del_req = mk_req("DELETE", "/v1/ha/upgrade", Vec::new());
        let del_reply = ha
            .frame_for("admin", Standing::Socket, del_req)
            .await
            .unwrap();
        let del_resp = match del_reply {
            crate::table::Reply::Whole(r) => r,
            _ => panic!("expected whole reply"),
        };
        assert_eq!(del_resp.status, 200);
        let del_body: serde_json::Value = serde_json::from_slice(&del_resp.body).unwrap();
        assert_eq!(del_body["cancelled"], true);
        assert_eq!(del_body["plan"]["cancelled"], true);

        ha.stop_embedded().await;
    }

    #[tokio::test]
    async fn cas_lock_exclusivity_and_ttl_expiration_on_quasar_backend() {
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!(
            "quasar://{}?node-id=lock-test&sync=false",
            dir.path().join("db").display()
        );
        let qcfg = parse_quasar_dsn(&dsn).unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(QuasarBackend::open(qcfg).await.unwrap());
        backend.start().await.unwrap();

        let lock_a = serde_json::to_vec(&UpgradeLock {
            node_id: "evo".into(),
            plan_id: "upg-lock-1".into(),
            acquired_at_ms: now_timestamp_ms(),
            lease_id: 1,
        })
        .unwrap();
        let lock_b = serde_json::to_vec(&UpgradeLock {
            node_id: "van".into(),
            plan_id: "upg-lock-1".into(),
            acquired_at_ms: now_timestamp_ms(),
            lease_id: 2,
        })
        .unwrap();

        // CAS create_revision==0 allows strictly ONE holder; second fails with KeyExists.
        let rev_a = backend.create(UPGRADE_LOCK_KEY, lock_a, 1).await.unwrap();
        assert!(rev_a > 0);
        assert_eq!(
            backend.create(UPGRADE_LOCK_KEY, lock_b.clone(), 1).await,
            Err(BackendError::KeyExists)
        );

        // Wait for 1s TTL lease expiration (simulating crashed lock holder).
        let mut expired = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if ClusterUpgradeCoordinator::read_lock(&backend)
                .await
                .unwrap()
                .is_none()
            {
                expired = true;
                break;
            }
        }
        assert!(expired, "rolling upgrade lock TTL must expire if holder crashes");

        // After expiration, another node can cleanly acquire the lock.
        let rev_b = backend.create(UPGRADE_LOCK_KEY, lock_b, 30).await.unwrap();
        assert!(rev_b > rev_a);
        let (_, _, deleted) = backend.delete(UPGRADE_LOCK_KEY, rev_b).await.unwrap();
        assert!(deleted);

        backend.stop().await;
    }

    #[cfg(unix)]
    struct MultiComponentOps {
        target: String,
        exe_path: PathBuf,
        vm_path: PathBuf,
        tool_dir: PathBuf,
        version: StdMutex<String>,
        reloads: Arc<AtomicUsize>,
        vm_restarts: Arc<AtomicUsize>,
        fail_first_vm_restart: Arc<AtomicBool>,
        vm_health: StdMutex<Option<LocalVmHealth>>,
    }

    #[cfg(unix)]
    #[async_trait::async_trait]
    impl UpgradeInstallOps for MultiComponentOps {
        fn target(&self) -> String {
            self.target.clone()
        }
        fn current_version(&self) -> String {
            self.version.lock().unwrap().clone()
        }
        fn current_binary_sha256(&self) -> String {
            pins::sha256_file(&self.exe_path).unwrap_or_default()
        }
        fn download_verify_and_swap(
            &self,
            plan: &ClusterUpgradePlan,
            artifact: &UpgradeArtifact,
        ) -> Result<String, String> {
            let sha =
                download_verify_sanity_check_and_swap_path(plan, artifact, &self.exe_path, None)?;
            *self.version.lock().unwrap() = plan.version.clone();
            Ok(sha)
        }
        fn schedule_self_reload(&self) -> bool {
            self.reloads.fetch_add(1, Ordering::SeqCst);
            true
        }
        fn current_vm_binary_sha256(&self) -> Option<String> {
            pins::sha256_file(&self.vm_path).ok()
        }
        fn local_vm_health(&self) -> Option<LocalVmHealth> {
            self.vm_health.lock().unwrap().clone()
        }
        fn current_tool_sha256(&self, tool: &str) -> Option<String> {
            pins::sha256_file(&self.tool_dir.join(tool)).ok()
        }
        fn download_verify_and_swap_vm(
            &self,
            plan: &ClusterUpgradePlan,
            artifact: &UpgradeArtifact,
        ) -> Result<String, String> {
            download_verify_sanity_check_and_swap_named(
                "hanzo-vm",
                plan,
                artifact,
                &self.vm_path,
                None,
            )
        }
        fn rollback_vm_binary(&self) -> Result<(), String> {
            restore_rollback_binary(&self.vm_path).map(|_| ())
        }
        async fn restart_and_verify_vm(&self, _local_node_id: &str) -> Result<bool, String> {
            self.vm_restarts.fetch_add(1, Ordering::SeqCst);
            if self.fail_first_vm_restart.swap(false, Ordering::SeqCst) {
                return Err("simulated k3s-node VM failed to reach ready".into());
            }
            Ok(true)
        }
        fn download_verify_and_swap_tool(
            &self,
            plan: &ClusterUpgradePlan,
            tool: &str,
            artifact: &UpgradeArtifact,
        ) -> Result<String, String> {
            download_verify_sanity_check_and_swap_named(
                tool,
                plan,
                artifact,
                &self.tool_dir.join(tool),
                None,
            )
        }
        fn record_pending_reload(&self, marker: &PendingUpgradeMarker) -> Result<(), String> {
            write_pending_upgrade_marker(&self.exe_path, marker).map(|_| ())
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn service_preflight_refuses_without_healthy_standby_and_steps_down_when_ready() {
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!(
            "quasar://{}?node-id=shared&sync=false",
            dir.path().join("db").display()
        );
        let qcfg = parse_quasar_dsn(&dsn).unwrap();
        let shared_backend: Arc<dyn StorageBackend> =
            Arc::new(QuasarBackend::open(qcfg).await.unwrap());
        shared_backend.start().await.unwrap();

        let new_bin = b"#!/bin/sh\necho 'hanzod 0.6.25'\n".to_vec();
        let old_bin = b"#!/bin/sh\necho 'hanzod 0.6.24'\n".to_vec();
        let new_sha = sha256_hex(&new_bin);
        let (url, srv) = spawn_artifact_server(new_bin.clone(), 1);

        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "linux-amd64".into(),
            UpgradeArtifact {
                url: url.clone(),
                sha256: new_sha.clone(),
            },
        );
        artifacts.insert(
            "linux-arm64".into(),
            UpgradeArtifact {
                url,
                sha256: new_sha.clone(),
            },
        );
        let plan = ClusterUpgradePlan {
            id: "upg-svc-gate".into(),
            version: "0.6.25".into(),
            artifacts,
            vm_artifacts: BTreeMap::new(),
            tool_artifacts: BTreeMap::new(),
            created_at_ms: now_timestamp_ms(),
            created_by: "admin".into(),
            paused: false,
            cancelled: false,
        };
        ClusterUpgradeCoordinator::write_plan(&shared_backend, &plan)
            .await
            .unwrap();

        // Both followers already completed; now it is leader `dgx`'s turn.
        for peer in ["evo", "van"] {
            let mut st = node_st(peer, &new_sha, "linux-amd64", false, "complete", None);
            st.plan_id = Some(plan.id.clone());
            ClusterUpgradeCoordinator::write_node_status(&shared_backend, &st)
                .await
                .unwrap();
        }

        // Write an active PG writer lease held by `dgx` AND a lagging (not ready) standby on `evo`.
        let now = SystemTime::now();
        let pg_lease = HaWriterLease {
            key: "/hanzo/ha/pg/writer".into(),
            node: "dgx".into(),
            addr: "10.0.0.1:5432".into(),
            ip: "10.0.0.1".into(),
            arch: "arm64".into(),
            epoch: 7,
            ttl_seconds: 60,
            expires_at: system_time_to_rfc3339(now + Duration::from_secs(60)),
            updated_at: system_time_to_rfc3339(now),
        };
        upsert_key(
            &shared_backend,
            "/hanzo/ha/pg/writer",
            serde_json::to_vec(&pg_lease).unwrap(),
        )
        .await
        .unwrap();

        let lagging_pos = PositionRecord {
            node: "evo".into(),
            role: "replica".into(),
            position: 100,
            timeline: Some(1),
            fenced_epoch: 7,
            ready: false,
            reseeded: Some(true),
            physical_arch: Some("arm64".into()),
            updated_at: system_time_to_rfc3339(now),
        };
        upsert_key(
            &shared_backend,
            "/hanzo/ha/pg/position/evo",
            serde_json::to_vec(&lagging_pos).unwrap(),
        )
        .await
        .unwrap();

        let writer_id = Arc::new(StdMutex::new("dgx".to_string()));
        let alive_peers = Arc::new(StdMutex::new(vec![
            "dgx".to_string(),
            "evo".to_string(),
            "van".to_string(),
        ]));
        let step_down_calls = Arc::new(AtomicUsize::new(0));
        let exe = dir.path().join("hanzod-dgx");
        std::fs::write(&exe, &old_bin).unwrap();
        let reloads = Arc::new(AtomicUsize::new(0));

        let dgx = ClusterUpgradeCoordinator::new(
            ClusterUpgradeConfig {
                node_id: "dgx".into(),
                expected_members: vec!["dgx".into(), "evo".into(), "van".into()],
                quorum_size: 2,
                lock_ttl_secs: 60,
                poll_interval: Duration::from_secs(5),
                leader_step_down_settle: Duration::from_millis(5),
            },
            Arc::new(NodeBackendView {
                inner: Arc::clone(&shared_backend),
                node_id: "dgx".into(),
                writer_id: Arc::clone(&writer_id),
                alive_peers: Arc::clone(&alive_peers),
                step_down_calls: Arc::clone(&step_down_calls),
            }),
            Arc::new(TempExeOps {
                target: "linux-arm64".into(),
                exe_path: exe.clone(),
                version: StdMutex::new("0.6.24".into()),
                reloads: Arc::clone(&reloads),
            }),
        );

        // 1. No healthy standby -> MUST refuse fail-closed with concrete reason in NodeUpgradeStatus!
        let dec1 = dgx.tick_once().await;
        assert!(
            matches!(dec1, UpgradeTurnDecision::ServiceDegraded { ref reason } if reason.contains("/hanzo/ha/pg/writer")),
            "expected ServiceDegraded for pg lease, got {dec1:?}"
        );
        assert_eq!(reloads.load(Ordering::SeqCst), 0);
        let nodes = ClusterUpgradeCoordinator::list_nodes(&shared_backend)
            .await
            .unwrap();
        assert_eq!(nodes["dgx"].phase, "blocked");
        assert!(nodes["dgx"]
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("no healthy standby"));

        // 2. Standby `evo` catches up (`ready=true`) -> `dgx` cleanly steps down `/hanzo/ha/pg/writer`,
        //    swaps binary, records PendingUpgradeMarker, yields Quasar leadership, and reloads!
        let ready_pos = PositionRecord {
            ready: true,
            ..lagging_pos
        };
        upsert_key(
            &shared_backend,
            "/hanzo/ha/pg/position/evo",
            serde_json::to_vec(&ready_pos).unwrap(),
        )
        .await
        .unwrap();

        let dec2 = dgx.tick_once().await;
        assert!(
            matches!(dec2, UpgradeTurnDecision::Proceed { is_leader: true, .. }),
            "expected Proceed once standby ready, got {dec2:?}"
        );
        assert_eq!(reloads.load(Ordering::SeqCst), 1);
        assert_eq!(step_down_calls.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read(&exe).unwrap(), new_bin);
        assert!(read_pending_upgrade_marker(&exe).is_some());

        // Verify `/hanzo/ha/pg/writer` was cleanly expired/stepped down in Quasar before reload!
        let (_, pg_after_kv) = shared_backend
            .get("/hanzo/ha/pg/writer", 0, false)
            .await
            .unwrap();
        let pg_after: HaWriterLease =
            serde_json::from_slice(&pg_after_kv.unwrap().value).unwrap();
        assert!(
            pg_after.is_expired(SystemTime::now()),
            "held pg lease must be expired/stepped down before upgrade reload"
        );

        let _ = srv.join();
        shared_backend.stop().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vm_artifacts_validation_vm_only_upgrade_and_auto_rollback_on_failed_vm_restart() {
        // 1. Plan validation accepts vm_artifacts-only and rejects invalid tool names.
        let good_sha = "a".repeat(64);
        let mut vm_only = ClusterUpgradePlan {
            id: String::new(),
            version: "0.7.0".into(),
            artifacts: BTreeMap::new(),
            vm_artifacts: BTreeMap::from([(
                "LINUX-AMD64".into(),
                UpgradeArtifact {
                    url: "https://hanzo.sh/hanzo-vm-linux-amd64".into(),
                    sha256: good_sha.to_uppercase(),
                },
            )]),
            tool_artifacts: BTreeMap::new(),
            created_at_ms: 0,
            created_by: String::new(),
            paused: false,
            cancelled: false,
        };
        let norm = vm_only.clone().normalize_and_validate("admin").unwrap();
        assert!(norm.artifacts.is_empty());
        assert_eq!(norm.vm_artifacts["linux-amd64"].sha256, good_sha);

        // Reject reserved tool names inside tool_artifacts.
        vm_only.tool_artifacts.insert(
            "hanzod".into(),
            BTreeMap::from([(
                "linux-amd64".into(),
                UpgradeArtifact {
                    url: "https://hanzo.sh/hanzod".into(),
                    sha256: good_sha.clone(),
                },
            )]),
        );
        assert!(vm_only.normalize_and_validate("admin").is_err());

        // 2. VM-only upgrade on single-node Quasar: swaps hanzo-vm, restarts k3s-node, zero hanzod reload;
        //    on failed VM restart, auto-rolls back hanzo-vm from .hanzo-rollback/!
        let dir = tempfile::tempdir().unwrap();
        let dsn = format!(
            "quasar://{}?node-id=solo&sync=false",
            dir.path().join("db").display()
        );
        let backend: Arc<dyn StorageBackend> =
            Arc::new(QuasarBackend::open(parse_quasar_dsn(&dsn).unwrap()).await.unwrap());
        backend.start().await.unwrap();

        let old_vm = b"#!/bin/sh\necho 'hanzo-vm 0.6.9'\n".to_vec();
        let new_vm = b"#!/bin/sh\necho 'hanzo-vm 0.7.0'\n".to_vec();
        let new_vm_sha = sha256_hex(&new_vm);
        let (vm_url, srv) = spawn_artifact_server(new_vm.clone(), 2);

        let exe_path = dir.path().join("hanzod");
        let vm_path = dir.path().join("hanzo-vm");
        std::fs::write(&exe_path, b"#!/bin/sh\necho 'hanzod 0.6.25'\n").unwrap();
        std::fs::write(&vm_path, &old_vm).unwrap();

        let reloads = Arc::new(AtomicUsize::new(0));
        let vm_restarts = Arc::new(AtomicUsize::new(0));
        let fail_first_vm_restart = Arc::new(AtomicBool::new(true));
        let ops = Arc::new(MultiComponentOps {
            target: "linux-amd64".into(),
            exe_path: exe_path.clone(),
            vm_path: vm_path.clone(),
            tool_dir: dir.path().to_path_buf(),
            version: StdMutex::new("0.6.25".into()),
            reloads: Arc::clone(&reloads),
            vm_restarts: Arc::clone(&vm_restarts),
            fail_first_vm_restart: Arc::clone(&fail_first_vm_restart),
            vm_health: StdMutex::new(Some(LocalVmHealth {
                enabled: true,
                active: true,
                ready: true,
                phase: "ready".into(),
                vm_binary_sha256: Some(sha256_hex(&old_vm)),
            })),
        });
        let coord = ClusterUpgradeCoordinator::new(
            ClusterUpgradeConfig {
                node_id: "solo".into(),
                expected_members: vec!["solo".into()],
                quorum_size: 1,
                lock_ttl_secs: 60,
                poll_interval: Duration::from_secs(5),
                leader_step_down_settle: Duration::ZERO,
            },
            Arc::clone(&backend),
            ops,
        );

        // First attempt: VM restart fails -> MUST auto-rollback hanzo-vm to old_vm, zero hanzod reload, release lock!
        let fail_plan = ClusterUpgradePlan {
            id: "upg-vm-fail".into(),
            version: "0.7.0".into(),
            artifacts: BTreeMap::new(),
            vm_artifacts: BTreeMap::from([(
                "linux-amd64".into(),
                UpgradeArtifact {
                    url: vm_url.clone(),
                    sha256: new_vm_sha.clone(),
                },
            )]),
            tool_artifacts: BTreeMap::new(),
            created_at_ms: now_timestamp_ms(),
            created_by: "admin".into(),
            paused: false,
            cancelled: false,
        };
        ClusterUpgradeCoordinator::write_plan(&backend, &fail_plan)
            .await
            .unwrap();
        let _ = coord.tick_once().await;
        assert_eq!(reloads.load(Ordering::SeqCst), 0);
        assert_eq!(vm_restarts.load(Ordering::SeqCst), 2, "failed restart + recovery restart on rolled-back binary");
        assert_eq!(
            std::fs::read(&vm_path).unwrap(),
            old_vm,
            "hanzo-vm must be restored from .hanzo-rollback on failed VM restart"
        );
        assert!(ClusterUpgradeCoordinator::read_lock(&backend)
            .await
            .unwrap()
            .is_none());
        let nodes = ClusterUpgradeCoordinator::list_nodes(&backend).await.unwrap();
        assert_eq!(nodes["solo"].phase, "error");
        assert!(nodes["solo"]
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("restored previous hanzo-vm"));

        // Second attempt (new plan id): VM restart succeeds -> hanzo-vm upgraded, complete, zero hanzod reload!
        let ok_plan = ClusterUpgradePlan {
            id: "upg-vm-ok".into(),
            ..fail_plan
        };
        ClusterUpgradeCoordinator::write_plan(&backend, &ok_plan)
            .await
            .unwrap();
        let _ = coord.tick_once().await;
        assert_eq!(reloads.load(Ordering::SeqCst), 0);
        assert_eq!(std::fs::read(&vm_path).unwrap(), new_vm);
        assert_eq!(
            std::fs::read(rollback_path_for(&vm_path)).unwrap(),
            old_vm
        );
        assert!(ClusterUpgradeCoordinator::read_lock(&backend)
            .await
            .unwrap()
            .is_none());
        let nodes2 = ClusterUpgradeCoordinator::list_nodes(&backend).await.unwrap();
        assert_eq!(nodes2["solo"].phase, "complete");
        assert_eq!(
            nodes2["solo"].vm_binary_sha256.as_deref(),
            Some(new_vm_sha.as_str())
        );

        let _ = srv.join();
        backend.stop().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn standalone_single_node_upgrade_manager_and_http_endpoints() {
        let dir = tempfile::tempdir().unwrap();
        let old_bin = b"#!/bin/sh\necho 'hanzod 0.6.24'\n".to_vec();
        let new_bin = b"#!/bin/sh\necho 'hanzod 0.6.25'\n".to_vec();
        let new_sha = sha256_hex(&new_bin);
        let (url, srv) = spawn_artifact_server(new_bin.clone(), 1);

        let exe_path = dir.path().join("hanzod-standalone");
        std::fs::write(&exe_path, &old_bin).unwrap();
        let reloads = Arc::new(AtomicUsize::new(0));
        let ops = Arc::new(TempExeOps {
            target: "linux-amd64".into(),
            exe_path: exe_path.clone(),
            version: StdMutex::new("0.6.24".into()),
            reloads: Arc::clone(&reloads),
        });
        let mgr = StandaloneUpgradeManager::new("laptop".into(), ops);

        let snap0 = mgr.status_snapshot();
        assert!(snap0.standalone);
        assert!(snap0.has_quorum);
        assert_eq!(snap0.required_quorum, 1);
        assert_eq!(snap0.local_decision, UpgradeTurnDecision::NoPlan);

        let plan = ClusterUpgradePlan {
            id: "upg-solo-1".into(),
            version: "0.6.25".into(),
            artifacts: BTreeMap::from([(
                "linux-amd64".into(),
                UpgradeArtifact {
                    url,
                    sha256: new_sha.clone(),
                },
            )]),
            vm_artifacts: BTreeMap::new(),
            tool_artifacts: BTreeMap::new(),
            created_at_ms: now_timestamp_ms(),
            created_by: "admin".into(),
            paused: true,
            cancelled: false,
        };
        let (rev, _) = mgr.submit_plan(plan.clone());
        assert_eq!(rev, 1);
        assert_eq!(
            mgr.status_snapshot().local_decision,
            UpgradeTurnDecision::Paused
        );

        // Unpause and execute directly -> atomic swap + rollback backup + pending marker + reload.
        {
            let mut st = mgr.state.lock().unwrap();
            st.plan.as_mut().unwrap().paused = false;
        }
        let dec = mgr.execute_once().await;
        assert!(matches!(
            dec,
            UpgradeTurnDecision::Proceed {
                is_leader: true,
                ..
            }
        ));
        assert_eq!(reloads.load(Ordering::SeqCst), 1);
        assert_eq!(std::fs::read(&exe_path).unwrap(), new_bin);
        assert_eq!(std::fs::read(rollback_path_for(&exe_path)).unwrap(), old_bin);
        let marker = read_pending_upgrade_marker(&exe_path).expect("pending marker written");
        assert_eq!(marker.plan_id, "upg-solo-1");
        assert_eq!(marker.target_sha256, new_sha);

        // Verify standalone Ha (HA disabled, no peers) serves GET/POST/DELETE /v1/ha/upgrade!
        let ledger = Arc::new(Ledger::open(dir.path().join("standalone-ledger")));
        let empty_env = std::collections::HashMap::new();
        let cfg = crate::ha::HaConfig::from_sources(&serde_json::Value::Null, &empty_env);
        assert!(cfg.disabled);
        let ha = Ha::with_config(ledger, cfg);
        let mk_req = |method: &str, target: &str, body: Vec<u8>| Request {
            method: method.into(),
            target: target.into(),
            headers: Vec::new(),
            body,
        };
        let get_reply = ha
            .frame_for("local", Standing::Socket, mk_req("GET", "/v1/ha/upgrade", Vec::new()))
            .await
            .unwrap();
        let get_resp = match get_reply {
            crate::table::Reply::Whole(r) => r,
            _ => panic!("expected whole reply"),
        };
        assert_eq!(get_resp.status, 200);
        let get_json: serde_json::Value = serde_json::from_slice(&get_resp.body).unwrap();
        assert_eq!(get_json["standalone"], true);
        assert_eq!(get_json["has_quorum"], true);
        assert_eq!(get_json["required_quorum"], 1);

        let post_reply = ha
            .frame_for(
                "admin",
                Standing::Socket,
                mk_req(
                    "POST",
                    "/v1/ha/upgrade",
                    serde_json::to_vec(&serde_json::json!({
                        "id": "upg-standalone-http",
                        "version": "0.6.25",
                        "paused": true,
                        "artifacts": {
                            "linux-amd64": {
                                "url": "https://hanzo.sh/hanzod-linux-amd64",
                                "sha256": "b".repeat(64)
                            }
                        }
                    }))
                    .unwrap(),
                ),
            )
            .await
            .unwrap();
        let post_resp = match post_reply {
            crate::table::Reply::Whole(r) => r,
            _ => panic!("expected whole reply"),
        };
        assert_eq!(post_resp.status, 200);

        let del_reply = ha
            .frame_for("admin", Standing::Socket, mk_req("DELETE", "/v1/ha/upgrade", Vec::new()))
            .await
            .unwrap();
        let del_resp = match del_reply {
            crate::table::Reply::Whole(r) => r,
            _ => panic!("expected whole reply"),
        };
        assert_eq!(del_resp.status, 200);
        let del_json: serde_json::Value = serde_json::from_slice(&del_resp.body).unwrap();
        assert_eq!(del_json["cancelled"], true);

        let _ = srv.join();
    }

    #[cfg(unix)]
    #[test]
    fn post_reload_marker_verifies_healthy_boot_and_auto_rollbacks_on_crash_loop() {
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("hanzod");
        let old_bin = b"#!/bin/sh\necho 'hanzod 0.6.24'\n";
        let new_bin = b"#!/bin/sh\necho 'hanzod 0.6.25'\n";
        std::fs::write(&dest, old_bin).unwrap();
        let staged = dir.path().join(".hanzod.staging");
        std::fs::write(&staged, new_bin).unwrap();
        atomic_swap_binary(&staged, &dest, true).unwrap();

        let marker = PendingUpgradeMarker {
            plan_id: "upg-rb-1".into(),
            target_version: "0.6.25".into(),
            target_sha256: sha256_hex(new_bin),
            previous_sha256: sha256_hex(old_bin),
            swapped_at_ms: now_timestamp_ms(),
            boot_attempts: 0,
        };
        write_pending_upgrade_marker(&dest, &marker).unwrap();

        // Boot 1: begins verification (increments boot_attempts to 1).
        match begin_post_reload_check(&dest) {
            PostReloadBootAction::Verify(m) => assert_eq!(m.boot_attempts, 1),
            other => panic!("expected Verify on first boot, got {other:?}"),
        }

        // Simulate crash before confirm_post_reload_healthy -> Boot 2 auto-rollbacks!
        match begin_post_reload_check(&dest) {
            PostReloadBootAction::RolledBack { marker: m, reason } => {
                assert_eq!(m.plan_id, "upg-rb-1");
                assert!(reason.contains("failed to reach ready"));
            }
            other => panic!("expected RolledBack on crash-loop boot, got {other:?}"),
        }
        assert_eq!(std::fs::read(&dest).unwrap(), old_bin);
        assert!(read_pending_upgrade_marker(&dest).is_none());

        // Healthy boot flow: swap again, Verify, confirm_post_reload_healthy -> next boot is None!
        let staged2 = dir.path().join(".hanzod.staging2");
        std::fs::write(&staged2, new_bin).unwrap();
        atomic_swap_binary(&staged2, &dest, true).unwrap();
        write_pending_upgrade_marker(&dest, &marker).unwrap();
        assert!(matches!(
            begin_post_reload_check(&dest),
            PostReloadBootAction::Verify(_)
        ));
        confirm_post_reload_healthy(&dest);
        assert_eq!(begin_post_reload_check(&dest), PostReloadBootAction::None);
        assert_eq!(std::fs::read(&dest).unwrap(), new_bin);
    }
}
